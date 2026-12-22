#include "node/SnapshotCapacity.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/DeferredCheckpoints.hpp"
#include "../FinalizationWorker.hpp"

#include "crypto/ProtocolCryptoContext.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/FinalizationMetrics.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeRuntime.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/StorageMigration.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"
#include "utils/Logger.hpp"
#include "ArchiveDirectoryGuard.hpp"

#include <algorithm>
#include <filesystem>
#include <limits>
#include <mutex>
#include <span>
#include <stdexcept>
#include <utility>

namespace nodo::node {

// A block QC signs the block, not its archive index. Only the readback
// below can vouch for a frontier, and only for this open store. Filesystem
// events invalidate the shortcut on replacement, never establish trust.
class VerifiedArchivePrefix final {
public:
  VerifiedArchivePrefix(const HistoryStore &store, const FinalizedStateCheckpoint &verified,
                        ArchiveFrontier archive,
                        std::shared_ptr<const detail::ArchiveDirectoryGuard> watch)
      : checkpoint(verified), frontier(std::move(archive)),
        root(std::filesystem::canonical(store.directory().rootPath())),
        generation(std::move(watch)),
        snapshotStamp(std::filesystem::last_write_time(store.snapshotPath(verified.height()))) {}

  bool matches(const HistoryStore &store, const FinalizedStateCheckpoint &previous) const {
    const auto path = store.snapshotPath(checkpoint.height());
    return root == std::filesystem::canonical(store.directory().rootPath()) &&
           previous.encode() == checkpoint.encode() &&
           frontier.count() == previous.fields().archiveSealedSegmentCount &&
           frontier.root() == previous.fields().archiveIndexRoot &&
           std::filesystem::is_regular_file(std::filesystem::symlink_status(path)) &&
           std::filesystem::last_write_time(path) == snapshotStamp;
  }

  bool unchanged(const HistoryStore &store) const {
    const auto path = store.directory().archiveCommitmentsDirectoryPath();
    return generation && generation->unchanged() &&
           std::filesystem::is_directory(std::filesystem::symlink_status(path));
  }

  const FinalizedStateCheckpoint checkpoint;
  const ArchiveFrontier frontier;
private:
  const std::filesystem::path root;
  const std::shared_ptr<const detail::ArchiveDirectoryGuard> generation;
  const std::filesystem::file_time_type snapshotStamp;
};

namespace {

CheckpointVerificationResult verifyCheckpointFiles(
    const HistoryStore &store, const config::GenesisConfig &genesisConfig,
    std::uint64_t height, const CheckpointArtifacts *localBuild,
    CheckpointCreationResult *result = nullptr, bool extendPrefix = false,
    std::shared_ptr<const detail::ArchiveDirectoryGuard> generation = {});

std::int64_t checkedMinimumFee(const config::GenesisConfig &genesisConfig) {
  const std::uint64_t raw =
      genesisConfig.networkParameters().minimumFeeRawUnits();
  if (raw >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::overflow_error("Minimum fee exceeds the Amount range.");
  }
  return static_cast<std::int64_t>(raw);
}

CheckpointCreationResult creation(CheckpointCreationStatus status,
                                  std::string reason) {
  CheckpointCreationResult result;
  result.status = status;
  result.reason = std::move(reason);
  return result;
}

void requireAccepted(const CheckpointVerificationResult &result,
                     const std::string &stage) {
  if (!result.isAccepted()) {
    throw std::logic_error("Locally built checkpoint failed " + stage + " (" +
                           checkpointVerificationStatusToString(
                               result.status()) +
                           "): " + result.reason());
  }
}

void verifyReplayedCheckpoint(const HistoryStore &history,
                              const CheckpointArtifacts &artifacts,
                              const ProtocolReplayState &replay,
                              const EpochCheckpoint &epoch,
                              const crypto::ProtocolCryptoContext &context) {
  const auto height = artifacts.checkpoint.height();
  const auto stored = history.loadCheckpoint(height);
  if (!stored || stored->checkpointId() != artifacts.checkpoint.checkpointId() ||
      !artifacts.newSegments.empty())
    throw std::runtime_error("Missing or inconsistent checkpoint material at height " +
                             std::to_string(height));
  // The checkpoint identifier excludes its QC. Authenticate the stored
  // certificate independently, even if a different valid QC finalized the block.
  requireAccepted(FinalizedStateCheckpointVerifier::verifyCertificate(
                      *stored, replay.validatorSetHistory.setAt(height), context),
                  "retained certificate verification");
  // A retired snapshot no longer supplies its own participation check.
  // The replayed round and signers still determine settlement. Alternate
  // vote timestamps alone do not change that participation.
  if (!epoch.matchesTip(height, stored->fields().blockHash, stored->quorumCertificate()))
    throw std::runtime_error("Retained certificate disagrees with replayed participation at height " +
                             std::to_string(height));
}

} // namespace

CheckpointArtifacts::CheckpointArtifacts(
    FinalizedStateCheckpoint verified, std::vector<unsigned char> bytes,
    std::vector<archive::ArchiveSegmentCommitment> segments,
    std::shared_ptr<const VerifiedArchivePrefix> predecessor)
    : checkpoint(std::move(verified)), snapshotBytes(std::move(bytes)),
      newSegments(std::move(segments)), prefix(std::move(predecessor)) {}

std::string checkpointCreationStatusToString(CheckpointCreationStatus status) {
  switch (status) {
  case CheckpointCreationStatus::CREATED:
    return "CREATED";
  case CheckpointCreationStatus::ALREADY_PRESENT:
    return "ALREADY_PRESENT";
  case CheckpointCreationStatus::NOT_DUE:
    return "NOT_DUE";
  case CheckpointCreationStatus::SKIPPED:
    return "SKIPPED";
  case CheckpointCreationStatus::CONFLICT:
    return "CONFLICT";
  case CheckpointCreationStatus::FAILED:
    return "FAILED";
  }
  return "FAILED";
}

archive::ArchivedBlockSource
CheckpointService::runtimeBlockSource(const NodeRuntime &runtime) {
  return [&runtime](std::uint64_t height) -> std::optional<archive::ArchivedBlock> {
    const std::optional<core::Block> block =
        runtime.blockchain().blockByHeight(height);
    if (!block || block->index() != height) {
      return std::nullopt;
    }
    return archive::ArchivedBlock{block->hash(), block->encode()};
  };
}

archive::ArchivedBlockSource
CheckpointService::blockFileSource(const NodeDataDirectoryConfig &directory) {
  return [directory](std::uint64_t height) -> std::optional<archive::ArchivedBlock> {
    const std::filesystem::path path =
        FinalizedBlockStore::blockFilePath(directory, height);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
      return std::nullopt;
    }
    const core::Block block = FinalizedBlockArtifactCodec::readBlockFile(path);
    if (block.index() != height) {
      return std::nullopt;
    }
    return archive::ArchivedBlock{block.hash(), block.encode()};
  };
}

CheckpointArtifacts CheckpointService::build(
    const config::GenesisConfig &genesisConfig,
    const config::HistoryParameters &parameters, std::uint64_t height,
    const crypto::Hash256 &blockHash, const crypto::Hash256 &previousBlockHash,
    std::int64_t blockTimestamp, const ProtocolReplayState &replayState,
    const consensus::QuorumCertificate &quorumCertificate, const EpochCheckpoint &epoch,
    const HistoryStore &store, const archive::ArchivedBlockSource &blockSource,
    const AuthenticatedReplayBase *base, ArchiveFrontier *cursor,
    std::shared_ptr<const VerifiedArchivePrefix> prefix) {
  FinalizationStageTimer timer(FinalizationStage::SnapshotExport);
  if (!parameters.isValid() || !parameters.isCheckpointHeight(height)) {
    throw std::invalid_argument("Height is not a scheduled checkpoint height.");
  }
  const config::NetworkParameters &network = genesisConfig.networkParameters();
  if (parameters.networkName() != network.networkName()) {
    throw std::invalid_argument("History parameters belong to another network.");
  }
  if (base && (height <= base->checkpoint().height() ||
               base->checkpoint().fields().genesisConfigId != genesisConfig.deterministicId())) {
    throw std::invalid_argument("Checkpoint does not extend the authenticated base.");
  }

  // A local snapshot budget may be tighter than the wire format. Consult
  // summaries before traversing large archives, then check the exact frame.
  auto execution = replayState.execution;
  const auto budget = ScopedCheckpointExportLimit::budget(parameters.maxSnapshotBytes());
  (void)requiresSnapshotFragments(executionTrees(execution), budget);

  const auto previousHeight = height - parameters.checkpointIntervalBlocks();
  std::optional<FinalizedStateCheckpoint> previous;
  if (previousHeight) {
    previous = store.loadCheckpoint(previousHeight);
    if (base && previousHeight == base->checkpoint().height()) {
      if (previous && previous->checkpointId() != base->checkpoint().checkpointId())
        throw std::runtime_error("Stored checkpoint conflicts with the authenticated base.");
      previous = base->checkpoint();
    }
    if (!previous)
      throw std::runtime_error("Previous checkpoint at height " + std::to_string(previousHeight) +
                               " is missing; run `nodo checkpoint backfill`.");
  }
  if (prefix && (!previous || !prefix->matches(store, *previous)))
    throw std::runtime_error("The verified archive predecessor changed before extension.");

  std::vector<archive::ArchiveSegmentCommitment> newSegments;
  const auto sealed = parameters.sealedSegmentCount(height);
  auto frontier = base ? base->archive() : ArchiveFrontier{};
  if (cursor) frontier = *cursor;
  if (prefix) {
    if (prefix->unchanged(store)) {
      frontier = prefix->frontier;
    } else {
      requireAccepted(verifyStored(store.directory(), genesisConfig, previousHeight),
                      "archive cursor reconstruction");
      prefix.reset();
      frontier = base ? base->archive() : ArchiveFrontier{};
    }
  }
  const auto priorCount = parameters.sealedSegmentCount(previousHeight);
  if (frontier.count() > sealed || (base && frontier.count() < base->archive().count()))
    throw std::logic_error("Archive cursor is outside the retained chain.");
  if (frontier.count() > priorCount) {
    // An exact-height cursor can request a re-export. Reconstruct the
    // archive independently instead of letting the cursor attest to itself.
    const auto existing = store.loadCheckpoint(height);
    if (!existing || frontier.count() != sealed || existing->fields().blockHash != blockHash ||
        frontier.root() != existing->fields().archiveIndexRoot)
      throw std::logic_error("Archive cursor does not identify the requested checkpoint.");
    frontier = base ? base->archive() : ArchiveFrontier{};
  }
  for (auto index = frontier.count(); index < sealed; ++index) {
    if (index == priorCount && previous &&
        (previous->fields().archiveSealedSegmentCount != priorCount ||
         previous->fields().archiveIndexRoot != frontier.root()))
      throw std::logic_error("Archive cursor does not extend the previous checkpoint.");
    // An interrupted write can leave a validly encoded, but unrelated,
    // commitment at a new position. Always reproduce it from the bodies.
    const auto built = archive::ArchiveSegmentBuilder::build(
        parameters, network.chainId(), index, blockSource);
    const auto &segment = built.commitment();
    const auto stored = store.loadSegmentCommitment(index);
    if (stored && stored->encode() != segment.encode())
      throw std::logic_error("Stored archive segment differs from finalized history at index " +
                             std::to_string(index));
    if (index + 1 == sealed && segment.lastBlockHash() != blockHash)
      throw std::logic_error("Archive does not end at the certified checkpoint block.");
    if (!stored) newSegments.push_back(segment);
    frontier.append(segment);
  }

  const FullProtocolStateSnapshot snapshot =
      FullProtocolStateSnapshot::fromReplayState(
          genesisConfig, height, blockHash, blockTimestamp, replayState, epoch, frontier);
  auto snapshotBytes = snapshot.encode();
  if (snapshotBytes.size() > budget)
    throw SnapshotCapacityExceeded("Checkpoint exceeds the local snapshot budget.");

  FinalizedStateCheckpointFields fields;
  fields.networkName = network.networkName();
  fields.chainId = network.chainId();
  fields.genesisConfigId = genesisConfig.deterministicId();
  fields.protocolVersion = network.protocolVersion();
  fields.historyParametersId = parameters.deterministicId();
  fields.height = height;
  fields.epoch = ValidatorLifecycle::epochIndexForBlock(height);
  fields.blockHash = blockHash;
  if (network.metered()) {
    fields.blockHeader = replayState.parentHeader;
    if (!fields.blockHeader || fields.blockHeader->blockId() != blockHash)
      throw std::invalid_argument("Cannot checkpoint without the metered parent header.");
  }
  fields.previousBlockHash = previousBlockHash;
  fields.blockTimestamp = blockTimestamp;
  fields.stateRoot = snapshot.state().stateRoot();
  fields.accountsRoot = snapshot.state().accountRoot();
  fields.validatorSetRoot =
      snapshot.consensusWindow().setAt(height).validatorSetRoot();
  fields.nextValidatorSetRoot =
      snapshot.consensusWindow().setAt(height + 1).validatorSetRoot();
  fields.consensusContextDigest = snapshot.consensusContextDigest();
  fields.snapshotDigest = FullProtocolStateSnapshot::digestOfEncoding(
      snapshotBytes, parameters.snapshotChunkBytes());
  fields.archiveSealedSegmentCount = sealed;
  fields.archiveIndexRoot = frontier.root();
  if (previous) {
    fields.previousCheckpointHeight = previousHeight;
    fields.previousCheckpointId = previous->checkpointId();
  }

  FinalizedStateCheckpoint checkpoint(std::move(fields), quorumCertificate);
  timer.switchTo(FinalizationStage::Verification);
  requireAccepted(FinalizedStateCheckpointVerifier::verifyIdentity(
                      checkpoint, genesisConfig, parameters),
                  "identity verification");
  // This verifies the decoded monetary ledger, stake and protocol root
  // together with the consensus window and the snapshot commitment.
  requireAccepted(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      snapshot, checkpoint, genesisConfig, parameters),
                  "snapshot verification");
  requireAccepted(FinalizedStateCheckpointVerifier::verifyCertificate(
                      checkpoint,
                      snapshot.consensusWindow().setAt(height),
                      crypto::ProtocolCryptoContext::fromNetworkName(
                          network.networkName())),
                  "certificate verification");
  if (cursor) *cursor = frontier;
  return CheckpointArtifacts(std::move(checkpoint), std::move(snapshotBytes),
                             std::move(newSegments), std::move(prefix));
}

CheckpointCreationResult
CheckpointService::persist(const HistoryStore &store,
                           const config::GenesisConfig &genesisConfig,
                           const CheckpointArtifacts &artifacts) {
  const auto parameters = config::HistoryParameters::forNetwork(
      genesisConfig.networkParameters().networkName());
  const auto identity = FinalizedStateCheckpointVerifier::verifyIdentity(
      artifacts.checkpoint, genesisConfig, parameters);
  if (!identity.isAccepted())
    return creation(CheckpointCreationStatus::FAILED, identity.reason());
  bool extendPrefix = false;
  if (artifacts.prefix) {
    try {
      const auto prior = store.loadCheckpoint(artifacts.checkpoint.fields().previousCheckpointHeight);
      if (!prior || !artifacts.prefix->matches(store, *prior))
        return creation(CheckpointCreationStatus::FAILED, "Archive predecessor changed before publication.");
      // A retry after a partial write may have changed the segment directory.
      // In that case force an independent readback from the trusted base.
      extendPrefix = artifacts.prefix->unchanged(store);
    } catch (const std::exception &error) {
      return creation(CheckpointCreationStatus::FAILED, error.what());
    }
  }
  for (const archive::ArchiveSegmentCommitment &commitment :
       artifacts.newSegments) {
    const HistoryWriteResult write = store.saveSegmentCommitment(commitment);
    if (write.status == HistoryWriteStatus::ALREADY_PRESENT) extendPrefix = false;
    if (!write.stored()) {
      return creation(write.status == HistoryWriteStatus::CONFLICT
                          ? CheckpointCreationStatus::CONFLICT
                          : CheckpointCreationStatus::FAILED,
                      "archive segment " +
                          std::to_string(commitment.segmentIndex()) + ": " +
                          write.reason);
    }
  }
  // Start observing the new generation after our own segment renames, while
  // the history writer lock still excludes another authorized publication.
  auto generation = std::make_shared<const detail::ArchiveDirectoryGuard>(
      store.directory().archiveCommitmentsDirectoryPath());
  const std::uint64_t height = artifacts.checkpoint.height();
  const auto snapshot = [&] {
    FinalizationStageTimer timer(FinalizationStage::SnapshotExport);
    return store.saveSnapshot(height, artifacts.snapshotBytes, parameters.maxSnapshotBytes());
  }();
  if (!snapshot.stored()) {
    return creation(snapshot.status == HistoryWriteStatus::CONFLICT
                        ? CheckpointCreationStatus::CONFLICT
                        : CheckpointCreationStatus::FAILED,
                    "checkpoint snapshot: " + snapshot.reason);
  }
  const HistoryWriteResult checkpoint =
      store.saveCheckpoint(artifacts.checkpoint);
  CheckpointCreationResult result;
  switch (checkpoint.status) {
  case HistoryWriteStatus::WRITTEN:
    result.status = CheckpointCreationStatus::CREATED;
    break;
  case HistoryWriteStatus::ALREADY_PRESENT:
    result.status = CheckpointCreationStatus::ALREADY_PRESENT;
    break;
  case HistoryWriteStatus::CONFLICT:
    result.status = CheckpointCreationStatus::CONFLICT;
    break;
  case HistoryWriteStatus::IO_ERROR:
    result.status = CheckpointCreationStatus::FAILED;
    break;
  }
  result.reason = checkpoint.reason;
  if (checkpoint.stored()) {
    // An out-of-band replacement between the append and the publication
    // barrier requires a complete reconstruction, even on a warm store.
    if (!generation->unchanged()) extendPrefix = false;
    const auto verified = verifyCheckpointFiles(
        store, genesisConfig, height, &artifacts, &result, extendPrefix, std::move(generation));
    if (!verified.isAccepted())
      return creation(CheckpointCreationStatus::FAILED,
                      "stored checkpoint failed local verification: " + verified.reason());
  }
  return result;
}

std::shared_ptr<const VerifiedArchivePrefix>
CheckpointService::archivePredecessor(const HistoryStore &store, const NodeRuntime &runtime,
                                      std::uint64_t previousHeight) {
  const auto chainStore = runtime.persistentChainStore();
  const auto &directory = store.directory();
  if (chainStore && !std::filesystem::equivalent(chainStore->directory(),
                                                 directory.chainStoreDirectoryPath()))
    throw std::logic_error("The checkpoint directory differs from the finalized chain store.");
  if (previousHeight == runtime.blockchain().baseHeight()) return {};
  const auto prior = store.loadCheckpoint(previousHeight);
  if (!prior || runtime.blockchain().hashAtHeight(previousHeight) != prior->fields().blockHash)
    throw std::runtime_error("Archive predecessor differs from finalized history.");
  std::shared_ptr<const VerifiedArchivePrefix> prefix;
  if (chainStore) {
    std::lock_guard lock(chainStore->m_mutex);
    prefix = chainStore->m_verifiedArchive;
  }
  if (prefix && prefix->checkpoint.height() == previousHeight) {
    if (!prefix->matches(store, *prior))
      throw std::runtime_error("The verified archive predecessor has been replaced.");
    if (prefix->unchanged(store)) return prefix;
  }
  // Restart, recovery or another writer. Check all persisted commitments
  // independently, then reconstruct their contents from the local bodies.
  requireAccepted(verifyStored(directory, runtime.config().genesisConfig(), previousHeight),
                  "archive predecessor recovery");
  return {};
}

void CheckpointService::persistIntermediateCheckpoints(
    const NodeDataDirectoryConfig &directory, const NodeRuntime &runtime,
    std::uint64_t previousHeight) {
  const auto &chain = runtime.blockchain();
  const auto tip = chain.tipHeight();
  if (!tip || previousHeight >= tip - 1) return;
  const auto &genesis = runtime.config().genesisConfig();
  const auto params = config::HistoryParameters::forNetwork(
      genesis.networkParameters().networkName());
  const auto last = params.checkpointHeightAtOrBelow(tip - 1);
  if (last <= previousHeight || !StorageMigration::supportsHistoryLayout(directory)) return;
  const auto base = chain.replayBase();
  const HistoryStore history(directory);
  auto frontier = base ? base->archive() : ArchiveFrontier{};
  // The two tip slots preserve the pre-batch version. Its validator
  // history must stop at parent + 1 even if this batch rotated the set.
  const auto store = runtime.persistentChainStore();
  if (!store) throw std::runtime_error("Checkpoint range requires durable history.");
  const auto policy = HistoryPruningEngine::loadManifest(directory);
  const auto parent = store->loadTipState(previousHeight);
  auto cursor = chain.baseHeight();
  ProtocolReplayState replay;
  if (parent) {
    const auto sets = core::ValidatorSetHistory::openFromBackingStore(
        store, previousHeight + 1, core::ValidatorSetHistory::DEFAULT_CACHE_CAPACITY,
        runtime.validatorSetHistory().firstRecordedHeight());
    if (!sets) throw std::runtime_error("Missing pre-batch validator history.");
    replay = ProtocolStateTransition::authenticatePersistedTipState(
        genesis, *parent, chain, &*sets);
    cursor = previousHeight;
  } else {
    // Full replay recovery can replace both cached states.
    replay = base ? base->state() : ProtocolStateTransition::initialReplayState(genesis);
  }
  const auto source = runtimeBlockSource(runtime);
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(params.networkName());
  auto epoch = runtime.epochAt(cursor);
  if (parent && parent->epochCursor && (!cursor || epoch.cursor() != *parent->epochCursor))
    throw std::runtime_error("Pre-batch epoch cursor disagrees with finalized history.");
  // Live sync already collected each QC on its private runtime. Only
  // journal recovery without those immutable views has to collect again.
  const bool useStaged = parent && runtime.hasStagedEpoch(last);
  for (auto height = cursor + 1; height <= last; ++height) {
    const auto block = chain.blockByHeight(height);
    if (!block || block->index() != height || chain.hashAtHeight(height - 1) != block->previousHash())
      throw std::runtime_error("Missing linked block during checkpoint recovery.");
    const auto record = runtime.finalizationRegistry().findRecordForHeight(height);
    const auto validators = replay.validatorSetHistory.setAt(height);
    if (!record || !record->matchesBlock(*block) ||
        !BlockTransportCapacity::fitsFinalized(*block, validators.size(), *record) ||
        !record->verify(validators, context.policy(), context.validatorSignatureProvider()))
      throw std::runtime_error("Missing verified finality at intermediate checkpoint.");
    EpochRewardSettlementService::verifySettlement(epoch, *block, replay.execution.supply,
        genesis.networkParameters().chainId(), replay.validatorSetHistory);
    if (!useStaged) {
      epoch.append(genesis.networkParameters().chainId(), *block, validators, record->quorumCertificate());
    } else if (params.isCheckpointHeight(height) || ValidatorSetSchedule::isBoundary(height)) {
      epoch = runtime.epochAt(height);
      if (!epoch.matchesTip(height, block->hash(), record->quorumCertificate()))
        throw std::runtime_error("Batch participation differs from stored finality.");
    }
    replay = ProtocolStateTransition::replayBlock(
        genesis, replay, *block, checkedMinimumFee(genesis), block->timestamp());
    if (block->stateRoot() != replay.stateRoot || block->receiptsRoot() != replay.receiptsRoot)
      throw std::runtime_error("Intermediate checkpoint replay diverged.");
    if (height <= previousHeight || !params.isCheckpointHeight(height)) continue;
    const auto preceding = height - params.checkpointIntervalBlocks();
    if (preceding && (!base || preceding != base->checkpoint().height()) &&
        !history.loadCheckpoint(preceding))
      throw CheckpointDelay(preceding, "Missing predecessor for intermediate checkpoint.");
    // A recovering journal has no staged participation or trusted live
    // prefix. Reconstruct it independently, also for retired snapshots.
    const auto prefix = useStaged ? archivePredecessor(history, runtime, preceding) : nullptr;
    const auto artifacts = [&] {
      try {
        return build(genesis, params, height, block->hash(), block->previousHash(),
                     block->timestamp(), replay, record->quorumCertificate(),
                     epoch, history, source, base.get(), &frontier, prefix);
      } catch (const SnapshotCapacityExceeded &error) {
        throw CheckpointDelay(height, error.what());
      }
    }();
    // A crash can leave both journals. Recovery finishes the snapshot
    // removals first. Recheck the checkpoint against replay without
    // recreating a snapshot already retired by this very batch.
    if (policy && policy->lastFinalizedHeight == tip &&
        policy->includesPrunedSnapshot(height) &&
        !std::filesystem::exists(std::filesystem::symlink_status(history.snapshotPath(height)))) {
      verifyReplayedCheckpoint(history, artifacts, replay, epoch, context);
      continue;
    }
    const auto saved = persist(history, genesis, artifacts);
    if (saved.status != CheckpointCreationStatus::CREATED &&
        saved.status != CheckpointCreationStatus::ALREADY_PRESENT)
      throw std::runtime_error("Intermediate checkpoint failed: " + saved.reason);
    if (useStaged && saved.verifiedArchive) {
      std::lock_guard lock(store->m_mutex);
      store->m_verifiedArchive = saved.verifiedArchive;
    }
  }
}

CheckpointCreationResult
CheckpointService::onBlockFinalized(const NodeDataDirectoryConfig &directory,
                                    const NodeRuntime &runtime) {
  try {
    if (!runtime.isValid() || runtime.blockchain().empty()) {
      return creation(CheckpointCreationStatus::SKIPPED, "runtime is invalid");
    }
    const config::GenesisConfig &genesisConfig =
        runtime.config().genesisConfig();
    const config::HistoryParameters parameters =
        config::HistoryParameters::forNetwork(
            genesisConfig.networkParameters().networkName());
    const auto base = runtime.blockchain().replayBase();
    if (runtime.blockchain().tipIsCheckpoint()) {
      return creation(CheckpointCreationStatus::SKIPPED,
                      "the pinned checkpoint has no local finalized block body");
    }
    const auto &tip = runtime.blockchain().latestBlock();
    if (runtime.blockchain().hasSnapshotBase() && !base) {
      return creation(CheckpointCreationStatus::FAILED,
                      "the snapshot base is not authenticated");
    }
    if (!parameters.isCheckpointHeight(tip.index())) {
      return creation(CheckpointCreationStatus::NOT_DUE, "");
    }
    if (!StorageMigration::supportsHistoryLayout(directory)) {
      return creation(CheckpointCreationStatus::SKIPPED,
                      "storage schema is missing or unsupported");
    }
    const HistoryStore store(directory);
    if (tip.index() > parameters.checkpointIntervalBlocks() &&
        (!base || tip.index() - parameters.checkpointIntervalBlocks() !=
                      base->checkpoint().height()) &&
        !store.loadCheckpoint(tip.index() -
                              parameters.checkpointIntervalBlocks())) {
      return creation(CheckpointCreationStatus::SKIPPED,
                      "previous checkpoint is missing; run `nodo checkpoint "
                      "backfill`");
    }
    const auto record = runtime.finalizationRegistry().findRecordForHeight(tip.index());
    if (!record || !record->matchesBlock(tip)) {
      return creation(CheckpointCreationStatus::FAILED,
                      "finalized record for the checkpoint block is missing");
    }
    const ProtocolReplayState replay =
        ProtocolStateTransition::replayStateFromRuntime(
            runtime, checkedMinimumFee(genesisConfig));
    const auto epoch = runtime.epochAt(tip.index());
    const auto chainStore = runtime.persistentChainStore();
    const auto previous = tip.index() - parameters.checkpointIntervalBlocks();
    auto prefix = archivePredecessor(store, runtime, previous);
    const CheckpointArtifacts artifacts =
        build(genesisConfig, parameters, tip.index(), tip.hash(),
              tip.previousHash(), tip.timestamp(), replay,
              record->quorumCertificate(), epoch, store, runtimeBlockSource(runtime),
              base.get(), nullptr, std::move(prefix));
    CheckpointCreationResult result = persist(store, genesisConfig, artifacts);
    if (chainStore && result.verifiedArchive) {
      std::lock_guard lock(chainStore->m_mutex);
      chainStore->m_verifiedArchive = result.verifiedArchive;
    }
    if (result.status == CheckpointCreationStatus::CONFLICT) {
      utils::log(utils::LogLevel::ERR, "CheckpointService")
          << "conflicting checkpoint at height " << tip.index() << ": "
          << result.reason << std::endl;
    }
    return result;
  } catch (const SnapshotCapacityExceeded &error) {
    utils::log(utils::LogLevel::WARN, "CheckpointService") << error.what() << std::endl;
    return creation(CheckpointCreationStatus::SKIPPED, error.what());
  } catch (const std::exception &error) {
    utils::log(utils::LogLevel::WARN, "CheckpointService")
        << "checkpoint creation failed: " << error.what() << std::endl;
    return creation(CheckpointCreationStatus::FAILED, error.what());
  }
}

CheckpointBackfillResult
CheckpointService::backfill(const NodeDataDirectoryConfig &directory,
                            const config::GenesisConfig &genesisConfig) {
  return replayCheckpoints(directory, genesisConfig, ReplayAction::BACKFILL);
}

CheckpointBackfillResult
CheckpointService::auditRetained(const NodeDataDirectoryConfig &directory,
                                 const config::GenesisConfig &genesisConfig) {
  return replayCheckpoints(directory, genesisConfig, ReplayAction::VERIFY);
}

CheckpointBackfillResult CheckpointService::replayCheckpoints(
    const NodeDataDirectoryConfig &directory,
    const config::GenesisConfig &genesisConfig, ReplayAction action) {
  CheckpointBackfillResult result;
  try {
    const storage::HistoryWriteLock lock(directory.rootPath());
    if (finalization::Worker::pending(directory)) {
      result.reason = "Finish queued maintenance before checkpoint replay.";
      return result;
    }
    for (const auto &path : {directory.pruningJournalPath(),
                             FinalizedBlockStore::commitJournalPath(directory)}) {
      if (std::filesystem::exists(std::filesystem::symlink_status(path))) {
        result.reason = "Reload pending history transactions before checkpoint replay.";
        return result;
      }
    }
    if (!StorageMigration::supportsHistoryLayout(directory)) {
      result.reason = "storage schema is missing or unsupported";
      return result;
    }
    const NodeDataDirectoryReadResult manifest =
        NodeDataDirectory::loadManifest(directory);
    if (!manifest.loaded() ||
        manifest.manifest().genesisConfigId() !=
            genesisConfig.deterministicId()) {
      result.reason = "data directory manifest is missing or for another "
                      "genesis";
      return result;
    }
    const config::HistoryParameters parameters =
        config::HistoryParameters::forNetwork(
            genesisConfig.networkParameters().networkName());
    const HistoryStore store(directory);
    const std::int64_t minimumFee = checkedMinimumFee(genesisConfig);
    const auto policy = HistoryPruningEngine::loadManifest(directory);
    const auto &target = manifest.manifest();
    const auto base = AuthenticatedReplayBase::load(directory, genesisConfig, target);
    ProtocolReplayState replay = base ? base->state()
        : ProtocolStateTransition::initialReplayState(genesisConfig);
    const auto context = crypto::ProtocolCryptoContext::fromNetworkName(
        genesisConfig.networkParameters().networkName());
    result.replayedHeight = target.checkpointHeight();
    crypto::Hash256 parentHash;
    std::int64_t parentTimestamp;
    if (base) {
      parentHash = base->checkpoint().fields().blockHash;
      parentTimestamp = base->checkpoint().fields().blockTimestamp;
    } else {
      const auto genesis = config::GenesisBuilder::build(genesisConfig);
      if (!genesis.built()) {
        result.reason = genesis.reason();
        return result;
      }
      parentHash = genesis.blockchain().genesisBlock().hash();
      parentTimestamp = genesis.blockchain().genesisBlock().timestamp();
    }
    if (policy && !policy->legacy && policy->lastFinalizedHeight <= result.replayedHeight &&
        !(base && !policy->lastFinalizedHeight) &&
        (policy->lastFinalizedHeight != result.replayedHeight || policy->tipHash != parentHash))
      throw std::runtime_error("Retention policy disagrees with the replay base.");
    const archive::ArchivedBlockSource source = blockFileSource(directory);

    auto epoch = base ? base->epoch() : EpochCheckpoint{};
    auto frontier = base ? base->archive() : ArchiveFrontier{};
    while (result.replayedHeight < target.latestBlockHeight()) {
      const auto height = result.replayedHeight + 1;
      const FinalizedBlockArtifact artifact =
          FinalizedBlockArtifactCodec::readBlockArtifactFile(
              FinalizedBlockStore::blockFilePath(directory, height));
      const core::Block &block = artifact.block();
      const auto &record = artifact.finalizedRecord();
      if (block.index() != height || !record.matchesBlock(block) ||
          !block.parent().references(parentHash) ||
          block.timestamp() <= parentTimestamp ||
          !BlockTransportCapacity::fitsFinalized(
              block, replay.validatorSetHistory.setAt(height).size(), record) ||
          !record.verify(replay.validatorSetHistory.setAt(height), context.policy(),
                         context.validatorSignatureProvider())) {
        result.reason = "invalid finalized checkpoint history at height " +
                        std::to_string(height);
        return result;
      }
      EpochRewardSettlementService::verifySettlement(epoch, block, replay.execution.supply,
          genesisConfig.networkParameters().chainId(), replay.validatorSetHistory);
      epoch.append(genesisConfig.networkParameters().chainId(), block,
          replay.validatorSetHistory.setAt(height), record.quorumCertificate());
      replay = ProtocolStateTransition::replayBlock(
          genesisConfig, replay, block, minimumFee, block.timestamp());
      if (replay.stateRoot != block.stateRoot() ||
          replay.receiptsRoot != block.receiptsRoot()) {
        result.reason = "replay diverged from the stored chain at height " +
                        std::to_string(height);
        return result;
      }
      result.replayedHeight = height;
      parentHash = block.hash();
      if (policy && !policy->legacy && height == policy->lastFinalizedHeight &&
          policy->tipHash != parentHash)
        throw std::runtime_error("Retention policy disagrees with replayed history.");
      parentTimestamp = block.timestamp();
      if (!parameters.isCheckpointHeight(height)) {
        continue;
      }
      const CheckpointArtifacts artifacts =
          build(genesisConfig, parameters, height, block.hash(),
                block.previousHash(), block.timestamp(), replay,
                record.quorumCertificate(), epoch, store, source, base.get(), &frontier);
      if (action == ReplayAction::VERIFY) {
        verifyReplayedCheckpoint(store, artifacts, replay, epoch, context);
        if (!std::filesystem::exists(std::filesystem::symlink_status(store.snapshotPath(height)))) {
          if (!policy || !policy->includesPrunedSnapshot(height))
            throw std::runtime_error("Unexplained missing checkpoint snapshot at height " +
                                     std::to_string(height));
        } else {
          requireAccepted(verifyStored(directory, genesisConfig, height), "snapshot audit");
        }
        ++result.existingCheckpoints;
        continue;
      }
      const CheckpointCreationResult persisted = persist(store, genesisConfig, artifacts);
      if (persisted.status == CheckpointCreationStatus::CREATED) {
        ++result.createdCheckpoints;
      } else if (persisted.status == CheckpointCreationStatus::ALREADY_PRESENT) {
        ++result.existingCheckpoints;
      } else {
        result.reason = "checkpoint " + std::to_string(height) + " " +
                        checkpointCreationStatusToString(persisted.status) +
                        ": " + persisted.reason;
        return result;
      }
    }
    if (parentHash != target.latestBlockHash() || replay.stateRoot != target.latestStateRoot()) {
      result.reason = "replayed checkpoint history does not match the manifest tip";
      return result;
    }
    if (action == ReplayAction::BACKFILL)
      DeferredCheckpoints::afterVerifiedBackfill(directory, target);
    result.success = true;
    return result;
  } catch (const std::exception &error) {
    result.success = false;
    result.reason = error.what();
    return result;
  }
}

CheckpointVerificationResult
CheckpointService::verifyStored(const NodeDataDirectoryConfig &directory,
                                const config::GenesisConfig &genesisConfig,
                                std::uint64_t height) {
  return verifyCheckpointFiles(HistoryStore(directory), genesisConfig, height, nullptr);
}

namespace {

CheckpointVerificationResult verifyCheckpointFiles(
    const HistoryStore &store, const config::GenesisConfig &genesisConfig,
    std::uint64_t height, const CheckpointArtifacts *localBuild,
    CheckpointCreationResult *result, bool extendPrefix,
    std::shared_ptr<const detail::ArchiveDirectoryGuard> generation) {
  FinalizationStageTimer timer(FinalizationStage::Verification);
  using Status = CheckpointVerificationStatus;
  try {
    const config::HistoryParameters parameters =
        config::HistoryParameters::forNetwork(
            genesisConfig.networkParameters().networkName());
    const auto &directory = store.directory();
    auto checkpoint = store.loadCheckpoint(height);
    if (!checkpoint) {
      return CheckpointVerificationResult::rejected(
          Status::MALFORMED, "no checkpoint is stored at this height");
    }
    CheckpointVerificationResult identity =
        FinalizedStateCheckpointVerifier::verifyIdentity(
            *checkpoint, genesisConfig, parameters);
    if (!identity.isAccepted()) {
      return identity;
    }
    if (localBuild && checkpoint->encodeBody() != localBuild->checkpoint.encodeBody())
      return CheckpointVerificationResult::rejected(
          Status::CONFLICT, "stored checkpoint differs from the verified local body");

    FullProtocolStateSnapshot snapshot;
    if (localBuild) {
      // Compare every stored page before decoding the immutable local
      // bytes. Publication needs only one complete portable image.
      const auto &verified = localBuild->snapshotBytes;
      auto remaining = std::span<const unsigned char>(verified);
      bool equal = true;
      const bool found = store.streamSnapshot(height, parameters.maxSnapshotBytes(),
          [&](std::span<const unsigned char> part) {
            if (!equal || part.size() > remaining.size() ||
                !std::equal(part.begin(), part.end(), remaining.begin())) {
              equal = false;
              return;
            }
            remaining = remaining.subspan(part.size());
          });
      if (!found || !equal || !remaining.empty())
        return CheckpointVerificationResult::rejected(
            Status::SNAPSHOT_DIGEST_MISMATCH, "stored snapshot differs from the verified local bytes");
      snapshot = FullProtocolStateSnapshot::decode(verified, parameters.maxSnapshotBytes());
    } else {
      const auto bytes = store.loadSnapshotBytes(height, parameters.maxSnapshotBytes());
      if (!bytes)
        return CheckpointVerificationResult::rejected(
            Status::SNAPSHOT_DIGEST_MISMATCH, "the checkpoint snapshot is missing");
      snapshot = FullProtocolStateSnapshot::decode(*bytes, parameters.maxSnapshotBytes());
    }
    if (snapshot.height() != height)
      return CheckpointVerificationResult::rejected(
          Status::MALFORMED, "Snapshot file name does not match its height.");

    // The checkpoint ID excludes the QC. A different stored certificate
    // must also match the epoch round and signer bitmap in the snapshot.
    const bool sameProof =
        localBuild && checkpoint->quorumCertificate().encode() ==
                          localBuild->checkpoint.quorumCertificate().encode();
    if (!sameProof) {
      const auto state = FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
          snapshot, *checkpoint, genesisConfig, parameters);
      if (!state.isAccepted()) return state;
    }
    CheckpointVerificationResult certificate =
        FinalizedStateCheckpointVerifier::verifyCertificate(
            *checkpoint, snapshot.consensusWindow().setAt(height),
            crypto::ProtocolCryptoContext::fromNetworkName(
                genesisConfig.networkParameters().networkName()));
    if (!certificate.isAccepted()) {
      return certificate;
    }
    const FinalizedStateCheckpointFields &fields = checkpoint->fields();
    ArchiveFrontier frontier;
    std::optional<FinalizedStateCheckpoint> previous;
    if (fields.previousCheckpointHeight != 0) {
      previous = store.loadCheckpoint(fields.previousCheckpointHeight);
      const auto manifest = NodeDataDirectory::loadManifest(directory);
      if (manifest.loaded() &&
          fields.previousCheckpointHeight == manifest.manifest().checkpointHeight()) {
        const auto base = AuthenticatedReplayBase::load(directory, genesisConfig,
                                                        manifest.manifest());
        if (previous && previous->checkpointId() != base->checkpoint().checkpointId()) {
          return CheckpointVerificationResult::rejected(
              Status::LINK_MISMATCH, "stored previous checkpoint differs from the local pin");
        }
        previous = base->checkpoint();
      }
      if (!previous) {
        return CheckpointVerificationResult::rejected(
            Status::LINK_MISMATCH, "previous scheduled checkpoint is missing");
      }
      CheckpointVerificationResult link =
          FinalizedStateCheckpointVerifier::verifyLink(*checkpoint, *previous);
      if (!link.isAccepted()) {
        return link;
      }
      const CheckpointVerificationResult previousIdentity =
          FinalizedStateCheckpointVerifier::verifyIdentity(
              *previous, genesisConfig, parameters);
      if (!previousIdentity.isAccepted()) {
        return previousIdentity;
      }
      const CheckpointVerificationResult previousCertificate =
          FinalizedStateCheckpointVerifier::verifyCertificate(
              *previous,
              snapshot.consensusWindow().setAt(fields.previousCheckpointHeight),
              crypto::ProtocolCryptoContext::fromNetworkName(
                  genesisConfig.networkParameters().networkName()));
      if (!previousCertificate.isAccepted()) {
        return previousCertificate;
      }
      if (extendPrefix) {
        if (!localBuild || !localBuild->prefix || !localBuild->prefix->matches(store, *previous))
          return CheckpointVerificationResult::rejected(
              Status::LINK_MISMATCH, "verified archive predecessor changed during publication");
        frontier = localBuild->prefix->frontier;
      }
    }
    if (!extendPrefix) {
      const auto published = NodeDataDirectory::loadManifest(directory);
      if (published.loaded() && published.manifest().checkpointHeight() &&
          published.manifest().checkpointHeight() <= height) {
        frontier = AuthenticatedReplayBase::load(directory, genesisConfig, published.manifest())->archive();
      }
    }
    while (frontier.count() < fields.archiveSealedSegmentCount) {
      if (previous && frontier.count() == previous->fields().archiveSealedSegmentCount &&
          frontier.root() != previous->fields().archiveIndexRoot)
        return CheckpointVerificationResult::rejected(
            Status::LINK_MISMATCH, "archive does not extend the previous checkpoint");
      const auto segment = store.loadSegmentCommitment(frontier.count());
      if (!segment || segment->chainId() != fields.chainId || !segment->matchesParameters(parameters) ||
          (segment->lastHeight() == height && segment->lastBlockHash() != fields.blockHash))
        return CheckpointVerificationResult::rejected(
            Status::MALFORMED, "local archive segment is missing or inconsistent");
      frontier.append(*segment);
    }
    if (frontier.root() != fields.archiveIndexRoot || frontier.encode() != snapshot.archive().encode())
      return CheckpointVerificationResult::rejected(
          Status::MALFORMED, "local archive index does not match the checkpoint");
    if (result) {
      result->verifiedArchive = std::make_shared<const VerifiedArchivePrefix>(
          store, *checkpoint, std::move(frontier), std::move(generation));
      result->checkpoint = std::move(checkpoint);
    }
    return CheckpointVerificationResult::accepted();
  } catch (const std::exception &error) {
    return CheckpointVerificationResult::rejected(Status::MALFORMED,
                                                  error.what());
  }
}

} // namespace
} // namespace nodo::node
