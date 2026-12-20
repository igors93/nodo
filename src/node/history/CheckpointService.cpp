#include "node/BlockTransportCapacity.hpp"
#include "node/history/CheckpointService.hpp"

#include "crypto/ProtocolCryptoContext.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/StorageMigration.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"
#include "utils/Logger.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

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
}

} // namespace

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
    const consensus::QuorumCertificate &quorumCertificate,
    const HistoryStore &store, const archive::ArchivedBlockSource &blockSource,
    const AuthenticatedReplayBase *base) {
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

  const FullProtocolStateSnapshot snapshot =
      FullProtocolStateSnapshot::fromReplayState(
          genesisConfig, height, blockHash, blockTimestamp, replayState);
  if (!snapshot.state().verifiesProtocolStateRoot()) {
    throw std::logic_error(
        "Local protocol state does not reproduce the finalized state root.");
  }

  CheckpointArtifacts artifacts;
  std::vector<archive::ArchiveSegmentCommitment> commitments;
  const std::uint64_t sealed = parameters.sealedSegmentCount(height);
  const auto prefix = base ? base->checkpoint().fields().archiveSealedSegmentCount : 0;
  for (std::uint64_t index = 0; index < sealed; ++index) {
    std::optional<archive::ArchiveSegmentCommitment> stored =
        store.loadSegmentCommitment(index);
    if (!stored) {
      if (index < prefix) {
        throw std::runtime_error("Missing archive commitment preceding the checkpoint at segment " +
                                 std::to_string(index));
      }
      const archive::ArchiveSegmentIndex built =
          archive::ArchiveSegmentBuilder::build(parameters, network.chainId(),
                                                index, blockSource);
      artifacts.newSegments.push_back(built.commitment());
      stored = built.commitment();
    }
    if (!stored->matchesParameters(parameters) ||
        stored->chainId() != network.chainId()) {
      throw std::logic_error("Stored archive segment commitment " +
                             std::to_string(index) +
                             " does not match the network parameters.");
    }
    commitments.push_back(*stored);
    if (base && index + 1 == prefix &&
        archive::ArchiveIndex::root(commitments) != base->checkpoint().fields().archiveIndexRoot) {
      throw std::runtime_error("Archive prefix differs from the authenticated checkpoint.");
    }
  }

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
  artifacts.snapshotBytes = snapshot.encode();
  fields.snapshotDigest = FullProtocolStateSnapshot::digestOfEncoding(
      artifacts.snapshotBytes, parameters.snapshotChunkBytes());
  fields.archiveSealedSegmentCount = sealed;
  fields.archiveIndexRoot = archive::ArchiveIndex::root(commitments);
  if (height > parameters.checkpointIntervalBlocks()) {
    const std::uint64_t previousHeight =
        height - parameters.checkpointIntervalBlocks();
    auto previous =
        store.loadCheckpoint(previousHeight);
    if (base && previousHeight == base->checkpoint().height()) {
      if (previous && previous->checkpointId() != base->checkpoint().checkpointId()) {
        throw std::runtime_error("Stored checkpoint conflicts with the authenticated base.");
      }
      previous = base->checkpoint();
    }
    if (!previous) {
      throw std::runtime_error("Previous checkpoint at height " +
                               std::to_string(previousHeight) +
                               " is missing; run `nodo checkpoint backfill`.");
    }
    fields.previousCheckpointHeight = previousHeight;
    fields.previousCheckpointId = previous->checkpointId();
  }

  artifacts.checkpoint =
      FinalizedStateCheckpoint(std::move(fields), quorumCertificate);
  requireAccepted(FinalizedStateCheckpointVerifier::verifyIdentity(
                      artifacts.checkpoint, genesisConfig, parameters),
                  "identity verification");
  requireAccepted(FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
                      snapshot, artifacts.checkpoint, genesisConfig, parameters),
                  "snapshot verification");
  requireAccepted(FinalizedStateCheckpointVerifier::verifyCertificate(
                      artifacts.checkpoint,
                      snapshot.consensusWindow().setAt(height),
                      crypto::ProtocolCryptoContext::fromNetworkName(
                          network.networkName())),
                  "certificate verification");
  return artifacts;
}

CheckpointCreationResult
CheckpointService::persist(const HistoryStore &store,
                           const CheckpointArtifacts &artifacts) {
  for (const archive::ArchiveSegmentCommitment &commitment :
       artifacts.newSegments) {
    const HistoryWriteResult write = store.saveSegmentCommitment(commitment);
    if (!write.stored()) {
      return creation(write.status == HistoryWriteStatus::CONFLICT
                          ? CheckpointCreationStatus::CONFLICT
                          : CheckpointCreationStatus::FAILED,
                      "archive segment " +
                          std::to_string(commitment.segmentIndex()) + ": " +
                          write.reason);
    }
  }
  const std::uint64_t height = artifacts.checkpoint.height();
  const HistoryWriteResult snapshot =
      store.saveSnapshot(height, artifacts.snapshotBytes);
  if (!snapshot.stored()) {
    return creation(snapshot.status == HistoryWriteStatus::CONFLICT
                        ? CheckpointCreationStatus::CONFLICT
                        : CheckpointCreationStatus::FAILED,
                    "checkpoint snapshot: " + snapshot.reason);
  }
  const HistoryWriteResult checkpoint =
      store.saveCheckpoint(artifacts.checkpoint);
  CheckpointCreationResult result;
  result.checkpoint = artifacts.checkpoint;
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
  return result;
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
  if (base && history.contiguousSegmentCommitmentCount() <
                  base->checkpoint().fields().archiveSealedSegmentCount) {
    // A locally installed pin need not include the earlier archive index.
    // Never manufacture an archive prefix from the post-checkpoint suffix.
    return;
  }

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
  for (auto height = cursor + 1; height <= last; ++height) {
    const auto block = chain.blockByHeight(height);
    if (!block || block->index() != height || chain.hashAtHeight(height - 1) != block->previousHash())
      throw std::runtime_error("Missing linked block during checkpoint recovery.");
    replay = ProtocolStateTransition::replayBlock(
        genesis, replay, *block, checkedMinimumFee(genesis), block->timestamp());
    if (height <= previousHeight || !params.isCheckpointHeight(height)) continue;
    const auto record = runtime.finalizationRegistry().findRecordForHeight(height);
    if (!record || !record->matchesBlock(*block) ||
        !record->verify(replay.validatorSetHistory.setAt(height),
                        context.policy(), context.validatorSignatureProvider()))
      throw std::runtime_error("Missing verified finality at intermediate checkpoint.");
    const auto artifacts = build(genesis, params, height, block->hash(), block->previousHash(),
                                 block->timestamp(), replay, record->quorumCertificate(),
                                 history, source, base.get());
    // A crash can leave both journals. Recovery finishes the snapshot
    // removals first. Recheck the checkpoint against replay without
    // recreating a snapshot already retired by this very batch.
    if (policy && policy->lastFinalizedHeight == tip &&
        policy->includesPrunedSnapshot(height) &&
        !std::filesystem::exists(std::filesystem::symlink_status(history.snapshotPath(height)))) {
      verifyReplayedCheckpoint(history, artifacts, replay, context);
      continue;
    }
    const auto saved = persist(history, artifacts);
    if (saved.status != CheckpointCreationStatus::CREATED &&
        saved.status != CheckpointCreationStatus::ALREADY_PRESENT)
      throw std::runtime_error("Intermediate checkpoint failed: " + saved.reason);
    requireAccepted(verifyStored(directory, genesis, height), "batch recovery");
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
    if (base && store.contiguousSegmentCommitmentCount() <
                    base->checkpoint().fields().archiveSealedSegmentCount) {
      return creation(CheckpointCreationStatus::SKIPPED,
                      "missing archive commitments preceding the checkpoint");
    }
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
    const CheckpointArtifacts artifacts =
        build(genesisConfig, parameters, tip.index(), tip.hash(),
              tip.previousHash(), tip.timestamp(), replay,
              record->quorumCertificate(), store, runtimeBlockSource(runtime),
              base.get());
    CheckpointCreationResult result = persist(store, artifacts);
    if (result.status == CheckpointCreationStatus::CREATED ||
        result.status == CheckpointCreationStatus::ALREADY_PRESENT) {
      const CheckpointVerificationResult verified =
          verifyStored(directory, genesisConfig, tip.index());
      if (!verified.isAccepted()) {
        return creation(CheckpointCreationStatus::FAILED,
                        "stored checkpoint failed local verification: " +
                            verified.reason());
      }
    }
    if (result.status == CheckpointCreationStatus::CONFLICT) {
      utils::log(utils::LogLevel::ERR, "CheckpointService")
          << "conflicting checkpoint at height " << tip.index() << ": "
          << result.reason << std::endl;
    }
    return result;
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
                record.quorumCertificate(), store, source, base.get());
      if (action == ReplayAction::VERIFY) {
        verifyReplayedCheckpoint(store, artifacts, replay, context);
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
      const CheckpointCreationResult persisted = persist(store, artifacts);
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
      const CheckpointVerificationResult verified =
          verifyStored(directory, genesisConfig, height);
      if (!verified.isAccepted()) {
        result.reason = "stored checkpoint " + std::to_string(height) +
                        " failed verification: " + verified.reason();
        return result;
      }
    }
    if (parentHash != target.latestBlockHash() || replay.stateRoot != target.latestStateRoot()) {
      result.reason = "replayed checkpoint history does not match the manifest tip";
      return result;
    }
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
  using Status = CheckpointVerificationStatus;
  try {
    const config::HistoryParameters parameters =
        config::HistoryParameters::forNetwork(
            genesisConfig.networkParameters().networkName());
    const HistoryStore store(directory);
    const std::optional<FinalizedStateCheckpoint> checkpoint =
        store.loadCheckpoint(height);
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
    const std::optional<FullProtocolStateSnapshot> snapshot =
        store.loadSnapshot(height, parameters.maxSnapshotBytes());
    if (!snapshot) {
      return CheckpointVerificationResult::rejected(
          Status::SNAPSHOT_DIGEST_MISMATCH,
          "the checkpoint snapshot is missing");
    }
    CheckpointVerificationResult state =
        FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
            *snapshot, *checkpoint, genesisConfig, parameters);
    if (!state.isAccepted()) {
      return state;
    }
    CheckpointVerificationResult certificate =
        FinalizedStateCheckpointVerifier::verifyCertificate(
            *checkpoint, snapshot->consensusWindow().setAt(height),
            crypto::ProtocolCryptoContext::fromNetworkName(
                genesisConfig.networkParameters().networkName()));
    if (!certificate.isAccepted()) {
      return certificate;
    }
    const FinalizedStateCheckpointFields &fields = checkpoint->fields();
    if (fields.previousCheckpointHeight != 0) {
      auto previous = store.loadCheckpoint(fields.previousCheckpointHeight);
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
              snapshot->consensusWindow().setAt(fields.previousCheckpointHeight),
              crypto::ProtocolCryptoContext::fromNetworkName(
                  genesisConfig.networkParameters().networkName()));
      if (!previousCertificate.isAccepted()) {
        return previousCertificate;
      }
    }
    const auto commitments =
        store.loadSegmentCommitments(fields.archiveSealedSegmentCount);
    if (!commitments ||
        archive::ArchiveIndex::root(*commitments) != fields.archiveIndexRoot) {
      return CheckpointVerificationResult::rejected(
          Status::MALFORMED,
          "local archive segment commitments are missing or do not match the checkpoint");
    }
    for (const archive::ArchiveSegmentCommitment &segment : *commitments) {
      if (segment.chainId() != fields.chainId ||
          !segment.matchesParameters(parameters)) {
        return CheckpointVerificationResult::rejected(
            Status::MALFORMED,
            "local archive segment geometry or chain identity is invalid");
      }
    }
    return CheckpointVerificationResult::accepted();
  } catch (const std::exception &error) {
    return CheckpointVerificationResult::rejected(Status::MALFORMED,
                                                  error.what());
  }
}

} // namespace nodo::node
