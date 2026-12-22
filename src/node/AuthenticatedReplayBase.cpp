#include "node/AuthenticatedReplayBase.hpp"

#include "node/CertifiedBlockAlarm.hpp"
#include "node/EpochParticipation.hpp"
#include "node/AccountabilityWindow.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/history/HistorySyncMessages.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/AtomicFile.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::core {

const BlockHeader &AuthenticatedCheckpointHeader::blockHeader() const {
  if (!m_base) {
    throw std::logic_error("Missing authenticated checkpoint proof.");
  }
  return m_base->blockHeader();
}

const crypto::Hash256 &AuthenticatedCheckpointHeader::hash() const {
  return m_base->checkpoint().fields().blockHash;
}

const crypto::Hash256 &AuthenticatedCheckpointHeader::genesisConfigId() const {
  return m_base->checkpoint().fields().genesisConfigId;
}

const crypto::Hash256 &AuthenticatedCheckpointHeader::checkpointId() const {
  return m_base->checkpointId();
}

const consensus::QuorumCertificate &
AuthenticatedCheckpointHeader::quorumCertificate() const {
  return m_base->checkpoint().quorumCertificate();
}

} // namespace nodo::core

namespace nodo::node {

namespace {

core::BlockHeader readHeader(const std::filesystem::path &path) {
  if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)) ||
      std::filesystem::file_size(path) > 256) {
    throw std::runtime_error("Missing or invalid local checkpoint header.");
  }
  const auto bytes = storage::AtomicFile::readTextFile(path);
  const auto header = core::BlockHeader::decode(bytes);
  if (header.encode() != bytes) {
    throw std::runtime_error("Noncanonical checkpoint header.");
  }
  return header;
}

} // namespace

AuthenticatedReplayBase::AuthenticatedReplayBase(
    const FinalizedStateCheckpoint &checkpoint, ProtocolReplayState state,
    std::shared_ptr<const EpochCheckpoint> epoch, ArchiveFrontier archive,
    std::int64_t acceptedAt, const core::BlockHeader &blockHeader)
    : m_checkpointId(checkpoint.checkpointId()), m_proofHash(crypto::sha256(checkpoint.encode())),
      m_blockHeader(blockHeader),
      m_checkpoint(checkpoint), m_state(std::move(state)),
      m_epoch(std::move(epoch)), m_archive(std::move(archive)),
      m_acceptedAt(acceptedAt) {}

AuthenticatedReplayBase::Ptr AuthenticatedReplayBase::verify(
    const config::GenesisConfig &genesis, const TrustedCheckpointAnchor &anchor,
    const FinalizedStateCheckpoint &checkpoint,
    const std::vector<unsigned char> &snapshot, std::int64_t now,
    const core::BlockHeader &blockHeader) {
  if (!genesis.isValid() || genesis.networkParameters().isHistoricalReplay() ||
      anchor.height == std::numeric_limits<std::uint64_t>::max() ||
      checkpoint.fields().blockTimestamp == std::numeric_limits<std::int64_t>::max()) {
    throw std::invalid_argument("Invalid checkpoint network, height or time.");
  }
  // Reconstruct the exact ID certified by the QC. A pair of unrelated
  // block and state hashes cannot stand in for a committed header.
  const auto &fields = checkpoint.fields();
  if (!blockHeader.isValid() || !blockHeader.height ||
      !blockHeader.receiptsRoot || blockHeader.receiptsRoot->isZero() ||
      !blockHeader.stateRoot || blockHeader.stateRoot->isZero() ||
      blockHeader.height != fields.height || blockHeader.parentId != fields.previousBlockHash ||
      blockHeader.timestamp != fields.blockTimestamp || blockHeader.stateRoot != fields.stateRoot ||
      blockHeader.blockId() != fields.blockHash) {
    throw std::invalid_argument("Checkpoint does not authenticate the supplied block header.");
  }
  const auto parameters = config::HistoryParameters::forNetwork(
      genesis.networkParameters().networkName());
  auto checked = CheckpointBootstrapVerifier::verify(
      genesis, parameters, anchor, checkpoint, snapshot, {}, now);
  if (!checked.verified || !checked.state || !checked.checkpointEpoch ||
      checked.verifiedHeight != anchor.height ||
      checked.state->stateRoot != checkpoint.fields().stateRoot) {
    throw std::invalid_argument("Checkpoint verification failed: " + checked.reason);
  }
  if (checked.state->parentHeader != blockHeader)
    throw std::invalid_argument("Checkpoint resource header mismatch.");
  checked.state->receiptsRoot = blockHeader.receiptsRoot;
  return Ptr(new AuthenticatedReplayBase(checkpoint, std::move(*checked.state),
      std::move(checked.checkpointEpoch), std::move(checked.archive), now, blockHeader));
}

AuthenticatedReplayBase::Ptr AuthenticatedReplayBase::verifyRecovery(
    const NodeRuntime &runtime, const TrustedCheckpointAnchor &anchor,
    const FinalizedStateCheckpoint &checkpoint,
    const std::vector<unsigned char> &snapshot, std::int64_t now) {
  const auto &chain = runtime.blockchain();
  const auto &genesis = runtime.config().genesisConfig();
  const auto &parameters = genesis.networkParameters();
  const auto &finality = runtime.finalizationRegistry();
  const auto &history = runtime.validatorSetHistory();
  if (!runtime.isValid() || !anchor.isValid() || anchor.height <= chain.baseHeight() ||
      anchor.height > chain.tipHeight() || finality.highestFinalizedHeight() != chain.tipHeight() ||
      chain.tipHeight() == std::numeric_limits<std::uint64_t>::max())
    throw std::invalid_argument("Recovery requires a fully finalized local suffix.");
  const auto header = chain.blockByHeight(anchor.height);
  const auto proof = finality.findRecordForHeight(anchor.height);
  if (!header || !proof || !proof->matchesBlock(*header) ||
      proof->quorumCertificate().encode() != checkpoint.quorumCertificate().encode())
    throw std::invalid_argument("Recovery checkpoint differs from local finality.");
  auto base = verify(genesis, anchor, checkpoint, snapshot, now, header->header());
  const auto local = EpochCheckpoint::capture(parameters.chainId(), chain, history, finality, anchor.height);
  if (local.encode() != base->epoch().encode())
    throw std::invalid_argument("Recovery differs from finalized participation.");
  const auto &window = base->state().validatorSetHistory;
  for (auto h = window.firstRecordedHeight();;) {
    if (!h || !history.hasSet(h) || history.setAt(h).encode() != window.setAt(h).encode())
      throw std::invalid_argument("Recovery differs from finalized validator membership.");
    const auto step = NODO_VALIDATOR_EPOCH_BLOCKS - (h - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    if (anchor.height + 1 - h < step) break;
    h += step;
  }

  auto replay = base->state();
  auto epoch = base->epoch();
  const auto crypto = crypto::ProtocolCryptoContext::fromNetworkName(parameters.networkName());
  const auto fee = utils::Amount(parameters.minimumFeeRawUnits()).signedRawUnits();
  for (auto h = anchor.height + 1; h <= chain.tipHeight(); ++h) {
    const auto block = chain.blockByHeight(h);
    const auto record = finality.findRecordForHeight(h);
    const auto set = replay.validatorSetHistory.setAt(h);
    if (!block || !record || block->index() != h || !replay.parentHeader ||
        block->timestamp() <= replay.parentHeader->timestamp ||
        !block->isValid(true) || !BlockTransportCapacity::fitsFinalized(*block, set.size(), *record) ||
        !record->verify(set, crypto.policy(), crypto.validatorSignatureProvider()) ||
        set.validatorSetRoot() != history.setAt(h).validatorSetRoot())
      throw std::invalid_argument("Recovery failed at finalized height " + std::to_string(h));
    EpochRewardSettlementService::verifySettlement(epoch, *block, replay.execution.supply,
        parameters.chainId(), replay.validatorSetHistory);
    epoch.append(parameters.chainId(), *block, set, record->quorumCertificate());
    replay = ProtocolStateTransition::replayBlock(genesis, replay, *block, fee, block->timestamp());
    if (replay.stateRoot != block->stateRoot() || replay.receiptsRoot != block->receiptsRoot())
      throw std::invalid_argument("Recovery diverged at finalized height " + std::to_string(h));
    if (h % NODO_VALIDATOR_EPOCH_BLOCKS == 0)
      replay.validatorSetHistory = replay.validatorSetHistory.windowFrom(
          FullProtocolStateSnapshot::consensusWindowStart(h));
  }
  if (replay.stateRoot != chain.tipStateRoot() || !replay.parentHeader ||
      replay.parentHeader->blockId() != chain.tipHash() ||
      replay.execution.supply != runtime.supplyState().latestSupply() ||
      replay.accounts.stateRoot() != runtime.cachedAccountStateAtTip(fee).stateRoot() ||
      replay.validatorSetHistory.setAt(chain.nextHeight()).encode() != history.setAt(chain.nextHeight()).encode())
    throw std::invalid_argument("Recovery cannot reproduce the published tip.");
  return base;
}

core::AuthenticatedCheckpointHeader AuthenticatedReplayBase::header() const {
  return core::AuthenticatedCheckpointHeader(shared_from_this());
}

void AuthenticatedReplayBase::requireMatch(const config::GenesisConfig &genesis,
                                           const core::Blockchain &chain) const {
  if (genesis.deterministicId() != m_checkpoint.fields().genesisConfigId ||
      !chain.checkpointHeader() || chain.checkpointHeader()->replayBase().get() != this) {
    throw std::invalid_argument("Chain base differs from its verified checkpoint.");
  }
}

NodeRuntime AuthenticatedReplayBase::start(const NodeRuntimeConfig &config) const {
  const auto &fields = m_checkpoint.fields();
  auto chain = core::Blockchain::fromCheckpoint(header());
  requireMatch(config.genesisConfig(), chain);
  consensus::BlockFinalizationRegistry finality;
  finality.resetFromCheckpoint(*chain.checkpointHeader());
  core::StatePruner roots;
  roots.recordStateRoot(fields.height, fields.stateRoot);
  const auto &execution = m_state.execution;
  auto runtime = NodeRuntime::openAuthenticatedFromStore(
      config, std::move(chain), std::move(finality), m_state.validatorSetHistory,
      std::move(roots), RuntimeSupplyState(execution.supply, fields.height),
      m_state.accounts, execution.validators, execution.penaltyLedger,
      execution.staking, execution.lots, execution.governance, execution.burns,
      execution.encoded, nullptr, {});
  if (!runtime.isValid()) {
    throw std::runtime_error("Invalid runtime derived from verified checkpoint.");
  }
  return runtime;
}

AuthenticatedReplayBase::Ptr AuthenticatedReplayBase::load(
    const NodeDataDirectoryConfig &directory, const config::GenesisConfig &genesis,
    const NodeRuntimeManifest &manifest) {
  if (manifest.checkpointHeight() == 0) {
    return nullptr;
  }
  const TrustedCheckpointAnchor anchor{manifest.checkpointHeight(), manifest.checkpointId()};
  // Keep the original proof outside the rolling archive/pruning policy.
  const HistoryStore proof(NodeDataDirectoryConfig(
      directory.checkpointDirectoryPath(anchor.checkpointId)));
  const auto checkpoint = proof.loadCheckpoint(anchor.height);
  const auto parameters = config::HistoryParameters::forNetwork(
      genesis.networkParameters().networkName());
  const auto snapshot = proof.loadSnapshotBytes(anchor.height, parameters.maxSnapshotBytes());
  if (!checkpoint || !snapshot) {
    throw std::runtime_error("Missing pinned checkpoint or its snapshot.");
  }
  // Freshness applies at first acceptance. Restarts recheck the same local
  // pin, certificate and state even after the original trust window expires.
  const auto verified = verify(
      genesis, anchor, *checkpoint, *snapshot, manifest.checkpointAcceptedAt(),
      readHeader(proof.directory().rootPath() / "header.nodo"));
  if (verified->proofHash() != manifest.checkpointProofHash()) {
    throw std::runtime_error("Checkpoint certificate differs from the installed proof.");
  }
  return verified;
}

NodeRuntime AuthenticatedReplayBase::install(
    const NodeDataDirectoryConfig &directory, const NodeRuntimeConfig &config,
    const TrustedCheckpointAnchor &anchor,
    const FinalizedStateCheckpoint &checkpoint,
    const std::vector<unsigned char> &snapshot, std::int64_t now,
    const core::BlockHeader &blockHeader, std::span<const BootstrapFinalizedBlock> suffix) {
  if (suffix.size() > HistorySyncLimits::kMaxRangeBlocks ||
      anchor.height >= std::numeric_limits<std::uint64_t>::max() - suffix.size())
    throw std::invalid_argument("Checkpoint suffix exceeds the bounded installation range.");
  const auto base = verify(config.genesisConfig(), anchor, checkpoint, snapshot, now, blockHeader);
  auto runtime = base->start(config);
  // The bounded batch stays private until every independent QC and
  // execution has passed. No network-supplied derived artifact is trusted.
  std::vector<std::string> bodies;
  for (const auto &item : suffix) {
    const auto &record = item.finalizedRecord;
    if (!record.matchesBlock(item.block) || record.finalizedAt() <= 0 ||
        record.finalizedAt() == std::numeric_limits<std::int64_t>::max() ||
        (record.finalizedAt() > now && record.finalizedAt() - now > AccountabilityWindow::kFutureBlockSkewSeconds))
      throw std::invalid_argument("Invalid checkpoint suffix envelope.");
    const auto result = RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, item.block, record.quorumCertificate(), record.finalizedAt(), nullptr);
    if (!result.finalized() || result.finalizedRecord().encode() != record.encode())
      throw std::invalid_argument("Checkpoint suffix execution failed. " + result.reason());
    bodies.push_back(FinalizedBlockStore::finalizedBlockFileContents(result));
  }
  const storage::HistoryWriteLock lock(directory.rootPath());
  CertifiedBlockAlarm::requireClear(directory);
  const auto current = NodeDataDirectory::loadManifest(directory);
  if (!current.loaded() || current.manifest().latestBlockHeight() != 0 ||
      current.manifest().genesisConfigId() != checkpoint.fields().genesisConfigId ||
      now < current.manifest().createdAt() ||
      std::filesystem::exists(std::filesystem::symlink_status(directory.pruningJournalPath())) ||
      std::filesystem::exists(std::filesystem::symlink_status(
          FinalizedBlockStore::commitJournalPath(directory)))) {
    throw std::invalid_argument("Checkpoint installation requires an initialized genesis directory.");
  }
  const HistoryStore proof(NodeDataDirectoryConfig(
      directory.checkpointDirectoryPath(anchor.checkpointId)));
  const auto &generation = proof.directory().rootPath();
  const auto ensure = [](const std::filesystem::path &path) {
    const auto status = std::filesystem::symlink_status(path);
    if (!std::filesystem::is_directory(status) &&
        (std::filesystem::exists(status) || !std::filesystem::create_directory(path)))
      throw std::runtime_error("Unsafe checkpoint installation directory.");
    // A retry may see a directory created just before a failed parent sync.
    storage::AtomicFile::syncParent(path);
  };
  ensure(generation.parent_path());
  ensure(generation);
  ensure(proof.directory().historyDirectoryPath());
  ensure(proof.directory().checkpointsDirectoryPath());
  ensure(proof.directory().checkpointSnapshotsDirectoryPath());
  ensure(proof.snapshotPagesDirectory());
  // An interrupted generation is unreachable while the genesis manifest
  // is active. Isolate its partial tables before retrying, even if a crash
  // happened in the middle of an index write.
  for (const auto *name : {"store", "blocks", "runtime"}) {
    const auto path = generation / name;
    const auto status = std::filesystem::symlink_status(path);
    if (std::filesystem::exists(status)) {
      if (!std::filesystem::is_directory(status))
        throw std::runtime_error("Invalid unpublished checkpoint component.");
      std::uint64_t attempt = 0;
      std::filesystem::path backup;
      do {
        backup = generation / ("interrupted-" + std::string(name) + "-" + std::to_string(attempt++));
      } while (std::filesystem::exists(std::filesystem::symlink_status(backup)));
      storage::AtomicFile::retireDirectory(path, backup);
    }
    ensure(path);
  }
  const auto saved = proof.saveCheckpoint(checkpoint);
  if (!saved.stored()) {
    throw std::runtime_error(saved.reason);
  }
  if (saved.status == HistoryWriteStatus::ALREADY_PRESENT) {
    const auto prior = proof.loadCheckpoint(anchor.height);
    if (!prior || crypto::sha256(prior->encode()) != base->proofHash()) {
      throw std::runtime_error("Conflicting finality proof in installation directory.");
    }
    // A previous installer may have stopped between rename and parent sync.
    // Reestablish durability before the runtime manifest can name this proof.
    storage::AtomicFile::syncParent(proof.checkpointPath(anchor.height));
  }
  storage::AtomicFile::notifyFaultHookForTesting("bootstrap.checkpoint", generation);
  const auto bytes = proof.saveSnapshot(anchor.height, snapshot);
  if (!bytes.stored()) {
    throw std::runtime_error(bytes.reason);
  }
  storage::AtomicFile::notifyFaultHookForTesting("bootstrap.snapshot", generation);
  const auto path = proof.directory().rootPath() / "header.nodo";
  if (std::filesystem::exists(std::filesystem::symlink_status(path))) {
    if (readHeader(path) != blockHeader) {
      throw std::runtime_error("Conflicting checkpoint header in installation directory.");
    }
    storage::AtomicFile::syncParent(path);
  } else {
    storage::AtomicFile::writeTextFile(path, blockHeader.encode());
  }
  storage::AtomicFile::notifyFaultHookForTesting("bootstrap.header", generation);
  crypto::Hash256 tipDigest;
  auto height = anchor.height;
  for (const auto &body : bodies) {
    const auto file = FinalizedBlockStore::blockFilePath(proof.directory(), ++height);
    storage::AtomicFile::writeTextFile(file, body);
    tipDigest = crypto::sha256(body);
    if (crypto::sha256(storage::AtomicFile::readTextFile(file)) != tipDigest)
      throw std::runtime_error("Checkpoint suffix file failed readback.");
    storage::AtomicFile::notifyFaultHookForTesting("bootstrap.body", file);
  }
  const auto published = NodeDataDirectory::publishStagedRuntime(directory, runtime, now, tipDigest);
  if (!published.loaded()) {
    throw std::runtime_error(published.reason());
  }
  runtime.markEpochPublished();
  return runtime;
}

} // namespace nodo::node
