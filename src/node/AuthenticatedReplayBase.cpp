#include "node/AuthenticatedReplayBase.hpp"

#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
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
    std::int64_t acceptedAt, const core::BlockHeader &blockHeader)
    : m_checkpointId(checkpoint.checkpointId()), m_proofHash(crypto::sha256(checkpoint.encode())),
      m_blockHeader(blockHeader),
      m_checkpoint(checkpoint), m_state(std::move(state)),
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
  if (!checked.verified || !checked.state ||
      checked.verifiedHeight != anchor.height ||
      checked.state->stateRoot != checkpoint.fields().stateRoot) {
    throw std::invalid_argument("Checkpoint verification failed: " + checked.reason);
  }
  if (checked.state->parentHeader != blockHeader)
    throw std::invalid_argument("Checkpoint resource header mismatch.");
  checked.state->receiptsRoot = blockHeader.receiptsRoot;
  return Ptr(new AuthenticatedReplayBase(checkpoint, std::move(*checked.state), now, blockHeader));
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
      execution.staking, execution.governance, execution.burns,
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
    const core::BlockHeader &blockHeader) {
  const auto base = verify(config.genesisConfig(), anchor, checkpoint, snapshot, now, blockHeader);
  auto runtime = base->start(config);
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
  const auto saved = proof.saveCheckpoint(checkpoint);
  if (!saved.stored()) {
    throw std::runtime_error(saved.reason);
  }
  if (saved.status == HistoryWriteStatus::ALREADY_PRESENT) {
    const auto prior = proof.loadCheckpoint(anchor.height);
    if (!prior || crypto::sha256(prior->encode()) != base->proofHash()) {
      throw std::runtime_error("Conflicting finality proof in installation directory.");
    }
  }
  const auto bytes = proof.saveSnapshot(anchor.height, snapshot);
  if (!bytes.stored()) {
    throw std::runtime_error(bytes.reason);
  }
  const auto path = proof.directory().rootPath() / "header.nodo";
  if (std::filesystem::exists(std::filesystem::symlink_status(path))) {
    if (readHeader(path) != blockHeader) {
      throw std::runtime_error("Conflicting checkpoint header in installation directory.");
    }
  } else {
    storage::AtomicFile::writeTextFile(path, blockHeader.encode());
  }
  const auto published = NodeDataDirectory::publishStagedRuntime(directory, runtime, now);
  if (!published.loaded()) {
    throw std::runtime_error(published.reason());
  }
  return runtime;
}

} // namespace nodo::node
