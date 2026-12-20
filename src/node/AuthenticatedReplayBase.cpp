#include "node/AuthenticatedReplayBase.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/HistoryWriteLock.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::node {

AuthenticatedReplayBase::AuthenticatedReplayBase(
    const FinalizedStateCheckpoint &checkpoint, ProtocolReplayState state,
    std::int64_t acceptedAt)
    : m_checkpoint(checkpoint), m_state(std::move(state)),
      m_acceptedAt(acceptedAt) {}

AuthenticatedReplayBase::Ptr AuthenticatedReplayBase::verify(
    const config::GenesisConfig &genesis, const TrustedCheckpointAnchor &anchor,
    const FinalizedStateCheckpoint &checkpoint,
    const std::vector<unsigned char> &snapshot, std::int64_t now) {
  if (!genesis.isValid() || genesis.networkParameters().isHistoricalReplay() ||
      anchor.height == std::numeric_limits<std::uint64_t>::max() ||
      checkpoint.fields().blockTimestamp == std::numeric_limits<std::int64_t>::max()) {
    throw std::invalid_argument("Invalid checkpoint network, height or time.");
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
  return Ptr(new AuthenticatedReplayBase(checkpoint, std::move(*checked.state), now));
}

void AuthenticatedReplayBase::requireMatch(const config::GenesisConfig &genesis,
                                           const core::Block &base) const {
  const auto &fields = m_checkpoint.fields();
  if (genesis.deterministicId() != fields.genesisConfigId ||
      !base.isSnapshotBase() || base.index() != fields.height ||
      base.hash() != fields.blockHash || base.stateRoot() != fields.stateRoot ||
      base.timestamp() != fields.blockTimestamp) {
    throw std::invalid_argument("Chain base differs from its verified checkpoint.");
  }
}

void AuthenticatedReplayBase::bind(const config::GenesisConfig &genesis,
                                   core::Blockchain &chain) const {
  requireMatch(genesis, chain.baseBlock());
  chain.bindReplayBase(shared_from_this(), m_checkpoint.fields().previousBlockHash);
}

NodeRuntime AuthenticatedReplayBase::start(const NodeRuntimeConfig &config) const {
  const auto &fields = m_checkpoint.fields();
  core::Blockchain chain;
  chain.resetFromSnapshot(fields.height, fields.blockHash, fields.stateRoot,
                          fields.blockTimestamp);
  bind(config.genesisConfig(), chain);
  consensus::BlockFinalizationRegistry finality;
  finality.resetFromSnapshot(fields.height);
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
  return verify(genesis, anchor, *checkpoint, *snapshot, manifest.checkpointAcceptedAt());
}

NodeRuntime AuthenticatedReplayBase::install(
    const NodeDataDirectoryConfig &directory, const NodeRuntimeConfig &config,
    const TrustedCheckpointAnchor &anchor,
    const FinalizedStateCheckpoint &checkpoint,
    const std::vector<unsigned char> &snapshot, std::int64_t now) {
  const auto base = verify(config.genesisConfig(), anchor, checkpoint, snapshot, now);
  auto runtime = base->start(config);
  const storage::HistoryWriteLock lock(directory.rootPath());
  const auto current = NodeDataDirectory::loadManifest(directory);
  if (!current.loaded() || current.manifest().latestBlockHeight() != 0 ||
      current.manifest().genesisConfigId() != checkpoint.fields().genesisConfigId ||
      now < current.manifest().createdAt() ||
      std::filesystem::exists(FinalizedBlockStore::commitJournalPath(directory))) {
    throw std::invalid_argument("Checkpoint installation requires an initialized genesis directory.");
  }
  const HistoryStore proof(NodeDataDirectoryConfig(
      directory.checkpointDirectoryPath(anchor.checkpointId)));
  const auto saved = proof.saveCheckpoint(checkpoint);
  if (!saved.stored()) {
    throw std::runtime_error(saved.reason);
  }
  const auto bytes = proof.saveSnapshot(anchor.height, snapshot);
  if (!bytes.stored()) {
    throw std::runtime_error(bytes.reason);
  }
  const auto published = NodeDataDirectory::publishStagedRuntime(directory, runtime, now);
  if (!published.loaded()) {
    throw std::runtime_error(published.reason());
  }
  return runtime;
}

} // namespace nodo::node
