#include "node/NodeRpcServer.hpp"

#include "core/StateRootCalculator.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "node/history/RetainedHistory.hpp"
#include "node/history/StorageStatus.hpp"
#include "p2p/EncryptedPeerTransport.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <utility>

namespace nodo::node {
namespace {

// A valid block alone says nothing about the account and governance roots
// being published alongside it. Authenticate the exact version readers pin.
crypto::Hash256 authenticate(const NodeRuntime &runtime) {
  const auto &chain = runtime.blockchain();
  const auto &finality = runtime.finalizationRegistry();
  const auto &genesis = runtime.config().genesisConfig();
  const auto height = chain.tipHeight();
  if (!runtime.isValid() || height != finality.highestFinalizedHeight() ||
      !finality.matchesBase(chain)) {
    throw std::runtime_error("RPC requires a valid finalized tip.");
  }
  if (chain.isDiskBacked() != runtime.isDiskBacked()) {
    throw std::runtime_error("Inconsistent RPC history backing stores.");
  }
  if (runtime.isDiskBacked()) {
    const auto pending = runtime.storageMemoryStats();
    if (pending.uncommittedBlocks || pending.uncommittedFinalizationRecords ||
        pending.uncommittedStateRoots || pending.uncommittedSupplyDeltas ||
        pending.uncommittedValidatorSets) {
      throw std::runtime_error("RPC history still contains staged rows.");
    }
  }
  if (const auto base = chain.replayBase()) {
    base->requireMatch(genesis, chain);
  } else if (chain.hasSnapshotBase()) {
    throw std::runtime_error("Missing authenticated RPC base.");
  }
  if (height > chain.baseHeight()) {
    const auto record = finality.findRecordForHeight(height);
    const auto context = crypto::ProtocolCryptoContext::fromNetworkName(
        genesis.networkParameters().networkName());
    if (!context.isValid() || !record || !record->matchesBlock(chain.latestBlock()) ||
        !record->verify(runtime.validatorSetHistory().setAt(height),
                        context.policy(), context.validatorSignatureProvider())) {
      throw std::runtime_error("RPC tip certificate does not match the finalized block.");
    }
  }

  // Materialize the lazy account cache once, before publishing the const
  // object. Domain encodings and persistent Merkle paths share their roots.
  auto state = ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
      state.accounts, encodeChangedDomains(state.execution));
  auto expected = chain.tipStateRoot();
  if (!height) {
    const auto initial = config::GenesisBuilder::build(genesis);
    if (!initial.built() || initial.blockchain().tipHash() != chain.tipHash()) {
      throw std::runtime_error("Unexpected RPC genesis.");
    }
    expected = ProtocolStateTransition::initialReplayState(genesis).stateRoot;
  }
  if (!root || root != expected) {
    throw std::runtime_error("RPC state does not match its authenticated commitment.");
  }
  return *root;
}

} // namespace

bool NodeRpcServer::ReadView::matchesStorage(const NodeDataDirectoryConfig &directory) const {
  // A journal can outlive the manifest rename. The writer might still have
  // to roll back, confirm durability or finish maintenance.
  const auto pending = FinalizedBlockStore::commitJournalPath(directory);
  if (std::filesystem::exists(std::filesystem::symlink_status(pending)) ||
      std::filesystem::exists(std::filesystem::symlink_status(directory.pruningJournalPath())) ||
      !history->matchesStorage(directory)) return false;
  const auto loaded = NodeDataDirectory::loadManifest(directory);
  if (!loaded.loaded()) return false;
  const auto &manifest = loaded.manifest();
  const auto &genesis = finalized->config().genesisConfig();
  const auto &network = genesis.networkParameters();
  const auto &chain = finalized->blockchain();
  const auto base = chain.replayBase();
  return manifest.chainId() == network.chainId() &&
         manifest.networkName() == network.networkName() &&
         manifest.protocolVersion() == network.protocolVersion() &&
         manifest.genesisConfigId() == genesis.deterministicId() &&
         manifest.checkpointHeight() == chain.baseHeight() &&
         manifest.checkpointId() == (base ? base->checkpointId() : crypto::Hash256{}) &&
         manifest.checkpointProofHash() == (base ? base->proofHash() : crypto::Hash256{}) &&
         manifest.checkpointAcceptedAt() == (base ? base->acceptedAt() : 0) &&
         manifest.latestBlockHeight() == chain.tipHeight() &&
         manifest.latestBlockHash() == chain.tipHash() &&
         manifest.latestStateRoot() == stateRoot;
}

bool NodeRpcServer::publishCommittedView(bool refreshRetention) noexcept {
  try {
    const auto prior = m_published.load(std::memory_order_acquire);
    const auto &chain = m_runtime.blockchain();
    if (!m_runtime.isRunning()) {
      // Uncertain publication halts signing. Only the operational status
      // can change until recovery authenticates a new runtime.
      if (!prior) return false;
      // An I/O halt can precede the certified divergence report. Latch the
      // alarm even when the public runtime status is already HALTED.
      bool alarm = prior->certifiedBlockAlarm || m_runtime.certifiedBlockAlarm();
      if (!alarm) {
        if (m_dataDirectory) {
          alarm = CertifiedBlockAlarm::pending(*m_dataDirectory);
        } else if (const auto inferred = CertifiedBlockAlarm::directoryFor(m_runtime)) {
          alarm = CertifiedBlockAlarm::pending(*inferred);
        }
      }
      if (prior->status != m_runtime.status() || prior->certifiedBlockAlarm != alarm) {
        auto halted = std::make_shared<ReadView>(*prior);
        halted->status = m_runtime.status();
        // Pin only the safety signal. Alarm details may contain local paths
        // and are available through the offline CLI, never a public route.
        halted->certifiedBlockAlarm = alarm;
        m_published.store(std::move(halted), std::memory_order_release);
      }
      return false;
    }
    if (chain.empty() ||
        chain.tipHeight() != m_runtime.finalizationRegistry().highestFinalizedHeight() ||
        chain.uncommittedBlockCount() || !m_runtime.finalizationRegistry().matchesBase(chain))
      return false;

    // The same block ID can have different checkpoint evidence, including
    // a different vote timestamp. Never reuse or extend a published view
    // under a different pin, certificate or genesis.
    if (prior && (!prior->finalized->finalizationRegistry().matchesBase(chain) ||
                  prior->finalized->config().genesisConfig().deterministicId() !=
                      m_runtime.config().genesisConfig().deterministicId()))
      return false;

    auto next = std::make_shared<ReadView>();
    if (prior && prior->finalized->blockchain().tipHeight() == chain.tipHeight()) {
      const auto &old = prior->finalized->blockchain();
      if (old.tipHash() != chain.tipHash() || old.baseHash() != chain.baseHash()) return false;
      next->finalized = prior->finalized;
      next->stateRoot = prior->stateRoot;
      next->history = prior->history;
    } else {
      if (prior) {
        const auto &old = prior->finalized->blockchain();
        if (chain.tipHeight() < old.tipHeight() ||
            chain.hashAtHeight(old.tipHeight()) != old.tipHash()) return false;
      }
      // Persistent maps, vectors, histories and account trees share unchanged
      // nodes. No serialization, account enumeration or historical replay.
      next->finalized = std::make_shared<const NodeRuntime>(m_runtime);
      next->stateRoot = authenticate(*next->finalized);
    }

    // Resolve both indexes against the same immutable tip and policy. Keep
    // storage I/O off the read path and avoid polling on every daemon tick.
    const auto now = std::chrono::steady_clock::now();
    if (!next->history || refreshRetention || now >= m_nextRetentionCheck) {
      const auto &pinned = next->finalized->blockchain();
      if (const auto store = m_runtime.persistentChainStore()) {
        // Embedded callers need not enable the diagnostic routes. Still bind
        // disk-backed state to the manifest owning this exact history store.
        const auto parent = store->directory().parent_path().parent_path();
        const NodeDataDirectoryConfig inferred(chain.hasSnapshotBase() ? parent.parent_path() : parent);
        const auto &directory = m_dataDirectory ? *m_dataDirectory : inferred;
        next->history = std::make_shared<const RetainedHistory>(pinned, &directory);
        if (!next->matchesStorage(directory) ||
            !std::filesystem::equivalent(store->directory(), directory.chainStoreDirectoryPath())) {
          return false;
        }
      } else {
        next->history = std::make_shared<const RetainedHistory>(pinned, m_dataDirectory);
        if (m_dataDirectory && !next->matchesStorage(*m_dataDirectory)) return false;
      }
      m_nextRetentionCheck = now + std::chrono::seconds(5);
    }
    next->status = m_runtime.status();
    next->pool = m_runtime.mempool();
    next->peers = m_runtime.peerManager().peers();
    next->round = m_runtime.consensusRoundManager().currentState().round();
    if (m_syncHealth) next->sync = *m_syncHealth;
    if (m_gossip) {
      const auto *transport = dynamic_cast<const p2p::EncryptedPeerTransport *>(
          &m_gossip->transport());
      if (transport) next->sessions = transport->sessionCount();
    }
    m_published.store(std::move(next), std::memory_order_release);
    return true;
  } catch (...) {
    // Publication is downstream of consensus. It cannot change a commit
    // result or roll back a signed block. The next writer retries.
    return false;
  }
}

void NodeRpcServer::setReadHookForTesting(std::function<void()> hook) {
  if (m_transport) throw std::logic_error("Cannot change read hook while running.");
  m_readHook = std::move(hook);
}

std::shared_ptr<const NodeRpcServer::ReadView> NodeRpcServer::readView() const {
  auto view = m_published.load(std::memory_order_acquire);
  if (!view) throw std::runtime_error("No authenticated RPC view.");
  if (m_readHook) m_readHook();
  return view;
}

NodeMetricsSnapshot NodeRpcServer::metricsFor(const ReadView &view, bool storage) const {
  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  auto metrics = NodeMetricsCollector::collect(
      *view.finalized, view.sync ? &*view.sync : nullptr, m_eventBus,
      m_running.load(), "", now, &view.pool);
  metrics.peerCount = view.peers.size();
  metrics.runtimeStatus = nodeRuntimeStatusToString(view.status);
  metrics.runtimeRunning = view.status == NodeRuntimeStatus::RUNNING;
  metrics.runtimeHalted = view.status == NodeRuntimeStatus::HALTED;
  metrics.certifiedBlockAlarm = view.certifiedBlockAlarm;
  metrics.runtimeValid = metrics.runtimeValid && metrics.runtimeRunning;
  if (storage && m_dataDirectory && view.matchesStorage(*m_dataDirectory)) {
    const auto report = StorageStatusReport::collect(*m_dataDirectory);
    if (report.finalizedHeight == metrics.height &&
        report.latestCheckpointHeight <= metrics.height && view.matchesStorage(*m_dataDirectory)) {
      NodeMetricsCollector::applyStorage(metrics, report);
    }
  }
  return metrics;
}

} // namespace nodo::node
