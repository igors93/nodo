#include "utils/Logger.hpp"
#include "node/NodeDaemon.hpp"

#include <iostream>
#include <mutex>
#include <set>
#include <thread>

#include "consensus/BlockFinalizer.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "node/consensus/DurableVote.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockProposalPhase.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "crypto/Signer.hpp"
#include "node/ChainSyncMessages.hpp"
#include "node/FinalizedArtifactGossipAdmission.hpp"
#include "node/FinalizedBlockRecordStore.hpp"
#include "node/NodeDaemon.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "p2p/DiscoveryService.hpp"
#include "p2p/EclipseGuard.hpp"
#include "p2p/NetworkEnvelope.hpp"
#include "p2p/Peer.hpp"

// The Windows socket headers expose ERROR as a macro.
#ifdef ERROR
#undef ERROR
#endif

namespace nodo::node {

NodeDaemon::NodeDaemon(NodeDaemonConfig config,
                       const crypto::CryptoPolicy &policy,
                       const crypto::SignatureProvider &provider)
    : m_config(std::move(config)), m_policy(policy), m_provider(provider),
      m_orchestrator(m_config.orchestratorConfig, policy, provider),
      m_seenTxCache(m_config.seenCacheMaxEntries, m_config.seenCacheTtlSeconds),
      m_running(false) {}

NodeDaemon::~NodeDaemon() { stop(); }

NodeOrchestratorStartResult NodeDaemon::start() {
  auto result = m_orchestrator.start();
  if (!result.running())
    return result;

  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();

  registerStaticPeers(now);
  m_running.store(true);
  return result;
}

void NodeDaemon::runBlocking(std::int64_t tickIntervalMs) {
  while (m_running.load()) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    tick(static_cast<std::int64_t>(now));

    std::this_thread::sleep_for(std::chrono::milliseconds(tickIntervalMs));
  }
}

void NodeDaemon::stop() {
  m_running.store(false);
  m_orchestrator.stop();
}

bool NodeDaemon::isRunning() const { return m_running.load(); }

void NodeDaemon::setLocalSigner(crypto::Signer signer) {
  m_localSigner = signer;
  m_orchestrator.setLocalSigner(std::move(signer));
}

void NodeDaemon::setLocalNodeIdentity(crypto::KeyPair nodeIdentityKey) {
  m_orchestrator.setLocalNodeIdentity(std::move(nodeIdentityKey));
}

void NodeDaemon::tick(std::int64_t now) {
  if (!m_running.load()) {
    return;
  }
  m_orchestrator.tick(now);
  {
    std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
    if (!m_orchestrator.runtime().isRunning()) {
      return;
    }
  }
  maintainPeerConnections(now);
  processTransactionGossip(now);
  processLocalMempoolSubmissions(now);
  processFinalizedArtifacts(now);
  maybeProposeBlock(now);
  // Imports and gossip can advance the committed state or mempool after
  // the orchestrator tick. Publish before this daemon iteration returns.
  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
  m_orchestrator.publishRpcView();
}

const NodeOrchestrator &NodeDaemon::orchestrator() const {
  return m_orchestrator;
}

void NodeDaemon::registerStaticPeers(std::int64_t now) {
  // Submissions can already broadcast to the same gossip transport.
  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
  for (const auto &peer : m_config.staticPeers) {
    if (!peer.isValid())
      continue;

    const p2p::PeerMetadata meta(peer.nodeId,
                                 p2p::PeerEndpoint(peer.host, peer.port),
                                 crypto::Hash256(),
                                 now, now, 0, false);

    m_orchestrator.registerBootstrapPeer(meta, now);
  }
  m_orchestrator.publishRpcView();
}

void NodeDaemon::processTransactionGossip(std::int64_t now) {
  // Serialize peer admission with local submissions into the live mempool.
  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());

  const auto messages = m_orchestrator.drainGossipInbox(
      p2p::NetworkMessageType::TRANSACTION_GOSSIP);

  for (const auto &envelope : messages) {
    const std::string &payload = envelope.payload();
    if (payload.empty())
      continue;

    // Use payload hash as dedup key: two peers forwarding the same tx
    // have the same payloadHash but different envelope messageIds.
    const crypto::Hash256 &cacheKey = envelope.payloadHash();

    m_seenTxCache.evictExpired(now);

    if (!m_seenTxCache.markSeen(cacheKey, now)) {
      continue; // already processed this tx this window
    }

    const auto decoded = PersistentMempoolStore::decodeGossip(
        payload, m_policy, crypto::SecurityContext::USER_TRANSACTION,
        m_orchestrator.runtime()
            .config()
            .genesisConfig()
            .networkParameters()
            .chainId());

    bool admitted = false;
    if (decoded.has_value()) {
      NodeRuntime &runtime = m_orchestrator.mutableRuntime();
      const auto &network =
          runtime.config().genesisConfig().networkParameters();
      const crypto::ProtocolCryptoContext cryptoContext =
          crypto::ProtocolCryptoContext::fromNetworkName(network.networkName());

      if (cryptoContext.isValid()) {
        const core::AccountStateView accounts = runtime.cachedAccountStateAtTip(
            static_cast<std::int64_t>(runtime.effectiveMinimumFeeRawUnits()));

        const TransactionAdmissionContext admissionContext(
            accounts, runtime.mempool(), runtime.stakingRegistry(),
            runtime.validatorRegistry(), runtime.governanceExecutor(),
            runtime.blockchain().nextHeight(),
            runtime.blockchain().tipTimestamp());

        const TransactionAdmissionResult validation =
            TransactionAdmissionValidator::validateNetworkSubmission(
                decoded->transaction, network, accounts, runtime.mempool(),
                cryptoContext.policy(),
                crypto::SecurityContext::USER_TRANSACTION,
                cryptoContext.userSignatureProvider(),
                runtime.effectiveMinimumFeeRawUnits(), &admissionContext);

        if (validation.accepted()) {
          auto result = runtime.mutableMempool().admitTransaction(
              decoded->transaction, m_policy,
              crypto::SecurityContext::USER_TRANSACTION, decoded->acceptedAt);

          admitted = result.success();

          if (!admitted) {
            utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "NodeDaemon processTransactionGossip "
                         "admitTransaction failed: "
                      << result.reason() << std::endl;
          }
        } else {
          utils::log(utils::LogLevel::DEBUG, "NodeDaemon")
              << "processTransactionGossip validation rejected: "
              << validation.reason() << std::endl;
        }
      }
    } else {
      utils::log(utils::LogLevel::DEBUG, "NodeDaemon")
          << "processTransactionGossip failed to decode payload"
          << std::endl;
    }

    if (admitted) {
      if (decoded.has_value()) {
        m_orchestrator.eventBus().publish(
            NodeEventType::TX_ADMITTED,
            m_orchestrator.runtime().blockchain().empty()
                ? 0
                : m_orchestrator.runtime().blockchain().tipHeight(),
            m_orchestrator.runtime().blockchain().empty()
                ? std::string()
                : m_orchestrator.runtime().blockchain().tipHash().toHex(),
            std::string("{\"txId\":\"") + decoded->transaction.id().toHex() +
                "\",\"source\":\"transaction_gossip\"}",
            now);
      }
      const std::int64_t currentSecond = now;

      if (m_txRelayBudgetSecond != currentSecond) {
        m_txRelayBudgetSecond = currentSecond;
        m_txRelayBudgetCounter = 0;
      }

      const std::uint32_t relayLimit =
          m_config.orchestratorConfig.genesisConfig()
              .networkParameters()
              .maxTransactionRelayPerSecond();

      if (m_txRelayBudgetCounter < relayLimit) {
        m_txRelayBudgetCounter++;
        m_orchestrator.gossipBroadcast(
            p2p::NetworkMessageType::TRANSACTION_GOSSIP, payload, now);
      } else {
        m_txRelayDroppedCount++;
        utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "Dropping transaction gossip relay to avoid "
                     "amplification (budget exceeded)."
                  << std::endl;
      }
    }
  }
}

void NodeDaemon::processLocalMempoolSubmissions(std::int64_t now) {
  // A CLI command (e.g. "governance propose", "governance vote", "tx submit")
  // writes straight to disk and does not talk to this process, so it cannot
  // be picked up more than once a second: scanning the mempool directory on
  // every 20-50ms tick would be pure overhead for what is always an
  // operator-paced, low-frequency event.
  static constexpr std::int64_t LOCAL_MEMPOOL_SCAN_INTERVAL_SECONDS = 1;
  if (m_lastLocalMempoolScanAt != 0 &&
      now < m_lastLocalMempoolScanAt + LOCAL_MEMPOOL_SCAN_INTERVAL_SECONDS) {
    return;
  }
  m_lastLocalMempoolScanAt = now;

  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
  NodeRuntime &runtime = m_orchestrator.mutableRuntime();
  const auto pending = PersistentMempoolStore::collectTransactionsPendingGossip(
      m_config.orchestratorConfig.dataDirectory(), runtime.mempool());

  if (pending.empty()) {
    return;
  }

  const auto &network = runtime.config().genesisConfig().networkParameters();
  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(network.networkName());
  if (!cryptoContext.isValid()) {
    return;
  }

  for (const auto &candidate : pending) {
    const core::AccountStateView accounts = runtime.cachedAccountStateAtTip(
        static_cast<std::int64_t>(runtime.effectiveMinimumFeeRawUnits()));

    const TransactionAdmissionContext admissionContext(
        accounts, runtime.mempool(), runtime.stakingRegistry(),
        runtime.validatorRegistry(), runtime.governanceExecutor(),
        runtime.blockchain().nextHeight(),
        runtime.blockchain().tipTimestamp());

    const TransactionAdmissionResult validation =
        TransactionAdmissionValidator::validateNetworkSubmission(
            candidate.transaction, network, accounts, runtime.mempool(),
            cryptoContext.policy(), crypto::SecurityContext::USER_TRANSACTION,
            cryptoContext.userSignatureProvider(),
            runtime.effectiveMinimumFeeRawUnits(), &admissionContext);

    if (!validation.accepted()) {
      // Not yet admissible (e.g. a future nonce still waiting on an earlier
      // pending transaction) — leave it on disk and retry on a later scan.
      continue;
    }

    const auto admission = runtime.mutableMempool().admitTransaction(
        candidate.transaction, m_policy,
        crypto::SecurityContext::USER_TRANSACTION, now);

    if (admission.success()) {
      m_orchestrator.eventBus().publish(
          NodeEventType::TX_ADMITTED,
          runtime.blockchain().empty()
              ? 0
              : runtime.blockchain().tipHeight(),
          runtime.blockchain().empty()
              ? std::string()
              : runtime.blockchain().tipHash().toHex(),
          std::string("{\"txId\":\"") +
              (admission.transactionId().has_value()
                   ? admission.transactionId()->toHex()
                   : std::string()) +
              "\",\"source\":\"local_mempool\"}",
          now);
      m_orchestrator.gossipBroadcast(
          p2p::NetworkMessageType::TRANSACTION_GOSSIP, candidate.gossipPayload,
          now);
    }
  }
}

void NodeDaemon::processFinalizedArtifacts(std::int64_t now) {
  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());

  const auto messages = m_orchestrator.drainGossipInbox(
      p2p::NetworkMessageType::FINALIZED_BLOCK_ARTIFACT);

  FinalizedBlockRecordStore store(
      m_config.orchestratorConfig.dataDirectory().rootPath());

  for (const auto &envelope : messages) {
    const FinalizedArtifactGossipAdmissionResult result =
        FinalizedArtifactGossipAdmission::admit(envelope,
                                                m_orchestrator.mutableRuntime(),
                                                m_policy, m_provider, store);

    utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "processFinalizedArtifacts received artifact. "
              << "status: " << (int)result.status()
              << ", reason: " << result.reason() << std::endl;

    if (result.fatalConsistencyError()) {
      std::abort();
    }

    if (result.status() ==
        FinalizedArtifactGossipAdmissionStatus::BLOCK_UNAVAILABLE) {
      try {
        const consensus::FinalizedBlockRecord record =
            consensus::FinalizedBlockRecord::decode(envelope.payload());
        if (record.isStructurallyValid()) {
          utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "Triggering sync for height "
                    << record.blockIndex() << std::endl;
          // Registers the proven-ahead height with the orchestrator's sync
          // watchdog (which requests immediately and keeps retrying every
          // tick until the local tip reaches it), so a single lost request
          // or rejected batch cannot leave this node behind permanently.
          m_orchestrator.noteFinalityAhead(record.blockIndex(),
                                           record.blockHash(),
                                           envelope.senderNodeId(), now);
        } else {
          utils::log(utils::LogLevel::DEBUG, "NodeDaemon")
              << "BLOCK_UNAVAILABLE but record structurally invalid."
              << std::endl;
        }
      } catch (const std::exception &e) {
        utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "BLOCK_UNAVAILABLE exception: " << e.what()
                  << std::endl;
      }
    }
  }
}

void NodeDaemon::maybeProposeBlock(std::int64_t now) {
  if (!m_localSigner.has_value())
    return;
  if (!m_orchestrator.isRunning())
    return;

  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
  auto &runtime = m_orchestrator.mutableRuntime();
  if (!runtime.isRunning())
    return;

  const std::string chainId =
      m_config.orchestratorConfig.genesisConfig().networkParameters().chainId();
  const auto &state = runtime.consensusRoundManager().currentState();

  const std::uint64_t height = state.height();
  const std::uint64_t round = state.round();

  if (!runtime.validatorSetHistory().hasSet(height))
    return;
  const auto &validators = runtime.validatorSetHistory().setAt(height);

  if (validators.totalConsensusWeight() == 0)
    return;

  const std::string proposer = consensus::ProposerSchedule::selectProposer(
      validators, chainId, height, round);

  if (proposer == m_localSigner->address()) {
    if (m_lastProposedRound.first != height ||
        m_lastProposedRound.second != round) {
      // NodeDaemon may be ticked every 20-50ms, while consensus timestamps are
      // second-granularity. Retrying an unavailable block on every daemon tick
      // performs the same expensive work and floods logs without observing a
      // different protocol time. Retry once when the next second begins.
      if (m_lastProposalAttemptRound.first == height &&
          m_lastProposalAttemptRound.second == round &&
          m_lastProposalAttemptAt == now) {
        return;
      }
      m_lastProposalAttemptRound = {height, round};
      m_lastProposalAttemptAt = now;

      std::optional<core::Block> candidateOpt =
          m_orchestrator.produceBlock(height, round, now);

      if (candidateOpt.has_value()) {
        const auto &directory = m_config.orchestratorConfig.dataDirectory();
        std::optional<storage::HistoryWriteLock> writer;
        try {
          writer.emplace(directory.rootPath());
          consensus::requirePublishedTip(runtime, directory);
          std::optional<consensus::ConsensusRecoveryStore::VoteIntent> pending;
          const auto stored = consensus::ConsensusRecoveryStore::load(
              directory.consensusRecoveryPath(), &pending);
          if (!stored || stored->height() != height || stored->round() != round ||
              stored->proposerAddress() != proposer ||
              stored->roundStartedAt() != state.roundStartedAt()) {
            throw std::runtime_error("Unreconciled consensus round.");
          }
          if (pending ||
              (stored->votedPrevote() && !stored->persistedPrevote()->isNil() &&
               stored->persistedPrevote()->blockHash() != candidateOpt->hash()) ||
              (stored->lockedBlockHash() &&
               stored->lockedBlockHash() != candidateOpt->hash())) {
            return;
          }
        } catch (const std::exception &error) {
          runtime.halt();
          utils::log(utils::LogLevel::ERROR, "NodeDaemon")
              << "Proposal signing halted until recovery. " << error.what() << std::endl;
          return;
        }
        consensus::BlockProposalResult proposal =
            consensus::BlockProposalPhase::propose(
                runtime, *candidateOpt, m_localSigner->address(), round, now,
                *m_localSigner, m_orchestrator.mutableTcpRuntime().gossipMesh(),
                m_provider);

        if (proposal.proposed()) {
          m_lastProposedRound = {height, round};

          // BlockProposalPhase::propose() already broadcasts to every peer.
          // Only inject the proposal locally here; broadcasting it again
          // doubled normal consensus traffic and consumed peer-rate budgets.
          m_orchestrator.gossipInjectLoopback(
              p2p::NetworkMessageType::BLOCK_PROPOSAL,
              proposal.serializedProposal(), now);
        }
      }
    }
  }
}

void NodeDaemon::maintainPeerConnections(std::int64_t now) {
  static constexpr std::int64_t CONNECTION_MAINTENANCE_INTERVAL_SECONDS = 5;

  const bool firstMaintenanceRun = m_lastConnectionMaintenanceAt == 0;
  if (!firstMaintenanceRun &&
      now < m_lastConnectionMaintenanceAt +
                CONNECTION_MAINTENANCE_INTERVAL_SECONDS) {
    return;
  }
  m_lastConnectionMaintenanceAt = now;

  std::lock_guard<std::mutex> lock(m_orchestrator.runtimeMutex());
  auto &tcpRuntime = m_orchestrator.mutableTcpRuntime();
  auto &gossipMesh = tcpRuntime.gossipMesh();
  auto &transport = tcpRuntime.transport();

  const std::string &localNodeId =
      m_config.orchestratorConfig.localPeer().peerId();

  const auto activePeers = gossipMesh.peerRegistry().activePeersAt(now);

  std::vector<p2p::PeerSubnetInfo> subnets;
  std::set<std::string> knownCandidatePeerIds;

  for (const auto &peer : activePeers) {
    p2p::PeerSubnetInfo info;
    info.peerId = peer.nodeId();
    info.ipAddress = peer.endpoint().host();
    info.port = peer.endpoint().port();
    info.subnetPrefix =
        p2p::PeerSubnetInfo::extractSubnetPrefix(info.ipAddress);
    subnets.push_back(info);

    knownCandidatePeerIds.insert(peer.nodeId());
  }

  p2p::EclipseGuardConfig eclipseConfig =
      gossipMesh.config().eclipseGuardConfig();
  eclipseConfig.maxSingleSubnetFraction = m_config.maxFractionPerSubnet;
  const p2p::EclipseGuard guard(eclipseConfig);

  std::vector<std::string> evictions =
      guard.recommendEvictions(subnets, activePeers.size());

  for (const std::string &evictedNodeId : evictions) {
    utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "Evicting peer " << evictedNodeId
              << " to maintain EclipseGuard subnet limits." << std::endl;
    transport.disconnect(localNodeId, evictedNodeId);
  }

  /*
   * Dynamic peer expansion must respect the operator/test topology.
   *
   * When peer exchange is disabled, the node should maintain the peers it was
   * explicitly given, but it must not discover and register additional peers.
   * This preserves controlled topologies such as A-B-C propagation tests while
   * still keeping EclipseGuard maintenance active.
   */
  if (!m_config.orchestratorConfig.enablePeerExchange()) {
    return;
  }

  const std::size_t outboundConnections = transport.connectedOutboundCount();
  if (outboundConnections >= m_config.minOutboundConnections) {
    return;
  }

  p2p::DiscoveryService *discovery = m_orchestrator.discoveryService();
  if (discovery == nullptr) {
    return;
  }

  const std::size_t needed =
      m_config.minOutboundConnections - outboundConnections;

  const std::vector<p2p::DiscoveryPeerInfo> candidates =
      discovery->findClosestPeers(localNodeId, needed * 2);

  std::size_t added = 0;
  for (const auto &candidate : candidates) {
    if (added >= needed) {
      break;
    }

    if (!candidate.isValid()) {
      continue;
    }

    if (candidate.peerId == localNodeId) {
      continue;
    }

    /*
     * Do not repeatedly register the same peer.
     *
     * This filters:
     * - peers already active in the registry;
     * - duplicate entries returned in the same discovery batch;
     * - peers already connected at the TCP layer;
     * - peers already authenticated;
     * - peers already tracked by the reconnection policy.
     */
    if (!knownCandidatePeerIds.insert(candidate.peerId).second) {
      continue;
    }

    if (tcpRuntime.hasAuthenticatedSession(candidate.peerId)) {
      continue;
    }

    if (transport.connected(localNodeId, candidate.peerId)) {
      continue;
    }

    if (m_orchestrator.reconnectionPolicy().isTracked(candidate.peerId)) {
      continue;
    }

    utils::log(utils::LogLevel::DEBUG, "NodeDaemon") << "Discovered candidate " << candidate.host << ":"
              << candidate.tcpPort << ", registering." << std::endl;

    p2p::PeerEndpoint endpoint(candidate.host, candidate.tcpPort);
    p2p::PeerMetadata metadata(candidate.peerId, endpoint, crypto::Hash256(),
                              now, now, 0,
                               false);

    m_orchestrator.addAndConnectPeer(metadata, now);
    added++;
  }
}

} // namespace nodo::node
