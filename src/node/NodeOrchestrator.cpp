#include "utils/Logger.hpp"
#include "node/NodeOrchestrator.hpp"
#include "FinalizationWorker.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/consensus/ConsensusHeight.hpp"

#include "utils/JsonText.hpp"

#include <iostream>

#include "node/CanonicalSlashingTransition.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "node/consensus/DurableVote.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include "crypto/Hex.hpp"
#include "crypto/Signer.hpp"
#include "crypto/SigningGuard.hpp"
#include "node/BlockAnnounceHandler.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedArtifactGossipAdmission.hpp"
#include "node/FinalizedBlockRecordStore.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/PeerHandshakeAutoRegistrar.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentSlashingEvidencePool.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SyncHealth.hpp"
#include "node/SyncRecoveryPolicy.hpp"
#include "p2p/DiscoveryService.hpp"
#include "serialization/ProtocolMessageCodec.hpp"
#include "storage/AccountStateSnapshotStore.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/SlashingEvidenceStore.hpp"

#include <algorithm>
#include <filesystem>
#include <thread>

namespace nodo::node {

// ---------------------------------------------------------------------------
// NodeOrchestratorConfig
// ---------------------------------------------------------------------------

NodeOrchestratorConfig::NodeOrchestratorConfig()
    : m_rpcPort(8545), m_rpcBindAddr("127.0.0.1"), m_consensusTickMs(100),
      m_maxBlockTransactions(500), m_enablePeerExchange(true) {}

NodeOrchestratorConfig::NodeOrchestratorConfig(
    config::GenesisConfig genesisConfig, NodeDataDirectoryConfig dataDirectory,
    p2p::PeerInfo localPeer, std::string localValidatorAddress,
    std::uint16_t rpcPort, std::string rpcBindAddr,
    std::int64_t consensusTickMs, std::size_t maxBlockTransactions,
    bool enablePeerExchange)
    : m_genesisConfig(std::move(genesisConfig)),
      m_dataDirectory(std::move(dataDirectory)),
      m_localPeer(std::move(localPeer)),
      m_localValidatorAddress(std::move(localValidatorAddress)),
      m_rpcPort(rpcPort), m_rpcBindAddr(std::move(rpcBindAddr)),
      m_consensusTickMs(consensusTickMs),
      m_maxBlockTransactions(maxBlockTransactions),
      m_enablePeerExchange(enablePeerExchange) {}

const config::GenesisConfig &NodeOrchestratorConfig::genesisConfig() const {
  return m_genesisConfig;
}
const NodeDataDirectoryConfig &NodeOrchestratorConfig::dataDirectory() const {
  return m_dataDirectory;
}
const p2p::PeerInfo &NodeOrchestratorConfig::localPeer() const {
  return m_localPeer;
}
const std::string &NodeOrchestratorConfig::localValidatorAddress() const {
  return m_localValidatorAddress;
}
std::uint16_t NodeOrchestratorConfig::rpcPort() const { return m_rpcPort; }
const std::string &NodeOrchestratorConfig::rpcBindAddr() const {
  return m_rpcBindAddr;
}
std::int64_t NodeOrchestratorConfig::consensusTickMs() const {
  return m_consensusTickMs;
}
std::size_t NodeOrchestratorConfig::maxBlockTransactions() const {
  return m_maxBlockTransactions;
}
bool NodeOrchestratorConfig::enablePeerExchange() const {
  return m_enablePeerExchange;
}

bool NodeOrchestratorConfig::isValid() const {
  return m_genesisConfig.isValid() && m_localPeer.isValid() &&
         !m_rpcBindAddr.empty() && m_consensusTickMs > 0 &&
         m_maxBlockTransactions > 0;
}

// ---------------------------------------------------------------------------
// Internal persistence helper (file-scope)
// ---------------------------------------------------------------------------

namespace {

// The committed state root of the local tip. The genesis block carries no
// state root; its committed state is the deterministic genesis replay root.
// No placeholder value is ever substituted for a missing root.
crypto::Hash256 committedTipStateRoot(const NodeRuntime &runtime) {
  const auto &chain = runtime.blockchain();
  if (const auto root = chain.tipStateRoot()) {
    return *root;
  }
  if (chain.tipHeight() == 0) {
    const std::optional<crypto::Hash256> genesisRoot =
        ProtocolStateTransition::initialReplayState(
            runtime.config().genesisConfig())
            .stateRoot;
    if (genesisRoot.has_value()) {
      return *genesisRoot;
    }
  }
  throw std::logic_error("Local tip has no committed state root.");
}

// A block-sync checkpoint commits to a finalized tip. A block observed ahead
// of finality cannot become the resume point just because it is in memory.
PersistentSyncCheckpoint syncCheckpointFor(const NodeRuntime &runtime,
                                            const PersistentSyncCheckpointStore &store,
                                            std::int64_t now) {
  const auto status = ChainStatusMessage::fromRuntime(runtime);
  if (!status.isValid() || status.latestHeight() != status.finalizedHeight()) {
    throw std::logic_error("Block sync requires a finalized canonical tip.");
  }
  const auto root = committedTipStateRoot(runtime);
  const auto stored = store.read();
  if (stored.loaded() &&
      stored.checkpoint().finalizedHeight() == status.finalizedHeight() &&
      stored.checkpoint().finalizedBlockHash() == status.finalizedBlockHash() &&
      stored.checkpoint().finalizedStateRoot() == root) {
    return stored.checkpoint();
  }
  return PersistentSyncCheckpoint(
      PersistentSyncCheckpoint::SCHEMA_VERSION, status.finalizedHeight(),
      status.finalizedBlockHash(), root, PersistentSyncStatus::IDLE,
      runtime.config().localPeer().peerId(), now);
}

using utils::jsonString;

// Gossip payloads are byte strings; the sync codecs take byte vectors.
std::vector<unsigned char> payloadBytes(const std::string &payload) {
  return std::vector<unsigned char>(payload.begin(), payload.end());
}

std::string payloadFrom(const std::vector<unsigned char> &bytes) {
  return std::string(bytes.begin(), bytes.end());
}

std::optional<p2p::PeerEndpoint>
parseReconnectEndpoint(const std::string &serialized) {
  if (serialized.rfind("PeerEndpoint{", 0) == 0 && serialized.size() > 15 &&
      serialized.back() == '}') {
    const std::string hostPrefix = "host=";
    const std::string portPrefix = ";port=";
    const std::size_t hostStart = serialized.find(hostPrefix);
    const std::size_t portStart = serialized.rfind(portPrefix);
    if (hostStart == std::string::npos || portStart == std::string::npos ||
        portStart <= hostStart + hostPrefix.size()) {
      return std::nullopt;
    }
    const std::string host =
        serialized.substr(hostStart + hostPrefix.size(),
                          portStart - (hostStart + hostPrefix.size()));
    const std::string portText = serialized.substr(
        portStart + portPrefix.size(),
        serialized.size() - (portStart + portPrefix.size()) - 1);
    try {
      std::size_t consumed = 0;
      const unsigned long parsed = std::stoul(portText, &consumed);
      if (consumed != portText.size() || parsed == 0 || parsed > 65535) {
        return std::nullopt;
      }
      p2p::PeerEndpoint endpoint(host, static_cast<std::uint16_t>(parsed));
      if (endpoint.isValid() && endpoint.serialize() == serialized) {
        return endpoint;
      }
    } catch (...) {
      return std::nullopt;
    }
  }

  const std::size_t colon = serialized.rfind(':');
  if (colon == std::string::npos || colon == 0 ||
      colon + 1 >= serialized.size()) {
    return std::nullopt;
  }
  try {
    const std::string host = serialized.substr(0, colon);
    const std::string portText = serialized.substr(colon + 1);
    std::size_t consumed = 0;
    const unsigned long parsed = std::stoul(portText, &consumed);
    if (consumed != portText.size() || parsed == 0 || parsed > 65535) {
      return std::nullopt;
    }
    p2p::PeerEndpoint endpoint(host, static_cast<std::uint16_t>(parsed));
    if (endpoint.isValid()) {
      return endpoint;
    }
  } catch (...) {
    return std::nullopt;
  }
  return std::nullopt;
}

std::filesystem::path
peerExchangeCandidatePath(const NodeDataDirectoryConfig &config) {
  return config.peersDirectoryPath() / "peer_exchange_candidates.conf";
}

std::vector<p2p::PeerExchangeEntry>
sortAndCapPeerExchangeCandidates(std::vector<p2p::PeerExchangeEntry> entries,
                                 const std::string &localNodeId) {
  std::map<std::string, p2p::PeerExchangeEntry> byNodeId;
  for (const p2p::PeerExchangeEntry &entry : entries) {
    if (entry.nodeId.empty() || entry.nodeId == localNodeId) {
      continue;
    }
    const std::optional<p2p::PeerEndpoint> endpoint =
        parseReconnectEndpoint(entry.endpoint);
    if (!p2p::PeerReconnectionPolicy::isSafeNodeId(entry.nodeId) ||
        !endpoint.has_value()) {
      continue;
    }
    p2p::PeerExchangeEntry canonical = entry;
    canonical.endpoint = endpoint->serialize();
    byNodeId[entry.nodeId] = canonical;
  }

  std::vector<p2p::PeerExchangeEntry> sorted;
  sorted.reserve(byNodeId.size());
  for (const auto &[nodeId, entry] : byNodeId) {
    (void)nodeId;
    sorted.push_back(entry);
    if (sorted.size() >= p2p::PeerExchangeService::MAX_PEERS_PER_MESSAGE) {
      break;
    }
  }
  return sorted;
}

// Build a PersistentBlockSyncBatch from [fromHeight, fromHeight+maxItems) of
// the local chain. When a durable QC record exists for a block, it is embedded
// in the batch item so the receiver can perform fast-path QC-required sync
// without needing to recompute the state root from scratch.
PersistentBlockSyncBatch
buildSyncResponseBatch(const core::Blockchain &blockchain,
                       const NodeDataDirectoryConfig &directoryConfig,
                       const std::string &localPeerId, std::uint64_t fromHeight,
                       std::uint64_t maxItems, std::int64_t now) {
  std::vector<PersistentBlockSyncItem> items;
  items.reserve(static_cast<std::size_t>(maxItems));
  blockchain.forEachBlock(
      [&](const core::Block &block) {
        if (items.size() >= static_cast<std::size_t>(maxItems)) {
          return false;
        }

        const FinalizedBlockArtifact artifact =
            FinalizedBlockArtifactCodec::readBlockArtifactFile(
                FinalizedBlockStore::blockFilePath(directoryConfig,
                                                   block.index()));
        if (artifact.block().hash() != block.hash()) {
          throw std::runtime_error(
              "Canonical sync artifact does not match runtime chain.");
        }

        if (!block.stateRoot().has_value()) {
          throw std::runtime_error(
              "Canonical sync block has no committed state root.");
        }
        items.emplace_back(block.index(), block.hash(), block.previousHash(),
                           block.encode(), *block.stateRoot(), now,
                           artifact.finalizedRecord().encode());
        return items.size() < static_cast<std::size_t>(maxItems);
      },
      fromHeight);
  if (items.empty())
    return PersistentBlockSyncBatch{};
  const std::uint64_t firstHeight = items.front().height();
  const std::uint64_t lastHeight = items.back().height();
  return PersistentBlockSyncBatch(localPeerId, firstHeight, lastHeight,
                                  std::move(items), now);
}

} // namespace

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

std::string
nodeOrchestratorStartStatusToString(NodeOrchestratorStartStatus status) {
  switch (status) {
  case NodeOrchestratorStartStatus::RUNNING:
    return "RUNNING";
  case NodeOrchestratorStartStatus::ALREADY_RUNNING:
    return "ALREADY_RUNNING";
  case NodeOrchestratorStartStatus::INIT_FAILED:
    return "INIT_FAILED";
  case NodeOrchestratorStartStatus::STATE_LOAD_FAILED:
    return "STATE_LOAD_FAILED";
  case NodeOrchestratorStartStatus::TRANSPORT_FAILED:
    return "TRANSPORT_FAILED";
  case NodeOrchestratorStartStatus::CONSENSUS_FAILED:
    return "CONSENSUS_FAILED";
  default:
    return "UNKNOWN";
  }
}

// ---------------------------------------------------------------------------
// NodeOrchestrator
// ---------------------------------------------------------------------------

NodeOrchestrator::NodeOrchestrator(NodeOrchestratorConfig config,
                                   const crypto::CryptoPolicy &policy,
                                   const crypto::SignatureProvider &provider)
    : m_config(std::move(config)), m_policy(policy), m_provider(provider),
      m_maintenance(std::make_unique<finalization::Worker>()),
      m_peerReputation(), m_running(false) {
  p2p::InboundMessagePolicy validatorPolicy;
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::PING, 1024);
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::PONG, 1024);
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::PEER_CHALLENGE,
                                     1024);
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::PEER_HELLO, 4096);
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::CHAIN_STATUS,
                                     8192);
  validatorPolicy.setMaxPayloadBytes(p2p::NetworkMessageType::BLOCK_ANNOUNCE,
                                     2 * 1024 * 1024);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::BLOCK_SYNC_REQUEST, 4096);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::BLOCK_SYNC_RESPONSE, BlockTransportCapacity::kMaxSyncResponseBytes);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::TRANSACTION_ANNOUNCE, 4096);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::TRANSACTION_REQUEST, 4096);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::TRANSACTION_RESPONSE, 2 * 1024 * 1024);
  validatorPolicy.setMaxPayloadBytes(
      p2p::NetworkMessageType::TRANSACTION_GOSSIP, 2 * 1024 * 1024);
  m_inboundValidator = p2p::InboundMessageValidator(validatorPolicy);
}

NodeOrchestrator::~NodeOrchestrator() { stop(); }

// ---- Lifecycle ------------------------------------------------------------

NodeOrchestratorStartResult NodeOrchestrator::start() {
  if (m_running.load()) {
    return {NodeOrchestratorStartStatus::ALREADY_RUNNING, "Already running."};
  }

  // Initialize data directory or load existing state.
  auto initResult = initOrLoad();
  if (!initResult.running())
    return initResult;

  // Start TCP transport + gossip mesh.
  try {
    if (!startTransport()) {
      stop();
      return {NodeOrchestratorStartStatus::TRANSPORT_FAILED,
              "Failed to bind TCP transport."};
    }
  } catch (const std::exception &error) {
    stop();
    return {NodeOrchestratorStartStatus::TRANSPORT_FAILED,
            std::string("TCP transport startup failed: ") + error.what()};
  }

  // Initialize the consensus event loop for synchronous ticks.
  try {
    if (!startConsensus()) {
      stop();
      return {NodeOrchestratorStartStatus::CONSENSUS_FAILED,
              "Failed to start consensus event loop."};
    }
  } catch (const std::exception &error) {
    stop();
    return {NodeOrchestratorStartStatus::CONSENSUS_FAILED,
            std::string("Consensus startup failed: ") + error.what()};
  }

  // Start RPC server (background thread).
  startRpc(); // Non-fatal if RPC fails.

  m_running.store(true);
  return initResult;
}

void NodeOrchestrator::stop() {
  m_running.store(false);
  m_maintenance->stop();

  if (m_rpcServer)
    m_rpcServer->stop();
  if (m_discoveryService) {
    m_discoveryService->stop();
    std::lock_guard<std::mutex> lock(m_discoveryMutex);
    m_pendingDiscovery.clear();
  }
  if (m_tcpRuntime)
    m_tcpRuntime->stop();
}

bool NodeOrchestrator::isRunning() const { return m_running.load(); }

void NodeOrchestrator::runBlocking(std::int64_t tickIntervalMs) {
  while (m_running.load()) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    tick(static_cast<std::int64_t>(now));

    std::this_thread::sleep_for(std::chrono::milliseconds(tickIntervalMs));
  }
}

// ---- Single tick ----------------------------------------------------------

void NodeOrchestrator::tick(std::int64_t now) {
  finalization::Worker::Tick work(*m_maintenance);
  if (!m_running.load() || !m_tcpRuntime || !m_runtime) return;
  std::lock_guard<std::mutex> lock(m_runtimeMutex);
  if (!work.ready() && m_runtime->isRunning()) {
    m_runtime->halt();
    utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
        << "Maintenance failed. Reload finalized history before signing." << std::endl;
  }
  // Pruning may have changed the retained range at the same finalized tip.
  if (work.completedMaintenance() && m_rpcServer)
    m_rpcServer->publishCommittedView(true);
  tickLocked(now);
  publishRpcView();
}

void NodeOrchestrator::publishRpcView() noexcept {
  if (m_rpcServer) m_rpcServer->publishCommittedView(false);
}

void NodeOrchestrator::tickLocked(std::int64_t now) {
  if (!m_runtime->isRunning()) {
    return;
  }

  m_tcpRuntime->gossipMesh().liftExpiredPeerPenalties(now);

  // Maintain static/discovered peer connectivity through the same policy used
  // for reconnection. This runs before IO so due candidates can be attempted
  // and their handshake traffic flushed in the same tick.
  driveNetworkPeerPolicy(now);

  // Prune expired transactions from the mempool (Time-to-Live functionality)
  m_runtime->mutableMempool().pruneExpired(now);

  // Drive the gossip/TCP layer: receive inbound + flush outbound.
  m_tcpRuntime->tick(now);

  auto &gossip = m_tcpRuntime->gossipMesh();

  // Inbound message validation path
  const auto allMessages = gossip.drainAllInbox();
  for (const auto &envelope : allMessages) {
    const p2p::InboundMessageResult validation = m_inboundValidator.validate(
        envelope, m_config.genesisConfig().networkParameters().networkName(),
        m_config.genesisConfig().networkParameters().chainId(),
        m_config.localPeer().protocolVersion(), now);
    if (!validation.accepted()) {
      if (validation.status() == p2p::InboundMessageStatus::DUPLICATE_MESSAGE) {
        // Normal consequence of gossip graph cycles and rebroadcasts.
        continue;
      }
      m_peerReputation.reportBehavior(envelope.senderNodeId(), "", -10, now,
                                      validation.reason());
      utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "inbound message rejected: "
                << p2p::inboundMessageStatusToString(validation.status())
                << " type="
                << p2p::networkMessageTypeToString(envelope.messageType())
                << " from=" << envelope.senderNodeId()
                << " reason=" << validation.reason() << std::endl;
      continue;
    }
    m_validatedInbox.add(envelope);
  }

  // Snapshot our chain height once. Used throughout this tick.
  const std::uint64_t localHeight =
      m_runtime->blockchain().empty()
          ? 0
          : m_runtime->blockchain().tipHeight();

  // Drive challenge/response authentication before other peer messages.
  if (m_localNodeIdentity.has_value()) {
    const auto localPeer = localHandshakePeer(now);
    if (localPeer.has_value()) {
      PeerHandshakeAutoRegistrar::processInbox(
          gossip, m_validatedInbox.drain(p2p::NetworkMessageType::PEER_HELLO),
          m_validatedInbox.drain(p2p::NetworkMessageType::PEER_CHALLENGE),
          *localPeer, currentChainStatus(), *m_localNodeIdentity, now);
    }
  }

  // Process authenticated peer-exchange messages before other network hints.
  // Learned peers become reconnect candidates only after canonical payload and
  // EclipseGuard admission checks; this never registers them as authenticated.
  processPeerExchangeMessages(now);
  broadcastPeerExchange(now);

  // Drain incoming CHAIN_STATUS messages.
  // These are broadcast by peers after round advances or on handshake. We use
  // them to keep our local peer-height registry accurate and to trigger
  // persistent sync when a peer is materially ahead of us.
  {
    const auto chainStatusMsgs =
        m_validatedInbox.drain(p2p::NetworkMessageType::CHAIN_STATUS);
    for (const auto &envelope : chainStatusMsgs) {
      const std::optional<ChainStatusMessage> statusMessage =
          ChainStatusGossipCodec::decode(envelope.payload());
      if (!statusMessage.has_value())
        continue;
      try {
        const ChainStatusMessage &status = statusMessage.value();
        const auto &localParameters =
            m_config.genesisConfig().networkParameters();
        if (status.chainId() != localParameters.chainId() ||
            status.networkId() != localParameters.networkName()) {
          continue;
        }

        // Update peer height so step 6 (block request) stays accurate.
        const p2p::PeerInfo *existing =
            m_runtime->peerManager().peer(envelope.senderNodeId());
        if (existing != nullptr &&
            status.latestHeight() > existing->latestKnownHeight()) {
          m_runtime->mutablePeerManager().addOrUpdatePeer(p2p::PeerInfo(
              existing->peerId(), existing->endpoint(),
              existing->protocolVersion(), status.latestHeight(), now));
        }

        // Trigger persistent sync if peer is ahead by more than one block.
        if (status.peerIsAheadOf(localHeight)) {
          triggerSyncIfBehind(status, envelope.senderNodeId(), now);
        }
      } catch (const std::exception &e) {
        m_syncHealth.recordRequestFailure(
            std::string("CHAIN_STATUS processing error: ") + e.what(), now);
      } catch (...) {
        m_syncHealth.recordRequestFailure("CHAIN_STATUS unknown error.", now);
      }
    }
  }

  // Announcements are hints, not finality proofs. Consensus proposals use
  // SIGNED_BLOCK_PROPOSAL; finalized catch-up uses BLOCK_SYNC_RESPONSE.
  // Never append an announced block directly to the canonical chain.
  m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_ANNOUNCE);

  // The legacy block-only protocol cannot reproduce full runtime state.
  m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_REQUEST);

  // Serve incoming BLOCK_SYNC_REQUEST messages (persistent sync path).
  // Decode each request, validate it through SyncRecoveryPolicy, build a
  // PersistentBlockSyncBatch from local blocks, and send a targeted
  // BLOCK_SYNC_RESPONSE so the requester can apply the batch. Invalid and
  // conflicting requests are recorded in SyncHealth instead of disappearing
  // through silent continues; stale requests are ignored without being counted
  // as failures.
  {
    const auto syncRequests =
        m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_SYNC_REQUEST);
    for (const auto &envelope : syncRequests) {
      try {
        const NetworkBlockSyncRequest req =
            serialization::ProtocolMessageCodec::decodeNetworkBlockSyncRequest(
                payloadBytes(envelope.payload()));

        const SyncServeDecision decision =
            SyncRecoveryPolicy::evaluateServeRequest(
                req, envelope.senderNodeId(), m_runtime->blockchain(),
                NODO_PERSISTENT_SYNC_MAX_BLOCK_BATCH);

        if (decision.stale()) {
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_REQUEST stale: "
                    << decision.reason() << std::endl;
          continue;
        }

        if (!decision.accepted()) {
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_REQUEST rejected: "
                    << decision.reason() << std::endl;
          m_syncHealth.recordServeFailure(decision.reason(), now);
          continue;
        }

        const auto finalized = m_runtime->finalizationRegistry().highestFinalizedHeight();
        if (decision.fromHeight() > finalized) {
          continue;
        }
        const auto count = std::min(decision.maxItems(), finalized - decision.fromHeight() + 1);
        const PersistentBlockSyncBatch batch = buildSyncResponseBatch(
            m_runtime->blockchain(), m_config.dataDirectory(),
            m_config.localPeer().peerId(), decision.fromHeight(),
            count, now);
        if (!batch.isValid()) {
          m_syncHealth.recordServeFailure(
              "BLOCK_SYNC_REQUEST produced an invalid response batch.", now);
          continue;
        }

        const std::vector<unsigned char> encoded =
            PersistentBlockStateSyncCodec::encodeBlockSyncBatch(batch);
        const p2p::GossipDeliveryReport report = gossip.sendTo(
            req.requesterNodeId(), p2p::NetworkMessageType::BLOCK_SYNC_RESPONSE,
            payloadFrom(encoded), now);
        if (report.acceptedCount() == 0) {
          const std::string reason =
              "BLOCK_SYNC_RESPONSE could not be queued for requester " +
              req.requesterNodeId() +
              "; requester may be disconnected, unauthenticated, quarantined, "
              "or its outbound queue may be full.";
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator " << reason << std::endl;
          m_syncHealth.recordServeFailure(reason, now);
          continue;
        }
        utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_REQUEST served "
                  << batch.blockCount() << " block(s) from height "
                  << batch.fromHeight() << " to " << batch.toHeight()
                  << " for peer " << req.requesterNodeId() << std::endl;
      } catch (const std::exception &e) {
        utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_REQUEST serve error: "
                  << e.what() << std::endl;
        m_syncHealth.recordServeFailure(
            std::string("BLOCK_SYNC_REQUEST serve error: ") + e.what(), now);
      } catch (...) {
        utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_REQUEST unknown "
                     "serve error."
                  << std::endl;
        m_syncHealth.recordServeFailure(
            "BLOCK_SYNC_REQUEST unknown serve error.", now);
      }
    }
  }

  // Legacy BLOCK_RESPONSE messages do not carry the complete finalized
  // artifact needed to replay supply, governance and historical validator
  // state. Drain them; canonical synchronization uses BLOCK_SYNC_RESPONSE.
  m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_RESPONSE);

  // Apply any received BLOCK_SYNC_RESPONSE batches (persistent sync path).
  // Each batch is validated block-by-block with ProtocolCommitment mode before
  // being added to the chain. Applied blocks are persisted immediately.
  {
    const auto syncResponses =
        m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_SYNC_RESPONSE);

    PersistentSyncCheckpointStore cpStore(m_config.dataDirectory().rootPath());
    std::optional<PersistentSyncCheckpoint> currentCheckpoint;

    for (const auto &envelope : syncResponses) {
      try {
        if (!currentCheckpoint) {
          currentCheckpoint = syncCheckpointFor(*m_runtime, cpStore, now);
        }
        const PersistentBlockSyncBatch batch =
            PersistentBlockStateSyncCodec::decodeBlockSyncBatch(
                payloadBytes(envelope.payload()));

        const SyncBatchDecision decision =
            SyncRecoveryPolicy::evaluateResponseBatch(
                batch, envelope.senderNodeId(), *currentCheckpoint,
                m_runtime->blockchain());

        if (decision.stale()) {
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_RESPONSE stale: "
                    << decision.reason() << std::endl;
          continue;
        }

        if (!decision.accepted()) {
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_RESPONSE rejected: "
                    << decision.reason() << std::endl;
          m_syncHealth.recordBatchFailure(decision.reason(), now);
          continue;
        }

        // A batch can be durable even if updating the sync cursor failed.
        // Never infer permission to sign from the cursor alone.
        const PersistentSyncApplyResult applyResult =
            PersistentBlockStateSyncApplier::importFinalizedBatch(
                *currentCheckpoint, batch, *m_runtime, m_config.dataDirectory(),
                &cpStore, now, &m_evidencePool, m_slashingEvidenceStore.get());

        if (!m_runtime->isRunning()) {
          utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
              << "Finalized batch requires recovery. Signing halted. "
              << applyResult.reason() << std::endl;
          return;
        }
        if (applyResult.applied()) {
          currentCheckpoint = applyResult.checkpoint().value();
          m_syncHealth.recordSuccess(now);
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_RESPONSE imported "
                       "blocks up to height "
                    << currentCheckpoint->finalizedHeight() << " from peer "
                    << batch.sourcePeerId() << std::endl;
        } else if (applyResult.status() == PersistentSyncApplyStatus::PERSISTENCE_FAILED) {
          // Local I/O failures say nothing about the peer's history.
          utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
              << "Local sync persistence failed. " << applyResult.reason() << std::endl;
          return;
        } else if (applyResult.stale()) {
          // The tip advanced past this batch between request and response
          // (local consensus kept finalizing, or another peer answered
          // first). The peer agrees with our chain; nothing to record.
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_RESPONSE batch "
                       "is stale (already imported); ignoring."
                    << std::endl;
        } else {
          utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator")
              << "NodeOrchestrator BLOCK_SYNC_RESPONSE import failed: "
              << applyResult.reason() << std::endl;
          m_syncHealth.recordBatchFailure(applyResult.reason(), now);
        }
      } catch (const std::exception &e) {
        utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator BLOCK_SYNC_RESPONSE exception: "
                  << e.what() << std::endl;
        m_syncHealth.recordBatchFailure(
            std::string("BLOCK_SYNC_RESPONSE import error: ") + e.what(), now);
      } catch (...) {
        utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator")
            << "NodeOrchestrator BLOCK_SYNC_RESPONSE unknown exception."
            << std::endl;
        m_syncHealth.recordBatchFailure(
            "BLOCK_SYNC_RESPONSE unknown import error.", now);
      }
      if (!m_runtime->isRunning()) {
        utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
            << "Finalization interrupted. Recover the data directory before signing."
            << std::endl;
        return;
      }
    }
  }

  processFinalizedArtifacts(now);
  if (!m_runtime->isRunning()) return;

  // Self-healing catch-up: while a peer has proven finality ahead of the
  // local tip, keep re-requesting block sync until the gap is closed.
  driveSyncWatchdog(now);

  // Reconcile policy state after this tick may have completed handshakes,
  // quarantined peers, or observed disconnects.
  driveNetworkPeerPolicy(now);

  if (m_consensusLoop && m_consensusLoop->isRunning()) {
    const auto tick = m_consensusLoop->tick(now);
    if (!m_runtime->isRunning()) {
      utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
          << "Consensus halted. Restart with verified history before signing. "
          << tick.errorMessage << std::endl;
    } else if (tick.hasError()) {
      utils::log(utils::LogLevel::WARN, "NodeOrchestrator")
          << tick.errorMessage << std::endl;
    }
  }
}

// ---- Accessors ------------------------------------------------------------

const NodeRuntime &NodeOrchestrator::runtime() const {
  if (!m_runtime)
    throw std::runtime_error("NodeOrchestrator: runtime not started");
  return *m_runtime;
}

NodeRuntime &NodeOrchestrator::mutableRuntime() {
  if (!m_runtime)
    throw std::runtime_error("NodeOrchestrator: runtime not started");
  return *m_runtime;
}

const TcpTestnetNodeRuntime &NodeOrchestrator::tcpRuntime() const {
  if (!m_tcpRuntime)
    throw std::logic_error("TCP runtime not started.");
  return *m_tcpRuntime;
}

TcpTestnetNodeRuntime &NodeOrchestrator::mutableTcpRuntime() {
  if (!m_tcpRuntime)
    throw std::logic_error("TCP runtime not started.");
  return *m_tcpRuntime;
}

const NodeOrchestratorConfig &NodeOrchestrator::config() const {
  return m_config;
}
const consensus::EvidencePool &NodeOrchestrator::evidencePool() const {
  return m_evidencePool;
}
const crypto::CryptoPolicy &NodeOrchestrator::cryptoPolicy() const {
  return m_policy;
}
const crypto::SignatureProvider &NodeOrchestrator::signatureProvider() const {
  return m_provider;
}
const SyncHealth &NodeOrchestrator::syncHealth() const { return m_syncHealth; }

bool NodeOrchestrator::rpcRunning() const {
  return m_rpcServer != nullptr && m_rpcServer->isRunning();
}

const std::string &NodeOrchestrator::rpcStartError() const {
  return m_rpcStartError;
}

std::mutex &NodeOrchestrator::runtimeMutex() { return m_runtimeMutex; }

NodeEventBus &NodeOrchestrator::eventBus() { return m_eventBus; }

const NodeEventBus &NodeOrchestrator::eventBus() const { return m_eventBus; }

std::vector<p2p::NetworkEnvelope>
NodeOrchestrator::drainGossipInbox(p2p::NetworkMessageType type) {
  if (!m_tcpRuntime)
    return {};
  return m_validatedInbox.drain(type);
}

p2p::GossipDeliveryReport
NodeOrchestrator::gossipBroadcast(p2p::NetworkMessageType type,
                                  const std::string &payload,
                                  std::int64_t now) {
  if (!m_tcpRuntime)
    return {};
  return m_tcpRuntime->gossipMesh().broadcast(type, payload, now);
}

void NodeOrchestrator::gossipInjectLoopback(p2p::NetworkMessageType type,
                                            const std::string &payload,
                                            std::int64_t now) {
  if (!m_tcpRuntime)
    return;
  m_tcpRuntime->gossipMesh().injectLocalMessage(type, payload, now);
}

void NodeOrchestrator::registerBootstrapPeer(const p2p::PeerMetadata &peer,
                                             std::int64_t now) {
  if (now <= 0 || peer.nodeId().empty() || !peer.endpoint().isValid()) {
    return;
  }
  trackPeerCandidate(peer.nodeId(), peer.endpoint(), now, true);
  seedDiscoveryPeer(peer.nodeId(), peer.endpoint());
  driveNetworkPeerPolicy(now);
}

p2p::DiscoveryService *NodeOrchestrator::discoveryService() {
  return m_discoveryService.get();
}

void NodeOrchestrator::addAndConnectPeer(const p2p::PeerMetadata &peer,
                                         std::int64_t now) {
  registerBootstrapPeer(peer, now);
}

const p2p::PeerReconnectionPolicy &
NodeOrchestrator::reconnectionPolicy() const {
  return m_reconnectionPolicy;
}

void NodeOrchestrator::triggerSyncIfBehind(
    const ChainStatusMessage &remotePeerStatus, const std::string &remotePeerId,
    std::int64_t now) {
  if (!m_runtime || !m_tcpRuntime || remotePeerId.empty())
    return;

  PersistentSyncCheckpointStore store(m_config.dataDirectory().rootPath());

  PersistentSyncCheckpoint checkpoint;
  try {
    checkpoint = syncCheckpointFor(*m_runtime, store, now);
  } catch (const std::exception &error) {
    m_syncHealth.recordRequestFailure(error.what(), now);
    return;
  }

  const PersistentSyncPlan plan =
      PersistentBlockStateSyncPlanner::planFromRemoteStatus(
          checkpoint, remotePeerStatus, m_config.localPeer().peerId(),
          remotePeerId, NODO_PERSISTENT_SYNC_MAX_BLOCK_BATCH, now);

  if (plan.requestSnapshot()) {
    // Network checkpoint authentication belongs to roadmap 5.3. A peer
    // response cannot replace a locally verified checkpoint.
    m_syncHealth.recordRequestFailure(
        "Authenticated snapshot retrieval is unavailable.",
        now);
    return;
  }

  if (!plan.requestBlocks())
    return;

  const NetworkBlockSyncRequest &req = plan.blockRequest().value();
  const std::string payload = payloadFrom(
      serialization::ProtocolMessageCodec::encodeNetworkBlockSyncRequest(req));
  const p2p::GossipDeliveryReport report = m_tcpRuntime->gossipMesh().sendTo(
      remotePeerId, p2p::NetworkMessageType::BLOCK_SYNC_REQUEST, payload, now);
  if (report.acceptedCount() == 0) {
    m_syncHealth.recordRequestFailure(
        "BLOCK_SYNC_REQUEST could not be queued for peer " + remotePeerId +
            "; peer may be disconnected, unauthenticated, quarantined, or "
            "its outbound queue may be full.",
        now);
  }
}

void NodeOrchestrator::processFinalizedArtifacts(std::int64_t now) {
  // tick() holds the runtime mutex. Deliver a next-height QC to the event
  // loop before any new signatures, including when its body arrived first.
  const auto messages = m_validatedInbox.drain(p2p::NetworkMessageType::FINALIZED_BLOCK_ARTIFACT);
  if (messages.empty()) return;
  FinalizedBlockRecordStore store(m_config.dataDirectory().rootPath());
  for (const auto &envelope : messages) {
    const auto result = FinalizedArtifactGossipAdmission::admit(
        envelope, *m_runtime, m_policy, m_provider, store);
    if (result.fatalConsistencyError()) {
      m_runtime->halt();
      utils::log(utils::LogLevel::ERR, "NodeOrchestrator")
          << "Local finality proof persistence failed. Signing stopped. "
          << result.reason() << std::endl;
      return;
    }
    if (result.status() != FinalizedArtifactGossipAdmissionStatus::BLOCK_UNAVAILABLE)
      continue;
    // Admission decoded and checked the envelope. Beyond the next height
    // we cannot derive the validator set yet. Request the missing prefix.
    const auto record = consensus::FinalizedBlockRecord::decode(envelope.payload());
    const auto next = m_runtime->blockchain().nextHeight();
    if (record.blockIndex() < next ||
        (record.blockIndex() == next && m_consensusLoop &&
         !m_consensusLoop->observeFinality(record, now))) continue;
    noteFinalityAhead(record.blockIndex(), record.blockHash(), envelope.senderNodeId(), now);
  }
}

void NodeOrchestrator::noteFinalityAhead(std::uint64_t height,
                                         const crypto::Hash256 &blockHash,
                                         const std::string &sourcePeerId,
                                         std::int64_t now) {
  if (!m_runtime || !m_tcpRuntime || height == 0 || blockHash.isZero() ||
      sourcePeerId.empty()) {
    return;
  }
  if (height <= m_runtime->blockchain().tipHeight()) {
    return;
  }

  if (height > m_syncWatchdogTargetHeight) {
    m_syncWatchdogTargetHeight = height;
    m_syncWatchdogTargetBlockHash = blockHash;
  }
  // Always refresh the source peer: the most recent prover is the most
  // likely to still be reachable and to have the blocks.
  m_syncWatchdogSourcePeerId = sourcePeerId;

  const auto &network = m_config.genesisConfig().networkParameters();
  const ChainStatusMessage syntheticStatus(
      network.networkName(), network.chainId(),
      m_config.localPeer().protocolVersion(), height, blockHash, height,
      blockHash);
  triggerSyncIfBehind(syntheticStatus, sourcePeerId, now);
  m_syncWatchdogLastRequestAt = now;
}

void NodeOrchestrator::driveSyncWatchdog(std::int64_t now) {
  // Re-request cadence. Long enough not to spam peers between a request and
  // its response on a healthy link, short enough that a lost request or a
  // rejected batch only delays catch-up by seconds.
  constexpr std::int64_t kSyncWatchdogRetrySeconds = 5;

  if (m_syncWatchdogTargetHeight == 0 || !m_runtime || !m_tcpRuntime) {
    return;
  }

  if (SyncRecoveryPolicy::targetReached(m_runtime->blockchain(),
                                        m_syncWatchdogTargetHeight,
                                        m_syncWatchdogTargetBlockHash)) {
    // Caught up to the exact peer-proven finality target: the watchdog has
    // done its job. If the local height passed the target but the hash does not
    // match, targetReached() stays false and the watchdog keeps diagnostics
    // alive instead of silently clearing a fork-like condition.
    m_syncWatchdogTargetHeight = 0;
    m_syncWatchdogTargetBlockHash.reset();
    m_syncWatchdogSourcePeerId.clear();
    return;
  }

  if (now - m_syncWatchdogLastRequestAt < kSyncWatchdogRetrySeconds) {
    return;
  }

  // Prefer the peer that proved the target; if it is gone, rotate through
  // any currently active peer so one dead peer cannot stall recovery.
  std::string peerId = m_syncWatchdogSourcePeerId;
  const auto activePeers =
      m_tcpRuntime->gossipMesh().peerRegistry().activePeersAt(now);
  bool sourceStillActive = false;
  for (const auto &peer : activePeers) {
    if (peer.nodeId() == peerId) {
      sourceStillActive = true;
      break;
    }
  }
  if (!sourceStillActive) {
    if (activePeers.empty()) {
      return;
    }
    peerId = activePeers[static_cast<std::size_t>(now) % activePeers.size()]
                 .nodeId();
  }

  utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "NodeOrchestrator sync watchdog re-requesting blocks: "
            << "local height " << m_runtime->blockchain().tipHeight()
            << ", target height " << m_syncWatchdogTargetHeight << ", peer "
            << peerId << std::endl;

  if (!m_syncWatchdogTargetBlockHash.has_value()) {
    return;
  }
  const auto &network = m_config.genesisConfig().networkParameters();
  const ChainStatusMessage syntheticStatus(
      network.networkName(), network.chainId(),
      m_config.localPeer().protocolVersion(), m_syncWatchdogTargetHeight,
      *m_syncWatchdogTargetBlockHash, m_syncWatchdogTargetHeight,
      *m_syncWatchdogTargetBlockHash);
  triggerSyncIfBehind(syntheticStatus, peerId, now);
  m_syncWatchdogLastRequestAt = now;
}

// ---- Internal startup helpers ---------------------------------------------

NodeOrchestratorStartResult NodeOrchestrator::initOrLoad() {
  m_evidencePool = consensus::EvidencePool();
  m_slashingEvidenceStore.reset();
  bool freshGenesis = false;

  const auto manifestRead =
      NodeDataDirectory::loadManifest(m_config.dataDirectory());
  if (manifestRead.status() == NodeDataDirectoryReadStatus::NOT_INITIALIZED) {
    NodeRuntimeConfig runtimeConfig(
        m_config.genesisConfig(), m_config.localPeer(),
        m_config.genesisConfig().networkParameters().maxPeerCount());
    if (!runtimeConfig.isValid()) {
      return {NodeOrchestratorStartStatus::INIT_FAILED,
              "Node runtime config is invalid."};
    }

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

    const auto initResult = NodeDataDirectory::initialize(
        m_config.dataDirectory(), m_config.genesisConfig(),
        m_config.localPeer(), now);

    if (!initResult.initialized() && !initResult.alreadyInitialized()) {
      return {NodeOrchestratorStartStatus::INIT_FAILED,
              "NodeDataDirectory::initialize failed: " + initResult.reason()};
    }

    auto startResult = NodeRuntimeFactory::startFromGenesis(runtimeConfig);
    if (!startResult.started()) {
      return {NodeOrchestratorStartStatus::INIT_FAILED,
              "NodeRuntimeFactory::startFromGenesis failed: " +
                  startResult.reason()};
    }

    try {
      const storage::HistoryWriteLock historyLock(m_config.dataDirectory().rootPath());
      CertifiedBlockAlarm::requireClear(m_config.dataDirectory());
      auto runtime = std::make_unique<NodeRuntime>(std::move(startResult.runtime()));
      auto chainStore = std::make_shared<storage::PersistentChainStore>(
          m_config.dataDirectory().chainStoreDirectoryPath());
      runtime->attachPersistentChainStore(std::move(chainStore));
      runtime->flushPersistentChainStoreOverlays();
      m_runtime = std::move(runtime);
    } catch (const std::exception &error) {
      return {NodeOrchestratorStartStatus::INIT_FAILED,
              std::string("Failed to initialize persistent history: ") + error.what()};
    }
    freshGenesis = true;
  } else if (!manifestRead.loaded()) {
    return {NodeOrchestratorStartStatus::STATE_LOAD_FAILED,
            "Failed to read node data directory manifest: " +
                manifestRead.reason()};
  } else {
    const auto loadResult = RuntimeStateLoader::loadFromDataDirectory(
        m_config.dataDirectory(), m_config.genesisConfig(),
        m_config.localPeer(), false);

    if (!loadResult.loaded()) {
      return {NodeOrchestratorStartStatus::STATE_LOAD_FAILED,
              "RuntimeStateLoader failed: " + loadResult.reason()};
    }

    m_runtime = std::make_unique<NodeRuntime>(std::move(loadResult.runtime()));
  }

  m_slashingEvidenceStore = std::make_unique<storage::SlashingEvidenceStore>(
      m_config.dataDirectory().pendingSlashingEvidenceDirectoryPath());
  const auto evidenceRestoreNow =
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();
  const PersistentSlashingEvidencePoolLoadResult evidenceRestore =
      PersistentSlashingEvidencePool::restore(
          m_evidencePool, *m_slashingEvidenceStore,
          m_runtime->consensusRoundManager().currentState().height(),
          static_cast<std::int64_t>(evidenceRestoreNow),
          m_runtime->validatorSetHistory(),
          m_config.genesisConfig().networkParameters().chainId(),
          m_config.genesisConfig().deterministicId(), m_policy,
          m_provider, m_runtime->validatorPenaltyLedger());
  if (!evidenceRestore.success()) {
    m_evidencePool = consensus::EvidencePool();
    m_slashingEvidenceStore.reset();
    return {NodeOrchestratorStartStatus::STATE_LOAD_FAILED,
            "Pending slashing evidence restore failed: " +
                evidenceRestore.reason()};
  }

  NodeOrchestratorStartResult result;
  result.status = NodeOrchestratorStartStatus::RUNNING;
  result.freshGenesis = freshGenesis;
  return result;
}

bool NodeOrchestrator::startTransport() {
  const TcpTestnetNodeRuntimeConfig transportConfig = buildTransportConfig();
  if (transportConfig.port() == std::numeric_limits<std::uint16_t>::max()) {
    // Discovery uses the TCP successor port; 65535 has no valid successor.
    return false;
  }

  m_tcpRuntime = std::make_unique<TcpTestnetNodeRuntime>(transportConfig);

  m_tcpRuntime->transport().setIpQuarantineCheck([this](const std::string &ip) {
    return m_tcpRuntime->gossipMesh().isIpQuarantined(ip);
  });

  const auto transportResult = m_tcpRuntime->start();
  if (!transportResult.success())
    return false;

  // Discovery uses the port immediately after the validated TCP port.
  const auto &peer = m_config.localPeer();
  const std::uint16_t tcpPort = transportConfig.port();
  const std::uint16_t udpPort = static_cast<std::uint16_t>(tcpPort + 1);

  if (m_config.enablePeerExchange()) {
    m_discoveryService = std::make_unique<p2p::DiscoveryService>(
        peer.peerId(), udpPort, tcpPort);

    m_discoveryService->registerPeerDiscoveredCallback(
        [this](const std::string &peerId, const std::string &host,
               std::uint16_t port) {
          // The IO thread must never modify the maps being iterated by
          // driveNetworkPeerPolicy. Bound the handoff to one routing table.
          std::lock_guard<std::mutex> lock(m_discoveryMutex);
          if (m_pendingDiscovery.size() < p2p::DiscoveryService::MAX_PEERS) {
            m_pendingDiscovery.insert_or_assign(peerId, p2p::PeerEndpoint(host, port));
          }
        });

    m_discoveryService->start();
  }

  // Load known peers from disk, seed them into the discovery service, and
  // connect.
  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();

  m_tcpRuntime->loadPeersFromDisk(now);

  for (const p2p::PeerExchangeEntry &entry :
       loadPersistedPeerExchangeCandidates()) {
    const std::optional<p2p::PeerEndpoint> endpoint =
        parseReconnectEndpoint(entry.endpoint);
    if (!endpoint.has_value()) {
      continue;
    }
    trackPeerCandidate(entry.nodeId, *endpoint, now, false);
    seedDiscoveryPeer(entry.nodeId, *endpoint);
  }

  std::vector<std::pair<std::string, std::pair<std::string, std::uint16_t>>>
      discoverySeeds;
  const auto entries =
      TcpTestnetPeerStore::load(m_tcpRuntime->config().peersFilePath());
  for (const auto &entry : entries) {
    if (entry.hasPersistentState() && entry.quarantined()) {
      continue;
    }
    trackPeerCandidate(entry.nodeId(), entry.endpoint(), now, true);
    if (!m_discoveryService ||
        entry.endpoint().port() == std::numeric_limits<std::uint16_t>::max()) {
      continue;
    }
    const std::uint16_t udpPort =
        static_cast<std::uint16_t>(entry.endpoint().port() + 1);
    m_discoveryService->addPeer(entry.nodeId(), entry.endpoint().host(),
                                entry.endpoint().port(), udpPort);
    discoverySeeds.push_back(
        {entry.nodeId(), {entry.endpoint().host(), udpPort}});
  }

  if (!discoverySeeds.empty()) {
    m_discoveryService->bootstrap(discoverySeeds);
  }
  driveNetworkPeerPolicy(static_cast<std::int64_t>(now));

  return true;
}

bool NodeOrchestrator::startConsensus() {
  m_consensusLoop = std::make_unique<consensus::ConsensusEventLoop>(
      *m_runtime, m_tcpRuntime->gossipMesh(), m_validatedInbox, m_policy,
      m_provider);

  m_consensusLoop->setLocalValidatorAddress(m_config.localValidatorAddress());

  // Every validator signature passes the persistent double-sign guard. A
  // signer configured with a shared guard keeps it. Otherwise the data
  // directory's guard is used. An unreadable, altered or foreign guard
  // stops the start instead of signing without one.
  if (m_localSigner.has_value() && !m_localSigner->signingGuard()) {
    const auto &genesis = m_config.genesisConfig();
    m_localSigner->setSigningGuard(std::make_shared<crypto::SigningGuard>(
        m_config.dataDirectory().signingGuardPath(), m_localSigner->keyPair().publicKey(),
        crypto::SigningNetwork{genesis.networkParameters().chainId(),
                               genesis.deterministicId()}));
  }
  if (m_localSigner.has_value()) {
    m_consensusLoop->setLocalSigner(&m_localSigner.value());
  }

  const std::filesystem::path recoveryPath =
      m_config.dataDirectory().consensusRecoveryPath();
  m_consensusLoop->setRecoveryPath(recoveryPath);
  m_consensusLoop->setDataDirectoryConfig(&m_config.dataDirectory());

  const storage::HistoryWriteLock writer(m_config.dataDirectory().rootPath());
  consensus::requirePublishedTip(*m_runtime, m_config.dataDirectory());
  // The loader restores round coordinates only. Check the saved proposer
  // against the replayed set before restoring locks and votes to the loop.
  const auto storedRecoveryState =
      consensus::ConsensusRecoveryStore::load(recoveryPath);
  if (!storedRecoveryState.has_value()) {
    return false;
  }

  consensus::ConsensusRoundState recoveryState = storedRecoveryState.value();
  const consensus::ConsensusRoundState &currentState =
      m_runtime->consensusRoundManager().currentState();

  if (recoveryState.height() < currentState.height()) {
    const auto &chain = m_runtime->blockchain();
    const bool coveredByCheckpoint =
        chain.checkpointHeader() && recoveryState.height() < chain.baseHeight();
    if (!m_runtime->finalizationRegistry().matchesBase(chain) ||
        (!coveredByCheckpoint &&
         !m_runtime->finalizationRegistry().hasFinalizedHeight(recoveryState.height())) ||
        !consensus::ConsensusRecoveryStore::save(recoveryPath, currentState)) {
      return false;
    }
    recoveryState = currentState;
  }

  if (!consensus::isActiveConsensusHeight(*m_runtime, recoveryState.height()) ||
      recoveryState.round() != currentState.round() ||
      recoveryState.proposerAddress() != currentState.proposerAddress() ||
      recoveryState.roundStartedAt() != currentState.roundStartedAt() ||
      !m_runtime->validatorSetHistory().hasSet(recoveryState.height())) {
    return false;
  }

  const std::string expectedProposer =
      consensus::ProposerSchedule::selectProposer(
          m_runtime->validatorSetHistory().setAt(recoveryState.height()),
          m_config.genesisConfig().networkParameters().chainId(),
          recoveryState.height(), recoveryState.round());
  if (expectedProposer.empty() ||
      recoveryState.proposerAddress() != expectedProposer) {
    return false;
  }
  const auto &validators = m_runtime->validatorSetHistory().setAt(recoveryState.height());
  for (const auto *slot : {&recoveryState.persistedPrevote(),
                           &recoveryState.persistedPrecommit()}) {
    if (!slot->has_value()) {
      continue;
    }
    const auto &vote = **slot;
    if ((m_localSigner && m_localSigner->address() != vote.validatorAddress()) ||
        !validators.isEligibleForConsensus(vote.validatorAddress()) ||
        !validators.verifyValidatorIdentity(vote.validatorAddress(), vote.validatorPublicKey()) ||
        (!vote.isNil() && vote.previousHash() != m_runtime->blockchain().tipHash()) ||
        !vote.verify(m_policy, m_provider)) {
      throw std::runtime_error("Cannot verify the persisted consensus vote.");
    }
  }
  m_consensusLoop->loadFromRecoveryState(recoveryState);
  // The durable round names at most one proof file. Others were left by an
  // interrupted save or by a committed height.
  try {
    consensus::ConsensusRecoveryStore::pruneValidValues(
        recoveryPath, recoveryState.validValue()
                          ? std::optional(recoveryState.validValue()->proofDigest)
                          : std::nullopt);
  } catch (const std::exception &) {
    // Unreferenced proof files never affect recovery.
  }

  // Wire the block producer callback.
  // Returns a validated candidate block (no QC, no finalization).
  // ConsensusEventLoop handles adding the block to the chain, broadcasting
  // the proposal, voting, and finalization.
  m_consensusLoop->setBlockProducerCallback(
      [this](std::uint64_t height, std::uint64_t round,
             std::int64_t now) -> std::optional<core::Block> {
        return this->produceBlock(height, round, now);
      });

  m_consensusLoop->setEvidencePool(&m_evidencePool);

  // RuntimeBlockPipeline persists the artifact and manifest before this
  // callback. A broadcast failure here does not undo local finalization.
  m_consensusLoop->setFinalizedCallback([this](const consensus::
                                                   FinalizedBlockRecord &rec) {
    if (!m_tcpRuntime || m_runtime->blockchain().empty())
      return;

    const std::optional<core::Block> blockOpt =
        m_runtime->blockchain().blockByHeight(rec.blockIndex());
    if (!blockOpt || !rec.matchesBlock(*blockOpt) ||
        !m_runtime->finalizationRegistry().isFinalizedBlock(
            rec.blockIndex(), rec.blockHash()))
      return;

    const core::Block &block = *blockOpt;
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    try {
      for (const consensus::DoubleVoteEvidence &evidence :
           CanonicalSlashingTransition::doubleVoteEvidenceFromBlock(block)) {
        m_evidencePool.removeEvidence(evidence.evidenceId());
      }
      for (const consensus::ProposerEquivocationEvidence &evidence :
           CanonicalSlashingTransition::proposerEquivocationEvidenceFromBlock(
               block)) {
        m_evidencePool.removeEvidence(evidence.evidenceId());
      }
    } catch (const std::exception &e) {
      m_syncHealth.recordBatchFailure(
          std::string("Evidence pool cleanup error after finalization: ") +
              e.what(),
          static_cast<std::int64_t>(now));
      return;
    } catch (...) {
      m_syncHealth.recordBatchFailure(
          "Evidence pool cleanup unknown error after finalization.",
          static_cast<std::int64_t>(now));
      return;
    }

    // Publish before announcing a height through the event stream so an
    // immediate lookup can resolve the same block, certificate and accounts.
    publishRpcView();
    m_eventBus.publish(
        NodeEventType::BLOCK_FINALIZED, block.index(), block.hash().toHex(),
        std::string("{\"height\":") + std::to_string(block.index()) +
            ",\"hash\":" + jsonString(block.hash().toHex()) +
            ",\"recordCount\":" + std::to_string(block.records().size()) + "}",
        static_cast<std::int64_t>(now));

    m_eventBus.publish(
        NodeEventType::LIGHT_CLIENT_CHECKPOINT, block.index(),
        block.hash().toHex(),
        std::string("{\"height\":") + std::to_string(block.index()) +
            ",\"stateRoot\":" +
            jsonString(core::optionalRootToText(block.stateRoot())) + "}",
        static_cast<std::int64_t>(now));

    BlockAnnounceHandler::broadcastBlock(block, m_tcpRuntime->gossipMesh(),
                                         now);

    // Every 100 finalized blocks save an account-state snapshot so the
    // next restart can do partial replay instead of O(N) full replay.
    constexpr std::uint64_t kSnapshotInterval = 100;
    if (block.index() > 0 && block.index() % kSnapshotInterval == 0) {
      try {
        const auto &genesisConfig = m_runtime->config().genesisConfig();
        const auto minFee = utils::Amount::fromRawUnits(
            m_runtime->effectiveMinimumFeeRawUnits()).signedRawUnits();

        // The commit that led here proved this view against the state root
        // of the block.
        const core::AccountStateView view =
            m_runtime->cachedAccountStateAtTip(minFee);

        storage::AccountStateSnapshotStore snapshotStore(
            m_config.dataDirectory().rootPath());
        snapshotStore.save(
            storage::AccountStateSnapshot(genesisConfig.deterministicId(),
                                          block.index(), block.hash(), view));
      } catch (...) {
        // Snapshot failure is non-fatal; full replay will handle
        // the next restart.
      }
    }
  });

  return true;
}

bool NodeOrchestrator::startRpc() {
  m_rpcStartError.clear();
  try {
    m_rpcServer = std::make_unique<NodeRpcServer>(
        *m_runtime, m_runtimeMutex, m_tcpRuntime->gossipMesh(), &m_eventBus,
        m_config.rpcPort(), m_config.rpcBindAddr());
    m_rpcServer->attachSyncHealth(&m_syncHealth);
    m_rpcServer->attachDataDirectory(&m_config.dataDirectory());
    m_rpcServer->start();
    return true;
  } catch (const std::exception &error) {
    // RPC failure is non-fatal — node still participates in consensus.
    m_rpcStartError = error.what();
    m_rpcServer.reset();
    return false;
  } catch (...) {
    m_rpcStartError = "Unknown RPC startup error.";
    m_rpcServer.reset();
    return false;
  }
}

void NodeOrchestrator::setLocalSigner(crypto::Signer signer) {
  m_localSigner = std::move(signer);
}

void NodeOrchestrator::setLocalNodeIdentity(crypto::KeyPair nodeIdentityKey) {
  if (!nodeIdentityKey.isValid() ||
      nodeIdentityKey.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519) {
    throw std::invalid_argument(
        "Local node identity requires a valid Ed25519 key pair.");
  }
  m_localNodeIdentity = std::move(nodeIdentityKey);
}

const std::optional<crypto::Signer> &NodeOrchestrator::localSigner() const {
  return m_localSigner;
}

std::optional<consensus::ValidValue>
NodeOrchestrator::validValueForProposal(std::uint64_t height, std::uint64_t round) const {
  return m_consensusLoop ? m_consensusLoop->validValueForProposal(height, round)
                         : std::nullopt;
}

std::optional<core::Block> NodeOrchestrator::produceBlock(std::uint64_t height,
                                                          std::uint64_t round,
                                                          std::int64_t now) {
  if (!m_runtime || !consensus::isActiveConsensusHeight(*m_runtime, height) ||
      !m_runtime->validatorSetHistory().hasSet(height))
    return std::nullopt;
  const auto &validators = m_runtime->validatorSetHistory().setAt(height);
  if (validators.totalConsensusWeight() == 0)
    return std::nullopt;

  // Confirm this node is the designated proposer for (height, round).
  const std::string chainId =
      m_config.genesisConfig().networkParameters().chainId();
  const std::string expectedProposer =
      consensus::ProposerSchedule::selectProposer(
          validators, chainId, height, round);

  if (expectedProposer != m_config.localValidatorAddress())
    return std::nullopt;
  if (!m_localSigner.has_value())
    return std::nullopt;

  // Production only — no voting, no QC, no finalization.
  // ConsensusEventLoop is responsible for adding the block to the chain,
  // broadcasting the proposal, voting, and finalizing.
  consensus::PendingSlashingEvidenceBatch pendingEvidence;
  pendingEvidence.doubleVotes =
      m_evidencePool.doubleVoteEvidenceBeforeHeight(height);
  pendingEvidence.proposerEquivocations =
      m_evidencePool.proposerEquivocationEvidenceBeforeHeight(height);
  const std::size_t minimumTransactions = pendingEvidence.empty() ? 1U : 0U;
  const RuntimeBlockPipelineConfig pipelineConfig(
      m_config.maxBlockTransactions(), minimumTransactions, round, now);

  const consensus::BlockCandidateResult candidate =
      consensus::BlockProductionPhase::produce(*m_runtime, pipelineConfig,
                                               pendingEvidence);

  if (!candidate.produced()) {
    utils::log(utils::LogLevel::DEBUG, "NodeOrchestrator") << "candidate failed to produce: "
              << candidate.reason() << std::endl;
    return std::nullopt;
  }

  return candidate.block();
}

ChainStatusMessage NodeOrchestrator::currentChainStatus() const {
  return m_runtime ? ChainStatusMessage::fromRuntime(*m_runtime)
                   : ChainStatusMessage{};
}

std::optional<p2p::PeerMetadata>
NodeOrchestrator::localHandshakePeer(std::int64_t now) const {
  if (!m_tcpRuntime || !m_localNodeIdentity.has_value() || now <= 0) {
    return std::nullopt;
  }
  return p2p::PeerMetadata(
      m_config.localPeer().peerId(), m_tcpRuntime->transport().localEndpoint(),
      m_localNodeIdentity->publicKey().fingerprint(), now, now, 0, false);
}

void NodeOrchestrator::trackPeerCandidate(const std::string &nodeId,
                                          const p2p::PeerEndpoint &endpoint,
                                          std::int64_t now,
                                          bool immediateRetry) {
  if (nodeId.empty() || nodeId == m_config.localPeer().peerId() ||
      !endpoint.isValid() || now <= 0) {
    return;
  }
  m_reconnectEndpoints[nodeId] = endpoint;
  m_reconnectionPolicy.recordCandidate(nodeId, endpoint.serialize(), now,
                                       immediateRetry);
}

void NodeOrchestrator::seedDiscoveryPeer(const std::string &nodeId,
                                         const p2p::PeerEndpoint &endpoint) {
  if (!m_discoveryService || nodeId.empty() || !endpoint.isValid() ||
      endpoint.port() == std::numeric_limits<std::uint16_t>::max()) {
    return;
  }
  const std::uint16_t udpPort = static_cast<std::uint16_t>(endpoint.port() + 1);
  m_discoveryService->addPeer(nodeId, endpoint.host(), endpoint.port(),
                              udpPort);

  if (!m_discoverySeededPeers.insert(nodeId).second) {
    return;
  }

  std::vector<std::pair<std::string, std::pair<std::string, std::uint16_t>>>
      seeds;
  seeds.push_back({nodeId, {endpoint.host(), udpPort}});
  m_discoveryService->bootstrap(seeds);
}

std::vector<p2p::PeerSubnetInfo> NodeOrchestrator::activePeerSubnets() const {
  std::vector<p2p::PeerSubnetInfo> subnets;
  if (!m_tcpRuntime) {
    return subnets;
  }

  for (const p2p::PeerMetadata &peer :
       m_tcpRuntime->gossipMesh().peerRegistry().activePeers()) {
    if (peer.nodeId() == m_config.localPeer().peerId()) {
      continue;
    }
    const std::string subnet =
        p2p::PeerSubnetInfo::extractSubnetPrefix(peer.endpoint().host());
    p2p::PeerSubnetInfo info{peer.nodeId(), peer.endpoint().host(), subnet,
                             peer.endpoint().port()};
    if (info.isValid()) {
      subnets.push_back(info);
    }
  }
  return subnets;
}

std::vector<p2p::PeerExchangeEntry>
NodeOrchestrator::loadPersistedPeerExchangeCandidates() const {
  const std::filesystem::path path =
      peerExchangeCandidatePath(m_config.dataDirectory());
  if (!std::filesystem::exists(path)) {
    return {};
  }
  try {
    const std::string serialized = storage::AtomicFile::readTextFile(path);
    return sortAndCapPeerExchangeCandidates(
        p2p::PeerExchangeService::decodePayload(serialized),
        m_config.localPeer().peerId());
  } catch (...) {
    return {};
  }
}

void NodeOrchestrator::persistPeerExchangeCandidates(
    const std::vector<p2p::PeerExchangeEntry> &acceptedEntries) const {
  if (acceptedEntries.empty()) {
    return;
  }

  std::vector<p2p::PeerExchangeEntry> merged =
      loadPersistedPeerExchangeCandidates();
  merged.insert(merged.end(), acceptedEntries.begin(), acceptedEntries.end());
  merged = sortAndCapPeerExchangeCandidates(std::move(merged),
                                            m_config.localPeer().peerId());
  if (merged.empty()) {
    return;
  }

  storage::AtomicFile::writeTextFile(
      peerExchangeCandidatePath(m_config.dataDirectory()),
      p2p::PeerExchangeService::encodePayload(merged));
}

void NodeOrchestrator::processPeerExchangeMessages(std::int64_t now) {
  if (!m_config.enablePeerExchange() || !m_tcpRuntime || now <= 0) {
    return;
  }

  auto &gossip = m_tcpRuntime->gossipMesh();
  const auto envelopes =
      m_validatedInbox.drain(p2p::NetworkMessageType::PEER_EXCHANGE);
  for (const p2p::NetworkEnvelope &envelope : envelopes) {
    if (!m_tcpRuntime->hasAuthenticatedSession(envelope.senderNodeId())) {
      gossip.reportPeerMisbehavior(
          envelope, p2p::PeerMisbehaviorType::INVALID_MESSAGE,
          "Unauthenticated peer exchange message rejected.", now);
      continue;
    }

    const std::vector<p2p::PeerExchangeEntry> entries =
        p2p::PeerExchangeService::decodePayload(envelope.payload());
    const std::string emptyPeerExchangePayload =
        p2p::PeerExchangeService::encodePayload(
            std::vector<p2p::PeerExchangeEntry>{});
    if (entries.empty() && envelope.payload() != emptyPeerExchangePayload) {
      gossip.reportPeerMisbehavior(
          envelope, p2p::PeerMisbehaviorType::INVALID_MESSAGE,
          "Malformed peer exchange payload rejected.", now);
      continue;
    }

    p2p::PeerExchangeAdmissionResult admitted =
        p2p::PeerExchangeService::admitAuthenticatedEntries(
            entries, m_config.localPeer().peerId(), activePeerSubnets(),
            gossip.config().eclipseGuardConfig(), m_reconnectionPolicy, now);

    // A canonical peer-exchange payload is allowed to contain only entries
    // that are already known, refer to this node, or are rejected by the local
    // eclipse policy.  That means "no admissible candidates" is not evidence
    // of peer misbehavior.  Penalizing it made honest peers lose 10 reputation
    // points during ordinary mesh formation and eventually disconnected them.
    // Malformed payloads were rejected above and remain punishable.
    if (!admitted.hasAcceptedEntries()) {
      continue;
    }

    for (const p2p::PeerExchangeEntry &entry : admitted.acceptedEntries()) {
      const std::optional<p2p::PeerEndpoint> endpoint =
          parseReconnectEndpoint(entry.endpoint);
      if (!endpoint.has_value()) {
        continue;
      }
      m_reconnectEndpoints[entry.nodeId] = *endpoint;
      seedDiscoveryPeer(entry.nodeId, *endpoint);
    }
    persistPeerExchangeCandidates(admitted.acceptedEntries());
  }
}

void NodeOrchestrator::broadcastPeerExchange(std::int64_t now) {
  if (!m_config.enablePeerExchange() || !m_tcpRuntime || now <= 0) {
    return;
  }

  constexpr std::int64_t PEER_EXCHANGE_INTERVAL_SECONDS = 60;
  if (m_lastPeerExchangeBroadcastAt > 0 &&
      now < m_lastPeerExchangeBroadcastAt + PEER_EXCHANGE_INTERVAL_SECONDS) {
    return;
  }

  const std::vector<p2p::PeerExchangeEntry> entries =
      p2p::PeerExchangeService::buildPayload(
          m_tcpRuntime->gossipMesh().peerRegistry().activePeers(),
          p2p::PeerExchangeService::DEFAULT_MAX_PEERS);
  if (entries.empty()) {
    m_lastPeerExchangeBroadcastAt = now;
    return;
  }

  const p2p::GossipDeliveryReport report = m_tcpRuntime->gossipMesh().broadcast(
      p2p::NetworkMessageType::PEER_EXCHANGE,
      p2p::PeerExchangeService::encodePayload(entries), now);
  if (report.acceptedCount() > 0 || report.rejectedCount() > 0) {
    m_lastPeerExchangeBroadcastAt = now;
  }
}

std::optional<p2p::PeerEndpoint>
NodeOrchestrator::endpointForReconnectCandidate(
    const p2p::PeerReconnectionState &state) const {
  const auto mapped = m_reconnectEndpoints.find(state.nodeId);
  if (mapped != m_reconnectEndpoints.end() && mapped->second.isValid()) {
    return mapped->second;
  }
  return parseReconnectEndpoint(state.endpoint);
}

bool NodeOrchestrator::attemptReconnectCandidate(
    const p2p::PeerReconnectionState &state, std::int64_t now) {
  if (!m_tcpRuntime || !m_localNodeIdentity.has_value() || now <= 0) {
    return false;
  }

  const std::optional<p2p::PeerEndpoint> endpoint =
      endpointForReconnectCandidate(state);
  if (!endpoint.has_value()) {
    m_reconnectionPolicy.recordFailure(state.nodeId, now);
    return false;
  }

  const p2p::PeerMetadata *registered =
      m_tcpRuntime->gossipMesh().peerRegistry().peer(state.nodeId);
  if (registered != nullptr &&
      (registered->quarantined() || registered->bannedAt(now))) {
    m_reconnectionPolicy.quarantine(
        state.nodeId,
        registered->bannedAt(now) ? "Peer registry has an active temporary ban."
                                  : "Peer registry is quarantined.",
        now);
    return false;
  }

  if (m_tcpRuntime->hasAuthenticatedSession(state.nodeId)) {
    m_reconnectionPolicy.recordSuccess(state.nodeId);
    return true;
  }

  if (m_tcpRuntime->transport().connected(m_config.localPeer().peerId(),
                                          state.nodeId)) {
    // A TCP session exists but authenticated handshake is still in progress.
    return true;
  }

  // A discovery hint can arrive before the next tick drains the inbound
  // HELLO. Initiating a second handshake here replaces the challenge for
  // this peer. Only defer while both the candidate and challenge are live.
  if (m_tcpRuntime->transport().hasPendingCandidateForPeer(state.nodeId) &&
      m_tcpRuntime->gossipMesh().handshakeReplayGuard()
          .outstandingChallenge(state.nodeId, now).has_value()) {
    return false;
  }

  m_reconnectionPolicy.recordAttempt(state.nodeId, now);
  const p2p::TransportResult connected =
      m_tcpRuntime->connectUnverifiedPeer(state.nodeId, *endpoint, now);
  if (!connected.success()) {
    m_reconnectionPolicy.recordFailure(state.nodeId, now);
    return false;
  }

  const auto localPeer = localHandshakePeer(now);
  if (!localPeer.has_value()) {
    m_reconnectionPolicy.recordFailure(state.nodeId, now);
    return false;
  }

  const p2p::GossipDeliveryReport report =
      PeerHandshakeAutoRegistrar::initiateHandshake(m_tcpRuntime->gossipMesh(),
                                                    state.nodeId, now);
  if (!report.allAccepted()) {
    m_reconnectionPolicy.recordFailure(state.nodeId, now);
    return false;
  }
  return true;
}

void NodeOrchestrator::driveNetworkPeerPolicy(std::int64_t now) {
  if (!m_tcpRuntime || now <= 0) {
    return;
  }

  if (m_discoveryService) {
    decltype(m_pendingDiscovery) pending;
    {
      std::lock_guard<std::mutex> lock(m_discoveryMutex);
      pending.swap(m_pendingDiscovery);
    }
    for (const auto &[peerId, endpoint] : pending) {
      trackPeerCandidate(peerId, endpoint, now, true);
    }
  }

  const std::vector<p2p::PeerMetadata> knownPeers =
      m_tcpRuntime->gossipMesh().peerRegistry().allPeers();
  for (const p2p::PeerMetadata &peer : knownPeers) {
    if (peer.nodeId() == m_config.localPeer().peerId()) {
      continue;
    }
    if (peer.quarantined() || peer.bannedAt(now)) {
      m_reconnectionPolicy.quarantine(
          peer.nodeId(),
          peer.bannedAt(now) ? "Peer registry has an active temporary ban."
                             : "Peer registry is quarantined.",
          now);
      continue;
    }
    m_reconnectEndpoints[peer.nodeId()] = peer.endpoint();
    seedDiscoveryPeer(peer.nodeId(), peer.endpoint());
    if (m_tcpRuntime->hasAuthenticatedSession(peer.nodeId())) {
      m_reconnectionPolicy.recordSuccess(peer.nodeId());
      continue;
    }
    const bool connected = m_tcpRuntime->transport().connected(
        m_config.localPeer().peerId(), peer.nodeId());
    const p2p::PeerReconnectionState *tracked =
        m_reconnectionPolicy.state(peer.nodeId());
    if (!connected && tracked != nullptr && tracked->attemptInFlight &&
        now >= tracked->lastAttemptAt +
                   p2p::PeerReconnectionPolicy::BASE_DELAY_SECONDS) {
      m_reconnectionPolicy.recordFailure(peer.nodeId(), now);
      tracked = m_reconnectionPolicy.state(peer.nodeId());
    }
    if (!connected && tracked == nullptr) {
      m_reconnectionPolicy.recordDisconnect(peer.nodeId(),
                                            peer.endpoint().serialize(), now);
    }
  }

  for (const auto &[nodeId, endpoint] : m_reconnectEndpoints) {
    (void)endpoint;
    if (m_tcpRuntime->hasAuthenticatedSession(nodeId)) {
      m_reconnectionPolicy.recordSuccess(nodeId);
      continue;
    }
    const p2p::PeerReconnectionState *tracked =
        m_reconnectionPolicy.state(nodeId);
    const bool connected = m_tcpRuntime->transport().connected(
        m_config.localPeer().peerId(), nodeId);
    if (tracked != nullptr && tracked->attemptInFlight && !connected &&
        now >= tracked->lastAttemptAt +
                   p2p::PeerReconnectionPolicy::BASE_DELAY_SECONDS) {
      m_reconnectionPolicy.recordFailure(nodeId, now);
    }
  }

  std::size_t attemptsThisTick = 0;
  constexpr std::size_t MAX_RECONNECT_ATTEMPTS_PER_TICK = 8;
  const std::vector<p2p::PeerReconnectionState> candidates =
      m_reconnectionPolicy.candidatesForReconnect(now);
  for (const p2p::PeerReconnectionState &candidate : candidates) {
    if (attemptsThisTick >= MAX_RECONNECT_ATTEMPTS_PER_TICK) {
      break;
    }

    const p2p::PeerMetadata *meta =
        m_tcpRuntime->gossipMesh().peerRegistry().peer(candidate.nodeId);
    if (meta != nullptr && (meta->quarantined() || meta->bannedAt(now))) {
      m_reconnectionPolicy.quarantine(candidate.nodeId, meta->banReason(), now);
      continue;
    }

    if (m_tcpRuntime->hasAuthenticatedSession(candidate.nodeId)) {
      m_reconnectionPolicy.recordSuccess(candidate.nodeId);
      continue;
    }
    if (attemptReconnectCandidate(candidate, now)) {
      ++attemptsThisTick;
    }
  }
}

TcpTestnetNodeRuntimeConfig NodeOrchestrator::buildTransportConfig() const {
  const auto &genesis = m_config.genesisConfig();
  const auto &np = genesis.networkParameters();
  const auto &peer = m_config.localPeer();

  // Parse host:port from peer endpoint.
  const std::string &endpoint = peer.endpoint();
  std::string host = "127.0.0.1";
  std::uint16_t port = 30333;

  const auto colon = endpoint.rfind(':');
  if (colon != std::string::npos) {
    host = endpoint.substr(0, colon);
    try {
      unsigned long parsedPort = std::stoul(endpoint.substr(colon + 1));
      if (parsedPort > 0 && parsedPort <= 65535) {
        port = static_cast<std::uint16_t>(parsedPort);
      } else {
        throw std::invalid_argument("Port out of range in endpoint: " +
                                    endpoint);
      }
    } catch (...) {
      throw std::invalid_argument("Invalid port for peer endpoint: " +
                                  endpoint);
    }
  }

  return TcpTestnetNodeRuntimeConfig(
      peer.peerId(), host, port, np.networkName(), np.chainId(),
      peer.protocolVersion(), genesis.deterministicId(),
      m_config.dataDirectory().rootPath(),
      30, // defaultTtlSeconds
      10, // invalidMessageQuarantineThreshold
      np.maxGossipMessagesPerPeerWindow(),
      np.maxTransactionGossipPerPeerWindow(),
      np.maxTransactionRelayPerSecond());
}

} // namespace nodo::node
