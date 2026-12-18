#ifndef NODO_NODE_TCP_TESTNET_NODE_RUNTIME_HPP
#define NODO_NODE_TCP_TESTNET_NODE_RUNTIME_HPP

#include "node/ChainSyncMessages.hpp"
#include "crypto/Hash256.hpp"
#include "p2p/EncryptedPeerTransport.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/TcpTransport.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace nodo::node {

class TcpTestnetNodeRuntimeConfig {
public:
  TcpTestnetNodeRuntimeConfig();

  TcpTestnetNodeRuntimeConfig(std::string nodeId, std::string host,
                              std::uint16_t port, std::string networkId,
                              std::string chainId, std::string protocolVersion,
                              crypto::Hash256 genesisId,
                              std::filesystem::path dataDirectory,
                              std::uint32_t defaultTtlSeconds,
                              std::size_t invalidMessageQuarantineThreshold,
                              std::uint32_t maxGossipMessagesPerPeerWindow,
                              std::uint32_t maxTransactionGossipPerPeerWindow,
                              std::uint32_t maxTransactionRelayPerSecond);

  const std::string &nodeId() const;
  const std::string &host() const;
  std::uint16_t port() const;
  const std::string &networkId() const;
  const std::string &chainId() const;
  const std::string &protocolVersion() const;
  const crypto::Hash256 &genesisId() const;
  const std::filesystem::path &dataDirectory() const;
  std::uint32_t defaultTtlSeconds() const;
  std::size_t invalidMessageQuarantineThreshold() const;
  std::uint32_t maxGossipMessagesPerPeerWindow() const;
  std::uint32_t maxTransactionGossipPerPeerWindow() const;
  std::uint32_t maxTransactionRelayPerSecond() const;

  std::filesystem::path peersFilePath() const;
  bool isValid() const;

private:
  std::string m_nodeId;
  std::string m_host;
  std::uint16_t m_port;
  std::string m_networkId;
  std::string m_chainId;
  std::string m_protocolVersion;
  crypto::Hash256 m_genesisId;
  std::filesystem::path m_dataDirectory;
  std::uint32_t m_defaultTtlSeconds;
  std::size_t m_invalidMessageQuarantineThreshold;
  std::uint32_t m_maxGossipMessagesPerPeerWindow;
  std::uint32_t m_maxTransactionGossipPerPeerWindow;
  std::uint32_t m_maxTransactionRelayPerSecond;
};

class TcpTestnetPeerFileEntry {
public:
  TcpTestnetPeerFileEntry();

  TcpTestnetPeerFileEntry(std::string nodeId, p2p::PeerEndpoint endpoint,
                          crypto::Hash256 publicKeyFingerprint);

  TcpTestnetPeerFileEntry(std::string nodeId, p2p::PeerEndpoint endpoint,
                          crypto::Hash256 publicKeyFingerprint,
                          std::int64_t firstSeenAt, std::int64_t lastSeenAt,
                          std::int32_t score, bool quarantined,
                          std::size_t invalidMessageCount);

  TcpTestnetPeerFileEntry(std::string nodeId, p2p::PeerEndpoint endpoint,
                          crypto::Hash256 publicKeyFingerprint,
                          std::int64_t firstSeenAt, std::int64_t lastSeenAt,
                          std::int32_t score, bool quarantined,
                          std::size_t invalidMessageCount,
                          std::int64_t bannedUntil, std::string banReason,
                          std::size_t escalationCount);

  const std::string &nodeId() const;
  const p2p::PeerEndpoint &endpoint() const;
  const crypto::Hash256 &publicKeyFingerprint() const;
  bool hasPersistentState() const;
  std::int64_t firstSeenAt() const;
  std::int64_t lastSeenAt() const;
  std::int32_t score() const;
  bool quarantined() const;
  std::size_t invalidMessageCount() const;
  std::int64_t bannedUntil() const;
  const std::string &banReason() const;
  std::size_t escalationCount() const;

  bool isValid() const;
  std::string serialize() const;

  static TcpTestnetPeerFileEntry parseLine(const std::string &line);

private:
  std::string m_nodeId;
  p2p::PeerEndpoint m_endpoint;
  crypto::Hash256 m_publicKeyFingerprint;
  bool m_hasPersistentState;
  std::int64_t m_firstSeenAt;
  std::int64_t m_lastSeenAt;
  std::int32_t m_score;
  bool m_quarantined;
  std::size_t m_invalidMessageCount;
  std::int64_t m_bannedUntil;
  std::string m_banReason;
  std::size_t m_escalationCount;
};

class TcpTestnetPeerStore {
public:
  static std::vector<TcpTestnetPeerFileEntry>
  load(const std::filesystem::path &peersFile);

  static void save(const std::filesystem::path &peersFile,
                   const std::vector<TcpTestnetPeerFileEntry> &peers);
};

class TcpTestnetNodeRuntime {
public:
  explicit TcpTestnetNodeRuntime(TcpTestnetNodeRuntimeConfig config);

  const TcpTestnetNodeRuntimeConfig &config() const;
  p2p::TcpTransport &transport();
  const p2p::TcpTransport &transport() const;
  p2p::GossipMesh &gossipMesh();
  const p2p::GossipMesh &gossipMesh() const;

  bool running() const;

  bool hasAuthenticatedSession(const std::string &remoteNodeId) const;

  p2p::TransportResult start();
  void stop();

  p2p::PeerRegistryResult addPeer(const p2p::PeerMetadata &peer);

  std::size_t loadPeersFromDisk(std::int64_t now);

  void savePeersToDisk() const;

  p2p::TransportResult connectPeer(const std::string &remoteNodeId);

  p2p::TransportResult connectUnverifiedPeer(const std::string &remoteNodeId,
                                             const p2p::PeerEndpoint &endpoint,
                                             std::int64_t now = 0);

  p2p::GossipDeliveryReport broadcast(p2p::NetworkMessageType type,
                                      const std::string &payload,
                                      std::int64_t now);

  p2p::GossipDeliveryReport
  broadcastChainStatus(const ChainStatusMessage &chainStatus, std::int64_t now);

  p2p::GossipDeliveryReport tick(std::int64_t now);

private:
  TcpTestnetNodeRuntimeConfig m_config;
  p2p::TcpTransport m_transport;
  p2p::EncryptedPeerTransport m_authenticatedTransport;
  p2p::GossipMesh m_gossipMesh;
  bool m_running;

  p2p::GossipMeshConfig makeGossipConfig() const;
};

} // namespace nodo::node

#endif
