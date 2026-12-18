#ifndef NODO_P2P_DISCOVERY_SERVICE_HPP
#define NODO_P2P_DISCOVERY_SERVICE_HPP

#include <array>
#include <asio.hpp>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace nodo::p2p {

struct DiscoveryPeerInfo {
  std::string peerId;
  std::string host;
  std::uint16_t tcpPort;
  std::uint16_t udpPort;
  std::int64_t lastSeenAt;

  bool isValid() const;
};

// One UDP discovery message with every field validated. The sender host is not
// part of the message: the receiver takes it from the socket.
struct DiscoveryDatagram {
  enum class Type { PING, PONG, FIND_NODE, NEIGHBORS };

  static constexpr std::size_t MAX_NEIGHBORS = 8;

  Type type = Type::PING;
  std::string senderId;
  std::uint16_t senderUdpPort = 0;
  std::uint16_t senderTcpPort = 0;
  std::string targetId;                     // FIND_NODE only
  std::vector<DiscoveryPeerInfo> neighbors; // NEIGHBORS only

  std::string encode() const;
  // Returns nullopt for anything but the canonical bytes of one valid message.
  static std::optional<DiscoveryDatagram> decode(std::string_view bytes);
};

/*
 * DiscoveryService implements a Kademlia-based DHT service over UDP.
 * It manages peer routing tables using XOR distances and answers dynamic peer
 * searches.
 */
class DiscoveryService {
public:
  static constexpr std::size_t BUCKET_COUNT = 256;
  static constexpr std::size_t BUCKET_SIZE = 20;
  static constexpr std::size_t MAX_PEERS = BUCKET_COUNT * BUCKET_SIZE;

  DiscoveryService(const std::string &localNodeId, std::uint16_t udpPort,
                   std::uint16_t tcpPort);
  ~DiscoveryService();

  void start();
  void stop();

  void addPeer(const std::string &peerId, const std::string &host,
               std::uint16_t tcpPort, std::uint16_t udpPort);

  std::vector<DiscoveryPeerInfo> findClosestPeers(const std::string &targetId,
                                                  std::size_t count);

  void bootstrap(const std::vector<
                 std::pair<std::string, std::pair<std::string, std::uint16_t>>>
                     &seedPeers);

  void registerPeerDiscoveredCallback(
      std::function<void(const std::string &, const std::string &,
                         std::uint16_t)>
          callback);

  std::uint16_t localUdpPort() const;

private:
  std::string m_localNodeId;
  std::uint16_t m_localUdpPort;
  std::uint16_t m_localTcpPort;
  std::array<unsigned char, 32> m_localIdHash;

  mutable std::mutex m_mutex;
  std::array<std::vector<DiscoveryPeerInfo>, BUCKET_COUNT> m_buckets;
  std::function<void(const std::string &, const std::string &, std::uint16_t)>
      m_discoveredCallback;

  asio::io_context m_ioContext;
  std::optional<asio::executor_work_guard<asio::io_context::executor_type>>
      m_workGuard;
  std::unique_ptr<asio::ip::udp::socket> m_socket;
  std::thread m_ioThread;

  std::array<char, 4096> m_recvBuffer{};
  asio::ip::udp::endpoint m_recvEndpoint;

  void startReceive();
  void startReceiveLocked();
  void handleReceive(const asio::error_code &ec, std::size_t bytesTransferred);
  void send(const asio::ip::udp::endpoint &endpoint,
            DiscoveryDatagram datagram);
  void sendPing(const asio::ip::udp::endpoint &endpoint);
  void sendPong(const asio::ip::udp::endpoint &endpoint);
  void sendFindNode(const asio::ip::udp::endpoint &endpoint,
                    const std::string &targetId);
  void sendNeighbors(const asio::ip::udp::endpoint &endpoint,
                     const std::vector<DiscoveryPeerInfo> &neighbors);

  std::size_t getBucketIndex(const std::string &peerId);
  static std::array<unsigned char, 32> idHash(const std::string &id);
  static std::array<unsigned char, 32>
  xorDist(const std::array<unsigned char, 32> &a,
          const std::array<unsigned char, 32> &b);
  static std::size_t
  prefixLength(const std::array<unsigned char, 32> &distance);
};

} // namespace nodo::p2p

#endif
