#include "p2p/DiscoveryService.hpp"
#include "../common/TestFramework.hpp"
#include <cassert>
#include <chrono>
#include <future>
#include <iostream>
#include <tuple>

using namespace nodo::p2p;

void testRoutingTable() {
  DiscoveryService dht("node-a", 0, 8000);
  dht.addPeer("node-b", "127.0.0.1", 8001, 9001);
  dht.addPeer("node-c", "127.0.0.1", 8002, 9002);

  auto closest = dht.findClosestPeers("node-d", 2);
  assert(closest.size() == 2);
  std::cout << "Kademlia routing table and XOR distance tests passed\n";
}

void testUdpDiscovery() {
  // The callback runs on the UDP worker. Its result must outlive both
  // services and become visible to the test through synchronization.
  std::promise<std::tuple<std::string, std::string, std::uint16_t>> discovered;
  auto result = discovered.get_future();
  DiscoveryService nodeA("node-a", 0, 8000);
  DiscoveryService nodeB("node-b", 0, 8001);

  nodeA.start();
  nodeB.start();

  // Register discovery callback on node B
  nodeB.registerPeerDiscoveredCallback([&](const std::string &peerId,
                                           const std::string &host,
                                           std::uint16_t tcpPort) {
    discovered.set_value({peerId, host, tcpPort});
  });

  // Manually add B to A
  nodeA.addPeer("node-b", "127.0.0.1", 8001, nodeB.localUdpPort());

  // A bootstraps / pings B
  std::vector<std::pair<std::string, std::pair<std::string, std::uint16_t>>>
      seedPeers = {{"node-b", {"127.0.0.1", nodeB.localUdpPort()}}};
  nodeA.bootstrap(seedPeers);

  nodo::test::require(result.wait_for(std::chrono::seconds(10)) ==
                          std::future_status::ready,
                      "UDP ping did not trigger peer discovery.");
  const auto [discoveredPeerId, discoveredHost, discoveredTcpPort] = result.get();
  assert(discoveredPeerId == "node-a");
  assert(discoveredHost == "127.0.0.1");
  assert(discoveredTcpPort == 8000);

  nodeA.stop();
  nodeB.stop();

  std::cout << "Kademlia UDP discovery network tests passed\n";
}

void testDatagramDecoding() {
  using Type = DiscoveryDatagram::Type;
  DiscoveryDatagram ping;
  ping.type = Type::PING;
  ping.senderId = "node-a";
  ping.senderUdpPort = 9001;
  ping.senderTcpPort = 8001;
  const auto decoded = DiscoveryDatagram::decode(ping.encode());
  assert(decoded.has_value() && decoded->type == Type::PING &&
         decoded->senderId == "node-a" && decoded->senderUdpPort == 9001 &&
         decoded->senderTcpPort == 8001);

  DiscoveryDatagram find = ping;
  find.type = Type::FIND_NODE;
  find.targetId = "node-b";
  const auto decodedFind = DiscoveryDatagram::decode(find.encode());
  assert(decodedFind.has_value() && decodedFind->targetId == "node-b");

  DiscoveryDatagram neighbors = ping;
  neighbors.type = Type::NEIGHBORS;
  assert(DiscoveryDatagram::decode(neighbors.encode())->neighbors.empty());
  const auto decodes = [](const DiscoveryDatagram &datagram) {
    try {
      return DiscoveryDatagram::decode(datagram.encode()).has_value();
    } catch (const std::exception &) {
      return false; // An encoder may refuse what a decoder must refuse.
    }
  };
  for (std::size_t count = 1; count <= DiscoveryDatagram::MAX_NEIGHBORS + 1;
       ++count) {
    neighbors.neighbors.push_back({"node-b", "127.0.0.1", 1, 2, 0});
    assert(decodes(neighbors) == (count <= DiscoveryDatagram::MAX_NEIGHBORS));
  }

  DiscoveryDatagram invalid = ping;
  invalid.senderUdpPort = 0;
  assert(!decodes(invalid));
  invalid = find;
  invalid.targetId = "a b";
  assert(!decodes(invalid));
  invalid = ping;
  invalid.senderId.clear();
  assert(!decodes(invalid));

  const std::string bytes = ping.encode();
  assert(!DiscoveryDatagram::decode("").has_value());
  assert(!DiscoveryDatagram::decode(bytes + "x").has_value());
  for (std::size_t size = 0; size < bytes.size(); ++size) {
    assert(!DiscoveryDatagram::decode(bytes.substr(0, size)).has_value());
  }
  // The text datagram of nodo/0.11 is another format.
  assert(!DiscoveryDatagram::decode(
              "KADEMLIA_MSG{type=PING;senderId=node-a;senderUdpPort=9001;"
              "senderTcpPort=8001}")
              .has_value());
  std::cout << "Discovery datagram decoding tests passed\n";
}

int main() {
  testDatagramDecoding();
  testRoutingTable();
  testUdpDiscovery();
  std::cout << "All DiscoveryService tests passed\n";
  return 0;
}
