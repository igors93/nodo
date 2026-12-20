#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeDaemon.hpp"
#include "p2p/DiscoveryService.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "utils/Amount.hpp"

#include <asio.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <future>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace nodo;
using namespace std::chrono_literals;
using nodo::test::require;

std::int64_t unixTime() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool portsAvailable(std::uint16_t p2p, std::uint16_t rpc) {
  asio::io_context io;
  asio::error_code error;
  asio::ip::tcp::acceptor tcp(io);
  tcp.open(asio::ip::tcp::v4(), error);
  if (error) return false;
  tcp.bind({asio::ip::address_v4::loopback(), p2p}, error);
  if (error) return false;
  asio::ip::udp::socket udp(io);
  udp.open(asio::ip::udp::v4(), error);
  if (error) return false;
  udp.bind({asio::ip::address_v4::loopback(),
            static_cast<std::uint16_t>(p2p + 1)}, error);
  if (error) return false;
  asio::ip::tcp::acceptor rpcProbe(io);
  rpcProbe.open(asio::ip::tcp::v4(), error);
  if (error) return false;
  rpcProbe.bind({asio::ip::address_v4::loopback(), rpc}, error);
  return !error;
}

std::uint16_t findPortBase() {
  for (std::uint32_t base = 36000; base < 59000; base += 8) {
    const auto port = static_cast<std::uint16_t>(base);
    if (portsAvailable(port, static_cast<std::uint16_t>(base + 2)) &&
        portsAvailable(static_cast<std::uint16_t>(base + 4),
                       static_cast<std::uint16_t>(base + 6))) {
      return port;
    }
  }
  throw std::runtime_error("No free local port range for TCP test.");
}

// Keep each daemon's synchronous tick loop on one thread, independent of
// the other validator, the UDP worker and the RPC workers. Join the ticks
// before stopping their transports, including when an assertion fails.
struct TickingDaemon {
  std::atomic<bool> stopping{false};
  std::future<void> worker;

  explicit TickingDaemon(node::NodeDaemon &daemon)
      : worker(std::async(std::launch::async, [this, &daemon] {
          while (!stopping.load()) {
            daemon.tick(unixTime());
            std::this_thread::sleep_for(20ms);
          }
        })) {}

  ~TickingDaemon() {
    stopping.store(true);
    if (worker.valid()) worker.wait();
  }
  void check() {
    if (worker.wait_for(0s) == std::future_status::ready) {
      worker.get(); // Propagate worker errors on the test thread.
      throw std::runtime_error("Daemon stopped ticking unexpectedly.");
    }
  }
};

std::string rpc(std::uint16_t port, const std::string &path,
                const std::string &submission = {}) {
  asio::ip::tcp::iostream connection;
  connection.expires_after(10s);
  connection.connect("127.0.0.1", std::to_string(port));
  require(connection.good(), "Failed to connect to RPC on " + std::to_string(port));
  connection << (submission.empty() ? "GET " : "POST ") << path
             << " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
  if (!submission.empty()) {
    connection << "Content-Type: text/plain\r\nContent-Length: "
               << submission.size() << "\r\n";
  }
  connection << "\r\n" << submission << std::flush;
  const std::string response{std::istreambuf_iterator<char>(connection), {}};
  const auto start = response.find("\r\n\r\n");
  require(response.starts_with("HTTP/1.1 200 ") && start != std::string::npos,
          "Failed RPC " + path + ": " + response);
  return response.substr(start + 4);
}

void testConcurrentFinality(node::NodeDaemon &first, node::NodeDaemon &second,
                            const config::GenesisConfig &genesis,
                            const crypto::KeyPair &user, std::uint16_t port) {
  require(first.orchestrator().rpcRunning() && second.orchestrator().rpcRunning(),
          "Both daemons must serve RPC.");
  const auto rpcA = static_cast<std::uint16_t>(port + 2);
  const auto rpcB = static_cast<std::uint16_t>(port + 6);
  TickingDaemon a(first);
  TickingDaemon b(second);

  // No static peers. The only way to establish the session is to decode
  // the UDP hint, admit it on the tick thread and authenticate over TCP.
  asio::io_context io;
  asio::ip::udp::socket socket(io, {asio::ip::address_v4::loopback(), 0});
  p2p::DiscoveryDatagram ping;
  ping.type = p2p::DiscoveryDatagram::Type::PING;
  ping.senderId = "tcp-a";
  ping.senderUdpPort = socket.local_endpoint().port();
  ping.senderTcpPort = port;
  const auto bytes = ping.encode();
  const auto deadline = std::chrono::steady_clock::now() + 120s;
  const auto waitFor = [&](auto predicate, const char *failure) {
    while (std::chrono::steady_clock::now() < deadline) {
      a.check();
      b.check();
      if (predicate()) return;
      std::this_thread::sleep_for(100ms);
    }
    throw std::runtime_error(failure);
  };
  waitFor([&] {
    socket.send_to(asio::buffer(bytes), {asio::ip::address_v4::loopback(),
                                         static_cast<std::uint16_t>(port + 5)});
    const auto authenticated = [](const std::string &status) {
      return status.find("\"authenticatedPeerCount\":1,") != std::string::npos &&
             status.find("\"encryptedSessionCount\":1,") != std::string::npos;
    };
    return authenticated(rpc(rpcA, "/status")) && authenticated(rpc(rpcB, "/status"));
  }, "UDP discovery did not lead to authenticated TCP on both daemons.");

  const crypto::Ed25519SignatureProvider provider;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest("recipient", utils::Amount::fromRawUnits(1'000),
                                    utils::Amount::fromRawUnits(10'000), 1, unixTime()),
      crypto::Signer(user, provider), genesis.networkParameters().chainId());
  using Codec = serialization::KeyValueFileCodec;
  const auto submission = Codec::serialize(
      "NODO_RPC_TRANSACTION_SUBMISSION_V2", {{"transaction", Codec::bytesText(tx.encode())}});
  const auto txId = tx.id().toHex();
  require(rpc(rpcA, "/submit", submission).find(txId) != std::string::npos,
          "RPC did not admit the signed transaction.");
  waitFor([&] {
    const auto firstStatus = rpc(rpcA, "/status");
    const auto secondStatus = rpc(rpcB, "/status");
    return firstStatus.find("\"finalizedHeight\":1,") != std::string::npos &&
           secondStatus.find("\"finalizedHeight\":1,") != std::string::npos;
  }, "Concurrent validators did not both finalize height 1.");
  for (const auto rpcPort : {rpcA, rpcB}) {
    require(rpc(rpcPort, "/tx/" + txId).find("\"blockHeight\":1,") != std::string::npos,
            "Missing signed transfer in the finalized block.");
  }
  const auto block = rpc(rpcA, "/block/1");
  require(block.find("\"hash\":\"") != std::string::npos && block == rpc(rpcB, "/block/1"),
          "Validators finalized different blocks.");
  a.check();
  b.check();
}

void testPendingHandshake(node::NodeOrchestrator &first, node::NodeDaemon &second,
                          std::uint16_t peerPort) {
  const auto now = unixTime();
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  auto &tcp = first.mutableTcpRuntime();
  auto &replay = tcp.gossipMesh().handshakeReplayGuard();
  std::optional<std::string> challenge;
  // B's start() sent its challenge. Hold B's tick until A has answered
  // it and issued its own challenge on the incoming connection.
  while (std::chrono::steady_clock::now() < deadline) {
    first.tick(now);
    challenge = replay.outstandingChallenge("tcp-b", now);
    if (challenge) break;
    std::this_thread::sleep_for(5ms);
  }
  require(challenge && tcp.transport().hasPendingCandidateForPeer("tcp-b") &&
              !tcp.hasAuthenticatedSession("tcp-b"),
          "No live inbound challenge before the bootstrap hint.");
  {
    std::lock_guard<std::mutex> lock(first.runtimeMutex());
    first.registerBootstrapPeer(
        p2p::PeerMetadata("tcp-b", p2p::PeerEndpoint("127.0.0.1", peerPort),
                          crypto::Hash256(), now, now, 0, false), now);
    require(replay.outstandingChallenge("tcp-b", now) == challenge &&
                tcp.transport().connectedOutboundCount() == 0,
            "The bootstrap hint replaced an inbound challenge.");
  }
  while (std::chrono::steady_clock::now() < deadline) {
    second.tick(now);
    first.tick(now);
    if (tcp.hasAuthenticatedSession("tcp-b") &&
        second.orchestrator().tcpRuntime().hasAuthenticatedSession("tcp-a")) {
      require(replay.wasChallengeConsumed("tcp-b", *challenge, now) &&
                  !tcp.transport().hasPendingCandidateForPeer("tcp-b") &&
                  tcp.transport().connectedInboundCount() == 1 &&
                  tcp.transport().connectedOutboundCount() == 0,
              "The original inbound connection was not promoted.");
      return;
    }
    std::this_thread::sleep_for(5ms);
  }
  throw std::runtime_error("Handshake failed after a concurrent bootstrap hint.");
}

enum class Topology { Static, PendingInbound, Discovery };

void testAuthenticatedRealTcp(Topology topology) {
  const bool discovery = topology == Topology::Discovery;
  const std::int64_t genesisTime = unixTime() - 5;
  const std::uint16_t port = findPortBase();
  const auto root = std::filesystem::temp_directory_path() /
                    ("nodo-cross-platform-tcp-" +
                     std::to_string(std::chrono::steady_clock::now()
                                        .time_since_epoch()
                                        .count()));
  const crypto::KeyPair validatorA =
      crypto::KeyPair::createDeterministicBls12381KeyPair("tcp-cross-val-a");
  const crypto::KeyPair validatorB =
      crypto::KeyPair::createDeterministicBls12381KeyPair("tcp-cross-val-b");
  const crypto::KeyPair identityA =
      crypto::KeyPair::createDeterministicEd25519KeyPair("tcp-cross-id-a");
  const crypto::KeyPair identityB =
      crypto::KeyPair::createDeterministicEd25519KeyPair("tcp-cross-id-b");
  const crypto::KeyPair user =
      crypto::KeyPair::createDeterministicEd25519KeyPair("tcp-cross-user");

  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), genesisTime,
      {config::BootstrapValidatorConfig(validatorA, 1, 1,
                                        "tcp-cross-a", identityA.address().value()),
       config::BootstrapValidatorConfig(validatorB, 1, 1,
                                        "tcp-cross-b", identityB.address().value())},
      {config::GenesisAccountConfig(user.address().value(),
                                    utils::Amount::fromRawUnits(2'000'000'000'000LL), 0)},
      "cross-platform-tcp-genesis");

  const auto configFor = [&](const std::string &id,
                             const crypto::KeyPair &validator,
                             std::uint16_t p2pPort,
                             std::uint16_t rpcPort,
                             const std::string &peerId,
                             std::uint16_t peerPort) {
    const p2p::PeerInfo peer(id, "127.0.0.1:" + std::to_string(p2pPort),
                             config::kProtocolVersion, 0, genesisTime);
    node::NodeDaemonConfig daemon;
    daemon.orchestratorConfig = node::NodeOrchestratorConfig(
        genesis, node::NodeDataDirectoryConfig(root / id), peer,
        validator.address().value(), rpcPort, "127.0.0.1", 1000,
        static_cast<std::size_t>(
            genesis.networkParameters().maxTransactionsPerBlock()), discovery);
    daemon.maxFractionPerSubnet = 1.0;
    if (!discovery && !peerId.empty()) {
      daemon.staticPeers.push_back(
          node::NodeDaemonPeerEntry{peerId, "127.0.0.1", peerPort});
    }
    return daemon;
  };

  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  const auto firstConfig = configFor("tcp-a", validatorA, port,
                                     static_cast<std::uint16_t>(port + 2), "", 0);
  node::NodeDaemon second(
      configFor("tcp-b", validatorB, static_cast<std::uint16_t>(port + 4),
                static_cast<std::uint16_t>(port + 6), "tcp-a", port),
      policy, provider);
  second.setLocalSigner(crypto::Signer(validatorB, provider));
  second.setLocalNodeIdentity(identityB);

  std::error_code cleanupError;
  if (topology == Topology::PendingInbound) {
    node::NodeOrchestrator first(firstConfig.orchestratorConfig, policy, provider);
    first.setLocalNodeIdentity(identityA);
    first.setLocalSigner(crypto::Signer(validatorA, provider));
    const auto firstStart = first.start();
    require(firstStart.running(), firstStart.reason);
    const auto secondStart = second.start();
    require(secondStart.running(), secondStart.reason);
    testPendingHandshake(first, second, static_cast<std::uint16_t>(port + 4));
    second.stop();
    first.stop();
    std::filesystem::remove_all(root, cleanupError);
    return;
  }
  node::NodeDaemon first(firstConfig, policy, provider);
  first.setLocalSigner(crypto::Signer(validatorA, provider));
  first.setLocalNodeIdentity(identityA);
  try {
    const auto firstStart = first.start();
    require(firstStart.running(), "First TCP daemon failed: " + firstStart.reason);
    const auto secondStart = second.start();
    require(secondStart.running(), "Second TCP daemon failed: " + secondStart.reason);
    if (discovery) {
      testConcurrentFinality(first, second, genesis, user, port);
    } else {
      const auto deadline = std::chrono::steady_clock::now() + 30s;
      bool connected = false;
      while (std::chrono::steady_clock::now() < deadline) {
        const std::int64_t now = unixTime();
        first.tick(now);
        second.tick(now);
        connected =
            first.orchestrator().tcpRuntime().hasAuthenticatedSession("tcp-b") &&
            second.orchestrator().tcpRuntime().hasAuthenticatedSession("tcp-a");
        if (connected) break;
        std::this_thread::sleep_for(20ms);
      }
      require(connected, "The daemons did not establish authenticated TCP sessions.");
    }
    second.stop();
    first.stop();
    std::filesystem::remove_all(root, cleanupError);
  } catch (...) {
    second.stop();
    first.stop();
    std::filesystem::remove_all(root, cleanupError);
    throw;
  }
}

} // namespace

int main() {
  try {
    testAuthenticatedRealTcp(Topology::Static);
    testAuthenticatedRealTcp(Topology::PendingInbound);
    testAuthenticatedRealTcp(Topology::Discovery);
    std::cout << "Cross-platform authenticated TCP, discovery and concurrent finality passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Cross-platform TCP handshake failed: " << error.what() << '\n';
    return 1;
  }
}
