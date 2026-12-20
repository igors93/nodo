#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeDaemon.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <asio.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <future>
#include <iostream>
#include <semaphore>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace nodo;
using namespace nodo::node;
using namespace std::chrono_literals;
using asio::ip::tcp;
using test::require;
using Json = nlohmann::json;
using Codec = serialization::KeyValueFileCodec;
namespace fs = std::filesystem;

constexpr std::uint64_t blocks = 4;
constexpr int readers = 6;
constexpr int requestsPerReader = 64;

struct Scratch {
  fs::path path = fs::temp_directory_path() /
                  ("nodo-daemon-rpc-" + std::to_string(
                      std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(path), "Cannot reserve daemon test directory"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
  }
};

struct Rpc {
  std::uint16_t port;

  Json request(const std::string &path, const std::string &body = {}) const {
    tcp::iostream socket;
    socket.expires_after(8s);
    socket.connect("127.0.0.1", std::to_string(port));
    socket << (body.empty() ? "GET " : "POST ") << path
           << " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: "
           << body.size() << "\r\n\r\n" << body << std::flush;
    std::string line;
    std::getline(socket, line);
    require(line.find(" 200 ") != std::string::npos, "HTTP failure for " + path + " " + line);
    while (std::getline(socket, line) && line != "\r") {}
    require(socket.good(), "Missing RPC body for " + path);
    return Json::parse(socket);
  }

  Json chainInfo() const {
    return request("/rpc", R"({"jsonrpc":"2.0","id":39,"method":"nodo_getChainInfo"})")
        .at("result");
  }
};

struct Tip {
  std::uint64_t height;
  std::string hash;
  std::string stateRoot;

  bool operator==(const Tip &) const = default;
};

Tip readTip(const Json &reply) {
  const auto height = reply.at("height").get<std::uint64_t>();
  const auto stateRoot = reply.at("stateRoot").get<std::string>();
  if (reply.contains("blockHash")) {
    if (reply.contains("nonce")) {
      require(reply.at("nonce") == height, "Account nonce differs from its snapshot height");
    }
    return {height, reply.at("blockHash").get<std::string>(), stateRoot};
  }
  require(reply.at("height") == reply.at("finalizedHeight") &&
              reply.at("latestHash") == reply.at("finalizedHash"),
          "RPC combined different chain and finality versions " + reply.dump());
  return {height, reply.at("latestHash").get<std::string>(), stateRoot};
}

Tip committed(const NodeDataDirectoryConfig &directory) {
  const auto stored = NodeDataDirectory::loadManifest(directory);
  require(stored.loaded(), stored.reason());
  const auto &manifest = stored.manifest();
  return {manifest.latestBlockHeight(), manifest.latestBlockHash().toHex(),
          manifest.latestStateRoot().toHex()};
}

struct ReaderWave {
  std::counting_semaphore<readers> started{0};
  std::counting_semaphore<readers> resume{0};
  std::counting_semaphore<readers> crossed{0};
};

// The writer owns the runtime mutex at both boundaries. The HTTP workers
// must serve the previous publication while the new rows already exist on
// disk, even after the manifest rename and before the durability barrier.
struct PublicationProbe {
  const Rpc &rpc;
  ReaderWave &wave;
  const fs::path manifest;
  const Tip previous;
  const std::string address;
  const std::string txId;
  std::exception_ptr failure;
  unsigned observed = 0;
  static inline thread_local PublicationProbe *active = nullptr;

  PublicationProbe(const Rpc &client, ReaderWave &readersInFlight, const NodeDataDirectoryConfig &dir,
                   Tip tip, const core::Transaction &tx)
      : rpc(client), wave(readersInFlight), manifest(dir.manifestPath()), previous(std::move(tip)),
        address(tx.fromAddress()), txId(tx.id().toHex()) {
    active = this;
    storage::AtomicFile::setFaultHookForTesting([](std::string_view step, const fs::path &path) {
      if (active->failure || path != active->manifest ||
          (step != "atomic.sync" && step != "atomic.rename")) return;
      try {
        if (step == "atomic.sync") {
          // Force overlap on fast machines. Every client must complete
          // another request before the writer can rename the manifest.
          active->wave.resume.release(readers);
          const auto deadline = std::chrono::steady_clock::now() + 12s;
          for (int i = 0; i < readers; ++i) {
            require(active->wave.crossed.try_acquire_until(deadline),
                    "A reader could not finish while consensus owned the runtime mutex");
          }
        }
        active->check();
        ++active->observed;
      } catch (...) {
        // Report test failures outside the transaction to avoid forcing rollback.
        active->failure = std::current_exception();
      }
    });
  }
  ~PublicationProbe() {
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    active = nullptr;
  }

  void check() const {
    const auto status = rpc.request("/status");
    const auto chain = rpc.chainInfo();
    require(readTip(status) == previous &&
                chain.at("height") == previous.height && chain.at("latestHash") == previous.hash &&
                status.at("mempoolSize") == 1 &&
                readTip(rpc.request("/account/" + address)) == previous &&
                readTip(rpc.request("/account/" + address + "/proof")) == previous &&
                rpc.request("/tx/" + txId).contains("error") &&
                rpc.request("/block/" + std::to_string(previous.height + 1)).contains("error"),
            "Daemon RPC exposed a partially persisted transaction");
  }
};

void advance(NodeDaemon &daemon, const Rpc &rpc, const core::Transaction &tx, std::int64_t &now) {
  const auto &directory = daemon.orchestrator().config().dataDirectory();
  const auto previous = committed(directory);
  require(readTip(rpc.request("/status")) == previous, "Initial RPC tip differs from manifest");
  const auto submission = Codec::serialize(
      "NODO_RPC_TRANSACTION_SUBMISSION_V2", {{"transaction", Codec::bytesText(tx.encode())}});
  const auto admitted = rpc.request("/submit", submission);
  require(admitted.contains("txId") && admitted.at("txId") == tx.id().toHex(),
          "Daemon failed to admit a transfer " + admitted.dump());
  require(rpc.request("/mempool").at("size") == 1, "Submission did not update pending state");

  // Six clients compete for four HTTP workers. Bound the total requests
  // below the default loopback rate limit, independent of CPU speed.
  ReaderWave wave;
  const std::string routes[] = {"/status", "/account/" + tx.fromAddress(),
                                "/account/" + tx.fromAddress() + "/proof"};
  std::vector<std::future<std::vector<Tip>>> clients;
  for (int client = 0; client < readers; ++client) {
    clients.push_back(std::async(std::launch::async, [&, client] {
      std::vector<Tip> seen;
      for (int i = 0; i < requestsPerReader; ++i) {
        if (i == requestsPerReader / 2) {
          require(wave.resume.try_acquire_for(20s), "Daemon stalled before manifest publication");
        }
        const auto reply = rpc.request(routes[(client + i) % 3]);
        const auto tip = readTip(reply);
        if (reply.contains("mempoolSize")) {
          require(reply.at("mempoolSize") == (tip == previous ? 1 : 0),
                  "Daemon combined a finalized tip with a different mempool version");
        }
        if (!seen.empty()) require(tip.height >= seen.back().height, "RPC moved backwards");
        seen.push_back(tip);
        if (i == 0) wave.started.release();
        if (i == requestsPerReader / 2) wave.crossed.release();
      }
      return seen;
    }));
  }
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  for (int i = 0; i < readers; ++i) {
    require(wave.started.try_acquire_until(deadline), "RPC readers failed to start");
  }

  const auto &runtime = daemon.orchestrator().runtime();
  {
    PublicationProbe probe(rpc, wave, directory, previous, tx);
    for (int i = 0; i < 8 && runtime.blockchain().tipHeight() == previous.height; ++i) {
      daemon.tick(now++);
      if (probe.failure) std::rethrow_exception(probe.failure);
    }
    require(probe.observed == 2, "Consensus failed to cross both manifest boundaries under RPC load");
  }
  const auto current = committed(directory);
  for (auto &client : clients) {
    for (const auto &tip : client.get()) {
      require(tip == previous || tip == current, "A read observed an unpublished chain version");
    }
  }
  require(current.height == previous.height + 1 && readTip(rpc.request("/status")) == current &&
              readTip(rpc.request("/account/" + tx.fromAddress())) == current &&
              rpc.request("/tx/" + tx.id().toHex()).at("blockHeight") == current.height &&
              rpc.request("/mempool").at("size") == 0,
          "Finalization did not publish one complete new version");
}

void run() {
  Scratch scratch;
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("rpc-load-validator");
  const auto identity = crypto::KeyPair::createDeterministicEd25519KeyPair("rpc-load-peer");
  const auto sender = crypto::KeyPair::createDeterministicEd25519KeyPair("rpc-load-sender");
  std::int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), now - 5,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "rpc-load", identity.address().value())},
      {config::GenesisAccountConfig(sender.address().value(), utils::Amount::fromRawUnits(2'000'000'000'000LL), 0)},
      "rpc-daemon-test");
  const NodeDataDirectoryConfig directory(scratch.path);
  asio::io_context io;
  tcp::acceptor p2pProbe(io, {asio::ip::address_v4::loopback(), 0});
  tcp::acceptor rpcProbe(io, {asio::ip::address_v4::loopback(), 0});
  auto transportPort = p2pProbe.local_endpoint().port();
  auto rpcPort = rpcProbe.local_endpoint().port();
  if (transportPort == 65535) std::swap(transportPort, rpcPort);
  const Rpc rpc{rpcPort};
  const p2p::PeerInfo peer("rpc-load", "127.0.0.1:" + std::to_string(transportPort),
                           genesis.networkParameters().protocolVersion(), 0, now);
  NodeDaemonConfig settings;
  settings.orchestratorConfig = NodeOrchestratorConfig(
      genesis, directory, peer, validator.address().value(), rpc.port, "127.0.0.1", 1000, 1, false);
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Ed25519SignatureProvider ed;
  NodeDaemon daemon(settings, policy, bls);
  daemon.setLocalNodeIdentity(identity);
  daemon.setLocalSigner(crypto::Signer(validator, bls));
  p2pProbe.close();
  rpcProbe.close();
  const auto started = daemon.start();
  require(started.running(), started.reason);
  require(daemon.orchestrator().rpcRunning(), daemon.orchestrator().rpcStartError());
  for (std::uint64_t h = 1; h <= blocks; ++h) {
    const auto tx = core::TransactionBuilder::buildSignedTransfer(
        core::TransactionBuildRequest("recipient", utils::Amount::fromRawUnits(1'000),
                                      utils::Amount::fromRawUnits(10'000), h, now),
        crypto::Signer(sender, ed), genesis.networkParameters().chainId());
    advance(daemon, rpc, tx, now);
  }
  const auto last = readTip(rpc.request("/status"));
  daemon.stop();
  const auto recovered = RuntimeStateLoader::loadFromDataDirectory(directory, genesis, peer, false);
  require(recovered.loaded(), recovered.reason());
  require(last.height == blocks && recovered.manifest().latestBlockHeight() == blocks &&
              last.hash == recovered.manifest().latestBlockHash().toHex() &&
              last.stateRoot == recovered.manifest().latestStateRoot().toHex(),
          "Daemon RPC disagrees with the authenticated restart");
  std::cout << "Daemon finalized " << blocks << " blocks under " << readers * requestsPerReader * blocks
            << " RPC reads and served the previous version at " << 2 * blocks
            << " publication boundaries.\n";
}
} // namespace

int main() {
  try {
    run();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
