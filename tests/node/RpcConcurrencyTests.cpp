#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/HistoryChainFixture.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/LightClientService.hpp"
#include "node/NodeRpcServer.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <asio.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <future>
#include <iostream>
#include <mutex>
#include <semaphore>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using namespace nodo;
using namespace nodo::node;
using namespace std::chrono_literals;
using test::HistoryChainFixture;
using test::require;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

NodeRuntime open(const NodeDataDirectoryConfig &dir) {
  const auto genesis = HistoryChainFixture::genesis();
  const p2p::PeerInfo peer(HistoryChainFixture::peerId(), "127.0.0.1:9911",
                           genesis.networkParameters().protocolVersion(), 0,
                           HistoryChainFixture::kBaseTimestamp);
  RuntimeStorageCacheConfig cold;
  cold.maxCachedBlocks = 0;
  cold.maxCachedBlockHashes = 0;
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, false, cold);
  require(loaded.loaded(), loaded.reason());
  return loaded.runtime();
}

struct Fixture {
  const NodeDataDirectoryConfig dir;
  const crypto::KeyPair user =
      test::consensusTestUserKey(config::GenesisRegistry::localnetUserKeySeed());
  const std::string address = user.address().value();
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer{
      crypto::KeyPair::createDeterministicBls12381KeyPair("nodo-localnet-validator-seed"), provider};
  std::mutex writer;
  NodeRuntime runtime;
  std::binary_semaphore pinned{0}, resume{0};
  std::atomic<bool> pauseNextRead{false};
  mutable std::atomic<unsigned> completed{0};
  NodeRpcServer server;

  explicit Fixture(const HistoryChainFixture &chain)
      : dir(chain.directory()), runtime(open(dir)), server(runtime, writer, nullptr, 0) {
    server.attachDataDirectory(&dir);
    server.setReadHookForTesting([this] {
      if (pauseNextRead.exchange(false)) {
        pinned.release();
        require(resume.try_acquire_for(8s), "A pinned reader stalled block publication");
      }
    });
    server.start();
  }

  Json request(const std::string &path, const std::string &body = {}) const {
    asio::ip::tcp::iostream socket;
    socket.expires_after(10s);
    socket.connect("127.0.0.1", std::to_string(server.port()));
    socket << (body.empty() ? "GET " : "POST ") << path
           << " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
           << "Content-Type: application/json\r\nContent-Length: " << body.size()
           << "\r\n\r\n" << body << std::flush;
    std::string line;
    std::getline(socket, line);
    require(line.find(" 200 ") != std::string::npos, "RPC failed for " + path + " " + line);
    while (std::getline(socket, line) && line != "\r") {}
    require(socket.good(), "No RPC response for " + path);
    auto reply = Json::parse(socket);
    ++completed;
    return reply;
  }

  Json call(const std::string &method, const Json &params = Json::object()) const {
    const Json query{{"jsonrpc", "2.0"}, {"id", 39}, {"method", method}, {"params", params}};
    const auto reply = request("/jsonrpc", query.dump());
    require(reply.at("id") == 39 && reply.contains("result"), "RPC error in " + method);
    return reply.at("result");
  }

  std::int64_t nextTimestamp() const {
    // CLI production adds an offset to the fixture clock. Continue from
    // the actual committed parent so a rollback retries the same timestamp.
    return runtime.blockchain().tipTimestamp() + 10;
  }

  RuntimeBlockPipelineResult commit(std::uint64_t height) {
    require(runtime.blockchain().nextHeight() == height, "Unexpected parent at publication");
    return RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, RuntimeBlockPipelineConfig(1, 1, 1, nextTimestamp()), signer, &dir);
  }

  Json expectedProof() const {
    const auto proof = Json::parse(LightClientService::accountProofJson(runtime, address));
    const auto manifest = NodeDataDirectory::loadManifest(dir);
    require(manifest.loaded(), manifest.reason());
    const auto &tip = manifest.manifest();
    const auto &header = proof.at("header");
    require(proof.at("verified") == true && header.at("height") == tip.latestBlockHeight() &&
                proof.at("account").at("nonce") == tip.latestBlockHeight() &&
                header.at("stateRoot") == tip.latestStateRoot().toHex() &&
                header.at("blockHash") == tip.latestBlockHash().toHex(),
            "Reference proof does not identify the durably finalized state");
    return proof;
  }
};

bool matchesTip(const Json &reply, const Json &proof) {
  const auto &header = proof.at("header");
  return reply.at("height") == header.at("height") &&
         reply.at("finalizedHeight") == header.at("height") &&
         reply.at("stateRoot") == header.at("stateRoot") &&
         reply.at("latestHash") == header.at("blockHash") &&
         reply.at("finalizedHash") == header.at("blockHash");
}

bool matchesAccount(const Json &reply, const Json &proof) {
  const auto &header = proof.at("header");
  return reply.at("height") == header.at("height") &&
         reply.at("blockHash") == header.at("blockHash") &&
         reply.at("stateRoot") == header.at("stateRoot") &&
         reply.at("address") == proof.at("address") &&
         reply.at("nonce") == proof.at("account").at("nonce") &&
         reply.at("balance") == proof.at("account").at("balance");
}

// The writer has already synchronized the new bodies, indexes and state.
// Run reads from actual server workers while the publication mutex is still
// held, then interrupt the manifest write to exercise rollback.
struct ManifestProbe {
  Fixture &fixture;
  const Json &previous;
  const std::string &tx;
  std::exception_ptr error;
  bool entered = false;
  static inline thread_local ManifestProbe *active = nullptr;

  static void observe(std::string_view step, const std::filesystem::path &path) {
    auto &probe = *active;
    auto &f = probe.fixture;
    if (probe.entered || step != "atomic.write" || path != f.dir.manifestPath()) return;
    probe.entered = true;
    try {
      const auto prepared = f.runtime.persistentChainStore()->loadBlockByHeight(2);
      require(prepared && f.runtime.persistentChainStore()->findRecordLocation(
                              prepared->records().front().id()),
              "The fault must interrupt a fully indexed append");
      require(matchesTip(f.request("/status"), probe.previous) &&
                  f.request("/light/account/" + f.address) == probe.previous &&
                  f.request("/block/2").contains("error") &&
                  f.call("nodo_getBlockByHash", {{"hash", prepared->hash().toHex()}}).contains("error") &&
                  f.request("/tx/" + probe.tx).contains("error") &&
                  f.request("/light/tx/" + probe.tx).contains("error") &&
                  f.request("/mempool").at("size") == 1,
              "A reader observed prepared state before the manifest was published");
    } catch (...) {
      probe.error = std::current_exception();
    }
    throw std::runtime_error("Forced interruption during manifest preparation");
  }

  ManifestProbe(Fixture &f, const Json &proof, const std::string &id)
      : fixture(f), previous(proof), tx(id) {
    active = this;
    storage::AtomicFile::setFaultHookForTesting(observe);
  }
  ~ManifestProbe() {
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    active = nullptr;
  }
};

void testPublication(Fixture &f) {
  const auto before = f.expectedProof();
  const crypto::Ed25519SignatureProvider provider;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest("consensus-phase-recipient", utils::Amount::fromRawUnits(1'000),
                                    utils::Amount::fromRawUnits(10'000), 2,
                                    f.nextTimestamp() - 5),
      crypto::Signer(f.user, provider), f.runtime.config().genesisConfig().networkParameters().chainId());
  const auto id = tx.id().toHex();
  const auto envelope = serialization::KeyValueFileCodec::serialize(
      "NODO_RPC_TRANSACTION_SUBMISSION_V2",
      {{"transaction", serialization::KeyValueFileCodec::bytesText(tx.encode())}});
  // Hold the writer until all but one submitter have been turned away.
  // Even with more submitters than workers, reads must still make progress.
  constexpr unsigned submissions = 6;
  std::atomic<unsigned> busy{0};
  std::vector<std::future<Json>> responses;
  {
    std::lock_guard lock(f.writer);
    for (unsigned i = 0; i < submissions; ++i) {
      responses.push_back(std::async(std::launch::async, [&] {
        auto result = f.call("nodo_sendTransaction", {{"tx", envelope}});
        if (result.value("error", "").find("busy") != std::string::npos) ++busy;
        return result;
      }));
    }
    const auto deadline = Clock::now() + 5s;
    while (busy < submissions - 1 && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
    require(busy == submissions - 1 && f.request("/status").at("mempoolSize") == 0 &&
                f.request("/mempool").at("size") == 0,
            "Concurrent submissions exhausted the worker pool or bypassed the writer lock");
  }
  unsigned accepted = 0;
  for (auto &response : responses) {
    const auto result = response.get();
    if (result.value("status", "") == "ACCEPTED" && result.at("txId") == id) ++accepted;
  }
  require(accepted == 1, "Exactly one serialized RPC admission should succeed");
  require(f.request("/mempool").at("size") == 1 && f.request("/tx/" + id).contains("error"),
          "A pending transaction must only be visible in the mempool");
  {
    std::lock_guard lock(f.writer);
    ManifestProbe probe(f, before, id);
    const auto failed = f.commit(2);
    if (probe.error) std::rethrow_exception(probe.error);
    require(probe.entered && !failed.finalized() && !failed.recoveryRequired() &&
                f.server.publishCommittedView(),
            "Failed to roll back an interrupted publication: " + failed.reason());
    require(f.request("/light/account/" + f.address) == before &&
                f.request("/tx/" + id).contains("error"),
            "A rolled back block survived in the RPC view");
  }

  f.pauseNextRead = true;
  auto slow = std::async(std::launch::async, [&] {
    return f.call("light_getAccountProof", {{"address", f.address}});
  });
  require(f.pinned.try_acquire_for(5s), "RPC failed to pin the original view");

  // Pin a second request inside the store. The new row will exist when
  // its probe resumes, but belongs to a later version of the chain.
  const auto store = f.runtime.persistentChainStore();
  std::binary_semaphore probing(0), resumeProbe(0);
  std::atomic<bool> armed{true};
  store->setLookupHookForTesting([&] {
    if (armed.exchange(false)) {
      probing.release();
      require(resumeProbe.try_acquire_for(8s), "Paused index lookup blocked the writer");
    }
  });
  auto indexed = std::async(std::launch::async, [&] { return f.request("/tx/" + id); });
  require(probing.try_acquire_for(5s), "Reader did not probe the transaction index");
  {
    std::unique_lock lock(f.writer, std::try_to_lock);
    require(lock.owns_lock(), "A paused RPC reader retained the consensus mutex");
    const auto committed = f.commit(2);
    require(committed.finalized() && f.server.publishCommittedView(), committed.reason());
    require(matchesTip(f.request("/status"), f.expectedProof()) &&
                f.request("/tx/" + id).at("blockHeight") == 2 &&
                f.request("/mempool").at("size") == 0,
            "Publication failed to advance other readers and retire the consumed nonce");
  }
  f.resume.release();
  resumeProbe.release();
  indexed.wait();
  store->setLookupHookForTesting({});
  require(indexed.get().contains("error"), "An old RPC view exposed a later index insertion");
  require(slow.get() == before, "In-flight proof mixed the old account with a new header or QC");
}

void testUncertainCommit() {
  HistoryChainFixture source("rpc-uncertain");
  source.produce(1);
  Fixture f(source);
  const auto previous = f.expectedProof();
  const auto manifest = f.dir.manifestPath();
  {
    auto tampered = f.runtime;
    tampered.setCachedAccountStateAtTip(core::AccountStateView{});
    std::mutex writer;
    NodeRpcServer invalid(tampered, writer, nullptr, 0);
    invalid.attachDataDirectory(&f.dir);
    bool rejected = false;
    try { invalid.start(); } catch (const std::runtime_error &) { rejected = true; }
    require(rejected && !invalid.isRunning(), "RPC published accounts with the wrong state root");
  }

  {
    std::lock_guard lock(f.writer);
    test::admitConsensusTestTransfer(f.runtime, f.user, 2, f.nextTimestamp() - 5);
    static thread_local std::filesystem::path target;
    target = manifest;
    storage::AtomicFile::setFaultHookForTesting([](std::string_view step, const auto &path) {
      if (step == "atomic.sync-parent" && path == target) {
        throw std::runtime_error("Unconfirmed manifest durability");
      }
    });
    const auto result = f.commit(2);
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    require(result.recoveryRequired() && f.runtime.isHalted() &&
                f.runtime.blockchain().tipHeight() == 2 &&
                NodeDataDirectory::loadManifest(f.dir).manifest().latestBlockHeight() == 2,
            "Expected a visible manifest with unconfirmed durability");
    require(!f.server.publishCommittedView(), "RPC accepted a halted writer's uncertain state");
    const auto status = f.request("/status");
    require(matchesTip(status, previous) && status.at("running") == false &&
                status.at("certifiedBlockAlarm") == false &&
                f.request("/light/account/" + f.address) == previous &&
                f.request("/block/2").contains("error") &&
                f.call("nodo_getStorageStatus", Json::object()).contains("error"),
            "A reader combined uncertain files with the authenticated prefix");
  }
  f.server.stop();
  Fixture recovered(source);
  require(matchesTip(recovered.request("/status"), recovered.expectedProof()) &&
              recovered.request("/account/" + f.address).at("nonce") == 2 &&
              recovered.call("nodo_getStorageStatus", Json::object()).at("finalizedHeight") == 2,
          "Recovery failed to publish the confirmed manifest and state together");
}

void testCertifiedAlarmView() {
  HistoryChainFixture source("rpc-alarm");
  source.produce(1);
  Fixture f(source);
  const auto proof = f.expectedProof();
  auto alarm = std::make_shared<CertifiedAlarmReport>();
  alarm->pending = true;
  alarm->detail = "private diagnostic text";
  alarm->blockBytes = "private evidence";
  {
    std::lock_guard lock(f.writer);
    f.runtime.halt();
    require(!f.server.publishCommittedView() &&
                f.request("/status").at("certifiedBlockAlarm") == false,
            "A storage halt alone must not report a certified divergence");
    f.runtime.haltForCertifiedBlock(alarm);
    require(!f.server.publishCommittedView(), "A halt replaced the authenticated state");
  }
  const auto status = f.request("/status");
  const auto health = f.call("nodo_getHealth");
  const auto metrics = f.call("nodo_getMetrics");
  require(matchesTip(status, proof) && status.at("running") == false &&
              status.at("certifiedBlockAlarm") == true &&
              health.at("status") == "UNHEALTHY" &&
              metrics.at("metrics").at("runtime").at("certifiedBlockAlarm") == true &&
              f.request("/light/account/" + f.address) == proof,
          "Alarm publication hid the prior tip or failed to alert operators");
  for (const auto &message : {status, health, metrics})
    require(message.dump().find("private") == std::string::npos,
            "Public monitoring leaked local evidence");
}

void testLoad(Fixture &f) {
  constexpr unsigned clients = 8;
  constexpr unsigned cycles = 2;
  constexpr std::uint64_t last = 12;
  const auto began = Clock::now();
  const auto historical = f.runtime.blockchain().latestBlock().records().front().sourceId().toHex();
  const auto historicalProof = f.request("/light/tx/" + historical);
  require(historicalProof.at("verified") == true, "Missing indexed historical proof");
  const auto initial = f.completed.load();
  unsigned overlapping = 0;
  using Batch = std::vector<Json>;

  for (std::uint64_t height = 3; height <= last; ++height) {
    const auto previous = f.expectedProof();
    std::atomic<unsigned> started{0};
    std::vector<std::future<Batch>> workers;
    {
      // Every client must complete a request while the consensus writer
      // holds its mutex. The deadline detects starvation without assuming a
      // particular signing speed or storage latency.
      std::lock_guard lock(f.writer);
      for (unsigned i = 0; i < clients; ++i) {
        workers.push_back(std::async(std::launch::async, [&] {
          require(matchesTip(f.request("/status"), previous), "Reader observed an unexpected tip");
          ++started;
          Batch replies;
          for (unsigned n = 0; n < cycles; ++n) {
            replies.push_back(f.call("nodo_getChainInfo"));
            replies.push_back(f.request("/account/" + f.address));
            replies.push_back(f.call("light_getAccountProof", {{"address", f.address}}));
            replies.push_back(f.request("/account/" + f.address + "/proof"));
            require(f.request("/light/tx/" + historical) == historicalProof &&
                        f.request("/validators").at("count") == 1 &&
                        f.request("/governance/status").contains("effectiveMinimumFeeRawUnits") &&
                        f.request("/mempool").at("size") == 0,
                    "A staged state leaked into indexed or operational queries");
          }
          return replies;
        }));
      }
      const auto deadline = Clock::now() + 5s;
      while (started < clients && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
      require(started == clients, "Readers queued behind the consensus mutex");
      const auto atStart = f.completed.load();
      test::admitConsensusTestTransfer(f.runtime, f.user, height, f.nextTimestamp() - 5);
      const auto result = f.commit(height);
      require(result.finalized() && !result.recoveryRequired() && f.server.publishCommittedView(),
              "Consensus failed to publish under RPC load: " + result.reason());
      overlapping += f.completed.load() - atStart;
    }
    const auto published = f.expectedProof();
    require(published.at("header").at("height") == height && matchesTip(f.request("/status"), published),
            "RPC did not advance to the published height");

    // A request may straddle publication. Check each response against both
    // certified versions, without requiring separate requests to share a tip.
    for (auto &worker : workers) {
      const auto replies = worker.get();
      for (std::size_t index = 0; index < replies.size(); index += 4) {
        const auto &tip = replies[index];
        const auto &account = replies[index + 1];
        const auto &proof = replies[index + 2];
        const auto &path = replies[index + 3];
        const auto matchesPath = [&](const Json &expected) {
          const auto &header = expected.at("header");
          return path.at("accountStateRoot") == expected.at("accountRoot") &&
                 path.at("height") == header.at("height") &&
                 path.at("stateRoot") == header.at("stateRoot") &&
                 path.at("blockHash") == header.at("blockHash");
        };
        require((matchesTip(tip, previous) || matchesTip(tip, published)) &&
                    (matchesAccount(account, previous) || matchesAccount(account, published)) &&
                    (proof == previous || proof == published) &&
                    (matchesPath(previous) || matchesPath(published)),
                "A response combined fields from different finalized heights");
      }
    }
  }
  require(overlapping > 0, "RPC load did not overlap any finalization");
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - began);
  const auto total = f.completed.load() - initial;
  require(total == (last - 2) * (clients * (1 + cycles * 8) + 1), "Incomplete RPC workload");
  std::cout << clients << " concurrent clients and a tip check completed " << total
            << " reads across " << last - 2 << " certified commits in " << elapsed.count()
            << " ms. " << overlapping << " reads completed during publication.\n";
  f.server.stop();
  const auto restarted = open(f.dir);
  require(restarted.blockchain().tipHeight() == last &&
              restarted.blockchain().tipHash() == f.runtime.blockchain().tipHash() &&
              restarted.persistentChainStore()->verifyLookupIndexes() && restarted.isHistoryValid(),
          "Restart disagreed with the final RPC publication");
}
} // namespace

int main() {
  try {
    HistoryChainFixture source("rpc-concurrency");
    source.produce(1);
    Fixture fixture(source);
    testPublication(fixture);
    testLoad(fixture);
    testUncertainCommit();
    testCertifiedAlarmView();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "RPC concurrency test failed: " << error.what() << '\n';
    return 1;
  }
}
