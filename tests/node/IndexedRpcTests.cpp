#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/HistoryChainFixture.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/JsonRpcServer.hpp"
#include "node/LightClientService.hpp"
#include "node/LocalArtifactImportService.hpp"
#include "node/NodeRpcServer.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <asio.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <mutex>
#include <semaphore>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::HistoryChainFixture;
using test::require;
using Json = nlohmann::json;
using namespace std::chrono_literals;

p2p::PeerInfo peer() {
  return {HistoryChainFixture::peerId(), "127.0.0.1:9911",
          HistoryChainFixture::genesis().networkParameters().protocolVersion(),
          0, HistoryChainFixture::kBaseTimestamp};
}

NodeRuntime reload(const NodeDataDirectoryConfig &directory) {
  RuntimeStorageCacheConfig cold;
  cold.maxCachedBlocks = 0;
  cold.maxCachedBlockHashes = 0;
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(
      directory, HistoryChainFixture::genesis(), peer(), false, cold);
  require(loaded.loaded(), loaded.reason());
  require(loaded.runtime().isDiskBacked(), "RPC fixture lost its persistent store");
  return loaded.runtime();
}

struct Rpc {
  std::mutex runtimeMutex;
  NodeRpcServer server;

  Rpc(NodeRuntime &runtime, const NodeDataDirectoryConfig &directory,
      const std::function<void()> &hook = {}, bool attach = true)
      : server(runtime, runtimeMutex, nullptr, 0) {
    if (attach) server.attachDataDirectory(&directory);
    if (hook) server.setReadHookForTesting(hook);
    server.start();
  }

  bool publish() {
    std::lock_guard lock(runtimeMutex);
    return server.publishCommittedView();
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
    require(line.find(" 200 ") != std::string::npos, "Unexpected response for " + path + " " + line);
    while (std::getline(socket, line) && line != "\r") {}
    require(socket.good(), "Missing response body for " + path);
    return Json::parse(socket);
  }

  Json response(const std::string &method, const Json &params, const std::string &path = "/rpc") const {
    const Json message{{"jsonrpc", "2.0"}, {"id", 38}, {"method", method}, {"params", params}};
    return request(path, message.dump());
  }

  Json call(const std::string &method, const Json &params, const std::string &path = "/rpc") const {
    const auto reply = response(method, params, path);
    require(reply.at("id") == 38 && reply.contains("result"), method + " failed " + reply.dump());
    return reply.at("result");
  }

  Json transaction(const std::string &id) const {
    return call("nodo_getTransactionById", {{"id", id}}, "/jsonrpc");
  }

  Json block(const crypto::Hash256 &hash) const {
    return call("nodo_getBlockByHash", {{"hash", hash.toHex()}});
  }

  Json proof(const std::string &id) const {
    return call("light_getTransactionProof", {{"transactionId", id}});
  }
};

const core::LedgerRecord &transfer(const core::Block &block) {
  for (const auto &record : block.records()) {
    if (record.sourceTransactionId()) return record;
  }
  throw std::runtime_error("Expected a transfer in the finalized artifact");
}

void verifyRoutes(const Rpc &rpc, const core::Block &block) {
  const auto byHash = rpc.block(block.hash());
  require(byHash.at("height") == block.index() && byHash.at("hash") == block.hash().toHex() &&
              byHash == rpc.request("/block/" + std::to_string(block.index())) &&
              byHash == rpc.request("/block/hash/" + block.hash().toHex()) &&
              byHash == rpc.call("nodo_getBlockByHeight", {{"height", block.index()}}),
          "Height and hash routes disagree on the committed block");
  for (std::size_t i = 0; i < block.records().size(); ++i) {
    const auto &record = block.records()[i];
    const auto id = record.id().toHex();
    const auto source = record.sourceId().toHex();
    const auto tx = rpc.transaction(source);
    require(tx.at("id") == id && tx.at("sourceId") == source &&
                tx.at("blockHeight") == block.index() && tx.at("timestamp") == record.timestamp() &&
                rpc.request("/tx/" + id) == tx && rpc.request("/tx/" + source) == tx,
            "Record and source identifiers must resolve to the same ledger entry");
    if (!record.sourceTransactionId()) {
      require(rpc.proof(source).contains("error"),
              "An economic source ID cannot authorize a transaction proof");
    } else {
      const auto proof = rpc.proof(source);
      const auto byRecord = rpc.proof(id);
      require(proof.at("verified") == true && proof.at("transactionId") == source &&
                  proof.at("record").at("id") == id && proof.at("recordIndex") == i &&
                  proof.at("header").at("height") == block.index() &&
                  proof.at("header").at("blockHash") == block.hash().toHex() &&
                  proof.at("recordsRoot") == block.recordsRoot().toHex() &&
                  byRecord.at("verified") == true && byRecord.at("transactionId") == id &&
                  byRecord.at("proof") == proof.at("proof") &&
                  rpc.request("/light/tx/" + source) == proof,
              "Indexed proof does not describe the committed record and its exact position");
    }
  }
}

// Pause an actual server worker in the index probe. The consensus thread
// must still be able to acquire the shared runtime mutex while I/O is pending.
template <class Request>
void checkLockScope(Rpc &rpc, storage::PersistentChainStore &store, Request request) {
  std::binary_semaphore entered{0};
  std::binary_semaphore resume{0};
  std::atomic<bool> armed{true};
  store.setLookupHookForTesting([&] {
    if (armed.exchange(false)) {
      entered.release();
      require(resume.try_acquire_for(8s), "Lookup probe was not released");
    }
  });
  auto response = std::async(std::launch::async, request);
  const bool probed = entered.try_acquire_for(5s);
  const bool unlocked = probed && rpc.runtimeMutex.try_lock();
  if (unlocked) rpc.runtimeMutex.unlock();
  resume.release();
  response.wait();
  store.setLookupHookForTesting({});
  require(probed && unlocked && !response.get().contains("error"),
          "RPC bypassed the disk index or held the consensus mutex during a probe");
}

void checkCost(const HistoryChainFixture &source) {
  const auto directory = source.directory();
  auto runtime = reload(directory);
  Rpc rpc(runtime, directory);
  const auto store = runtime.persistentChainStore();
  const auto height = runtime.blockchain().tipHeight();
  // Select a body outside the first, previous and tip anchors. With both
  // LRUs disabled a warm cache cannot mask a linear block traversal.
  const auto block = source.artifact(height / 2).block();
  const auto id = transfer(block).sourceId().toHex();
  const auto missing = crypto::sha256("absent indexed RPC fixture");

  const auto start = store->lookupStats();
  require(rpc.block(block.hash()).at("height") == block.index(), "Historical block lookup failed");
  const auto byHash = store->lookupStats();
  require(rpc.transaction(id).at("blockHeight") == block.index(), "Historical transaction lookup failed");
  const auto byId = store->lookupStats();
  require(rpc.block(missing).contains("error") && rpc.transaction(missing.toHex()).contains("error") &&
              rpc.request("/light/tx/" + missing.toHex()).contains("error"),
          "Unknown identifiers were treated as present");
  const auto end = store->lookupStats();
  const auto hashProbes = byHash.hashProbes - start.hashProbes;
  const auto recordProbes = byId.recordProbes - byHash.recordProbes;
  require(byHash.blockReads - start.blockReads == 1 && byId.blockReads - byHash.blockReads == 1 &&
              hashProbes > 0 && hashProbes <= 64 && recordProbes > 0 && recordProbes <= 64,
          "Cold RPC hits must use an index and read exactly one body each");
  require(end.blockReads == byId.blockReads && end.hashProbes > byId.hashProbes &&
              end.hashProbes - byId.hashProbes <= 64 && end.recordProbes > byId.recordProbes &&
              end.recordProbes - byId.recordProbes <= 128,
          "RPC miss traversed block bodies or exceeded the index probe budget");
  require(rpc.proof(id).at("verified") == true, "Indexed proof lookup failed");
  const auto byProof = store->lookupStats();
  require(byProof.blockReads - end.blockReads == 1 && byProof.recordProbes > end.recordProbes &&
              byProof.recordProbes - end.recordProbes <= 64,
          "A light proof must reuse the body from the indexed lookup");
  std::cout << "Indexed RPC at height " << height << " used " << hashProbes
            << " hash probes, " << recordProbes << " record probes and "
            << end.blockReads - start.blockReads << " body reads across two hits and three misses.\n";

  if (height == 32) {
    verifyRoutes(rpc, runtime.blockchain().genesisBlock());
    verifyRoutes(rpc, block);
    checkLockScope(rpc, *store, [&] { return rpc.block(block.hash()); });
    checkLockScope(rpc, *store, [&] { return rpc.transaction(id); });
    checkLockScope(rpc, *store, [&] { return rpc.request("/tx/" + id); });
    checkLockScope(rpc, *store, [&] { return rpc.proof(id); });
    checkLockScope(rpc, *store, [&] { return rpc.request("/light/tx/" + id); });
  }
}

void publishTwoTransfers(const HistoryChainFixture &source) {
  const auto dir = source.directory();
  auto runtime = reload(dir);
  // Both views share the disk indexes. A lookup through the previous
  // committed chain must never expose a later append in those indexes.
  auto prior = runtime;
  Rpc previous(prior, dir);
  auto staged = prior;
  Rpc unpublished(staged, dir);
  const auto sender = test::consensusTestUserKey(config::GenesisRegistry::localnetUserKeySeed());
  const auto timestamp = source.timestampFor(9) + 20;
  test::admitConsensusTestTransfer(runtime, sender, 9, timestamp - 5);
  test::admitConsensusTestTransfer(runtime, sender, 10, timestamp - 4);
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("nodo-localnet-validator-seed");
  const crypto::Bls12381SignatureProvider provider;
  const auto produced = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, RuntimeBlockPipelineConfig(2, 2, 1, timestamp), crypto::Signer(key, provider), &dir);
  require(produced.finalized() && !produced.maintenancePending(), produced.reason());
  const auto &block = produced.block();
  require(block.records().size() == 2 && block.records().at(1).sourceTransactionId(),
          "The imported block must exercise a nonzero transaction offset");
  const auto id = block.records()[1].sourceId().toHex();
  require(previous.block(block.hash()).contains("error") &&
              previous.transaction(id).contains("error") && previous.proof(id).contains("error"),
          "A previous RPC view observed a later publication");
  {
    std::lock_guard lock(unpublished.runtimeMutex);
    staged.mutableBlockchain().addBlock(block);
    require(!unpublished.server.publishCommittedView(), "An overlay cannot become an RPC tip");
  }
  require(unpublished.block(block.hash()).contains("error") &&
              unpublished.request("/block/9").contains("error") &&
              unpublished.transaction(id).contains("error") && unpublished.proof(id).contains("error"),
          "An RPC reader exposed an uncommitted overlay");
  Rpc published(runtime, dir);
  verifyRoutes(published, block);
}

void checkSuffix(const HistoryChainFixture &source) {
  constexpr std::uint64_t base = 8;
  HistoryChainFixture target("indexed-rpc-suffix");
  const auto dir = target.directory();
  const auto genesis = source.genesis();
  const HistoryStore history(source.directory());
  const auto checkpoint = history.loadCheckpoint(base).value();
  const auto snapshot = history.loadSnapshotBytes(
      base, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  const auto boundary = source.artifact(base).block();
  const auto first = source.artifact(base + 1).block();
  const auto last = source.artifact(base + 8).block();
  const auto now = source.timestampFor(last.index()) + 30;
  const auto checkUnavailable = [&](const Rpc &rpc) {
    require(rpc.block(boundary.hash()).at("status") == "UNAVAILABLE" &&
                rpc.request("/block/8").at("status") == "UNAVAILABLE" &&
                rpc.request("/block/7").at("status") == "UNAVAILABLE" &&
                rpc.call("nodo_getCheckpoint", {{"height", base}}).at("snapshotStatus") == "FOUND" &&
                rpc.transaction(transfer(boundary).sourceId().toHex()).contains("error") &&
                rpc.proof(transfer(boundary).id().toHex()).contains("error"),
            "Checkpoint commitments were exposed as locally available records");
  };
  {
    auto runtime = AuthenticatedReplayBase::install(
        dir, NodeRuntimeConfig(genesis, peer(), 16), {base, checkpoint.checkpointId()},
        checkpoint, snapshot, checkpoint.fields().blockTimestamp + 1, boundary.header());
    Rpc rpc(runtime, dir);
    checkUnavailable(rpc);
    const auto archive = rpc.call("nodo_getArchiveStatus", Json::object());
    require(archive.at("inventoryReadable") == true && archive.at("firstLocalIndex") == 2 &&
                archive.at("sealedSegments") == 2 && archive.at("committedSegments") == 0,
            "A checkpoint frontier cannot stand in for locally stored segments");
    require(rpc.transaction(transfer(first).sourceId().toHex()).contains("error"),
            "Future transaction exposed before import");
    {
      std::lock_guard lock(rpc.runtimeMutex);
      const auto imported = LocalArtifactImportService::importArtifactFromFile(
          dir, runtime, genesis, FinalizedBlockStore::blockFilePath(source.directory(), base + 1), now);
      require(imported.accepted(), imported.detail());
      require(rpc.server.publishCommittedView(), "Local import must publish the committed view");
    }
    verifyRoutes(rpc, first);

    for (auto height = base + 2; height <= last.index(); ++height) {
      const auto item = source.artifact(height);
      const auto &block = item.block();
      const PersistentBlockSyncItem entry(height, block.hash(), block.previousHash(), block.encode(),
                                         *block.stateRoot(), now, item.finalizedRecord().encode());
      const PersistentBlockSyncBatch batch("indexed-source", height, height, {entry}, now);
      std::lock_guard lock(rpc.runtimeMutex);
      const auto &chain = runtime.blockchain();
      const PersistentSyncCheckpoint cursor(
          PersistentSyncCheckpoint::SCHEMA_VERSION, chain.tipHeight(), chain.tipHash(),
          *chain.tipStateRoot(), PersistentSyncStatus::COMPLETE, peer().peerId(), now);
      const auto applied = PersistentBlockStateSyncApplier::importFinalizedBatch(
          cursor, batch, runtime, dir, nullptr, now);
      require(applied.applied(), applied.reason());
      require(rpc.server.publishCommittedView(), "Sync must publish its committed view");
    }
    verifyRoutes(rpc, last);
    checkUnavailable(rpc);
  }
  auto restarted = reload(dir);
  Rpc rpc(restarted, dir);
  checkUnavailable(rpc);
  verifyRoutes(rpc, first);
  verifyRoutes(rpc, source.artifact(base + 2).block());
  verifyRoutes(rpc, last);
  const auto localArchive = rpc.call("nodo_getStorageStatus", Json::object()).at("archive");
  const auto status = rpc.call("nodo_getArchiveStatus", Json::object());
  const auto replication = rpc.call("nodo_getArchiveReplication", Json::object());
  const auto &report = replication.at("report");
  const auto bytes = history.loadSegmentCommitment(2)->totalBytes() +
                     history.loadSegmentCommitment(3)->totalBytes();
  require(localArchive.at("inventoryReadable") == true && localArchive.at("firstLocalIndex") == 2 &&
              localArchive.at("segments") == 2 && localArchive.at("bytes") == bytes &&
              status.at("committedSegments") == 2 && status.at("sealedSegments") == 4 &&
              status.at("historyBytes") == bytes && replication.at("measured") == false &&
              report.at("segmentCount") == 2 && report.at("historyBytes") == bytes &&
              report.at("segments").at(0).at("segment") == 2 &&
              report.at("segments").at(1).at("segment") == 3 &&
              report.at("provenReplicaBytes") == 0,
          "Archive diagnostics must count only the stored suffix using absolute segment IDs");
  const HistoryStore local(dir);
  require(storage::AtomicFile::removeDurable(local.segmentCommitmentPath(2)),
          "Missing test archive segment");
  require(rpc.call("nodo_getArchiveReplication", Json::object()).contains("error") &&
              rpc.call("nodo_getArchiveStatus", Json::object()).at("inventoryReadable") == false,
          "An internal gap was reported as an empty or complete local archive");
}

void checkIndexRecovery(const HistoryChainFixture &source) {
  const auto dir = source.directory();
  const auto records = dir.chainStoreDirectoryPath() / "records.hashidx";
  const auto hashes = dir.chainStoreDirectoryPath() / "blocks.hashidx";
  const auto block = source.artifact(9).block();
  const auto id = block.records().at(1).sourceId().toHex();
  const auto tip = source.artifact(source.height()).block();
  const auto restart = [&] {
    auto runtime = reload(dir);
    require(runtime.blockchain().tipHash() == tip.hash() &&
                runtime.blockchain().tipStateRoot() == tip.stateRoot() &&
                runtime.persistentChainStore()->verifyLookupIndexes(),
            "Reconstructing lookup indexes changed the authenticated tip or left invalid indexes");
    Rpc rpc(runtime, dir);
    verifyRoutes(rpc, block);
  };
  {
    auto runtime = reload(dir);
    Rpc rpc(runtime, dir);
    const auto store = runtime.persistentChainStore();
    verifyRoutes(rpc, block);
    const auto before = store->lookupStats();
    // Damage each header without changing the file size. Live readers must
    // distinguish storage failures from valid negative lookup results.
    for (const auto &path : {records, hashes}) {
      std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
      file.put('\0');
      file.close();
      require(file.good(), "Unable to corrupt the test index " + path.string());
    }
    const auto failed = [](const Json &reply) {
      return reply.at("id") == 38 && !reply.contains("result") &&
             reply.at("error").at("code") == JsonRpcError::INTERNAL_ERROR;
    };
    require(failed(rpc.response("nodo_getBlockByHash", {{"hash", block.hash().toHex()}})) &&
                failed(rpc.response("nodo_getTransactionById", {{"id", id}})) &&
                failed(rpc.response("light_getTransactionProof", {{"transactionId", id}})) &&
                store->lookupStats().blockReads == before.blockReads,
            "RPC ignored a damaged index or fell back to scanning the retained blocks");
  }
  restart();
  require(storage::AtomicFile::removeDurable(records) && storage::AtomicFile::removeDurable(hashes),
          "Expected both rebuilt indexes on disk");
  restart();
}

void checkRetentionPublication(const HistoryChainFixture &source) {
  const auto dir = source.directory();
  const auto genesis = source.genesis();
  const auto now = source.timestampFor(32) + 1;
  const auto retired = source.artifact(16).block();
  const auto retained = source.artifact(17).block();
  const auto id = transfer(retired).sourceId().toHex();
  const auto record = transfer(retired).id().toHex();
  const std::string missing = crypto::sha256("missing historical record").toHex();
  const auto checkpoint = [](const Rpc &rpc, std::uint64_t height) {
    return rpc.call("nodo_getCheckpoint", {{"height", height}});
  };
  const auto checkNormal = [&](const Rpc &rpc, const storage::PersistentChainStore &store) {
    const auto info = rpc.call("nodo_getChainInfo", Json::object());
    require(info.at("storageMode") == "NORMAL" && info.at("firstRetainedHeight") == 17 &&
                info.at("firstAvailableBlockHeight") == 0 && info.at("finalizedHeight") == 32,
            "Logical retention changed the physical history range");
    const auto reads = store.lookupStats().blockReads;
    for (const auto &reply : {rpc.block(retired.hash()), rpc.request("/block/16"),
             rpc.call("nodo_getBlockByHeight", {{"height", 16}}),
             rpc.request("/block/hash/" + retired.hash().toHex()),
             rpc.request("/tx/" + id), rpc.request("/light/tx/" + record)}) {
      require(reply.at("status") == "PRUNED" && reply.contains("error") &&
                  !reply.contains("record") && !reply.contains("proof"),
              "Retired body was exposed or reported as unknown");
    }
    for (const auto &entry : retired.records()) {
      const auto key = entry.id().toHex();
      const auto sourceKey = entry.sourceId().toHex();
      require(rpc.transaction(key).at("status") == "PRUNED" &&
                  rpc.transaction(sourceKey).at("status") == "PRUNED" &&
                  rpc.proof(key).at("status") == "PRUNED" &&
                  rpc.proof(sourceKey).at("status") ==
                      (entry.sourceTransactionId() ? "PRUNED" : "NOT_FOUND"),
              "A retired record or alias bypassed transaction or proof retention");
    }
    for (const auto &reply : {rpc.request("/block/33"), rpc.request("/block/hash/" + missing),
             rpc.transaction(missing), rpc.proof(missing), rpc.request("/tx/" + missing)}) {
      require(reply.at("status") == "NOT_FOUND", "Unknown object was reported as pruned");
    }
    require(store.lookupStats().blockReads == reads,
            "A pruned or unknown lookup opened a historical body");
    const auto headers = rpc.call("light_getHeaders", {{"fromHeight", 16}, {"maxHeaders", 2}});
    require(headers.at("verified") == true && headers.at("count") == 2 &&
                headers.at("headers")[0].at("blockHash") == retired.hash().toHex(),
            "The retention floor removed a header or its certificate");
    verifyRoutes(rpc, retained);
    require(rpc.request("/block/0").at("height") == 0, "Genesis was logically pruned");
  };

  {
    auto runtime = reload(dir);
    std::binary_semaphore entered{0}, resume{0};
    std::atomic<bool> pause{false};
    Rpc rpc(runtime, dir, [&] {
      if (pause.exchange(false)) {
        entered.release();
        require(resume.try_acquire_for(8s), "Retention reader was not released");
      }
    });
    const auto old = checkpoint(rpc, 8);
    require(old.at("snapshotStatus") == "FOUND" && old.at("snapshotAvailable") == true,
            "Archive checkpoint is unavailable");
    const auto path = HistoryStore(dir).snapshotPath(8);
    const auto saved = path.string() + ".saved";
    std::filesystem::rename(path, saved);
    const auto absent = checkpoint(rpc, 8);
    std::filesystem::rename(saved, path);
    require(absent.at("snapshotStatus") == "NOT_FOUND" && absent.at("snapshotAvailable") == false,
            "An unexplained gap was called a policy deletion");

    PruningOptions options;
    options.mode = NodeStorageMode::NORMAL;
    options.retentionBlocks = 16;
    options.retainedCheckpointSnapshots = 2;
    options.crashPoint = PruningCrashPoint::AFTER_FIRST_DELETE;
    const auto interrupted = HistoryPruningEngine::run(dir, genesis, options, now);
    require(!interrupted.success() && std::filesystem::exists(dir.pruningJournalPath()) &&
                !rpc.publish() && checkpoint(rpc, 8).contains("error") &&
                rpc.transaction(id).at("blockHeight") == 16,
            "A prepared deletion became visible before recovery");
    const auto recovered = HistoryPruningEngine::recover(dir, genesis);
    require(recovered.status == PruningRecoveryStatus::RECOVERED, recovered.reason);
    pause = true;
    auto oldQuery = std::async(std::launch::async, [&] { return rpc.proof(id); });
    const bool paused = entered.try_acquire_for(5s);
    const bool published = rpc.publish();
    resume.release();
    require(paused && published && oldQuery.get().at("verified") == true,
            "An in-flight reader lost its old retention view");
    checkNormal(rpc, *runtime.persistentChainStore());
    const auto storage = rpc.call("nodo_getStorageStatus", Json::object());
    const auto plan = rpc.call("nodo_getPruningStatus", Json::object());
    require(storage.at("mode") == "NORMAL" &&
                storage.at("pruning").at("firstRetainedHeight") == 17 &&
                storage.at("pruning").at("retentionBlocks") == 16 &&
                storage.at("pruning").at("prunedHeight") == 0 &&
                storage.at("pruning").at("bodyDeletionBlocked") == true &&
                plan.at("firstRetainedHeight") == 17 && plan.at("blockBodyPruningAllowed") == false,
            "Storage and RPC disagree about the retained window or physical deletion");
    const auto after = checkpoint(rpc, 8);
    require(after.at("checkpoint") == old.at("checkpoint") &&
                after.at("snapshotStatus") == "PRUNED" && after.at("snapshotAvailable") == false &&
                checkpoint(rpc, 24).at("snapshotStatus") == "FOUND" &&
                checkpoint(rpc, 15).at("status") == "NOT_FOUND",
            "Snapshot deletion lost the checkpoint or mislabeled other history");
  }
  {
    auto runtime = reload(dir);
    Rpc rpc(runtime, dir);
    checkNormal(rpc, *runtime.persistentChainStore());
    Rpc inferred(runtime, dir, {}, false);
    checkNormal(inferred, *runtime.persistentChainStore());
    const auto audit = Json::parse(LightClientService::transactionProofJson(runtime, id));
    require(runtime.blockchain().blockByHash(retired.hash()).has_value() &&
                runtime.blockchain().recordById(transfer(retired).id()).has_value() &&
                audit.at("verified") == true && audit.at("record").at("id") == record,
            "Audit history was physically pruned");
    PruningOptions options;
    options.mode = NodeStorageMode::NORMAL;
    options.retentionBlocks = 17;
    auto widened = HistoryPruningEngine::run(dir, genesis, options, now + 1);
    require(widened.success() && rpc.publish(), widened.reason);
    verifyRoutes(rpc, retired);
    require(rpc.request("/block/15").at("status") == "PRUNED", "Window did not widen by one");
    options.mode = NodeStorageMode::ARCHIVE;
    auto archived = HistoryPruningEngine::run(dir, genesis, options, now + 2);
    require(archived.success() && rpc.publish(), archived.reason);
    verifyRoutes(rpc, source.artifact(8).block());
    require(checkpoint(rpc, 8).at("snapshotStatus") == "PRUNED" &&
                rpc.request("/status").at("firstRetainedHeight") == 0,
            "Returning to archive mode fabricated a deleted snapshot");
  }
}

} // namespace

int main() {
  try {
    HistoryChainFixture source("indexed-rpc-source");
    for (const auto height : {4u, 8u, 12u, 32u}) {
      source.produce(height - source.height());
      checkCost(source);
      if (height == 8) publishTwoTransfers(source);
      if (height == 32) checkSuffix(source);
    }
    checkIndexRecovery(source);
    checkRetentionPublication(source);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Indexed RPC failed: " << error.what() << '\n';
    return 1;
  }
}
