#include "../common/ConsensusPhaseTestFixtures.hpp"

#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/ChainAuditor.hpp"
#include "node/FinalizationJournal.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SyncRecoveryPolicy.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using Clock = std::chrono::steady_clock;

constexpr std::int64_t kBaseTime = 1910000000;

void require(bool condition, const std::string &message) {
  if (!condition) {
    std::cerr << "BoundedHistoryStorageTests FAILED: " << message << "\n";
    std::exit(1);
  }
}

std::filesystem::path makeTempDir(const std::string &tag) {
  const auto suffix = Clock::now().time_since_epoch().count();
  const auto path = std::filesystem::temp_directory_path() /
                    ("nodo-bounded-history-" + tag + "-" +
                     std::to_string(suffix));
  std::filesystem::create_directories(path);
  return path;
}

void testTransactionalOverlayIsolationWithDiskStore() {
  const auto dirPath = makeTempDir("tx-overlay");
  const node::NodeDataDirectoryConfig dir(dirPath);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("tx-overlay-val");
  const auto userKey = test::consensusTestUserKey("tx-overlay-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "tx-overlay-genesis");
  const p2p::PeerInfo peer("tx-overlay-peer", "127.0.0.1:29910",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);

  const auto init = node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime);
  require(init.initialized(), "Data directory init failed: " + init.reason());

  node::RuntimeStorageCacheConfig tinyCache;
  tinyCache.maxCachedBlocks = 8;
  tinyCache.maxCachedBlockHashes = 16;
  tinyCache.maxCachedFinalizationRecords = 8;
  tinyCache.maxCachedValidatorSets = 4;
  tinyCache.maxCachedStateRoots = 8;
  tinyCache.maxCachedSupplyDeltas = 8;

  auto load = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer, false, tinyCache);
  require(load.loaded(), "Initial load failed: " + load.reason());
  node::NodeRuntime runtime = load.runtime();
  require(runtime.isDiskBacked(), "Loaded runtime must be disk-backed.");

  // Produce a valid block 1, then fail commitCertifiedBlock by giving a
  // bogus directory path so persistence fails after stagedRuntime mutates.
  test::admitConsensusTestTransfer(runtime, userKey, 1, kBaseTime + 1);
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, kBaseTime + 2));
  require(candidate.produced(), candidate.reason());

  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(valKey, provider);
  const auto ctx = crypto::ProtocolCryptoContext::fromNetworkName(
      genesis.networkParameters().networkName());
  const auto &set = runtime.validatorSetHistory().setAt(1);
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      1, candidate.block().hash(), candidate.block().previousHash(), 1,
      {consensus::ValidatorVoteBuilder::buildPrecommit(set, candidate.block(),
                                                       1, kBaseTime + 3, signer)},
      set, ctx.policy(), ctx.signatureProvider(), 2, 3);
  require(qc.certified(), qc.reason());

  const node::NodeDataDirectoryConfig uninitializedDir(makeTempDir("tx-uninit"));
  const auto failed = node::RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, candidate.block(), qc.certificate(), kBaseTime + 4,
      &uninitializedDir);
  require(!failed.finalized(), "Commit to uninitialized directory must fail.");

  // Neither live runtime nor on-disk store may see block 1.
  require(runtime.blockchain().size() == 1,
          "Failed commit must leave live blockchain size at 1.");
  require(runtime.blockchain().uncommittedBlockCount() == 0,
          "Live runtime must have 0 uncommitted blocks.");
  require(!runtime.blockchain().blockByHeight(1).has_value(),
          "Live runtime must not return rolled-back block 1.");
  require(runtime.persistentChainStore()->storedBlockCount() == 1,
          "Disk store must remain at genesis-only after failed commit.");
  require(runtime.persistentChainStore()->storedFinalizationRecordCount() == 0,
          "Disk finality store must remain empty after failed commit.");

  {
    const storage::HistoryWriteLock otherWriter(dir.rootPath());
    const auto busy = node::RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, candidate.block(), qc.certificate(), kBaseTime + 4, &dir);
    const auto busyReload =
        node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
    require(!busy.finalized() && !busyReload.loaded() &&
                !std::filesystem::exists(node::FinalizedBlockStore::commitJournalPath(dir)) &&
                !std::filesystem::exists(node::FinalizedBlockStore::blockFilePath(dir, 1)),
            "A second writer or recovery must stop before touching history.");
  }

  // Fail after the indices are flushed, while publishing the new snapshot.
  // The orphaned canonical file must be safe to retry at the same height.
  const auto snapshot = dir.runtimeSnapshotPath();
  const auto saved = dirPath / "saved-runtime";
  std::filesystem::rename(snapshot, saved);
  std::filesystem::create_directory(snapshot);
  const auto failedPublish = node::RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, candidate.block(), qc.certificate(), kBaseTime + 4, &dir);
  std::filesystem::remove(snapshot);
  std::filesystem::rename(saved, snapshot);
  const auto store = runtime.persistentChainStore();
  const auto oldManifest = node::NodeDataDirectory::loadManifest(dir);
  require(!failedPublish.finalized() && oldManifest.loaded() &&
              oldManifest.manifest().latestBlockHeight() == 0 &&
              runtime.blockchain().size() == 1 &&
              store->storedBlockCount() == 1 &&
              store->storedFinalizationRecordCount() == 0 &&
              !store->loadSupplyDelta(1) && !store->loadStateRoot(1),
          "Failed publication must roll all history indices back to genesis.");

  // A nonempty directory at the mempool entry prevents cleanup after
  // publication. The journal must survive and the new tip must stay live.
  std::filesystem::path pending;
  for (const auto &record : candidate.block().records()) {
    if (const auto id = record.sourceTransactionId()) {
      pending = node::PersistentMempoolStore::transactionFilePath(dir, *id);
      break;
    }
  }
  require(!pending.empty(), "Expected a transfer in the finalized candidate.");
  std::filesystem::create_directories(pending / "busy");
  // A retry need not reuse the previous finalization timestamp.
  const auto ok = node::RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, candidate.block(), qc.certificate(), kBaseTime + 5, &dir);
  require(ok.finalized(), "Valid commit failed: " + ok.reason());
  require(runtime.blockchain().size() == 2, "Blockchain must advance to size 2.");
  require(runtime.blockchain().uncommittedBlockCount() == 0,
          "Committed overlays must be flushed.");
  require(runtime.persistentChainStore()->storedBlockCount() == 2,
          "Disk store must hold genesis + block 1.");
  const auto journal = node::FinalizedBlockStore::commitJournalPath(dir);
  const auto published = node::NodeDataDirectory::loadManifest(dir);
  require(ok.reason().find("Maintenance failed") != std::string::npos &&
              published.loaded() && published.manifest().latestBlockHeight() == 1 &&
              std::filesystem::exists(journal),
          "Failed maintenance must retain both published tip and recovery journal.");
  std::filesystem::remove(pending / "busy");
  std::filesystem::remove(pending);
  storage::AtomicFile::writeTextFile(pending, "cleanup pending");

  const auto streamed =
      node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(!std::filesystem::exists(journal) && !std::filesystem::exists(pending),
          "Reload must complete pending maintenance for the published block.");
  require(streamed.loaded() && streamed.loadedBlockCount() == 1 &&
              streamed.loadedArtifacts().empty(),
          "Normal reload must release verified artifacts.");
  require(!node::ChainAuditor::auditLoadedRuntimeDevMode(streamed).passed(),
          "A full artifact audit must reject a streaming-only load.");

  std::filesystem::remove_all(uninitializedDir.rootPath());
  std::filesystem::remove_all(dirPath);
}

void testBoundedValidatorSetHistoryAcrossManyEpochs() {
  const auto dirPath = makeTempDir("valset-epochs");
  auto store = std::make_shared<storage::PersistentChainStore>(
      dirPath / "store", /*durableSync=*/false);

  core::ValidatorSetHistory history;
  history.attachBackingStore(store, /*maxCachedSets=*/16);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("valset-hist-key");
  const std::string valAddr =
      crypto::AddressDerivation::deriveFromPublicKey(valKey.publicKey()).value();
  constexpr std::uint64_t kEpochs = 250;
  constexpr std::uint64_t kEpochLen = 100;

  for (std::uint64_t epoch = 0; epoch < kEpochs; ++epoch) {
    core::ValidatorRegistrationRecord rec(
        valAddr, valKey, 1, "v-epoch-" + std::to_string(epoch), kBaseTime);
    core::ValidatorRegistryEntry entry(
        rec, core::ValidatorRegistrationStatus::ACTIVE, kBaseTime,
        1000000 + epoch * 1000, 0, 0, valAddr);
    core::ValidatorRegistry reg;
    require(reg.restoreEntry(entry), "Validator registration failed.");
    const std::uint64_t startH = epoch * kEpochLen + 1;
    for (std::uint64_t offset = 0; offset < kEpochLen; ++offset) {
      require(history.recordSet(startH + offset, reg),
              "recordSet failed at height " + std::to_string(startH + offset));
    }
    history.flushToBackingStore();
    require(history.inMemorySetCount() <= 16,
            "ValidatorSetHistory in-memory cache exceeded bound 16.");
  }
  store->setDurableSync(true);
  store->sync();

  require(history.totalChangeCount() == kEpochs,
          "Expected 250 distinct validator set changes.");
  require(history.inMemorySetCount() <= 16,
          "In-memory validator sets must stay <= 16.");
  require(history.isValid(), "Disk-backed ValidatorSetHistory must validate.");
  require(history.changesOnlyAtBoundaries(kEpochLen),
          "Boundary check must pass across all 250 disk-backed epochs.");

  // Verify exact historical lookups from earliest, middle, and latest epochs.
  require(history.setAt(1).totalConsensusWeight() ==
              core::ValidatorRegistry::consensusWeightFromStake(1000000),
          "Epoch 0 validator weight mismatch.");
  require(history.setAt(50).totalConsensusWeight() ==
              core::ValidatorRegistry::consensusWeightFromStake(1000000),
          "Epoch 0 mid-height validator weight mismatch.");
  require(history.setAt(125 * kEpochLen + 42).totalConsensusWeight() ==
              core::ValidatorRegistry::consensusWeightFromStake(1000000 +
                                                                125 * 1000),
          "Epoch 125 validator weight mismatch.");
  require(history.setAt((kEpochs - 1) * kEpochLen + 99).totalConsensusWeight() ==
              core::ValidatorRegistry::consensusWeightFromStake(
                  1000000 + (kEpochs - 1) * 1000),
          "Latest epoch validator weight mismatch.");
  require(history.inMemorySetCount() <= 16,
          "Lookups must never grow ValidatorSetHistory cache above bound.");

  std::filesystem::remove_all(dirPath);
}

void testCrashRecoveryTruncatesUncommittedStoreTail() {
  const auto dirPath = makeTempDir("crash-recovery");
  const node::NodeDataDirectoryConfig dir(dirPath);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("crash-val");
  const auto userKey = test::consensusTestUserKey("crash-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "crash-genesis");
  const p2p::PeerInfo peer("crash-peer", "127.0.0.1:29911",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Init failed.");
  {
    storage::PersistentChainStore partial(dir.chainStoreDirectoryPath());
    partial.clearBlocks();
    partial.putStateRoot(1, genesis.deterministicId());
  }
  auto loaded =
      node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, false);
  require(loaded.loaded(), loaded.reason());
  node::NodeRuntime runtime = loaded.runtime();
  require(!runtime.persistentChainStore()->loadStateRoot(1),
          "Recovery must truncate other indices even without a genesis row.");

  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(valKey, provider);
  const auto ctx = crypto::ProtocolCryptoContext::fromNetworkName(
      genesis.networkParameters().networkName());

  for (std::uint64_t h = 1; h <= 12; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    const auto cand = consensus::BlockProductionPhase::produce(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 1));
    require(cand.produced(), cand.reason());
    const auto &set = runtime.validatorSetHistory().setAt(h);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        h, cand.block().hash(), cand.block().previousHash(), 1,
        {consensus::ValidatorVoteBuilder::buildPrecommit(set, cand.block(), 1,
                                                         now + 2, signer)},
        set, ctx.policy(), ctx.signatureProvider(), 2, 3);
    require(qc.certified(), qc.reason());
    const auto commit = node::RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, cand.block(), qc.certificate(), now + 3, &dir);
    require(commit.finalized(), commit.reason());
  }

  // Simulate an interrupted commit at height 13: write block 13 into the
  // indexed store AND a pending commit journal, leaving manifest.nodo at 12.
  const core::Block phantomBlock(
      13, core::BlockParent::block(runtime.blockchain().latestBlock().hash()),
      runtime.blockchain().latestBlock().records(), kBaseTime + 200,
      crypto::sha256("phantom-state"), crypto::sha256("phantom-receipts"));
  runtime.persistentChainStore()->putBlock(phantomBlock);
  runtime.persistentChainStore()->putStateRoot(13, *phantomBlock.stateRoot());
  storage::AtomicFile::writeTextFile(
      node::FinalizedBlockStore::commitJournalPath(dir),
      node::FinalizationJournal::serialize(13, phantomBlock.hash(),
                                           *phantomBlock.stateRoot(), {}));
  require(runtime.persistentChainStore()->highestStoredBlockHeight() == 13,
          "Phantom block 13 should exist before recovery.");

  // Reload must recover interrupted commit, truncate phantom height 13, and
  // validate cleanly at height 12.
  const auto recovered =
      node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, false);
  require(recovered.loaded(), "Crash recovery reload failed: " + recovered.reason());
  require(recovered.manifest().latestBlockHeight() == 12,
          "Recovered manifest must stay at height 12.");
  require(recovered.runtime().blockchain().size() == 13,
          "Recovered chain must have genesis + 12 blocks.");
  require(recovered.runtime().persistentChainStore()->highestStoredBlockHeight() ==
              12,
          "Indexed chain store must truncate phantom height 13 on recovery.");
  require(!recovered.runtime().blockchain().blockByHash(phantomBlock.hash()).has_value(),
          "Phantom block hash must be purged from hash index.");
  require(recovered.runtime().isHistoryValid(),
          "Recovered runtime must pass full history audit.");
  auto store = recovered.runtime().persistentChainStore();
  require(store->verifyLookupIndexes(), "Interrupted append left invalid lookup indexes.");

  // A locally valid body with its own valid hashes is not enough. Change an
  // interior block while preserving both ends of the prefix and the tip QC.
  std::vector<core::Block> suffix;
  for (std::uint64_t h = 5; h <= 12; ++h) {
    suffix.push_back(store->loadBlockByHeight(h).value());
  }
  const auto original = suffix.front();
  suffix.front() = core::Block(5, core::BlockParent::block(original.previousHash()),
      original.records(), original.timestamp(), crypto::sha256("different-state"),
      original.receiptsRoot());
  store->truncateBlocksAfterHeight(4);
  store->putBlocks(suffix);
  store->sync();
  require(store->verifyLookupIndexes(), "The test requires structurally consistent indexes.");
  storage::AtomicFile::removeDurable(dir.chainStoreDirectoryPath() / "records.hashidx");
  for (int retry = 0; retry < 2; ++retry) {
    const auto broken = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, false);
    require(!broken.loaded() &&
                !std::filesystem::exists(dir.chainStoreDirectoryPath() / "indices.clean"),
            "Index repair must not authenticate a disconnected prefix, even after restart.");
  }

  std::filesystem::remove_all(dirPath);
}

void testProgressiveHistoryMemoryPerformanceIntegrityAuditAndSync() {
  const auto dirPath = makeTempDir("progressive");
  const node::NodeDataDirectoryConfig dir(dirPath);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("prog-val");
  const auto userKey = test::consensusTestUserKey("prog-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "progressive-genesis");
  const p2p::PeerInfo peer("prog-peer", "127.0.0.1:29912",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Progressive init failed.");

  node::RuntimeStorageCacheConfig tightCaps;
  tightCaps.maxCachedBlocks = 16;
  tightCaps.maxCachedBlockHashes = 32;
  tightCaps.maxCachedFinalizationRecords = 16;
  tightCaps.maxCachedValidatorSets = 8;
  tightCaps.maxCachedStateRoots = 16;
  tightCaps.maxCachedSupplyDeltas = 16;

  auto initialLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer, false, tightCaps);
  require(initialLoad.loaded(), initialLoad.reason());
  node::NodeRuntime runtime = initialLoad.runtime();
  runtime.mutableStatePruner() = core::StatePruner(16);
  runtime.mutableStatePruner().attachBackingStore(
      runtime.persistentChainStore(), tightCaps.maxCachedStateRoots);

  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(valKey, provider);
  const auto ctx = crypto::ProtocolCryptoContext::fromNetworkName(
      genesis.networkParameters().networkName());

  constexpr std::uint64_t kMaxHeight = 320;
  std::vector<crypto::Hash256> blockHashes(kMaxHeight + 1);
  std::vector<crypto::Hash256> stateRoots(kMaxHeight + 1);
  blockHashes[0] = runtime.blockchain().genesisBlock().hash();

  auto checkBoundsAndLookups = [&](std::uint64_t height) {
    const auto stats = runtime.storageMemoryStats();
    require(stats.diskBacked, "Runtime must stay disk-backed.");
    require(stats.uncommittedBlocks == 0, "Uncommitted blocks must be 0.");
    require(stats.cachedBlocks <= tightCaps.maxCachedBlocks,
            "Block cache exceeded bound at height " + std::to_string(height));
    require(stats.cachedHashes <= tightCaps.maxCachedBlockHashes,
            "Hash cache exceeded bound at height " + std::to_string(height));
    require(stats.uncommittedFinalizationRecords == 0 &&
                stats.cachedFinalizationRecords <=
                    tightCaps.maxCachedFinalizationRecords,
            "Finalization cache exceeded bound at height " +
                std::to_string(height));
    require(stats.uncommittedValidatorSets == 0 &&
                stats.cachedValidatorSets <= tightCaps.maxCachedValidatorSets,
            "Validator-set cache exceeded bound at height " +
                std::to_string(height));
    require(stats.statePrunerWindowSize <= 17 &&
                stats.cachedHistoricalStateRoots <=
                    tightCaps.maxCachedStateRoots,
            "State root cache exceeded bound at height " +
                std::to_string(height));
    require(stats.uncommittedSupplyDeltas == 0 &&
                stats.cachedSupplyDeltas <= tightCaps.maxCachedSupplyDeltas,
            "Supply delta cache exceeded bound at height " +
                std::to_string(height));

    // Verify cold historical lookups (height 0, 1, mid, tip) by height AND hash.
    const std::uint64_t mid = height / 2;
    for (std::uint64_t probe : {std::uint64_t{0}, std::uint64_t{1}, mid, height}) {
      const auto byH = runtime.blockchain().blockByHeight(probe);
      require(byH.has_value() && byH->hash() == blockHashes[probe],
              "Height lookup mismatch at " + std::to_string(probe));
      const auto byHash = runtime.blockchain().blockByHash(blockHashes[probe]);
      require(byHash.has_value() && byHash->index() == probe,
              "Hash lookup mismatch at " + std::to_string(probe));
      if (probe >= 1) {
        const auto fin =
            runtime.finalizationRegistry().findRecordForHeight(probe);
        require(fin.has_value() && fin->blockHash() == blockHashes[probe],
                "Finalization record lookup mismatch at " +
                    std::to_string(probe));
        const auto root =
            runtime.statePruner().loadHistoricalStateRoot(probe);
        require(root.has_value() && *root == stateRoots[probe],
                "Historical state root lookup mismatch at " +
                    std::to_string(probe));
        const auto delta = runtime.supplyState().deltaAtHeight(probe);
        require(delta.has_value() && delta->blockHash() == blockHashes[probe],
                "SupplyDelta lookup mismatch at " + std::to_string(probe));
      }
    }

    // Re-check bounds AFTER cold lookups to prove evictions keep caches capped.
    const auto afterStats = runtime.storageMemoryStats();
    require(afterStats.cachedBlocks <= tightCaps.maxCachedBlocks &&
                afterStats.cachedFinalizationRecords <=
                    tightCaps.maxCachedFinalizationRecords &&
                afterStats.cachedSupplyDeltas <=
                    tightCaps.maxCachedSupplyDeltas,
            "Caches must remain bounded after historical lookups.");
  };

  for (std::uint64_t h = 1; h <= kMaxHeight; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    const auto cand = consensus::BlockProductionPhase::produce(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 1));
    require(cand.produced(), cand.reason());
    const auto &set = runtime.validatorSetHistory().setAt(h);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        h, cand.block().hash(), cand.block().previousHash(), 1,
        {consensus::ValidatorVoteBuilder::buildPrecommit(set, cand.block(), 1,
                                                         now + 2, signer)},
        set, ctx.policy(), ctx.signatureProvider(), 2, 3);
    require(qc.certified(), qc.reason());
    const auto commit = node::RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, cand.block(), qc.certificate(), now + 3, &dir);
    require(commit.finalized(),
            "Commit failed at height " + std::to_string(h) + ": " +
                commit.reason());
    blockHashes[h] = commit.block().hash();
    stateRoots[h] = commit.postStateRoot();

    if (h == 40 || h == 100 || h == 200 || h == kMaxHeight) {
      checkBoundsAndLookups(h);
      if (h >= 40) {
        require(!runtime.statePruner().hasStateRoot(1),
                "StatePruner recent window must prune old roots.");
        require(runtime.statePruner().loadHistoricalStateRoot(1) ==
                    stateRoots[1],
                "Persisted state root for block 1 must remain retrievable.");
      }
    }
  }

  // Full historical validation across all 320 disk-backed blocks.
  require(runtime.isHistoryValid(),
          "Full historical validation must pass on 320-block disk-backed chain.");
  require(runtime.blockchain().blockCacheStats().evictions > 0,
          "Block LRU cache must have evicted older blocks.");

  // Verify bounded restart/reload (without retaining all artifacts in memory).
  const auto reloaded = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer, /*retainLoadedArtifacts=*/false, tightCaps);
  require(reloaded.loaded(), "Reload failed: " + reloaded.reason());
  require(reloaded.loadedArtifacts().empty(),
          "retainLoadedArtifacts=false must not keep all artifacts in RAM.");
  require(reloaded.manifest().latestBlockHeight() == kMaxHeight,
          "Reloaded manifest height mismatch.");
  require(reloaded.runtime().blockchain().latestBlock().hash() ==
              blockHashes[kMaxHeight],
          "Reloaded tip hash mismatch.");
  require(reloaded.runtime().storageMemoryStats().cachedBlocks <=
              tightCaps.maxCachedBlocks,
          "Reloaded runtime block cache exceeded cap.");

  // Full ChainAuditor verification over the disk-backed directory.
  const auto auditLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer, /*retainLoadedArtifacts=*/true, tightCaps);
  require(auditLoad.loaded(), "Audit reload failed: " + auditLoad.reason());
  const auto audit = node::ChainAuditor::auditLoadedRuntimeDevMode(auditLoad);
  require(audit.passed(), "ChainAuditor failed: " + audit.reason());

  // Verify sync policy & batch sync serving from the disk-backed chain.
  const node::NetworkBlockSyncRequest syncReq(
      "lagging-peer",
      node::BlockLocator(1, 16, {blockHashes[0]}), kBaseTime + 99999);
  const auto serveDecision = node::SyncRecoveryPolicy::evaluateServeRequest(
      syncReq, "lagging-peer", runtime.blockchain(), 16);
  require(serveDecision.accepted(),
          "Sync serve request from disk-backed chain must be accepted: " +
              serveDecision.reason());
  require(serveDecision.fromHeight() == 1 &&
              serveDecision.maxItems() ==
                  node::NODO_PERSISTENT_SYNC_MAX_BLOCK_BATCH,
          "Sync serve window mismatch.");

  // Sync blocks 1..3 from the disk-backed chain to a fresh lagging node.
  const auto lagPath = makeTempDir("progressive-lag");
  const node::NodeDataDirectoryConfig lagDir(lagPath);
  const p2p::PeerInfo lagPeer("lag-peer", "127.0.0.1:29913",
                              genesis.networkParameters().protocolVersion(), 0,
                              kBaseTime);
  require(node::NodeDataDirectory::initialize(lagDir, genesis, lagPeer, kBaseTime)
              .initialized(),
          "Lagging node init failed.");
  auto lagLoaded = node::RuntimeStateLoader::loadFromDataDirectory(
      lagDir, genesis, lagPeer, false, tightCaps);
  require(lagLoaded.loaded(), lagLoaded.reason());
  node::NodeRuntime lagRuntime = lagLoaded.runtime();
  node::PersistentSyncCheckpoint lagCheckpoint(
      node::PersistentSyncCheckpoint::SCHEMA_VERSION, 0, blockHashes[0],
      lagLoaded.manifest().latestStateRoot(),
      node::PersistentSyncStatus::COMPLETE, lagPeer.peerId(), kBaseTime);
  for (std::uint64_t sh = 1; sh <= 3; ++sh) {
    const auto blk = runtime.blockchain().blockByHeight(sh);
    const auto fin = runtime.finalizationRegistry().findRecordForHeight(sh);
    require(blk.has_value() && fin.has_value() && blk->stateRoot().has_value(),
            "Source disk-backed block/finality missing at sync height " +
                std::to_string(sh));
    const node::PersistentBlockSyncItem item(
        sh, blk->hash(), blk->previousHash(), blk->encode(), *blk->stateRoot(),
        kBaseTime + 100000, fin->encode());
    const node::PersistentBlockSyncBatch batch(
        peer.peerId(), sh, sh, {item}, kBaseTime + 100000);
    const auto syncRes =
        node::PersistentBlockStateSyncApplier::importFinalizedBatch(
            lagCheckpoint, batch, lagRuntime, lagDir, nullptr,
            kBaseTime + 100000);
    require(syncRes.applied() && syncRes.checkpoint().has_value(),
            "Disk-backed sync apply failed at height " + std::to_string(sh) +
                ": " + syncRes.reason());
    lagCheckpoint = *syncRes.checkpoint();
  }
  require(lagRuntime.blockchain().latestBlock().index() == 3 &&
              lagRuntime.blockchain().latestBlock().hash() == blockHashes[3],
          "Lagging node did not converge to synced disk-backed blocks.");
  require(lagRuntime.isDiskBacked() &&
              lagRuntime.storageMemoryStats().uncommittedBlocks == 0,
          "Synced lagging node must flush its disk store overlays.");
  std::filesystem::remove_all(lagPath);

  std::filesystem::remove_all(dirPath);
}

} // namespace

int main() {
  testTransactionalOverlayIsolationWithDiskStore();
  testBoundedValidatorSetHistoryAcrossManyEpochs();
  testCrashRecoveryTruncatesUncommittedStoreTail();
  testProgressiveHistoryMemoryPerformanceIntegrityAuditAndSync();
  std::cout << "BoundedHistoryStorageTests passed.\n";
  return 0;
}
