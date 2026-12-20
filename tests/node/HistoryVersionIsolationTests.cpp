#include "../common/AuthenticatedCheckpointFixture.hpp"
#include "../common/HistoryChainFixture.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/FinalizedSupplyAudit.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeMonetaryReportService.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using test::require;
using Store = std::shared_ptr<storage::PersistentChainStore>;
constexpr std::int64_t kTime = 1'910'000'000;

struct Scratch {
  std::filesystem::path path = std::filesystem::temp_directory_path() /
      ("nodo-history-versions-" +
       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));

  Scratch() {
    require(std::filesystem::create_directory(path), "Expected a new workspace");
  }
  ~Scratch() {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
  }
};

void testValidatorWindows(const Store &store, const core::ValidatorRegistry &initial,
                          const std::string &address) {
  core::ValidatorSetHistory history;
  auto current = initial;
  for (std::uint64_t h = 1; h <= 8; ++h) {
    if (h % 2 == 1) {
      require(current.updateStake(address, 2'000'000 + h * 1'000, kTime + h).success(),
              "Expected a validator change");
    }
    require(history.recordSet(h, current), "Failed to stage validator history");
  }
  const auto original = history;
  history.attachBackingStore(store, 1);
  require(store->storedValidatorSetChangeCount() == 0, "Attach must not publish sets");
  history.flushToBackingStore();
  const auto &first = history.setAt(1);
  const auto &third = history.setAt(3);
  const auto fifth = history.setAtShared(5);
  require(history.cachedSetCount() == 1 && first.encode() == original.setAt(1).encode() &&
              third.encode() == original.setAt(3).encode() &&
              fifth->encode() == original.setAt(5).encode(),
          "A previously read set must outlive LRU eviction");
  const auto before = history;
  history.attachBackingStore(store, 0);
  require(history.maxCachedSets() == 0 && before.maxCachedSets() == 1,
          "A copy must own its cache policy");
  require(history.recordSet(9, first), "Failed to append a staged set");
  const auto window = history.windowFrom(4);
  require(window.firstRecordedHeight() == 4 && window.highestRecordedHeight() == 9 &&
              window.totalChangeCount() == 4 && window.changesOnlyAtBoundaries(2),
          "A mid-epoch window must include the exact persisted and staged suffix");
  for (std::uint64_t h = 4; h <= 9; ++h) {
    require(window.setAt(h).encode() == history.setAt(h).encode(),
            "The restored suffix must match every source height");
  }
  history.flushToBackingStore();
  require(!before.hasSet(9) && before.recordedChanges().size() == 4 &&
              before.serialize() == original.serialize() && history.cachedSetCount() == 0,
          "A later flush must leave the original history unchanged");
  store->truncateValidatorSetChangesAfterHeight(7);
  require(!history.isValid() && before.isValid(),
          "Audit must detect a missing tip even if retained in memory");
}

void testSupplyAndRoots(const Store &store) {
  const auto amount = utils::Amount::fromRawUnits(100);
  auto delta = [&](std::uint64_t height) {
    return economics::SupplyDelta(height, crypto::sha256(std::to_string(height)), 1,
                                  amount, {}, {}, amount, {}, {});
  };
  node::RuntimeSupplyState supply(amount);
  core::StatePruner roots(0);
  // A snapshot may start at a nonzero offset. Its first local delta is 41.
  for (std::uint64_t h = 41; h <= 80; ++h) {
    supply.applyFinalizedDelta(delta(h));
    roots.recordStateRoot(h, delta(h).blockHash());
  }
  supply.attachBackingStore(store, 1);
  roots.attachBackingStore(store, 1);
  require(roots.cachedWindowSize() == 1 && roots.uncommittedCount() == 40 &&
              roots.loadHistoricalStateRoot(41) == delta(41).blockHash() &&
              !store->loadStateRoot(41) && !store->loadSupplyDelta(41),
          "Migration must shrink the hot window without publishing staged history");
  supply.flushToBackingStore();
  roots.flushToBackingStore();
  const auto priorSupply = supply;
  const auto priorRoots = roots;
  supply.applyFinalizedDelta(delta(81));
  roots.recordStateRoot(81, delta(81).blockHash());
  require(priorSupply.finalizedDeltas().size() == 40 &&
              supply.finalizedDeltas().size() == 41 && !priorRoots.hasStateRoot(81),
          "A staged suffix must be visible only to its own version");
  supply.flushToBackingStore();
  roots.flushToBackingStore();
  require(supply.deltaAtHeight(81).has_value() && !priorSupply.deltaAtHeight(81) &&
              !priorRoots.loadHistoricalStateRoot(81) &&
              priorSupply.finalizedDeltas().size() == 40 && !priorSupply.deltaAtHeight(40),
          "Later disk writes must not extend a previous snapshot");
  require(roots.cachedWindowSize() == 1 &&
              roots.loadHistoricalStateRoot(41) == delta(41).blockHash() &&
              roots.loadHistoricalStateRoot(80) == delta(80).blockHash() &&
              roots.historicalCacheSize() == 1,
          "Cold root lookups must preserve both bounds");
  bool rejected = false;
  try {
    supply.applyFinalizedDelta(delta(83));
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected && supply.finalizedDeltaCount() == 41,
          "A skipped height cannot be hidden by equal supply values");
  store->truncateSupplyDeltasAfterHeight(80);
  rejected = false;
  try {
    (void)supply.finalizedDeltas();
  } catch (const std::runtime_error &) {
    rejected = true;
  }
  require(rejected && priorSupply.finalizedDeltas().size() == 40,
          "A warm cache must not hide incomplete persisted supply history");
  store->truncateStateRootsAfterHeight(78);
  rejected = false;
  try {
    (void)roots.loadHistoricalStateRoot(79);
  } catch (const std::runtime_error &) {
    rejected = true;
  }
  require(rejected, "A known contiguous prefix cannot silently lose a root");
}

void testCheckpointWindows(const std::filesystem::path &folder,
                           const core::ValidatorRegistry &initial,
                           const std::string &address) {
  // The accountability window starts mid-epoch and spans the checkpoint.
  // The next real epoch starts at height 45, regardless of where we opened.
  constexpr std::uint64_t firstSet = 38, base = 42, tip = 46;
  const auto path = folder / "checkpoint-store";
  const auto amount = utils::Amount::fromRawUnits(111);
  auto delta = [&](std::uint64_t h) {
    return economics::SupplyDelta::noOp(h, crypto::sha256(std::to_string(h)), 1, amount);
  };
  auto next = initial;
  require(next.updateStake(address, 2'000'000, kTime + 10).success(),
          "Expected a validator change at the next epoch");
  {
    auto store = std::make_shared<storage::PersistentChainStore>(path, false);
    core::ValidatorSetHistory sets;
    sets.attachBackingStore(store, 1);
    for (auto h = firstSet; h <= tip + 1; ++h) {
      require(sets.recordSet(h, h < 45 ? initial : next),
              "Failed to record the retained validator window");
    }
    sets.flushToBackingStore();
    node::RuntimeSupplyState supply(amount, base);
    supply.attachBackingStore(store, 0);
    core::StatePruner roots(1);
    roots.attachBackingStore(store, 0);
    roots.recordStateRoot(base, delta(base).blockHash());
    bool rejected = false;
    try {
      supply.applyFinalizedDelta(delta(base + 2));
    } catch (const std::invalid_argument &) {
      rejected = true;
    }
    require(rejected && !supply.finalizedDeltaCount(),
            "The first post-checkpoint delta cannot skip the immediate successor");
    for (auto h = base + 1; h <= tip; ++h) {
      supply.applyFinalizedDelta(delta(h));
      roots.recordStateRoot(h, delta(h).blockHash());
    }
    roots.flushToBackingStore();
    supply.flushToBackingStore();
    store->sync();
  }
  auto store = std::make_shared<storage::PersistentChainStore>(path, false);
  auto prefix = core::ValidatorSetHistory::openFromBackingStore(store, base + 1, 0, firstSet);
  const auto sets = core::ValidatorSetHistory::openFromBackingStore(store, tip + 1, 0, firstSet);
  require(prefix && sets && prefix->isValid() && prefix->isLatestChangeValid(4) &&
              prefix->totalChangeCount() == 1 && prefix->recordSet(base + 1, initial) &&
              !prefix->hasSet(base + 2) && !sets->hasSet(firstSet - 1) &&
              sets->changesOnlyAtBoundaries(4) && sets->isLatestChangeValid(4) &&
              sets->firstRecordedHeight() == firstSet && sets->totalChangeCount() == 2 &&
              sets->setAt(44).encode() == initial.encode() &&
              sets->setAt(45).encode() == next.encode() &&
              !core::ValidatorSetHistory::openFromBackingStore(store, tip + 1, 0, base + 1),
          "A mid-epoch seed must not shift activations or reveal later validator sets");
  const auto boundary = node::RuntimeSupplyState::openFromBackingStore(store, amount, base, 0, base);
  const auto partial = node::RuntimeSupplyState::openFromBackingStore(store, amount, tip - 1, 0, base);
  const auto roots = core::StatePruner::openFromBackingStore(store, tip - 1, 1, 0, base);
  require(boundary && partial && roots && boundary->baseHeight() == base &&
              boundary->latestSupply() == amount && boundary->initialSupply() == amount &&
              !boundary->finalizedDeltaCount() && !boundary->deltaAtHeight(base + 1) &&
              store->lowestStoredSupplyHeight() == base + 1 &&
              partial->finalizedDeltaCount() == 3 && !partial->deltaAtHeight(base) &&
              !partial->deltaAtHeight(tip) && partial->finalizedDeltas().front().blockHeight() == base + 1 &&
              roots->prunedCount() == 2 && roots->cachedWindowSize() == 2 &&
              roots->loadHistoricalStateRoot(base) == delta(base).blockHash() &&
              !roots->loadHistoricalStateRoot(tip) && !roots->loadHistoricalStateRoot(base - 1),
          "Roots include the checkpoint, while monetary deltas start after it");
  require(!node::RuntimeSupplyState::openFromBackingStore(store, amount, tip, 0, base - 1) &&
              !node::RuntimeSupplyState::openFromBackingStore(
                  store, utils::Amount::fromRawUnits(112), tip, 0, base),
          "The first delta must agree with the declared checkpoint height and supply");

  // The state cursor is back at B while all index rows through T already
  // exist. Replaying the suffix may cross a validator activation.
  auto catchUpRoots = core::StatePruner::openFromBackingStore(store, base, 0, 0, base);
  auto catchUpSupply = *boundary;
  auto catchUpSets = *prefix;
  require(catchUpRoots && !catchUpRoots->loadHistoricalStateRoot(base + 1),
          "The restored root cursor must hide later rows");
  for (auto h = base + 1; h <= tip; ++h) {
    catchUpSupply.applyFinalizedDelta(delta(h));
    catchUpRoots->recordStateRoot(h, delta(h).blockHash());
    require(catchUpSets.recordSet(h + 1, h + 1 < 45 ? initial : next),
            "Could not replay the validator set across an epoch");
    catchUpSupply.flushToBackingStore();
    catchUpRoots->flushToBackingStore();
    catchUpSets.flushToBackingStore();
  }
  require(catchUpSupply.finalizedDeltas().size() == tip - base &&
              catchUpRoots->loadHistoricalStateRoot(base) == delta(base).blockHash() &&
              catchUpSets.serialize() == sets->serialize() &&
              store->storedValidatorSetChangeCount() == 2 &&
              store->storedStateRootCount() == tip - base + 1 &&
              store->storedSupplyDeltaCount() == tip - base && !prefix->hasSet(tip) &&
              !boundary->deltaAtHeight(tip),
          "Replaying a lagging state cursor must preserve physical rows and prior views");

  // Equal totals are insufficient if an extra pre-checkpoint row masks a hole.
  store->clearSupplyDeltas();
  store->putSupplyDelta(delta(base));
  store->putSupplyDelta(delta(base + 1));
  store->putSupplyDelta(delta(base + 3));
  store->putSupplyDelta(delta(tip));
  require(!node::RuntimeSupplyState::openFromBackingStore(store, amount, tip, 0, base),
          "An unrelated row cannot stand in for a missing delta");
}

void testStreamedReport(const std::filesystem::path &folder) {
  const auto store = std::make_shared<storage::PersistentChainStore>(
      folder / "report-store", false);
  core::StatePruner sparse(0);
  sparse.attachBackingStore(store, 0);
  sparse.recordStateRoot(1, crypto::sha256("root-1"));
  sparse.recordStateRoot(3, crypto::sha256("root-3"));
  sparse.flushToBackingStore();
  require(sparse.loadHistoricalStateRoot(1) == crypto::sha256("root-1") &&
              !sparse.loadHistoricalStateRoot(2),
          "Sparse root history must preserve intentional gaps");
  const auto policy = economics::MonetaryPolicy::localnetDefault(
      "stream-report", utils::Amount::fromRawUnits(800'000));
  node::RuntimeSupplyState supply(policy.initialSupply());
  supply.attachBackingStore(store, 1);
  economics::BurnHistory burns;
  for (std::uint64_t h = 1; h <= 41; ++h) {
    const auto id = crypto::sha256("burn-" + std::to_string(h));
    const auto fee = utils::Amount::fromRawUnits(2);
    const economics::BurnRecord burn(id, h, 0, "fee_pool", fee,
                                     economics::BurnType::FEE_BURN);
    burns.add(burn);
    const auto before = supply.latestSupply();
    const auto after = utils::Amount::fromRawUnits(before.rawUnits() - 2);
    supply.applyFinalizedDelta(economics::SupplyDelta(
        h, crypto::sha256(std::to_string(h)), 0, before, {}, fee, after, {}, {burn}));
    if (h == 40) {
      supply.flushToBackingStore();
    }
  }
  const auto expected = economics::EpochMonetaryReport::fromDeltas(
      policy, 0, 1, 41, supply.finalizedDeltas());
  economics::EpochMonetaryReport report;
  const auto audit =
      node::FinalizedSupplyAudit::auditAndRebuildReport(policy, supply, burns, report);
  const auto written =
      node::RuntimeMonetaryReportService::buildAndPersistFromRuntime(
          policy, supply, 0, folder / "report.txt");
  require(audit.passed() && audit.deltaCount() == 41 &&
              report.burnRecordCount() == 41 && report.totalBurned().rawUnits() == 82 &&
              report.serialize() == expected.serialize() && written.succeeded() &&
              written.report().serialize() == expected.serialize() &&
              supply.cachedDeltaCount() == 0 && supply.uncommittedDeltaCount() == 1,
          "Streaming the persisted prefix and overlay must preserve report fields");
  require(supply.deltaAtHeight(40).has_value(), "Failed to populate the LRU");
  store->truncateSupplyDeltasAfterHeight(39);
  const auto failed =
      node::FinalizedSupplyAudit::auditAndRebuildReport(policy, supply, burns, report);
  const auto path = folder / "partial.txt";
  const auto rejected =
      node::RuntimeMonetaryReportService::buildAndPersistFromRuntime(
          policy, supply, 0, path);
  require(!failed.passed() && failed.failedBlockHeight() == 40 &&
              !report.isValid() && !rejected.succeeded() &&
              !std::filesystem::exists(path),
          "An incomplete prefix must fail audit and prevent report publication");
}

void testFinality(const Store &store, node::NodeRuntime runtime,
                  const crypto::KeyPair &validator, const crypto::KeyPair &user) {
  consensus::BlockFinalizationRegistry records;
  records.attachBackingStore(store, 1);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validator, provider);
  const auto empty = records;
  for (std::uint64_t h = 1; h <= 4; ++h) {
    const auto now = kTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, user, h, now);
    const auto result = node::RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 2), signer);
    require(result.finalized(), result.reason());
    require(records.registerFinalizedBlock(result.finalizedRecord()).registered(),
            "Finalization must stage the record");
    records.flushToBackingStore();
  }
  const auto *pinned = records.recordForHeight(1);
  require(pinned && records.findRecordForHeight(2) && records.findRecordForHeight(3) &&
              pinned->blockIndex() == 1 && !empty.hasFinalizedHeight(1) &&
              records.cachedRecordCount() == 1 && records.isValid(),
          "Eviction must preserve borrowed finality and the original empty version");

  test::HistoryChainFixture source("finality-version-isolation");
  source.produce(10);
  const node::HistoryStore archive(source.directory());
  const auto cp = archive.loadCheckpoint(8).value();
  const auto bytes = archive.loadSnapshotBytes(
      8, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  const auto anchor = node::AuthenticatedReplayBase::verify(
      source.genesis(), {8, cp.checkpointId()}, cp, bytes,
      cp.fields().blockTimestamp + 1, source.artifact(8).block().header())->header();
  const auto ninth = source.artifact(9).finalizedRecord();
  const auto tenth = source.artifact(10).finalizedRecord();
  auto suffix = std::make_shared<storage::PersistentChainStore>(
      store->directory() / "suffix", false);
  using Registry = consensus::BlockFinalizationRegistry;
  Registry local;
  local.resetFromCheckpoint(anchor);
  local.attachBackingStore(suffix, 0);
  const auto boundary = Registry::openFromBackingStore(suffix, 8, 0, &anchor);
  require(boundary && boundary->isValid() && boundary->size() == 0 &&
              boundary->highestFinalizedHeight() == 8 && !boundary->findRecordForHeight(8) &&
              !local.canRegister(source.artifact(8).finalizedRecord()) && !local.canRegister(tenth),
          "The finalized checkpoint has no synthetic record and cannot be skipped");
  const auto other = test::authenticatedHeader(8);
  Registry alternate;
  alternate.resetFromCheckpoint(other);
  require(!alternate.canRegister(ninth),
          "A proof from another authenticated parent at the same height must fail");
  require(local.registerFinalizedBlock(ninth).registered() &&
              local.registerFinalizedBlock(tenth).registered(),
          "Successor finalizations must use their original heights");
  local.flushToBackingStore();
  const auto prior = Registry::openFromBackingStore(suffix, 9, 0, &anchor);
  const auto complete = Registry::openFromBackingStore(suffix, 10, 0, &anchor);
  require(prior && complete && prior->isValid() && complete->isValid() &&
              prior->size() == 1 && !prior->findRecordForHeight(10) &&
              !boundary->findRecordForHeight(9) && suffix->lowestStoredFinalizationHeight() == 9 &&
              complete->highestFinalizedHeight() == 10 && complete->size() == 2 &&
              complete->isFinalizedBlock(9, ninth.blockHash()) &&
              !Registry::openFromBackingStore(suffix, 10) &&
              !Registry::openFromBackingStore(suffix, 10, 0, &other),
          "A restored finality prefix must exclude other versions and pre-checkpoint records");
  auto catchUp = Registry::openFromBackingStore(suffix, 8, 0, &anchor);
  require(catchUp && catchUp->size() == 0, "A cache at B must hide already durable proofs");
  for (const auto &record : {ninth, tenth}) {
    require(catchUp->registerFinalizedBlock(record).registered(),
            "A lagging cursor must be able to replay the durable proof");
    catchUp->flushToBackingStore();
  }
  require(catchUp->isValid() && catchUp->size() == 2 &&
              catchUp->highestFinalizedHeight() == 10 && suffix->storedFinalizationRecordCount() == 2,
          "Finality catch-up must preserve each proof exactly once");
  store->truncateFinalizationRecordsAfterHeight(3);
  require(!records.isValid(), "The retained tip must not mask a missing persisted QC");
}
} // namespace

int main() {
  try {
    const Scratch scratch;
    const auto store = std::make_shared<storage::PersistentChainStore>(scratch.path, false);
    const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("version-val");
    const auto user = test::consensusTestUserKey("version-user");
    const config::GenesisConfig genesis(
        config::NetworkParameters::developmentLocal(), kTime,
        {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "validator")},
        {test::fundedConsensusTestAccount(user)}, "history-versions");
    const p2p::PeerInfo peer("versions", "127.0.0.1:29955",
                             genesis.networkParameters().protocolVersion(), 0, kTime);
    const auto started = node::NodeRuntimeFactory::startFromGenesis(
        node::NodeRuntimeConfig(genesis, peer, 16));
    require(started.started(), started.reason());
    testValidatorWindows(store, started.runtime().validatorRegistry(), validator.address().value());
    testSupplyAndRoots(store);
    testCheckpointWindows(scratch.path, started.runtime().validatorRegistry(), validator.address().value());
    testStreamedReport(scratch.path);
    testFinality(store, started.runtime(), validator, user);
    std::cout << "History version isolation tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "History version isolation tests failed: " << error.what() << '\n';
    return 1;
  }
}
