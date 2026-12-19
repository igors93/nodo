#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/FinalizedSupplyAudit.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeMonetaryReportService.hpp"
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
  for (std::uint64_t h = 1; h <= 41; ++h) {
    const auto id = crypto::sha256("burn-" + std::to_string(h));
    const auto fee = utils::Amount::fromRawUnits(2);
    const economics::BurnRecord burn(id, h, 0, "fee_pool", fee,
                                     economics::BurnType::FEE_BURN);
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
      node::FinalizedSupplyAudit::auditAndRebuildReport(policy, supply, report);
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
      node::FinalizedSupplyAudit::auditAndRebuildReport(policy, supply, report);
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
        {config::BootstrapValidatorConfig(validator, 1, 1, "validator")},
        {test::fundedConsensusTestAccount(user)}, "history-versions");
    const p2p::PeerInfo peer("versions", "127.0.0.1:29955",
                             genesis.networkParameters().protocolVersion(), 0, kTime);
    const auto started = node::NodeRuntimeFactory::startFromGenesis(
        node::NodeRuntimeConfig(genesis, peer, 16));
    require(started.started(), started.reason());
    testValidatorWindows(store, started.runtime().validatorRegistry(), validator.address().value());
    testSupplyAndRoots(store);
    testStreamedReport(scratch.path);
    testFinality(store, started.runtime(), validator, user);
    std::cout << "History version isolation tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "History version isolation tests failed: " << error.what() << '\n';
    return 1;
  }
}
