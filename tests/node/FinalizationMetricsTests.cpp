#include "../common/TestFramework.hpp"
#include "../../tools/FinalizationStatistics.hpp"

#include <chrono>
#include <fstream>
#include <memory>
#include <thread>

namespace {
using namespace std::chrono_literals;
using namespace nodo;
using node::FinalizationMetrics;
using Stage = node::FinalizationStage;
using Timer = node::FinalizationStageTimer;
using test::require;

thread_local FinalizationMetrics::Reading counters{};
thread_local unsigned reads = 0;

FinalizationMetrics::Reading readCounters() noexcept {
  ++reads;
  return counters;
}

void advance(std::chrono::milliseconds elapsed, std::uint64_t allocated) {
  counters.time += elapsed;
  counters.allocatedBytes += allocated;
}

void testStages() {
  auto stats = std::make_unique<benchmark::StageStatistics>();
  {
    FinalizationMetrics metrics(readCounters);
    {
      Timer production(Stage::Production);
      advance(3ms, 30);
    }
    advance(9ms, 90); // Work between operations is excluded.
    {
      Timer commit(Stage::Commit);
      advance(2ms, 20);
      {
        Timer maintenance(Stage::Maintenance);
        advance(4ms, 40);
        {
          Timer checkpoint(Stage::SnapshotExport);
          advance(6ms, 60);
          checkpoint.switchTo(Stage::Verification);
          advance(8ms, 80);
        }
        advance(1ms, 10);
        {
          Timer readBack(Stage::Verification);
          advance(3ms, 30);
        }
      }
      advance(5ms, 50);
    }
    require(metrics[Stage::Production].elapsed == 3ms &&
                metrics[Stage::Production].allocatedBytes == 30,
            "Production includes work between stages");
    require(metrics[Stage::Commit].elapsed == 7ms &&
                metrics[Stage::Commit].allocatedBytes == 70,
            "Commit includes synchronous maintenance");
    require(metrics[Stage::Maintenance].elapsed == 5ms &&
                metrics[Stage::Maintenance].allocatedBytes == 50,
            "Maintenance includes nested stages");
    require(metrics[Stage::SnapshotExport].elapsed == 6ms &&
                metrics[Stage::SnapshotExport].allocatedBytes == 60,
            "Snapshot export includes verification");
    require(metrics[Stage::Verification].elapsed == 11ms &&
                metrics[Stage::Verification].allocatedBytes == 110 &&
                metrics[Stage::Verification].calls == 2,
            "Verification lost a separate invocation");
    stats->record(8, true, metrics, {29ms, 290, 1});
  }
  {
    FinalizationMetrics metrics(readCounters);
    std::thread other([] {
      Timer unobserved(Stage::Verification);
      advance(2ms, 1024);
    });
    other.join();
    try {
      Timer commit(Stage::Commit);
      advance(1ms, 10);
      throw std::runtime_error("Synthetic failure");
    } catch (const std::runtime_error &) {
    }
    require(metrics[Stage::Commit].elapsed == 1ms &&
                metrics[Stage::Verification].calls == 0,
            "Exception or foreign timer corrupted the measured operation");
    stats->record(9, false, metrics, {1ms, 10, 1});
  }
  const auto previousReads = reads;
  {
    Timer disabled(Stage::Maintenance);
    disabled.switchTo(Stage::Verification);
  }
  require(reads == previousReads, "Clock read after collector lifetime");
  const auto index = static_cast<std::size_t>(Stage::Verification);
  const auto &verification = stats->scheduled.stages[index];
  require(verification.heights == 1 && verification.calls == 2 &&
              verification.allocatedBytes == 110 &&
              verification.slowestHeight == 8 &&
              stats->ordinary.stages[index].heights == 0 &&
              stats->scheduled.commitTotal.maximumNs == 29'000'000 &&
              stats->ordinary.commitTotal.slowestHeight == 9 &&
              stats->ordinary.commitTotal.maximumNs == 1'000'000,
          "Unexpected mixing of stage invocations or height groups");
}

void testDistribution() {
  benchmark::StageDistribution data;
  require(data.heights == 0 && data.percentile(95) == 0, "Empty histogram");
  for (int i = 1; i <= 100; ++i) {
    const auto elapsed = i == 100 ? std::chrono::nanoseconds::max()
                                  : std::chrono::nanoseconds(i);
    data.record(i, {elapsed, static_cast<std::uint64_t>(i), 1});
  }
  require(data.heights == 100 && data.percentile(50) == 50 &&
              data.percentile(95) == 95 && data.percentile(99) == 99 &&
              data.percentile(100) == data.maximumNs &&
              data.maximumNs == std::uint64_t{INT64_MAX} &&
              data.allocatedBytes == 5050 && data.maxAllocatedBytes == 100,
          "Nearest ranks or maximum sample corrupted");
  benchmark::StageDistribution edges;
  edges.record(1, {0ns, 0, 1});
  edges.record(2, {63ns, 0, 1});
  edges.record(3, {64ns, 0, 1});
  edges.record(4, {128ns, 0, 1});
  require(edges.percentile(25) == 0 && edges.percentile(50) == 63 &&
              edges.percentile(75) == 65 && edges.percentile(95) == 128,
          "Incorrect histogram rounding at powers of two");
}

void testStoreSize() {
  namespace fs = std::filesystem;
  const auto path = fs::temp_directory_path() /
      ("nodo-metric-tests-" + std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count()));
  require(fs::create_directory(path), "Cannot create isolated measurement directory");
  fs::create_directory(path / "history");
  std::ofstream(path / "index", std::ios::binary) << "012345";
  std::ofstream(path / "history" / "item", std::ios::binary) << "abcd";
  require(benchmark::storeBytes(path) == 10, "Missing nested data");
  std::ofstream(path / "index", std::ios::binary) << "xx";
  fs::remove(path / "history" / "item");
  require(benchmark::storeBytes(path) == 2, "Retained replaced or deleted data");
  fs::remove_all(path);
}
} // namespace

int main() {
  testStages();
  testDistribution();
  testStoreSize();
  return 0;
}
