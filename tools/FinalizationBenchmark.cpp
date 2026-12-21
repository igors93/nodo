// See docs/development/testing-strategy.md for the measured stages and units.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "FinalizationStatistics.hpp"
#include "../tests/common/ConsensusPhaseTestFixtures.hpp"

#include "config/HistoryParameters.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/consensus/BlockProductionPhase.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <fstream>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif
#endif

namespace {
std::atomic<std::uint64_t> g_allocated{0};
}

void *operator new(std::size_t size) {
  g_allocated.fetch_add(size, std::memory_order_relaxed);
  if (void *result = std::malloc(size ? size : 1)) {
    return result;
  }
  throw std::bad_alloc();
}
void operator delete(void *pointer) noexcept { std::free(pointer); }
void operator delete(void *pointer, std::size_t) noexcept { std::free(pointer); }

namespace {

using namespace nodo;
using node::FinalizationStage;
using Clock = std::chrono::steady_clock;
constexpr std::int64_t kTime = 1900000000;

node::FinalizationMetrics::Reading readCounters() noexcept {
  return {Clock::now(), g_allocated.load(std::memory_order_relaxed)};
}

template <class Operation>
auto measure(FinalizationStage stage, Operation operation) {
  node::FinalizationStageTimer timer(stage);
  return operation();
}

std::uint64_t bytesWritten() {
#ifdef _WIN32
  IO_COUNTERS counters{};
  return GetProcessIoCounters(GetCurrentProcess(), &counters)
             ? counters.WriteTransferCount
             : 0;
#else
  std::ifstream input("/proc/self/io");
  std::string name;
  std::uint64_t value = 0;
  while (input >> name >> value) {
    if (name == "wchar:") {
      return value;
    }
  }
  return 0;
#endif
}

struct Memory {
  std::uint64_t resident, peak;
};

Memory memoryBytes() {
#ifdef _WIN32
  PROCESS_MEMORY_COUNTERS counters{};
  counters.cb = sizeof(counters);
  if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) {
    throw std::runtime_error("Cannot measure working set");
  }
  return {counters.WorkingSetSize, counters.PeakWorkingSetSize};
#else
  rusage usage{};
  if (getrusage(RUSAGE_SELF, &usage) != 0) {
    throw std::runtime_error("Cannot measure peak RSS");
  }
#ifdef __APPLE__
  mach_task_basic_info_data_t info{};
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS) {
    throw std::runtime_error("Cannot measure resident memory");
  }
  return {info.resident_size, static_cast<std::uint64_t>(usage.ru_maxrss)};
#else
  std::ifstream input("/proc/self/statm");
  std::uint64_t sizePages = 0, rssPages = 0;
  const long pageSize = ::sysconf(_SC_PAGESIZE);
  if (!(input >> sizePages >> rssPages) || pageSize <= 0) {
    throw std::runtime_error("Cannot measure resident memory");
  }
  return {rssPages * static_cast<std::uint64_t>(pageSize),
          static_cast<std::uint64_t>(usage.ru_maxrss) * 1024};
#endif
#endif
}

void report(const char *group, const char *stage,
            const benchmark::StageDistribution &data) {
  std::printf("# %-9s %-15s %8llu %8llu", group, stage,
              static_cast<unsigned long long>(data.heights),
              static_cast<unsigned long long>(data.calls));
  if (!data.heights) {
    std::puts(" - - - - - - - -");
    return;
  }
  std::printf(" %.6f %.6f %.6f %.6f %.6f %llu %.3f %.3f\n",
              static_cast<double>(data.totalNs / data.heights) / 1e6,
              data.percentile(50) / 1e6, data.percentile(95) / 1e6,
              data.percentile(99) / 1e6, data.maximumNs / 1e6,
              static_cast<unsigned long long>(data.slowestHeight),
              static_cast<double>(data.allocatedBytes) / (1024 * 1024),
              data.maxAllocatedBytes / 1024.0);
}

void report(const char *name, const benchmark::StageStatistics::Group &group) {
  constexpr const char *labels[] = {"production", "commit", "snapshot_export",
                                     "verification", "maintenance"};
  static_assert(std::size(labels) == benchmark::StageStatistics::stageCount);
  for (std::size_t i = 0; i < std::size(labels); ++i) {
    report(name, labels[i], group.stages[i]);
  }
  report(name, "commit_total", group.commitTotal);
}

struct Sample {
  double commitMs = 0, produceMs = 0;
  std::uint64_t allocated = 0, written = 0;
};

struct LookupSample {
  double hashUs = 0, txUs = 0, missingUs = 0;
};

template <class Row, class Field> auto median(std::vector<Row> rows, Field field) {
  const auto middle = rows.begin() + static_cast<std::ptrdiff_t>(rows.size() / 2);
  std::nth_element(rows.begin(), middle, rows.end(), [&](const auto &a, const auto &b) {
    return a.*field < b.*field;
  });
  return (*middle).*field;
}

double elapsed(Clock::time_point from) {
  return std::chrono::duration<double, std::milli>(Clock::now() - from).count();
}

void check(bool ok, const std::string &what) {
  if (!ok) {
    std::fprintf(stderr, "FAILED %s\n", what.c_str());
    std::exit(1);
  }
}
} // namespace

int main(int argc, char **argv) {
  std::uint64_t limit = 1024;
  const bool durable = argc == 3 && std::string_view(argv[2]) == "disk";
  check(argc <= 2 || durable, "usage: nodo_finalization_benchmark [height [disk]]");
  if (argc > 1) {
    const std::string_view input(argv[1]);
    const auto end = input.data() + input.size();
    const auto result = std::from_chars(input.data(), end, limit);
    check(result.ec == std::errc{} && result.ptr == end && limit >= 16 &&
              limit <= static_cast<std::uint64_t>((INT64_MAX - kTime - 3) / 10),
          "invalid benchmark height (minimum 16)");
  }
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("bench-validator");
  const auto user = test::consensusTestUserKey("bench-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kTime,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "bench")},
      {test::fundedConsensusTestAccount(user)}, "finalization-benchmark");
  const p2p::PeerInfo peer("bench-peer", "127.0.0.1:29990",
                           genesis.networkParameters().protocolVersion(), 0, kTime);
  const auto started = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peer, 16));
  check(started.started(), started.reason());
  auto runtime = started.runtime();

  const auto path = std::filesystem::temp_directory_path() /
                    ("nodo-finalization-benchmark-" +
                     std::to_string(Clock::now().time_since_epoch().count()));
  const node::NodeDataDirectoryConfig directory(path);
  if (durable) {
    check(std::filesystem::create_directory(path), "cannot create a private benchmark directory");
    const auto init = node::NodeDataDirectory::initialize(directory, genesis, peer, kTime);
    check(init.initialized(), init.reason());
  }

  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validator, provider);
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(
      genesis.networkParameters().networkName());
  const auto history = config::HistoryParameters::forNetwork(
      genesis.networkParameters().networkName());
  const auto baseline = durable ? benchmark::storeBytes(path) : 0;
  auto statistics = std::make_unique<benchmark::StageStatistics>();
  constexpr std::size_t kWindow = 15;
  std::vector<Sample> window;
  crypto::Hash256 firstHash, firstTx;
  const auto absent = crypto::sha256("missing-benchmark-id");
  std::printf("height commit_ms produce_ms alloc_kib written_kib rss_mib blk_mem fin_mem val_mem sup_mem hash_us tx_us miss_us peak_mib store_mib growth_mib\n");
  for (std::uint64_t height = 1; height <= limit; ++height) {
    const auto now = kTime + static_cast<std::int64_t>(height) * 10;
    test::admitConsensusTestTransfer(runtime, user, height, now);
    Sample sample;
    node::FinalizationMetrics metrics(readCounters);
    const auto candidate = measure(FinalizationStage::Production, [&] {
      return consensus::BlockProductionPhase::produce(
          runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 1));
    });
    sample.produceMs = metrics[FinalizationStage::Production].elapsed.count() / 1e6;
    check(candidate.produced(), candidate.reason());
    const auto &block = candidate.block();
    const auto &set = runtime.validatorSetHistory().setAt(height);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        height, block.hash(), block.previousHash(), 1,
        {consensus::ValidatorVoteBuilder::buildPrecommit(set, block, 1, now + 2, signer)},
        set, context.policy(), context.signatureProvider(), 2, 3);
    check(qc.certified(), qc.reason());
    const auto written = bytesWritten();
    const auto before = readCounters();
    const auto result = measure(FinalizationStage::Commit, [&] {
      return node::RuntimeBlockPipeline::commitCertifiedBlock(
          runtime, block, qc.certificate(), now + 3, durable ? &directory : nullptr);
    });
    const auto after = readCounters();
    const auto commitTime = std::chrono::duration_cast<std::chrono::nanoseconds>(
        after.time - before.time);
    sample.commitMs = commitTime.count() / 1e6;
    sample.allocated = after.allocatedBytes - before.allocatedBytes;
    const auto writtenAfter = bytesWritten();
    sample.written = writtenAfter >= written ? writtenAfter - written : 0;
    check(result.finalized() && !result.maintenancePending(), result.reason());
    const bool scheduled = history.isCheckpointHeight(height) ||
                           node::ValidatorSetSchedule::isBoundary(height);
    statistics->record(height, scheduled, metrics, {commitTime, sample.allocated, 1});
    if (height == 1) {
      firstHash = block.hash();
      check(result.finalizedTransactionIds().size() == 1, "expected one transfer");
      firstTx = result.finalizedTransactionIds().front();
    }
    const bool power = (height & (height - 1)) == 0;
    window.push_back(sample);
    if (window.size() > kWindow) {
      window.erase(window.begin());
    }
    if ((power && height >= 16) || height == limit) {
      // Keep opening the view and finding the target IDs outside the timer.
      // Zero-capacity caches force a disk index probe even on repeated hits.
      auto chain = runtime.blockchain();
      if (durable) {
        auto view = core::Blockchain::openFromBackingStore(chain.backingStore(), height, 0, 0);
        check(view.has_value(), "cannot open the committed prefix for lookup");
        chain = *view;
      }
      std::vector<LookupSample> queries(kWindow);
      for (auto &query : queries) {
        auto start = Clock::now();
        const auto byHash = chain.blockByHash(firstHash);
        query.hashUs = elapsed(start) * 1000;
        check(byHash && byHash->index() == 1, "historical hash lookup failed");
        start = Clock::now();
        const auto tx = chain.recordById(firstTx);
        query.txUs = elapsed(start) * 1000;
        check(tx && tx->height == 1 && tx->record().sourceTransactionId() == firstTx,
              "historical transaction lookup failed");
        start = Clock::now();
        const auto missing = chain.recordById(absent);
        query.missingUs = elapsed(start) * 1000;
        check(!missing, "absent transaction was returned");
      }
      constexpr double mib = 1024.0 * 1024.0;
      const auto store = durable ? benchmark::storeBytes(path) : 0;
      const auto memory = memoryBytes();
      std::printf("%6llu %9.3f %10.3f %9.0f %11.1f %7.1f %7zu %7zu %7zu %7zu %8.1f %8.1f %8.1f %8.1f %.3f %.3f\n",
                  static_cast<unsigned long long>(height),
                  median(window, &Sample::commitMs), median(window, &Sample::produceMs),
                  static_cast<double>(median(window, &Sample::allocated)) / 1024,
                  static_cast<double>(median(window, &Sample::written)) / 1024,
                  memory.resident / mib,
                  runtime.blockchain().inMemoryBlockCount(),
                  runtime.finalizationRegistry().inMemoryRecordCount(),
                  runtime.validatorSetHistory().inMemorySetCount(),
                  runtime.supplyState().inMemoryDeltaCount(),
                  median(queries, &LookupSample::hashUs),
                  median(queries, &LookupSample::txUs),
                  median(queries, &LookupSample::missingUs),
                  memory.peak / mib, store / mib,
                  (static_cast<double>(store) - static_cast<double>(baseline)) / mib);
      std::fflush(stdout);
    }
  }
  std::puts("# group stage heights calls mean_ms p50_ms p95_ms p99_ms max_ms slowest_height alloc_total_mib max_alloc_kib");
  report("ordinary", statistics->ordinary);
  report("scheduled", statistics->scheduled);
  if (durable) {
    std::filesystem::remove_all(path);
  }
  return 0;
}
