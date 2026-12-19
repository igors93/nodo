// Measures one certified commit at increasing heights through the real
// production, certification and persistence paths. See
// docs/development/testing-strategy.md.
#include "../tests/common/ConsensusPhaseTestFixtures.hpp"

#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/consensus/BlockProductionPhase.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <fstream>
#include <unistd.h>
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
using Clock = std::chrono::steady_clock;
constexpr std::int64_t kTime = 1900000000;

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

std::uint64_t residentBytes() {
#ifdef _WIN32
  PROCESS_MEMORY_COUNTERS counters{};
  counters.cb = sizeof(counters);
  return K32GetProcessMemoryInfo(GetCurrentProcess(), &counters,
                                 sizeof(counters))
             ? static_cast<std::uint64_t>(counters.WorkingSetSize)
             : 0;
#else
  std::ifstream input("/proc/self/statm");
  std::uint64_t sizePages = 0, rssPages = 0;
  if (input >> sizePages >> rssPages) {
    const long pageSize = ::sysconf(_SC_PAGESIZE);
    return pageSize > 0 ? rssPages * static_cast<std::uint64_t>(pageSize) : 0;
  }
  return 0;
#endif
}

struct Sample {
  double commitMs = 0, produceMs = 0;
  std::uint64_t allocated = 0, written = 0;
};

template <class Field> auto median(std::vector<Sample> rows, Field field) {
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
      {config::BootstrapValidatorConfig(validator, 1, 1, "bench")},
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
  constexpr std::size_t kWindow = 15;
  std::vector<Sample> window;
  std::printf("height commit_ms produce_ms alloc_kib written_kib rss_mib blk_mem fin_mem val_mem sup_mem lookup_us\n");
  for (std::uint64_t height = 1; height <= limit; ++height) {
    const auto now = kTime + static_cast<std::int64_t>(height) * 10;
    test::admitConsensusTestTransfer(runtime, user, height, now);
    Sample sample;
    auto start = Clock::now();
    const auto candidate = consensus::BlockProductionPhase::produce(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 1));
    sample.produceMs = elapsed(start);
    check(candidate.produced(), candidate.reason());
    const auto &block = candidate.block();
    const auto &set = runtime.validatorSetHistory().setAt(height);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        height, block.hash(), block.previousHash(), 1,
        {consensus::ValidatorVoteBuilder::buildPrecommit(set, block, 1, now + 2, signer)},
        set, context.policy(), context.signatureProvider(), 2, 3);
    check(qc.certified(), qc.reason());
    const auto written = bytesWritten();
    const auto allocated = g_allocated.load();
    start = Clock::now();
    const auto result = node::RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, block, qc.certificate(), now + 3, durable ? &directory : nullptr);
    sample.commitMs = elapsed(start);
    sample.allocated = g_allocated.load() - allocated;
    sample.written = bytesWritten() - written;
    check(result.finalized(), result.reason());
    const bool power = (height & (height - 1)) == 0;
    window.push_back(sample);
    if (window.size() > kWindow) {
      window.erase(window.begin());
    }
    if (power && height >= 16) {
      const auto lookupStart = Clock::now();
      const auto oldest = runtime.blockchain().blockByHeight(1);
      const auto byHash =
          oldest.has_value() ? runtime.blockchain().blockByHash(oldest->hash())
                             : std::optional<core::Block>{};
      const double lookupUs =
          std::chrono::duration<double, std::micro>(Clock::now() - lookupStart)
              .count();
      check(oldest.has_value() && byHash.has_value() && byHash->index() == 1,
            "historical block lookup failed during benchmark");
      const double rssMib =
          static_cast<double>(residentBytes()) / (1024.0 * 1024.0);
      std::printf("%6llu %9.3f %10.3f %9.0f %11.1f %7.1f %7zu %7zu %7zu %7zu %9.1f\n",
                  static_cast<unsigned long long>(height),
                  median(window, &Sample::commitMs), median(window, &Sample::produceMs),
                  static_cast<double>(median(window, &Sample::allocated)) / 1024,
                  static_cast<double>(median(window, &Sample::written)) / 1024,
                  rssMib,
                  runtime.blockchain().inMemoryBlockCount(),
                  runtime.finalizationRegistry().inMemoryRecordCount(),
                  runtime.validatorSetHistory().inMemorySetCount(),
                  runtime.supplyState().inMemoryDeltaCount(),
                  lookupUs);
      std::fflush(stdout);
    }
  }
  if (durable) {
    std::filesystem::remove_all(path);
  }
  return 0;
}
