#ifndef NODO_TOOLS_FINALIZATION_STATISTICS_HPP
#define NODO_TOOLS_FINALIZATION_STATISTICS_HPP

#include "node/FinalizationMetrics.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <stdexcept>

namespace nodo::benchmark {

// Keep 32 bins per doubling of latency, independent of the number of blocks.
// Report the upper edge of the nearest-rank bin, bounded by the observed max.
class StageDistribution {
public:
  void record(std::uint64_t height,
              const node::FinalizationMetrics::Measurement &sample) {
    if (sample.calls == 0) return;
    const auto ns = static_cast<std::uint64_t>(sample.elapsed.count());
    const auto width = std::bit_width(ns);
    const auto shift = width > 6 ? width - 6 : 0;
    ++m_bins[shift * 32 + (ns >> shift)];
    ++heights;
    calls += sample.calls;
    if (heights == 1 || ns > maximumNs) {
      maximumNs = ns;
      slowestHeight = height;
    }
    totalNs += ns;
    allocatedBytes += sample.allocatedBytes;
    maxAllocatedBytes = std::max(maxAllocatedBytes, sample.allocatedBytes);
  }

  std::uint64_t percentile(unsigned percent) const {
    if (!percent || percent > 100) throw std::invalid_argument("Invalid percentile");
    if (!heights) return 0;
    auto rank = heights / 100 * percent + (heights % 100 * percent + 99) / 100;
    for (std::size_t i = 0; i < m_bins.size(); ++i) {
      if (rank <= m_bins[i]) {
        const auto shift = i < 64 ? 0 : i / 32 - 1;
        const auto low = static_cast<std::uint64_t>(i - shift * 32) << shift;
        return std::min(maximumNs, low | ((std::uint64_t{1} << shift) - 1));
      }
      rank -= m_bins[i];
    }
    throw std::logic_error("Inconsistent finalization histogram");
  }

  std::uint64_t heights = 0, calls = 0, maximumNs = 0, maxAllocatedBytes = 0;
  std::uint64_t slowestHeight = 0;
  long double totalNs = 0, allocatedBytes = 0;

private:
  std::array<std::uint64_t, 64 + (64 - 6) * 32> m_bins{};
};

struct StageStatistics {
  static constexpr std::size_t stageCount =
      static_cast<std::size_t>(node::FinalizationStage::Count);
  struct Group {
    std::array<StageDistribution, stageCount> stages;
    StageDistribution commitTotal;
  };
  Group ordinary, scheduled;

  void record(std::uint64_t height, bool isScheduled,
              const node::FinalizationMetrics &metrics,
              const node::FinalizationMetrics::Measurement &commitTotal) {
    auto &group = isScheduled ? scheduled : ordinary;
    for (std::size_t i = 0; i < stageCount; ++i) {
      group.stages[i].record(height, metrics[static_cast<node::FinalizationStage>(i)]);
    }
    group.commitTotal.record(height, commitTotal);
  }
};

// Sample the store only between timed operations. File lengths account for
// replacement and retention, unlike cumulative process write counters.
inline std::uintmax_t storeBytes(const std::filesystem::path &root) {
  std::uintmax_t total = 0;
  for (const auto &entry : std::filesystem::recursive_directory_iterator(root)) {
    if (!std::filesystem::is_regular_file(entry.symlink_status())) continue;
    const auto size = entry.file_size();
    if (size > std::numeric_limits<std::uintmax_t>::max() - total) {
      throw std::overflow_error("Benchmark directory size overflow");
    }
    total += size;
  }
  return total;
}

} // namespace nodo::benchmark

#endif
