#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace nodo::node {

// Only the size of a complete, optional export can defer publication.
// A bad row, failed verification or I/O error must follow its normal path.
class SnapshotCapacityExceeded final : public std::length_error {
public:
  using std::length_error::length_error;
};

// An operator may tighten the local budget for derived exports. This
// scope cannot increase a network limit or change inbound verification.
class ScopedCheckpointExportLimit final {
public:
  explicit ScopedCheckpointExportLimit(std::uint64_t bytes) : previous(limit) {
    limit = std::min(limit, bytes);
  }
  ScopedCheckpointExportLimit(const ScopedCheckpointExportLimit &) = delete;
  ScopedCheckpointExportLimit &operator=(const ScopedCheckpointExportLimit &) = delete;
  ~ScopedCheckpointExportLimit() { limit = previous; }
  static std::uint64_t budget(std::uint64_t maximum) { return std::min(maximum, limit); }

private:
  inline static thread_local std::uint64_t limit = UINT64_MAX;
  std::uint64_t previous;
};

inline constexpr std::size_t snapshotFragmentBytes = 64U * 1024;

// The minimum needs only the fixed-size directory. Exact framing and
// account bytes are checked again before writing the complete export.
inline bool requiresSnapshotFragments(const auto &trees, std::uint64_t budget) {
  bool fragmented = false;
  unsigned __int128 minimum = 0;
  for (const auto &entry : trees) {
    const auto &tree = entry.second;
    fragmented |= tree.payloadBytes() > snapshotFragmentBytes;
    minimum += 8 + static_cast<unsigned __int128>(tree.size()) * 8 + tree.payloadBytes();
  }
  if (fragmented && minimum > budget)
    throw SnapshotCapacityExceeded("Snapshot tree stream exceeds the export budget.");
  return fragmented;
}

} // namespace nodo::node
