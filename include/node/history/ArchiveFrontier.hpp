#pragma once

#include "archive/ArchiveSegment.hpp"

namespace nodo::node {

// Roots of the complete subtrees of the ordered archive index, largest
// first. The set bits of count determine the shape without a second list.
class ArchiveFrontier {
public:
  // A u64 count and at most one 32-byte peak for each set bit.
  static constexpr std::size_t kMaxBytes = 8 + 64 * 32;
  std::uint64_t count() const { return m_count; }
  void append(const archive::ArchiveSegmentCommitment &segment);
  crypto::Hash256 root() const;
  std::string encode() const;
  static ArchiveFrontier decode(std::string_view bytes);

private:
  std::uint64_t m_count = 0;
  std::vector<crypto::Hash256> m_peaks;
};

} // namespace nodo::node
