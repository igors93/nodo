#ifndef NODO_ECONOMICS_BURN_HISTORY_HPP
#define NODO_ECONOMICS_BURN_HISTORY_HPP

#include "economics/BurnRecord.hpp"
#include "core/DomainTree.hpp"

#include <cstddef>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace nodo::economics {

// The keyed protocol commitment is also the backing index for live lookups.
// Only an explicit archive export requests the older, contiguous encoding.
class BurnHistory {
public:
  BurnHistory() = default;
  BurnHistory(std::initializer_list<BurnRecord> burns);
  explicit BurnHistory(const std::vector<BurnRecord> &burns);

  // Throws std::invalid_argument if the burn ID is already recorded.
  void add(const BurnRecord &burn);

  std::size_t size() const { return m_count; }
  bool empty() const { return !m_count; }
  std::vector<BurnRecord> records() const;
  std::optional<BurnRecord> find(const crypto::Hash256 &id) const;
  // Height rows contain a count and the sorted deposit burn IDs only.
  std::vector<BurnRecord> depositBurnsAt(std::uint64_t height) const;
  bool matchesAt(std::uint64_t height, const std::vector<BurnRecord> &records) const;
  std::size_t slashCount() const { return m_slashCount; }
  std::string encode() const;
  const core::DomainTree &tree() const { return m_tree; }
  static BurnHistory fromTree(const core::DomainTree &tree);

  bool sharesWith(const BurnHistory &other) const { return m_tree.root() == other.m_tree.root(); }
  friend bool operator==(const BurnHistory &a, const BurnHistory &b) {
    return a.sharesWith(b);
  }

private:
  core::DomainTree m_tree;
  std::size_t m_count = 0, m_slashCount = 0;
  std::uint64_t m_framedSize = 0;
};

} // namespace nodo::economics

#endif
