#ifndef NODO_ECONOMICS_BURN_HISTORY_HPP
#define NODO_ECONOMICS_BURN_HISTORY_HPP

#include "economics/BurnRecord.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace nodo::economics {

// Every burn of the chain in canonical burn ID order. Copies share their
// contents. Each record keeps its canonical bytes, so committing to one more
// burn never encodes or sorts the earlier ones again.
class BurnHistory {
public:
  BurnHistory() = default;
  BurnHistory(std::initializer_list<BurnRecord> burns);
  explicit BurnHistory(const std::vector<BurnRecord> &burns);

  // Throws std::invalid_argument if the burn ID is already recorded.
  void add(const BurnRecord &burn);

  std::size_t size() const { return m_encodedById.size(); }
  bool empty() const { return m_encodedById.empty(); }
  std::vector<BurnRecord> records() const;
  std::optional<BurnRecord> find(const crypto::Hash256 &id) const;
  // Derived on insertion and rebuilt from canonical bytes on reload. The
  // height range keeps the same burn ID order as the committed domain.
  std::vector<BurnRecord> depositBurnsAt(std::uint64_t height) const;
  bool matchesAt(std::uint64_t height, const std::vector<BurnRecord> &records) const;
  std::size_t slashCount() const { return m_slashCount; }
  // The canonical "burns" state domain.
  std::string encode() const;

  bool sharesWith(const BurnHistory &other) const {
    return m_encodedById.sharesWith(other.m_encodedById);
  }
  friend bool operator==(const BurnHistory &, const BurnHistory &) = default;

private:
  // Values include the canonical u32 record length. A changed domain still
  // needs contiguous bytes for the current protocol, but only one buffer.
  utils::PersistentMap<crypto::Hash256, std::string> m_encodedById;
  utils::PersistentMap<std::pair<std::uint64_t, crypto::Hash256>, BurnType> m_byHeight;
  std::size_t m_framedSize = 0;
  std::size_t m_slashCount = 0;
};

} // namespace nodo::economics

#endif
