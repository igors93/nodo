#include "economics/BurnHistory.hpp"

#include "serialization/ObjectCodec.hpp"

#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>

namespace nodo::economics {

BurnHistory::BurnHistory(std::initializer_list<BurnRecord> burns)
    : BurnHistory(std::vector<BurnRecord>(burns)) {}

BurnHistory::BurnHistory(const std::vector<BurnRecord> &burns) {
  for (const BurnRecord &burn : burns) {
    add(burn);
  }
}

void BurnHistory::add(const BurnRecord &burn) {
  serialization::CanonicalWriter record;
  record.writeString(burn.encode());
  const auto oldSize = empty() ? 0 : m_framedSize;
  if (size() == std::numeric_limits<std::uint32_t>::max() ||
      record.size() > std::numeric_limits<std::uint32_t>::max() - oldSize) {
    throw std::length_error("Burn history exceeds the canonical domain limit.");
  }
  // Stage the primary index until the secondary insertion succeeds.
  auto encoded = m_encodedById;
  if (!encoded.emplace(burn.burnId(), record.byteString())) {
    throw std::invalid_argument("Burn is already recorded.");
  }
  if (!m_byHeight.emplace({burn.blockHeight(), burn.burnId()}, burn.burnType()))
    throw std::logic_error("Burn height index disagrees with canonical burn IDs.");
  m_encodedById = std::move(encoded);
  m_framedSize = oldSize + record.size();
  if (burn.burnType() == BurnType::SLASH_BURN) ++m_slashCount;
}

std::optional<BurnRecord> BurnHistory::find(const crypto::Hash256 &id) const {
  const auto *frame = m_encodedById.get(id);
  if (!frame) return std::nullopt;
  return BurnRecord::decode(std::string_view(*frame).substr(sizeof(std::uint32_t)));
}

std::vector<BurnRecord> BurnHistory::depositBurnsAt(std::uint64_t height) const {
  std::vector<BurnRecord> deposits;
  for (auto it = m_byHeight.lower_bound({height, {}});
       it != m_byHeight.end() && it->first.first == height; ++it) {
    if (it->second == BurnType::GOVERNANCE_DEPOSIT_BURN)
      deposits.push_back(find(it->first.second).value());
  }
  return deposits;
}

bool BurnHistory::matchesAt(std::uint64_t height, const std::vector<BurnRecord> &records) const {
  std::set<crypto::Hash256> ids;
  for (const auto &record : records) {
    if (record.blockHeight() != height || !ids.insert(record.burnId()).second) return false;
    const auto stored = find(record.burnId());
    if (!stored || stored->encode() != record.encode()) return false;
  }
  // Equal totals alone could disguise an omitted or relabeled deposit burn.
  for (auto it = m_byHeight.lower_bound({height, {}});
       it != m_byHeight.end() && it->first.first == height; ++it) {
    if (!ids.erase(it->first.second)) return false;
  }
  return ids.empty();
}

std::vector<BurnRecord> BurnHistory::records() const {
  std::vector<BurnRecord> burns;
  burns.reserve(size());
  for (const auto &[id, encoded] : m_encodedById) {
    burns.push_back(BurnRecord::decode(std::string_view(encoded).substr(sizeof(std::uint32_t))));
  }
  return burns;
}

std::string BurnHistory::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::BURN_STATE);
  writer.writeUInt32(static_cast<std::uint32_t>(size()));
  auto bytes = writer.byteString();
  if (!empty()) {
    bytes.reserve(bytes.size() + m_framedSize);
  }
  for (const auto &[id, frame] : m_encodedById) {
    bytes.append(frame);
  }
  return bytes;
}

} // namespace nodo::economics
