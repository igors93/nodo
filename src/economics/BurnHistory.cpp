#include "economics/BurnHistory.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>

namespace nodo::economics {
namespace {
using Hash = crypto::Hash256;
using Writer = serialization::CanonicalWriter;
using Reader = serialization::CanonicalReader;

std::string heightKey(std::uint64_t height) {
  Writer key;
  key.writeUInt64(height);
  return key.byteString();
}
struct AtHeight {
  std::uint32_t count = 0;
  std::vector<Hash> deposits;
  explicit AtHeight(const std::string *bytes) {
    if (!bytes) return;
    Reader reader(*bytes);
    count = reader.readUInt32();
    if (!count || reader.remaining() / Hash::SIZE > count)
      throw std::invalid_argument("Invalid burn count at height.");
    while (reader.remaining()) {
      const auto id = reader.readHash();
      if (!deposits.empty() && !(deposits.back() < id))
        throw std::invalid_argument("Invalid deposit burn index.");
      deposits.push_back(id);
    }
  }
};
} // namespace

BurnHistory::BurnHistory(std::initializer_list<BurnRecord> burns)
    : BurnHistory(std::vector<BurnRecord>(burns)) {}

BurnHistory::BurnHistory(const std::vector<BurnRecord> &burns) {
  for (const auto &burn : burns) add(burn);
}

void BurnHistory::add(const BurnRecord &burn) {
  const auto key = burn.burnId().toBytes();
  if (m_tree.get(key)) throw std::invalid_argument("Burn is already recorded.");
  const auto encoded = burn.encode();
  const auto h = heightKey(burn.blockHeight());
  AtHeight row(m_tree.get(h));
  if (row.count == UINT32_MAX || m_count == SIZE_MAX || m_framedSize > UINT64_MAX - 4 - encoded.size())
    throw std::length_error("Burn history accounting overflow.");
  const auto slashes = m_slashCount + (burn.burnType() == BurnType::SLASH_BURN);
  if (burn.burnType() == BurnType::GOVERNANCE_DEPOSIT_BURN) {
    row.deposits.insert(std::lower_bound(row.deposits.begin(), row.deposits.end(), burn.burnId()),
                        burn.burnId());
  }
  Writer index, totals;
  index.writeUInt32(row.count + 1);
  for (const auto &id : row.deposits) index.writeHash(id);
  const auto size = m_framedSize + 4 + encoded.size();
  totals.writeUInt64(m_count + 1);
  totals.writeUInt64(slashes);
  totals.writeUInt64(size);

  // Distinct widths separate IDs (32), heights (8) and the summary (1).
  // Publish all three paths together, even on allocation or I/O failure.
  auto next = m_tree;
  next.set(key, encoded);
  next.set(h, index.byteString());
  next.set("m", totals.byteString());
  m_tree = std::move(next);
  ++m_count;
  m_slashCount = slashes;
  m_framedSize = size;
}

BurnHistory BurnHistory::fromTree(const core::DomainTree &tree) {
  BurnHistory result;
  if (!tree.size()) return result;
  const auto *meta = tree.get("m");
  if (!meta) throw std::invalid_argument("Missing burn summary.");
  Reader reader(*meta);
  const auto count = reader.readUInt64();
  const auto slashes = reader.readUInt64();
  const auto bytes = reader.readUInt64();
  reader.requireFullyConsumed();
  if (!count || count >= tree.size() || slashes > count || bytes / 4 < count ||
      bytes - count * 4 > tree.payloadBytes())
    throw std::invalid_argument("Impossible burn summary.");
  result.m_tree = tree;
  result.m_count = count;
  result.m_slashCount = slashes;
  result.m_framedSize = bytes;
  return result;
}

std::optional<BurnRecord> BurnHistory::find(const Hash &id) const {
  const auto *bytes = m_tree.get(id.toBytes());
  if (!bytes) return std::nullopt;
  auto record = BurnRecord::decode(*bytes);
  if (record.burnId() != id) throw std::invalid_argument("Incorrect burn index.");
  return record;
}

std::vector<BurnRecord> BurnHistory::depositBurnsAt(std::uint64_t height) const {
  std::vector<BurnRecord> deposits;
  const AtHeight row(m_tree.get(heightKey(height)));
  for (const auto &id : row.deposits) {
    auto record = find(id);
    if (!record || record->blockHeight() != height ||
        record->burnType() != BurnType::GOVERNANCE_DEPOSIT_BURN)
      throw std::invalid_argument("Inconsistent deposit burn.");
    deposits.push_back(*record);
  }
  return deposits;
}

bool BurnHistory::matchesAt(std::uint64_t height, const std::vector<BurnRecord> &records) const {
  if (AtHeight(m_tree.get(heightKey(height))).count != records.size()) return false;
  std::set<Hash> ids;
  for (const auto &record : records) {
    if (record.blockHeight() != height || !ids.insert(record.burnId()).second) return false;
    const auto *bytes = m_tree.get(record.burnId().toBytes());
    if (!bytes || *bytes != record.encode()) return false;
  }
  return true;
}

std::vector<BurnRecord> BurnHistory::records() const {
  std::vector<BurnRecord> burns;
  m_tree.forEach([&](const std::string &key, const std::string &bytes) {
    if (key.size() != Hash::SIZE) return;
    auto record = BurnRecord::decode(bytes);
    if (record.burnId().toBytes() != key) throw std::invalid_argument("Misplaced burn.");
    burns.push_back(std::move(record));
  });
  if (burns.size() != size()) throw std::invalid_argument("Burn count mismatch.");
  std::sort(burns.begin(), burns.end(), [](const auto &a, const auto &b) {
    return a.burnId() < b.burnId();
  });
  return burns;
}

std::string BurnHistory::encode() const {
  if (m_framedSize > core::DomainTree::kMaxValueBytes - 12 || size() > UINT32_MAX)
    throw std::length_error("Burn archive exceeds a single transport object.");
  auto writer = serialization::beginObject(serialization::ObjectKind::BURN_STATE);
  writer.writeUInt32(static_cast<std::uint32_t>(size()));
  for (const auto &record : records()) writer.writeString(record.encode());
  return writer.byteString();
}
} // namespace nodo::economics
