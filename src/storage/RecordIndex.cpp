#include "storage/PersistentChainStore.hpp"

#include "FileReplacement.hpp"
#include "IndexEncoding.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::storage {
namespace {

using detail::fnv1a64;
using detail::getU32LE;
using detail::getU64LE;
using detail::putU32LE;
using detail::putU64LE;
using detail::readHashBytes;
using Location = core::RecordLocation;
using Hash = crypto::Hash256;
using Header = std::array<std::uint8_t, 96>;
using Slot = std::array<std::uint8_t, 64>;

constexpr auto noBase = std::numeric_limits<std::uint64_t>::max();
// Every absolute height can occur in a retained suffix. Reserve an
// out-of-range ordinal instead of sacrificing the last possible height.
constexpr auto absent = std::numeric_limits<std::uint32_t>::max();
static_assert(core::Block::MAX_RECORDS < absent);
constexpr std::uint64_t minBuckets = 512;
constexpr auto maxBuckets =
    (std::numeric_limits<std::int64_t>::max() - sizeof(Header)) / sizeof(Slot);
constexpr auto indexName = "records.hashidx";

struct Directory {
  std::uint64_t buckets = minBuckets;
  std::uint64_t entries = 0;
  std::uint64_t blocks = 0;
  std::uint64_t first = noBase;
  std::uint64_t last = 0;
  Hash tip;
  bool operator==(const Directory &) const = default;
};

Directory readDirectory(auto &file) {
  Header data{};
  file.seek(0);
  file.readExact(data.data(), data.size());
  Directory d{getU64LE(data.data() + 8), getU64LE(data.data() + 16),
              getU64LE(data.data() + 24), getU64LE(data.data() + 32),
              getU64LE(data.data() + 40), readHashBytes(data.data() + 48)};
  if (std::memcmp(data.data(), "NODTXI01", 8) ||
      getU64LE(data.data() + 80) != 0 ||
      getU64LE(data.data() + 88) != fnv1a64(data.data(), 88) ||
      d.buckets < minBuckets || d.buckets > maxBuckets ||
      (d.buckets & (d.buckets - 1)) || d.entries > d.buckets / 2 ||
      file.size() != sizeof(Header) + d.buckets * sizeof(Slot) ||
      (d.blocks ? (d.first > d.last ||
                   d.last - d.first < d.blocks - 1 || d.tip.isZero())
                : (d.entries || d.first != noBase || d.last || !d.tip.isZero()))) {
    throw std::runtime_error("Invalid record index header or length.");
  }
  return d;
}

void writeDirectory(auto &file, const Directory &d) {
  Header data{};
  std::memcpy(data.data(), "NODTXI01", 8);
  putU64LE(data.data() + 8, d.buckets);
  putU64LE(data.data() + 16, d.entries);
  putU64LE(data.data() + 24, d.blocks);
  putU64LE(data.data() + 32, d.first);
  putU64LE(data.data() + 40, d.last);
  std::memcpy(data.data() + 48, d.tip.data(), Hash::SIZE);
  putU64LE(data.data() + 88, fnv1a64(data.data(), 88));
  file.seek(0);
  file.writeExact(data.data(), data.size());
}

// One key can identify a source object and a different ledger record.
// Keep the first match in chain order for each of the two RPC predicates.
struct Entry {
  Hash key;
  Location first{0, absent};
  Location proof{0, absent};
};

bool earlier(Location a, Location b) {
  if (a.index == absent) return false;
  if (b.index == absent) return true;
  return a.height < b.height || (a.height == b.height && a.index < b.index);
}

Slot pack(const Entry &entry, std::uint64_t bucket) {
  Slot bytes{};
  std::memcpy(bytes.data(), entry.key.data(), Hash::SIZE);
  putU64LE(bytes.data() + 32, entry.first.height);
  putU32LE(bytes.data() + 40, entry.first.index);
  putU32LE(bytes.data() + 44, entry.proof.index);
  putU64LE(bytes.data() + 48, entry.proof.height);
  putU64LE(bytes.data() + 56, fnv1a64(bytes.data(), 56, bucket) | 1);
  return bytes;
}

Entry unpack(const Slot &bytes, std::uint64_t bucket) {
  Entry entry{readHashBytes(bytes.data()),
              {getU64LE(bytes.data() + 32), getU32LE(bytes.data() + 40)},
              {getU64LE(bytes.data() + 48), getU32LE(bytes.data() + 44)}};
  // Even an empty slot is checksummed. A zero-filled hole must never
  // terminate a probe before a later colliding key.
  if (getU64LE(bytes.data() + 56) != (fnv1a64(bytes.data(), 56, bucket) | 1) ||
      earlier(entry.proof, entry.first) ||
      (entry.first.index == absent ? (!entry.key.isZero() || entry.first.height)
                                   : entry.first.index >= core::Block::MAX_RECORDS) ||
      (entry.proof.index == absent ? entry.proof.height != 0
                                   : entry.proof.index >= core::Block::MAX_RECORDS)) {
    throw std::runtime_error("Corrupt record index bucket.");
  }
  return entry;
}

struct Probe {
  std::uint64_t bucket;
  Entry entry;
};

Probe locate(auto &file, const Directory &d, const Hash &id,
             std::uint64_t *probes = nullptr) {
  auto bucket = getU64LE(id.data()) & (d.buckets - 1);
  // Double hashing with an odd stride visits every bucket of a power-of-two
  // table. Only the key is compared, never a truncated hash prefix.
  const auto stride = getU64LE(id.data() + 8) | 1;
  for (std::uint64_t n = 0; n < d.buckets; ++n) {
    Slot bytes{};
    file.seek(sizeof(Header) + bucket * sizeof(Slot));
    file.readExact(bytes.data(), bytes.size());
    if (probes) ++*probes;
    auto entry = unpack(bytes, bucket);
    if (entry.first.index == absent || entry.key == id) return {bucket, entry};
    bucket = (bucket + stride) & (d.buckets - 1);
  }
  throw std::runtime_error("Record index probe exhausted the table.");
}

void insert(auto &file, Directory &d, const Entry &value) {
  auto [bucket, existing] = locate(file, d, value.key);
  if (existing.first.index == absent) {
    existing = value;
    ++d.entries;
  } else {
    if (!earlier(value.first, existing.first) && !earlier(value.proof, existing.proof)) return;
    if (earlier(value.first, existing.first)) existing.first = value.first;
    if (earlier(value.proof, existing.proof)) existing.proof = value.proof;
  }
  const auto data = pack(existing, bucket);
  file.seek(sizeof(Header) + bucket * sizeof(Slot));
  file.writeExact(data.data(), data.size());
}

void indexBlock(auto &file, Directory &d, const core::Block &block) {
  std::uint32_t ordinal = 0;
  for (const auto &record : block.records()) {
    const Location position{block.index(), ordinal++};
    core::forEachRecordId(record, [&](const Hash &id) {
      const bool proof = core::matchesRecordId(record, id, false);
      insert(file, d, {id, position, proof ? position : Location{0, absent}});
    });
  }
  if (!d.blocks || block.index() > d.last) {
    d.last = block.index();
    d.tip = block.hash();
  }
  d.first = std::min(d.first, block.index());
  ++d.blocks;
}

struct Witnesses {
  std::uint64_t first = 0;
  std::uint64_t proof = 0;
};

// A shared ID can resolve to an earlier occurrence. Reject absent or later
// entries even during an append. A full audit also counts every first match.
bool checkRecords(auto &file, const Directory &d, const core::Block &block,
                  Witnesses &counts) {
  std::uint32_t index = 0;
  for (const auto &record : block.records()) {
    const Location cursor{block.index(), index++};
    bool valid = true;
    core::forEachRecordId(record, [&](const Hash &key) {
      const auto entry = locate(file, d, key).entry;
      if (earlier(cursor, entry.first) || entry.first.height < d.first) valid = false;
      if (cursor == entry.first) ++counts.first;
      if (core::matchesRecordId(record, key, false)) {
        if (earlier(cursor, entry.proof)) valid = false;
        if (cursor == entry.proof) ++counts.proof;
      }
    });
    if (!valid) return false;
  }
  return true;
}

void scan(auto &file, const Directory &d, auto visit) {
  std::array<Slot, 256> buffer{};
  std::uint64_t count = 0;
  for (std::uint64_t i = 0; i < d.buckets; i += buffer.size()) {
    file.seek(sizeof(Header) + i * sizeof(Slot));
    file.readExact(buffer.data(), sizeof(buffer));
    for (std::size_t j = 0; j < buffer.size(); ++j) {
      const auto row = unpack(buffer[j], i + j);
      if (row.first.index == absent) continue;
      if (row.first.height < d.first || row.first.height > d.last ||
          (row.proof.index != absent && row.proof.height > d.last)) {
        throw std::runtime_error("Record index points outside retained heights.");
      }
      ++count;
      visit(row);
    }
  }
  if (count != d.entries) throw std::runtime_error("Incomplete record index.");
}

std::uint64_t capacity(std::uint64_t keys) {
  auto buckets = minBuckets;
  while (keys > buckets / 2) {
    if (buckets > maxBuckets / 2) throw std::length_error("Record index exceeds storage limits.");
    buckets *= 2;
  }
  return buckets;
}

void initialize(auto &file, const std::filesystem::path &path, std::uint64_t buckets) {
  file.createTemporary(path);
  file.seek(sizeof(Header));
  std::array<Slot, 256> buffer{};
  for (std::uint64_t i = 0; i < buckets; i += buffer.size()) {
    for (std::size_t j = 0; j < buffer.size(); ++j) buffer[j] = pack({}, i + j);
    file.writeExact(buffer.data(), sizeof(buffer));
  }
}

void publish(auto &file, auto &replacement, const Directory &d) {
  writeDirectory(replacement, d);
  replacement.flush(true);
  replacement.close();
  file.close();
  detail::replaceFile(replacement.path, file.path);
  file.dirty = false;
  AtomicFile::notifyFaultHookForTesting("store.rename", file.path);
}

} // namespace

void PersistentChainStore::ensureRecordIndexLocked() {
  m_recordIdx.setPath(m_directory / indexName);
  const auto status = std::filesystem::symlink_status(m_recordIdx.path);
  if (std::filesystem::exists(status)) {
    if (!std::filesystem::is_regular_file(status)) {
      throw std::runtime_error("Expected a regular record index file.");
    }
    m_recordIdx.ensureOpen();
    try {
      const auto d = readDirectory(m_recordIdx);
      if (d.blocks == m_blocksCount &&
          (!d.blocks || (d.first == m_blocksBaseHeight && d.last == m_blocksHighestHeight &&
                         findBlockHeightByHashLocked(d.tip) == d.last))) {
        if (!m_usedCleanOpen) scan(m_recordIdx, d, [](const Entry &) {});
        return;
      }
    } catch (const std::system_error &) {
      throw;
    } catch (const std::runtime_error &) {
      // A torn table is disposable. The checked block bodies remain authoritative.
    }
  }
  if (m_usedCleanOpen) throw std::runtime_error("Record index requires a full scan.");
  rebuildRecordIndexLocked();
  m_rebuiltOnOpen = m_blocksCount != 0;
}

void PersistentChainStore::indexBlockRecordsLocked(const core::Block &block) {
  m_recordIdx.ensureOpen();
  auto d = readDirectory(m_recordIdx);
  if (d.blocks != m_blocksCount - 1 || (d.blocks && d.first != m_blocksBaseHeight)) {
    throw std::runtime_error("Record index and block append cursors disagree.");
  }
  // At most two keys per record. Rehash from the old table without
  // decoding historical bodies or retaining a chain-sized map in memory.
  const auto needed = capacity(d.entries + 2 * block.records().size());
  if (needed > d.buckets) {
    BinaryFile replacement;
    initialize(replacement, m_directory / "records.hashidx.tmp", needed);
    auto expanded = d;
    expanded.buckets = needed;
    expanded.entries = 0;
    scan(m_recordIdx, d, [&](const Entry &row) { insert(replacement, expanded, row); });
    if (expanded.entries != d.entries) throw std::runtime_error("Duplicate record index key.");
    publish(m_recordIdx, replacement, expanded);
    m_recordIdx.ensureOpen();
    d = expanded;
  }
  indexBlock(m_recordIdx, d, block);
  writeDirectory(m_recordIdx, d);
  m_recordIdx.flush(false);
  Witnesses counts;
  if (readDirectory(m_recordIdx) != d || !checkRecords(m_recordIdx, d, block, counts)) {
    throw std::runtime_error("Incomplete record index append.");
  }
}

void PersistentChainStore::rebuildRecordIndexLocked() {
  m_blocksHeightIdx.ensureOpen();
  m_blocksData.ensureOpen();
  invalidateCleanMarkerLocked();
  // Size by actual retained records, never by the absolute tip height.
  // Rebuilds use bounded memory, skip holes and cannot manufacture a body
  // for an authenticated checkpoint.
  const auto visit = [&](auto visitor) {
    if (!m_blocksCount) return;
    for (auto h = m_blocksBaseHeight;; ++h) {
      if (const auto block = loadBlockByHeightLocked(h)) visitor(*block);
      if (h == m_blocksHighestHeight) break;
    }
  };
  std::uint64_t keys = 0;
  visit([&](const core::Block &block) {
    if (block.records().size() > (maxBuckets - keys) / 2) {
      throw std::length_error("Too many records to rebuild index.");
    }
    keys += 2 * block.records().size();
  });
  Directory d;
  d.buckets = capacity(keys);
  BinaryFile replacement;
  initialize(replacement, m_directory / "records.hashidx.tmp", d.buckets);
  visit([&](const core::Block &block) { indexBlock(replacement, d, block); });
  if (d.blocks != m_blocksCount) throw std::runtime_error("Incomplete record index rebuild.");
  publish(m_recordIdx, replacement, d);
}

std::optional<core::RecordLocation>
PersistentChainStore::findRecordLocation(const Hash &id, bool includeSourceIds) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_blocksCount) return std::nullopt;
  if (m_lookupHook) m_lookupHook();
  m_recordIdx.ensureOpen(true);
  // Read the layout from this handle. Another writer may have completed
  // a resize since a reader pinned an earlier immutable chain view.
  const auto d = readDirectory(m_recordIdx);
  if (d.blocks < m_blocksCount || d.first != m_blocksBaseHeight || d.last < m_blocksHighestHeight)
    throw std::runtime_error("Stale record index.");
  const auto row = locate(m_recordIdx, d, id, &m_lookupStats.recordProbes).entry;
  const auto position = includeSourceIds ? row.first : row.proof;
  if (position.index == absent) return std::nullopt;
  if (position.height < d.first || position.height > d.last) {
    throw std::runtime_error("Invalid record index height.");
  }
  if (position.height > m_blocksHighestHeight) return std::nullopt;
  return position;
}

PersistentChainStore::LookupStats PersistentChainStore::lookupStats() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_lookupStats;
}

void PersistentChainStore::setLookupHookForTesting(std::function<void()> hook) {
  std::lock_guard<std::mutex> lock(m_mutex);
  m_lookupHook = std::move(hook);
}

bool PersistentChainStore::verifyLookupIndexesLocked() const try {
  for (auto *file : {&m_recordIdx, &m_blocksHashIdx, &m_blocksHeightIdx, &m_blocksData}) {
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(file->path))) {
      return false;
    }
  }
  m_recordIdx.ensureOpen();
  m_blocksHashIdx.ensureOpen();
  m_blocksHeightIdx.ensureOpen();
  m_blocksData.ensureOpen();
  const auto buckets = verifiedHashBucketCountLocked();
  if (!buckets) return false;
  const auto d = readDirectory(m_recordIdx);
  if (d.blocks != m_blocksCount ||
      (d.blocks && (d.first != m_blocksBaseHeight || d.last != m_blocksHighestHeight))) return false;
  std::uint64_t proofCount = 0;
  scan(m_recordIdx, d, [&](const Entry &entry) {
    if (entry.proof.index != absent) ++proofCount;
  });
  // Each claimed first occurrence must have exactly one witness. A later
  // alias cannot hide a missing, earlier or fabricated location.
  std::uint64_t bodies = 0;
  Witnesses counts;
  if (d.blocks) {
    for (auto h = d.first;; ++h) {
      if (const auto block = loadBlockByHeightLocked(h)) {
        if (findBlockHeightByHashLocked(block->hash(), buckets) != h ||
            (h == d.last && d.tip != block->hash())) return false;
        ++bodies;
        if (!checkRecords(m_recordIdx, d, *block, counts)) return false;
      }
      if (h == d.last) break;
    }
  }
  return bodies == d.blocks && counts.first == d.entries && counts.proof == proofCount;
} catch (const std::system_error &) {
  throw;
} catch (const std::runtime_error &) {
  return false;
}

bool PersistentChainStore::verifyLookupIndexes() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  return verifyLookupIndexesLocked();
}

void PersistentChainStore::rebuildLookupTablesLocked() {
  m_lookupAppendPending = true;
  // Validate all retained bodies before replacing either lookup table.
  rebuildRecordIndexLocked();
  rebuildHashIndexLocked(m_blocksCount * 4);
  m_lookupAppendPending = false;
}

void PersistentChainStore::rebuildLookupIndexes() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_blocksHeightIdx.ensureOpen();
  m_blocksData.ensureOpen();
  rebuildLookupTablesLocked();
  if (!verifyLookupIndexesLocked()) throw std::runtime_error("Rebuilt lookup indexes disagree.");
  syncLocked();
}

} // namespace nodo::storage
