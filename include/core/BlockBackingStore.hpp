#ifndef NODO_CORE_BLOCK_BACKING_STORE_HPP
#define NODO_CORE_BLOCK_BACKING_STORE_HPP

#include "core/Block.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace nodo::core {

// Height is absolute even when the first retained body follows a checkpoint.
// The index selects a record within that block, including system records.
struct RecordLocation {
  std::uint64_t height;
  std::uint32_t index;
  bool operator==(const RecordLocation &) const = default;
};

// Keep all RPC aliases identical in the persistent and pending indexes.
// A transaction record's sourceTransactionId() is its sourceId().
template <class Visitor>
void forEachRecordId(const LedgerRecord &record, Visitor &&visit) {
  visit(record.id());
  if (record.sourceId() != record.id()) {
    visit(record.sourceId());
  }
}

// Transaction proofs accept only the record ID and a transaction's own ID.
inline bool matchesRecordId(const LedgerRecord &record, const crypto::Hash256 &id,
                            bool includeSourceIds = true) {
  return record.id() == id ||
         (includeSourceIds ? record.sourceId() == id : record.sourceTransactionId() == id);
}

/*
 * Abstract durable backing store for Blockchain blocks and indices.
 *
 * Kept in core/ with no storage/ or node/ includes so core::Blockchain can
 * read and flush blocks through a bounded cache without breaking module
 * layering.
 */
class BlockBackingStore {
public:
  virtual ~BlockBackingStore() = default;

  // Only real block bodies are indexed. Checkpoint proofs are kept
  // separately, so the first stored body can be above height zero.
  virtual std::optional<Block> loadBlockByHeight(std::uint64_t height) const = 0;
  virtual std::optional<std::uint64_t>
  findBlockHeightByHash(const crypto::Hash256 &hash) const = 0;
  // Return the first match at or above an inclusive absolute height. The
  // backing index retains earlier occurrences for pinned readers and audits.
  virtual std::optional<RecordLocation>
  findRecordLocation(const crypto::Hash256 &id, bool includeSourceIds = true,
                     std::uint64_t firstHeight = 0) const = 0;
  virtual void putBlock(const Block &block) = 0;
  virtual void putBlocks(const std::vector<Block> &blocks) = 0;
  virtual void truncateBlocksAfterHeight(std::uint64_t height) = 0;
  virtual void clearBlocks() = 0;
  virtual std::uint64_t storedBlockCount() const = 0;
  virtual std::optional<std::uint64_t> lowestStoredBlockHeight() const = 0;
  virtual std::optional<std::uint64_t> highestStoredBlockHeight() const = 0;
};

} // namespace nodo::core

#endif
