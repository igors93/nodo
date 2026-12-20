#ifndef NODO_CONSENSUS_FINALIZATION_BACKING_STORE_HPP
#define NODO_CONSENSUS_FINALIZATION_BACKING_STORE_HPP

#include <cstdint>
#include <optional>
#include <vector>

namespace nodo::consensus {

class FinalizedBlockRecord;

/*
 * Abstract durable backing store for BlockFinalizationRegistry records.
 *
 * Enables BlockFinalizationRegistry to keep only a bounded LRU cache + tip
 * record + small transactional overlay in memory while preserving exact
 * historical lookup and auditing.
 */
class FinalizationBackingStore {
public:
  virtual ~FinalizationBackingStore() = default;

  virtual std::optional<FinalizedBlockRecord>
  loadFinalizationRecord(std::uint64_t height) const = 0;
  virtual bool hasFinalizationRecord(std::uint64_t height) const = 0;
  virtual void putFinalizationRecord(const FinalizedBlockRecord &record) = 0;
  virtual void
  putFinalizationRecords(const std::vector<FinalizedBlockRecord> &records) = 0;
  virtual void truncateFinalizationRecordsAfterHeight(std::uint64_t height) = 0;
  virtual void clearFinalizationRecords() = 0;
  virtual std::uint64_t storedFinalizationRecordCount() const = 0;
  virtual std::optional<std::uint64_t> lowestStoredFinalizationHeight() const {
    return std::nullopt;
  }
  virtual std::uint64_t highestStoredFinalizationHeight() const = 0;
};

} // namespace nodo::consensus

#endif
