#ifndef NODO_ECONOMICS_SUPPLY_DELTA_BACKING_STORE_HPP
#define NODO_ECONOMICS_SUPPLY_DELTA_BACKING_STORE_HPP

#include "economics/SupplyDelta.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace nodo::economics {

/*
 * Abstract durable backing store for finalized per-block SupplyDelta records.
 */
class SupplyDeltaBackingStore {
public:
  virtual ~SupplyDeltaBackingStore() = default;

  virtual std::optional<SupplyDelta>
  loadSupplyDelta(std::uint64_t blockHeight) const = 0;
  virtual void putSupplyDelta(const SupplyDelta &delta) = 0;
  virtual void putSupplyDeltas(const std::vector<SupplyDelta> &deltas) = 0;
  virtual void truncateSupplyDeltasAfterHeight(std::uint64_t height) = 0;
  virtual void clearSupplyDeltas() = 0;
  virtual std::uint64_t storedSupplyDeltaCount() const = 0;
  virtual std::optional<std::uint64_t> lowestStoredSupplyHeight() const {
    return std::nullopt;
  }
  virtual std::optional<std::uint64_t> highestStoredSupplyHeight() const {
    return std::nullopt;
  }
  virtual bool forEachSupplyDelta(
      const std::function<bool(const SupplyDelta &)> &visitor) const = 0;
};

} // namespace nodo::economics

#endif
