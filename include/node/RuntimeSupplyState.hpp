#ifndef NODO_NODE_RUNTIME_SUPPLY_STATE_HPP
#define NODO_NODE_RUNTIME_SUPPLY_STATE_HPP

#include "economics/SupplyDelta.hpp"
#include "economics/SupplyDeltaBackingStore.hpp"
#include "utils/Amount.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentVector.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace nodo::node {

/*
 * RuntimeSupplyState tracks the running monetary supply of the chain as
 * SupplyDelta records are finalized.
 *
 * When attached to a SupplyDeltaBackingStore, finalized SupplyDelta records
 * are persisted on disk behind a bounded LRU cache while staged transitions
 * remain in a tiny transactional overlay until flushed.
 */
class RuntimeSupplyState {
public:
  static constexpr std::size_t DEFAULT_CACHE_CAPACITY = 256;

  RuntimeSupplyState();

  explicit RuntimeSupplyState(utils::Amount initialSupply,
                              std::uint64_t baseHeight = 0);

  void attachBackingStore(
      std::shared_ptr<economics::SupplyDeltaBackingStore> backingStore,
      std::size_t maxCachedDeltas = DEFAULT_CACHE_CAPACITY);
  static std::optional<RuntimeSupplyState> openFromBackingStore(
      std::shared_ptr<economics::SupplyDeltaBackingStore> backingStore,
      utils::Amount initialSupply,
      std::uint64_t tipHeight,
      std::size_t maxCachedDeltas = DEFAULT_CACHE_CAPACITY,
      std::uint64_t baseHeight = 0);
  void flushToBackingStore();

  bool isDiskBacked() const;
  std::size_t cachedDeltaCount() const;
  std::size_t maxCachedDeltas() const;
  std::size_t uncommittedDeltaCount() const;
  std::size_t inMemoryDeltaCount() const;

  utils::Amount latestSupply() const;
  utils::Amount initialSupply() const;
  std::uint64_t baseHeight() const;
  std::uint64_t finalizedDeltaCount() const;

  std::optional<economics::SupplyDelta>
  deltaAtHeight(std::uint64_t blockHeight) const;

  bool forEachFinalizedDelta(
      const std::function<bool(const economics::SupplyDelta &)> &visitor) const;

  // Compatibility export. Reports and audits use forEachFinalizedDelta to
  // avoid materializing the chain in memory.
  std::vector<economics::SupplyDelta> finalizedDeltas() const;

  /*
   * Advance the supply state with the SupplyDelta from a newly finalized block.
   *
   * The first height can follow a snapshot. Each subsequent height must be
   * consecutive, and supplyBefore must equal latestSupply().
   * Throws std::invalid_argument if the delta is invalid or discontinuous.
   */
  void applyFinalizedDelta(economics::SupplyDelta delta);

  std::string serialize() const;

private:
  utils::Amount m_latestSupply;
  utils::Amount m_initialSupply;
  std::uint64_t m_baseHeight = 0;
  std::uint64_t m_firstHeight = 0;
  std::uint64_t m_deltaCount = 0;
  // In standalone mode holds all deltas; in disk-backed mode holds only
  // uncommitted transactional overlay deltas until flushToBackingStore().
  utils::PersistentVector<economics::SupplyDelta> m_finalizedDeltas;
  std::shared_ptr<economics::SupplyDeltaBackingStore> m_backingStore;
  std::shared_ptr<
      utils::BoundedLruCache<std::uint64_t, economics::SupplyDelta>>
      m_deltaCache;
};

} // namespace nodo::node

#endif
