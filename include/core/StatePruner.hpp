#ifndef NODO_CORE_STATE_PRUNER_HPP
#define NODO_CORE_STATE_PRUNER_HPP

#include "core/StateRootBackingStore.hpp"
#include "crypto/Hash256.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace nodo::core {

/*
 * StatePruner maintains a bounded rolling window of (blockHeight -> stateRoot)
 * entries in memory and, when attached to a StateRootBackingStore, persists
 * historical roots on disk behind a bounded LRU cache.
 *
 * Used by the sync layer and state auditors so recent and historical state
 * roots can be queried without growing memory proportionally to chain length.
 */
class StatePruner {
public:
  static constexpr std::size_t DEFAULT_HISTORICAL_CACHE_CAPACITY = 256;

  explicit StatePruner(std::size_t keepRecentStatesCount = 100);

  void attachBackingStore(
      std::shared_ptr<StateRootBackingStore> backingStore,
      std::size_t maxHistoricalCache = DEFAULT_HISTORICAL_CACHE_CAPACITY);
  static std::optional<StatePruner> openFromBackingStore(
      std::shared_ptr<StateRootBackingStore> backingStore,
      std::uint64_t tipHeight,
      std::size_t keepRecentStatesCount = 100,
      std::size_t maxHistoricalCache = DEFAULT_HISTORICAL_CACHE_CAPACITY,
      std::uint64_t baseHeight = 0);
  void flushToBackingStore();

  bool isDiskBacked() const;

  void recordStateRoot(std::uint64_t blockHeight,
                       const crypto::Hash256 &stateRoot);
  void pruneHistory(std::uint64_t currentBlock);

  bool hasStateRoot(std::uint64_t blockHeight) const;
  // std::nullopt when no root is retained in the recent window for blockHeight.
  std::optional<crypto::Hash256> getStateRoot(std::uint64_t blockHeight) const;

  // Looks up the recent window first, then uncommitted overlay, bounded
  // historical LRU cache, and backing store. Gaps in sparse histories are
  // absent. Losing a root from a known contiguous prefix is a storage error.
  std::optional<crypto::Hash256>
  loadHistoricalStateRoot(std::uint64_t blockHeight) const;

  std::size_t prunedCount() const;
  std::size_t keepRecentStatesCount() const;
  std::size_t cachedWindowSize() const;
  std::size_t historicalCacheSize() const;
  std::size_t maxHistoricalCacheSize() const;
  std::size_t uncommittedCount() const;

private:
  std::size_t m_keepRecentStatesCount;
  utils::PersistentMap<std::uint64_t, crypto::Hash256> m_historicalStateRoots;
  std::size_t m_prunedCount{0};
  // A copy sees only roots flushed by its own version, even if a sibling
  // advances a shared store and populates the cache.
  std::optional<std::uint64_t> m_firstPersistedHeight;
  std::uint64_t m_highestPersistedHeight = 0;
  bool m_contiguousRoots = true;

  std::shared_ptr<StateRootBackingStore> m_backingStore;
  utils::PersistentMap<std::uint64_t, crypto::Hash256> m_uncommittedStateRoots;
  std::shared_ptr<utils::BoundedLruCache<std::uint64_t, crypto::Hash256>>
      m_historicalCache;
};

} // namespace nodo::core

#endif
