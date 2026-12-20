#include "core/StatePruner.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::core {

StatePruner::StatePruner(std::size_t keepRecentStatesCount)
    : m_keepRecentStatesCount(keepRecentStatesCount), m_prunedCount(0) {}

void StatePruner::attachBackingStore(
    std::shared_ptr<StateRootBackingStore> backingStore,
    std::size_t maxHistoricalCache) {
  if (!backingStore) {
    return;
  }
  if (m_backingStore && m_backingStore != backingStore) {
    throw std::invalid_argument("Rebuild state roots before changing stores.");
  }
  auto cache =
      std::make_shared<utils::BoundedLruCache<std::uint64_t, crypto::Hash256>>(
          maxHistoricalCache);
  if (!m_backingStore) {
    m_uncommittedStateRoots = m_historicalStateRoots;
  }
  m_backingStore = std::move(backingStore);
  m_historicalCache = std::move(cache);
  if (!m_historicalStateRoots.empty()) {
    // Capture every previously retained root before shrinking the hot window.
    pruneHistory(m_historicalStateRoots.rbegin()->first);
  }
}

std::optional<StatePruner> StatePruner::openFromBackingStore(
    std::shared_ptr<StateRootBackingStore> backingStore,
    std::uint64_t tipHeight, std::size_t keepRecentStatesCount,
    std::size_t maxHistoricalCache, std::uint64_t baseHeight) {
  if (!backingStore || tipHeight < baseHeight) {
    return std::nullopt;
  }
  StatePruner pruner(keepRecentStatesCount);
  pruner.m_backingStore = backingStore;
  pruner.m_historicalCache =
      std::make_shared<utils::BoundedLruCache<std::uint64_t, crypto::Hash256>>(
          maxHistoricalCache);
  const auto count = backingStore->storedStateRootCount();
  const auto lowest = backingStore->lowestStoredStateRootHeight();
  const auto highest = backingStore->highestStoredStateRootHeight();
  // Genesis has no post-execution root. A snapshot, however, commits the
  // execution state at the boundary itself, even without any local blocks.
  const std::uint64_t first = baseHeight ? baseHeight : 1;
  if ((lowest && *lowest != first) ||
      (highest && (*highest < first || *highest - first + 1 != count)) ||
      (tipHeight && count < tipHeight - first + 1) ||
      (count && !lowest && backingStore->loadStateRoot(0))) {
    return std::nullopt;
  }
  if (tipHeight == 0) {
    return pruner;
  }
  pruner.m_firstPersistedHeight = first;
  pruner.m_highestPersistedHeight = tipHeight;
  pruner.m_contiguousRoots = true;

  // Populate only the bounded recent window matching pruneHistory(tipHeight).
  const std::uint64_t windowStart =
      tipHeight - first > keepRecentStatesCount ? tipHeight - keepRecentStatesCount : first;
  if (first < windowStart && !backingStore->loadStateRoot(first)) {
    return std::nullopt;
  }
  for (std::uint64_t h = windowStart;; ++h) {
    const auto root = backingStore->loadStateRoot(h);
    if (!root.has_value()) {
      return std::nullopt;
    }
    pruner.m_historicalStateRoots.insert_or_assign(h, *root);
    if (h == tipHeight) {
      break;
    }
  }
  pruner.m_prunedCount = static_cast<std::size_t>(windowStart - first);
  return pruner;
}

void StatePruner::flushToBackingStore() {
  if (!m_backingStore || m_uncommittedStateRoots.empty()) {
    return;
  }
  auto previous = m_firstPersistedHeight
                      ? std::optional<std::uint64_t>(m_highestPersistedHeight)
                      : std::nullopt;
  bool contiguous = m_contiguousRoots;
  for (const auto &[height, root] : m_uncommittedStateRoots) {
    if (previous && height - *previous != 1) {
      contiguous = false;
    }
    m_backingStore->putStateRoot(height, root);
    previous = height;
  }
  m_contiguousRoots = contiguous;
  if (!m_firstPersistedHeight) {
    m_firstPersistedHeight = m_uncommittedStateRoots.begin()->first;
  }
  m_highestPersistedHeight = m_uncommittedStateRoots.rbegin()->first;
  m_uncommittedStateRoots.clear();
}

bool StatePruner::isDiskBacked() const { return m_backingStore != nullptr; }

void StatePruner::recordStateRoot(std::uint64_t blockHeight,
                                  const crypto::Hash256 &stateRoot) {
  if (m_backingStore) {
    if (m_firstPersistedHeight && blockHeight <= m_highestPersistedHeight) {
      if (loadHistoricalStateRoot(blockHeight) != stateRoot) {
        throw std::invalid_argument("Cannot replace a finalized state root.");
      }
      return;
    }
    m_uncommittedStateRoots.insert_or_assign(blockHeight, stateRoot);
  }
  m_historicalStateRoots.insert_or_assign(blockHeight, stateRoot);
  if (m_backingStore) {
    pruneHistory(m_historicalStateRoots.rbegin()->first);
  }
}

void StatePruner::pruneHistory(std::uint64_t currentBlock) {
  if (currentBlock <= m_keepRecentStatesCount) {
    return;
  }
  const std::uint64_t pruneThreshold = currentBlock - m_keepRecentStatesCount;
  while (!m_historicalStateRoots.empty()) {
    const auto oldest = m_historicalStateRoots.begin()->first;
    if (oldest >= pruneThreshold) {
      break;
    }
    m_historicalStateRoots.erase(oldest);
    ++m_prunedCount;
  }
}

bool StatePruner::hasStateRoot(std::uint64_t blockHeight) const {
  return m_historicalStateRoots.contains(blockHeight);
}

std::optional<crypto::Hash256>
StatePruner::getStateRoot(std::uint64_t blockHeight) const {
  if (const auto *root = m_historicalStateRoots.get(blockHeight)) {
    return *root;
  }
  return std::nullopt;
}

std::optional<crypto::Hash256>
StatePruner::loadHistoricalStateRoot(std::uint64_t blockHeight) const {
  if (const auto recent = getStateRoot(blockHeight); recent.has_value()) {
    return recent;
  }
  if (const crypto::Hash256 *staged =
          m_uncommittedStateRoots.get(blockHeight)) {
    return *staged;
  }
  if (!m_backingStore || !m_firstPersistedHeight ||
      blockHeight < *m_firstPersistedHeight ||
      blockHeight > m_highestPersistedHeight) {
    return std::nullopt;
  }
  if (m_historicalCache) {
    if (const auto cached = m_historicalCache->get(blockHeight);
        cached.has_value()) {
      return cached;
    }
  }
  const auto loaded = m_backingStore->loadStateRoot(blockHeight);
  if (!loaded && m_contiguousRoots) {
    throw std::runtime_error("Missing persisted state root.");
  }
  if (loaded.has_value() && m_historicalCache) {
    m_historicalCache->put(blockHeight, *loaded);
  }
  return loaded;
}

std::size_t StatePruner::prunedCount() const { return m_prunedCount; }

std::size_t StatePruner::keepRecentStatesCount() const {
  return m_keepRecentStatesCount;
}

std::size_t StatePruner::cachedWindowSize() const {
  return m_historicalStateRoots.size();
}

std::size_t StatePruner::historicalCacheSize() const {
  return m_historicalCache ? m_historicalCache->size() : 0;
}

std::size_t StatePruner::maxHistoricalCacheSize() const {
  return m_historicalCache ? m_historicalCache->capacity() : 0;
}

std::size_t StatePruner::uncommittedCount() const {
  return m_uncommittedStateRoots.size();
}

} // namespace nodo::core
