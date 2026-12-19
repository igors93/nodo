#ifndef NODO_UTILS_BOUNDED_LRU_CACHE_HPP
#define NODO_UTILS_BOUNDED_LRU_CACHE_HPP

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace nodo::utils {

/*
 * Thread-safe O(1) bounded Least-Recently-Used cache.
 *
 * Capacity is strictly enforced on every insertion and resize so resident
 * memory never grows proportionally to blockchain history length.
 */
template <class Key, class Value, class Hash = std::hash<Key>,
          class KeyEqual = std::equal_to<Key>>
class BoundedLruCache {
public:
  struct Stats {
    std::size_t entries = 0;
    std::size_t capacity = 0;
    std::uint64_t hits = 0;
    std::uint64_t misses = 0;
    std::uint64_t evictions = 0;
  };

  explicit BoundedLruCache(std::size_t maxEntries = 256)
      : m_maxEntries(maxEntries) {}

  std::optional<Value> get(const Key &key) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_index.find(key);
    if (it == m_index.end()) {
      ++m_misses;
      return std::nullopt;
    }
    ++m_hits;
    m_order.splice(m_order.begin(), m_order, it->second);
    return it->second->second;
  }

  bool contains(const Key &key) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_index.find(key) != m_index.end();
  }

  void put(const Key &key, Value value) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_maxEntries == 0) {
      return;
    }
    const auto it = m_index.find(key);
    if (it != m_index.end()) {
      // Construct the replacement before discarding the previous value.
      m_order.emplace_front(key, std::move(value));
      m_order.erase(it->second);
      it->second = m_order.begin();
      return;
    }
    m_order.emplace_front(key, std::move(value));
    try {
      const auto inserted = m_index.emplace(m_order.front().first, m_order.begin());
      if (!inserted.second) {
        throw std::logic_error("Inconsistent cache key comparison.");
      }
      try {
        evictOverflowLocked(m_maxEntries);
      } catch (...) {
        m_index.erase(inserted.first);
        throw;
      }
    } catch (...) {
      // A failed allocation or key copy must not leave an unindexed node
      // retaining the payload beyond the capacity of the cache.
      m_order.pop_front();
      throw;
    }
  }

  bool erase(const Key &key) {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_index.find(key);
    if (it == m_index.end()) {
      return false;
    }
    m_order.erase(it->second);
    m_index.erase(it);
    return true;
  }

  void clear() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_index.clear();
    m_order.clear();
  }

  void setCapacity(std::size_t maxEntries) {
    std::lock_guard<std::mutex> lock(m_mutex);
    evictOverflowLocked(maxEntries);
    m_maxEntries = maxEntries;
  }

  std::size_t size() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_index.size();
  }

  std::size_t capacity() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_maxEntries;
  }

  std::uint64_t hits() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_hits;
  }

  std::uint64_t misses() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_misses;
  }

  std::uint64_t evictions() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_evictions;
  }

  Stats stats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return Stats{m_index.size(), m_maxEntries, m_hits, m_misses, m_evictions};
  }

  void resetStats() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_hits = 0;
    m_misses = 0;
    m_evictions = 0;
  }

private:
  using EntryList = std::list<std::pair<Key, Value>>;
  using EntryMap =
      std::unordered_map<Key, typename EntryList::iterator, Hash, KeyEqual>;

  void evictOverflowLocked(std::size_t limit) {
    while (m_index.size() > limit) {
      const auto &victim = m_order.back();
      m_index.erase(victim.first);
      m_order.pop_back();
      ++m_evictions;
    }
  }

  mutable std::mutex m_mutex;
  std::size_t m_maxEntries = 256;
  mutable EntryList m_order;
  EntryMap m_index;
  mutable std::uint64_t m_hits = 0;
  mutable std::uint64_t m_misses = 0;
  mutable std::uint64_t m_evictions = 0;
};

} // namespace nodo::utils

#endif
