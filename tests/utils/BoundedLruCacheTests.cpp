#include "utils/BoundedLruCache.hpp"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

struct Key {
  static inline int copiesUntilFailure = -1;
  int id;
  explicit Key(int value) : id(value) {}
  Key(const Key &other) : id(other.id) {
    if (copiesUntilFailure == 0) {
      throw std::runtime_error("Simulated index copy failure.");
    }
    if (copiesUntilFailure > 0) {
      --copiesUntilFailure;
    }
  }
  bool operator==(const Key &) const = default;
};

struct Hasher {
  std::size_t operator()(const Key &key) const noexcept {
    return std::hash<int>{}(key.id);
  }
};

void testFailedInsertionReleasesPayload() {
  nodo::utils::BoundedLruCache<Key, std::shared_ptr<int>, Hasher> cache(1);
  cache.put(Key(1), std::make_shared<int>(11));
  auto payload = std::make_shared<int>(22);
  std::weak_ptr<int> observed = payload;
  Key::copiesUntilFailure = 1; // List insertion succeeds, index insertion fails.
  bool failed = false;
  try {
    cache.put(Key(2), std::move(payload));
  } catch (const std::runtime_error &) {
    failed = true;
  }
  Key::copiesUntilFailure = -1;
  assert(failed && observed.expired() && cache.size() == 1);
  assert(**cache.get(Key(1)) == 11 && cache.evictions() == 0);
  cache.put(Key(2), std::make_shared<int>(33));
  assert(!cache.contains(Key(1)) && **cache.get(Key(2)) == 33);
}

} // namespace

int main() {
  testFailedInsertionReleasesPayload();
  // Basic insertion, LRU ordering, and strict capacity enforcement.
  {
    nodo::utils::BoundedLruCache<std::uint64_t, std::string> cache(3);
    assert(cache.capacity() == 3);
    assert(cache.size() == 0);

    cache.put(1, "one");
    cache.put(2, "two");
    cache.put(3, "three");
    assert(cache.size() == 3);
    assert(cache.evictions() == 0);

    // Touch key 1 so key 2 becomes the least recently used.
    const auto v1 = cache.get(1);
    assert(v1.has_value() && *v1 == "one");
    assert(cache.hits() == 1 && cache.misses() == 0);

    cache.put(4, "four");
    assert(cache.size() == 3);
    assert(cache.evictions() == 1);
    assert(!cache.contains(2));
    assert(cache.contains(1));
    assert(cache.contains(3));
    assert(cache.contains(4));

    const auto miss = cache.get(2);
    assert(!miss.has_value());
    assert(cache.misses() == 1);

    // Updating an existing key replaces value without growing size.
    cache.put(3, "THREE");
    assert(cache.size() == 3);
    assert(*cache.get(3) == "THREE");

    // Shrinking capacity evicts overflow immediately.
    cache.setCapacity(1);
    assert(cache.size() == 1);
    assert(cache.contains(3));
    assert(cache.evictions() == 3);

    assert(cache.erase(3));
    assert(!cache.erase(3));
    assert(cache.size() == 0);
  }

  // Zero capacity disables caching safely.
  {
    nodo::utils::BoundedLruCache<std::uint64_t, std::uint64_t> cache(0);
    cache.put(1, 100);
    assert(cache.size() == 0);
    assert(!cache.get(1).has_value());
    assert(cache.misses() == 1);
  }

  // Large insert loop never exceeds capacity.
  {
    nodo::utils::BoundedLruCache<std::uint64_t, std::uint64_t> cache(64);
    for (std::uint64_t i = 0; i < 5000; ++i) {
      cache.put(i, i * 7);
      assert(cache.size() <= 64);
    }
    const auto st = cache.stats();
    assert(st.entries == 64);
    assert(st.capacity == 64);
    assert(st.evictions == 5000 - 64);
    assert(!cache.contains(0));
    assert(cache.contains(4999));
  }

  std::cout << "BoundedLruCacheTests passed.\n";
  return 0;
}
