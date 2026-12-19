#include "../common/TestFramework.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <exception>
#include <iostream>
#include <iterator>
#include <map>
#include <random>
#include <string>
#include <vector>

namespace {

using nodo::test::require;
using Map = nodo::utils::PersistentMap<int, std::string>;
using Reference = std::map<int, std::string>;

void requireSame(const Map &map, const Reference &expected) {
  require(map.size() == expected.size() && map.empty() == expected.empty(),
          "size differs from the reference");
  require(std::equal(map.begin(), map.end(), expected.begin(), expected.end()),
          "forward order differs from the reference");
  require(std::equal(map.rbegin(), map.rend(), expected.rbegin(), expected.rend()),
          "reverse order differs from the reference");
}

// Every older version must keep its contents while newer ones change.
void testMatchesStandardMapAcrossVersions() {
  std::mt19937 random(31);
  Map map;
  Reference expected;
  std::vector<std::pair<Map, Reference>> versions;
  for (int step = 0; step < 6000; ++step) {
    const int key = static_cast<int>(random() % 700);
    const auto value = std::to_string(random());
    switch (random() % 4) {
    case 0:
      require(map.emplace(key, value) == expected.emplace(key, value).second,
              "emplace must report whether it inserted");
      break;
    case 1:
      map.insert_or_assign(key, value);
      expected.insert_or_assign(key, value);
      break;
    case 2:
      require(map.erase(key) == (expected.erase(key) == 1),
              "erase must report whether it removed");
      break;
    default:
      if (map.contains(key)) {
        map.update(key, [](auto &stored) { stored += "x"; });
        expected.at(key) += "x";
      }
    }
    const auto lower = map.lower_bound(key), upper = map.upper_bound(key);
    const auto wantLower = expected.lower_bound(key), wantUpper = expected.upper_bound(key);
    require((lower == map.end()) == (wantLower == expected.end()) &&
                (lower == map.end() || *lower == *wantLower) &&
                (upper == map.end()) == (wantUpper == expected.end()) &&
                (upper == map.end() || *upper == *wantUpper) &&
                (map.find(key) == map.end()) == !expected.contains(key),
            "bounds differ from the reference");
    require(map.rank(key) == static_cast<std::size_t>(
                                 std::distance(expected.begin(), wantLower)),
            "rank must count the smaller keys");
    if (!expected.empty()) {
      require(std::prev(map.end())->first == expected.rbegin()->first,
              "stepping back from the end must reach the last entry");
    }
    if (step % 500 == 0) {
      requireSame(map, expected);
      versions.emplace_back(map, expected);
    }
  }
  for (const auto &[version, contents] : versions) {
    requireSame(version, contents);
  }
}

void testDifferenceVisitsExactlyTheChanges() {
  std::mt19937 random(13);
  Map before;
  for (int key = 0; key < 4000; ++key) {
    before.emplace(key * 2, "v");
  }
  for (int round = 0; round < 60; ++round) {
    Map after = before;
    for (int change = 0; change < round; ++change) {
      const int key = static_cast<int>(random() % 8200);
      if (random() % 3 == 0) {
        after.erase(key);
      } else {
        after.insert_or_assign(key, std::to_string(random()));
      }
    }
    Reference rebuilt(before.begin(), before.end());
    int previous = -1;
    Map::difference(before, after, [&](const auto *left, const auto *right) {
      require(left || right, "a change needs at least one side");
      const int key = left ? left->first : right->first;
      require(key > previous, "changes must arrive in key order");
      previous = key;
      require((left == nullptr) == !before.contains(key) &&
                  (right == nullptr) == !after.contains(key),
              "a null side must mean absence");
      if (right) {
        rebuilt.insert_or_assign(key, right->second);
      } else {
        rebuilt.erase(key);
      }
    });
    requireSame(after, rebuilt);
    require((before == after) == (Reference(before.begin(), before.end()) == rebuilt),
            "equality must match the contents");
    before = after;
  }
}

struct CountingLess {
  static inline std::size_t comparisons = 0;
  bool operator()(int left, int right) const {
    ++comparisons;
    return left < right;
  }
};

void testUnchangedEntriesAreShared() {
  using CountedMap = nodo::utils::PersistentMap<int, std::string, CountingLess>;
  for (const int size : {1'000, 16'000, 128'000}) {
    CountedMap base;
    for (int key = 0; key < size; ++key) {
      base.emplace(key, "v");
    }
    CountedMap overlay = base;
    overlay.insert_or_assign(size / 2, "changed");
    overlay.emplace(size, "added");
    std::size_t visits = 0, shared = 0;
    CountingLess::comparisons = 0;
    CountedMap::difference(base, overlay, [&](const auto *, const auto *) { ++visits; });
    require(CountingLess::comparisons < 128,
            "two edits must skip shared subtrees even on the largest base");
    for (auto a = base.begin(), b = overlay.begin(); a != base.end(); ++a, ++b) {
      shared += &*a == &*b;
    }
    require(visits == 2 && shared == static_cast<std::size_t>(size) - 1,
            "an overlay must reuse every entry it did not change");
    require(base.at(size / 2) == "v" && !base.contains(size),
            "an overlay must not alter its base");
  }
}

void testIteratorsRetainTheirVersion() {
  Map map{{1, "a"}, {2, "b"}, {3, "c"}};
  auto first = map.begin(), last = map.end();
  map.erase(2);
  map.clear();
  require(first->second == "a" && (++first)->second == "b" &&
              (++first)->second == "c" && ++first == last,
          "a saved iterator must retain the entire old path");
  require((--last)->second == "c", "the saved end must retain its root");

  nodo::utils::PersistentVector<int> values;
  values.push_back(17);
  auto reverse = values.rbegin();
  values.push_back(42);
  values.clear();
  require(*reverse == 17, "reverse iteration must follow the original version");

  Map before{{1, "a"}, {2, "b"}}, after{{1, "x"}, {2, "y"}};
  std::string changes;
  Map::difference(before, after, [&](const auto *left, const auto *right) {
    before.clear();
    after.clear();
    changes += left->second + right->second;
  });
  require(changes == "axby", "visitors must see a stable pair of snapshots");
}

void testFailedUpdateChangesNothing() {
  Map map{{1, "a"}, {2, "b"}};
  bool thrown = false;
  try {
    map.update(1, [](auto &value) {
      value = "partial";
      throw std::runtime_error("stop");
    });
  } catch (const std::runtime_error &) {
    thrown = true;
  }
  require(thrown && map.at(1) == "a", "a failed update must keep the old value");
  bool absent = false;
  try {
    map.update(3, [](auto &) {});
  } catch (const std::out_of_range &) {
    absent = true;
  }
  require(absent && map.size() == 2, "updating an absent key must fail");
}

void testVector() {
  nodo::utils::PersistentVector<int> values;
  for (int i = 0; i < 1000; ++i) {
    values.push_back(i);
  }
  const auto base = values;
  values.push_back(1000);
  require(base.size() == 1000 && values.size() == 1001 && values.front() == 0 &&
              values.back() == 1000 && base.back() == 999 && values[500] == 500 &&
              &values[500] == &base[500],
          "vector versions must share their prefix");
  int next = 0;
  for (const int value : values) {
    require(value == next++, "vector order is the append order");
  }
  require(*values.rbegin() == 1000 && values.toVector().size() == 1001,
          "vector must convert to contiguous storage");
  bool outside = false;
  try {
    (void)values.at(1001);
  } catch (const std::out_of_range &) {
    outside = true;
  }
  require(outside, "reads past the end must fail");
}

} // namespace

int main() {
  try {
    testMatchesStandardMapAcrossVersions();
    testDifferenceVisitsExactlyTheChanges();
    testUnchangedEntriesAreShared();
    testIteratorsRetainTheirVersion();
    testFailedUpdateChangesNothing();
    testVector();
    std::cout << "Persistent container tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Persistent container tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
