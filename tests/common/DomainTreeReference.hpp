#pragma once

#include "crypto/Hash256.hpp"

#include <algorithm>
#include <map>
#include <string>
#include <vector>

namespace nodo::test::domainReference {
using crypto::Hash256;
using Rows = std::map<std::string, std::string>;

// Independent replay. Serialize the specification directly, sort by route
// and recursively partition each range using its two extremes. No tree
// update, proof, hash-tag helper or production serializer participates.
inline std::string integer(std::uint64_t n, std::size_t width = 8) {
  std::string encoded(width, '\0');
  while (width) {
    encoded[--width] = static_cast<char>(n & 0xff);
    n >>= 8;
  }
  return encoded;
}

inline Hash256 hash(std::string_view tag, const std::string &payload) {
  return nodo::crypto::sha256("NODO/V1/DOMAIN/" + std::string(tag) + "/018" + '\0' + payload);
}

struct Reference {
  Hash256 root, first;
  std::size_t count, bytes, split;
  std::string descriptor() const {
    return root.toBytes() + first.toBytes() + integer(count) + integer(bytes) + integer(split, 2);
  }
};

using Iter = std::vector<Reference>::const_iterator;
inline Reference partition(Iter first, Iter end) {
  if (first + 1 == end) return *first;
  const auto high = (end - 1)->first;
  std::size_t bit = 0;
  const auto one = [&](const Hash256 &route) {
    return (route.bytes().at(bit / 8) & (128 >> (bit % 8))) != 0;
  };
  while (one(first->first) == one(high)) ++bit;
  auto mid = first;
  while (!one(mid->first)) ++mid;
  auto left = partition(first, mid);
  auto right = partition(mid, end);
  return {hash("NODE", integer(bit, 2) + left.descriptor() + right.descriptor()),
          first->first, left.count + right.count, left.bytes + right.bytes, bit};
}

inline Reference replay(const Rows &rows) {
  if (rows.empty()) return {hash("EMPTY", ""), {}, 0, 0, 256};
  std::vector<Reference> sorted;
  for (const auto &[key, value] : rows) {
    const auto route = hash("KEY", key);
    const auto leaf = hash("LEAF", route.toBytes() + hash("VALUE", value).toBytes() +
                                        integer(value.size()));
    sorted.push_back({leaf, route, 1, value.size(), 256});
  }
  std::sort(sorted.begin(), sorted.end(),
            [](const auto &a, const auto &b) { return a.first < b.first; });
  return partition(sorted.begin(), sorted.end());
}

} // namespace nodo::test::domainReference
