#include "serialization/V1SnapshotReader.hpp"

#include "serialization/V1MerkleTree.hpp"

#include <limits>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace nodo::serialization {

namespace {

constexpr std::size_t kLimit = V1CanonicalCodec::MAX_SNAPSHOT_PAGE_LEAF_BYTES;

std::size_t framedSize(const V1CanonicalCodec::StateLeaf &leaf) {
  return V1CanonicalCodec::encodeStateLeaf(leaf).size() + 4U;
}

} // namespace

bool V1SnapshotReader::add(const Codec::StateSnapshot &page) {
  try {
    // Checks the leaves, their order and the range proof within the page.
    (void)Codec::encodeStateSnapshot(page);
    const auto &first = page.leaves.front();
    const bool started = m_leafCount != 0;
    if (page.header != m_header || page.firstIndex != m_nextIndex ||
        (started && (page.leafCount != m_leafCount ||
                     std::tie(m_lastKey.first, m_lastKey.second) >=
                         std::tie(first.domain, first.key) ||
                     m_pageBytes + framedSize(first) <= kLimit))) {
      return false;
    }

    auto validatorKeys = m_validatorKeys;
    std::size_t bytes = 0;
    for (const auto &leaf : page.leaves) {
      bytes += framedSize(leaf);
      if (leaf.domain != 4U) {
        continue;
      }
      const auto &validator =
          std::get<Codec::ValidatorStateValue>(leaf.decodedValue);
      if (!validatorKeys.insert(validator.consensusKey).second ||
          (validator.pendingKey != Codec::PublicKeyBytes{} &&
           !validatorKeys.insert(validator.pendingKey).second)) {
        return false;
      }
    }
    auto lastKey = std::pair(page.leaves.back().domain, page.leaves.back().key);

    m_leafCount = page.leafCount;
    m_nextIndex += static_cast<std::uint32_t>(page.leaves.size());
    m_pageBytes = bytes;
    m_lastKey = std::move(lastKey);
    m_validatorKeys = std::move(validatorKeys);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

std::vector<V1CanonicalCodec::StateSnapshot>
V1SnapshotReader::paginate(const Codec::Header &header,
                           const std::vector<Codec::StateLeaf> &leaves) {
  if (leaves.empty() ||
      leaves.size() > std::numeric_limits<std::uint32_t>::max()) {
    throw std::invalid_argument("a v1 state has 1..2^32-1 leaves");
  }
  std::vector<Codec::Digest> hashes;
  std::vector<std::size_t> sizes;
  hashes.reserve(leaves.size());
  sizes.reserve(leaves.size());
  for (const auto &leaf : leaves) {
    const auto bytes = Codec::encodeStateLeaf(leaf);
    hashes.push_back(V1MerkleTree::leafHash("state", hashes.size(), bytes));
    sizes.push_back(bytes.size() + 4U);
  }

  std::vector<Codec::StateSnapshot> pages;
  for (std::size_t first = 0; first < leaves.size();) {
    std::size_t last = first + 1U;
    std::size_t bytes = sizes[first];
    while (last < leaves.size() && bytes + sizes[last] <= kLimit) {
      bytes += sizes[last++];
    }
    Codec::StateSnapshot page;
    page.header = header;
    page.leafCount = static_cast<std::uint32_t>(leaves.size());
    page.firstIndex = static_cast<std::uint32_t>(first);
    page.leaves.assign(leaves.begin() + static_cast<std::ptrdiff_t>(first),
                       leaves.begin() + static_cast<std::ptrdiff_t>(last));
    page.rangeProof = V1MerkleTree::proveRange(
        "state", hashes, page.firstIndex,
        static_cast<std::uint32_t>(last - first));
    (void)Codec::encodeStateSnapshot(page);
    pages.push_back(std::move(page));
    first = last;
  }
  return pages;
}

} // namespace nodo::serialization
