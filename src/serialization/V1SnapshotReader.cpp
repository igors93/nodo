#include "serialization/V1SnapshotReader.hpp"

#include "serialization/V1MerkleTree.hpp"

#include <algorithm>
#include <bit>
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

// A range proof lists the maximal outside subtrees in left-to-right order.
// Those before the first leaf occur top-down along its RFC 6962 path.
// Those after the last leaf occur bottom-up along the other path.
std::vector<V1MerkleTree::Digest>
pageProof(const V1MerkleTree::InclusionProof &first,
          const V1MerkleTree::InclusionProof &last) {
  std::vector<V1MerkleTree::Digest> result;
  const auto collect = [&](const auto &path, bool before) {
    auto index = path.leafIndex;
    auto width = path.treeSize;
    for (auto it = path.siblings.rbegin(); it != path.siblings.rend(); ++it) {
      const auto split = std::bit_floor(width - 1U);
      const bool inRight = index >= split;
      if (inRight == before) result.push_back(*it);
      if (inRight) {
        index -= split;
        width -= split;
      } else {
        width = split;
      }
    }
  };
  collect(first, true);
  const auto prefix = static_cast<std::ptrdiff_t>(result.size());
  collect(last, false);
  std::reverse(result.begin() + prefix, result.end());
  return result;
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
  std::vector<std::uint64_t> boundaries{0};
  hashes.reserve(leaves.size());
  std::size_t pageBytes = 0;
  for (const auto &leaf : leaves) {
    const auto bytes = Codec::encodeStateLeaf(leaf);
    const auto size = bytes.size() + 4U;
    // A single large leaf (e.g. the validator schedule) owns its page.
    if (pageBytes != 0U && pageBytes + size > kLimit) {
      boundaries.push_back(hashes.size() - 1U);
      boundaries.push_back(hashes.size());
      pageBytes = 0;
    }
    pageBytes += size;
    hashes.push_back(V1MerkleTree::leafHash("state", hashes.size(), bytes));
  }
  boundaries.push_back(hashes.size() - 1U);

  // Build the tree once for all endpoints. A single page has no complement.
  std::vector<V1MerkleTree::InclusionProof> proofs;
  if (boundaries.size() > 2U) {
    proofs = V1MerkleTree::prove("state", hashes, boundaries);
  }
  std::vector<Codec::StateSnapshot> pages;
  pages.reserve(boundaries.size() / 2U);
  for (std::size_t i = 0; i < boundaries.size(); i += 2U) {
    const auto first = boundaries[i];
    const auto end = boundaries[i + 1U] + 1U;
    Codec::StateSnapshot page;
    page.header = header;
    page.leafCount = static_cast<std::uint32_t>(leaves.size());
    page.firstIndex = static_cast<std::uint32_t>(first);
    page.leaves.assign(leaves.begin() + static_cast<std::ptrdiff_t>(first),
                       leaves.begin() + static_cast<std::ptrdiff_t>(end));
    if (!proofs.empty()) {
      page.rangeProof = pageProof(proofs[i], proofs[i + 1U]);
    }
    (void)Codec::encodeStateSnapshot(page);
    pages.push_back(std::move(page));
  }
  return pages;
}

} // namespace nodo::serialization
