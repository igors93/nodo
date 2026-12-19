#ifndef NODO_CONSENSUS_V1_EXECUTION_TREE_HPP
#define NODO_CONSENSUS_V1_EXECUTION_TREE_HPP

#include "consensus/V1Execution.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1MerkleTree.hpp"

#include <bit>
#include <memory>
#include <optional>

namespace nodo::consensus::detail {

// The canonical state tree commits to both the rank of each leaf and the
// total leaf count. Retain unaffected paths on replacement. After a key
// insertion or removal, rehash the shifted suffix in canonical order.
class V1ExecutionTree {
  using Digest = V1Execution::Digest;
  using Bytes = V1Execution::Bytes;
  using Key = std::pair<std::uint8_t, Bytes>;
  using Leaves = utils::PersistentMap<Key, Bytes>;
  using Merkle = serialization::V1MerkleTree;
  struct Node;
  using Ptr = std::shared_ptr<const Node>;
  struct Node {
    std::size_t count;
    Digest hash;
    Ptr left, right;
  };

public:
  const Bytes *get(std::uint8_t domain, const Bytes &key) const {
    return leaves.get({domain, key});
  }
  const Digest &root() const { return counted; }

  // Changes arrive in strictly increasing (domain, key) order. Ranks in
  // the unchanged prefix are therefore final as soon as we visit them.
  class Changes {
    friend class V1ExecutionTree;
    std::vector<std::pair<std::size_t, const Bytes *>> replacements;
    std::optional<Key> shifted;
  };

  bool put(Changes &changes, std::uint8_t domain, const Bytes &key, Bytes encoded) {
    Key id{domain, key};
    const auto *prior = leaves.get(id);
    if (prior && *prior == encoded) {
      return false;
    }
    const bool added = !prior;
    leaves.insert_or_assign(id, std::move(encoded));
    if (!changes.shifted) {
      if (added) {
        changes.shifted = std::move(id);
      } else {
        changes.replacements.emplace_back(leaves.rank(id), leaves.get(id));
      }
    }
    return true;
  }

  void erase(Changes &changes, std::uint8_t domain, const Bytes &key) {
    Key id{domain, key};
    V1Execution::require(leaves.erase(id), "STATE_KEY");
    if (!changes.shifted) {
      changes.shifted = std::move(id);
    }
  }

  void finish(const Changes &changes) {
    if (!changes.shifted && changes.replacements.empty()) {
      return;
    }
    const auto count = leaves.size();
    V1Execution::require(count && count <= Merkle::maxLeaves("state"), "SIZE");
    const auto shifted = changes.shifted ? leaves.rank(*changes.shifted) : count;
    auto suffix = changes.shifted ? leaves.lower_bound(*changes.shifted) : leaves.end();
    auto next = changes.replacements.begin();
    const auto end = changes.replacements.end();
    const auto refresh = [&](auto &self, Ptr old, std::size_t first,
                             std::size_t size) -> Ptr {
      // After shrinking across a power of two, the new tree starts
      // inside the old left subtree. Growth can add levels above it.
      const auto split = std::bit_floor(size - 1);
      while (old && std::bit_floor(old->count - 1) > split) {
        old = old->left;
      }
      if (old && old->count == size && first + size <= shifted &&
          (next == end || first + size <= next->first)) {
        return old;
      }
      if (size == 1) {
        const Bytes *element;
        if (first < shifted) {
          V1Execution::require(next != end && next->first == first, "STATE_INDEX");
          element = (next++)->second;
        } else {
          V1Execution::require(suffix != leaves.end(), "STATE_INDEX");
          element = &suffix->second;
          ++suffix;
        }
        return std::make_shared<const Node>(
            Node{1, Merkle::leafHash("state", first, *element), {}, {}});
      }
      const bool sameSplit = old && old->count > split;
      auto left = self(self, sameSplit ? old->left : old, first, split);
      auto right = self(self, sameSplit ? old->right : nullptr, first + split,
                        size - split);
      const auto hash = V1Execution::digest("MERKLE-NODE/state", left->hash, right->hash);
      return std::make_shared<const Node>(Node{size, hash, std::move(left), std::move(right)});
    };
    tree = refresh(refresh, tree, 0, count);
    V1Execution::require(next == end && suffix == leaves.end(), "STATE_INDEX");
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(count));
    Bytes data = writer.bytes();
    data.insert(data.end(), tree->hash.begin(), tree->hash.end());
    counted = V1Execution::digest("MERKLE-ROOT/state", data);
  }

private:
  Leaves leaves;
  Ptr tree;
  Digest counted{};
};

} // namespace nodo::consensus::detail

#endif
