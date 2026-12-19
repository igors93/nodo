#include "core/SparseMerkleTree.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::core {

struct SparseMerkleTree::Node {
    bool leaf;
    crypto::Hash256 key;  // leaf key or representative branch prefix
    crypto::Hash256 value; // leaf value; zero for branches
    int splitBit;          // 0..255 for branches, 256 for leaves
    NodePtr left;
    NodePtr right;
    crypto::Hash256 leftHash;  // child expanded to splitBit + 1
    crypto::Hash256 rightHash;
    crypto::Hash256 hash;  // branch hash at splitBit
};

SparseMerkleTree::SparseMerkleTree() : m_rootHash(defaults()[DEPTH]) {}

const std::array<crypto::Hash256, SparseMerkleTree::DEPTH + 1>&
SparseMerkleTree::defaults() {
    static const auto hashes = [] {
        std::array<crypto::Hash256, DEPTH + 1> result{};
        result[0] = crypto::taggedHash("SMT-EMPTY", std::string_view{});
        for (std::size_t level = 1; level < result.size(); ++level)
            result[level] = hashNode(
                result[level - 1], result[level - 1]);
        return result;
    }();
    return hashes;
}

crypto::Hash256 SparseMerkleTree::hashNode(const crypto::Hash256& left,
                                           const crypto::Hash256& right) {
    std::array<std::uint8_t, 2 * crypto::Hash256::SIZE> children;
    std::copy(left.bytes().begin(), left.bytes().end(), children.begin());
    std::copy(right.bytes().begin(), right.bytes().end(),
              children.begin() + crypto::Hash256::SIZE);
    return crypto::taggedHash("SMT-NODE", children);
}

const crypto::Hash256& SparseMerkleTree::defaultHash(int level) const {
    if (level < 0 || level > DEPTH)
        throw std::out_of_range("Sparse Merkle level is out of range.");
    return defaults()[level];
}

bool SparseMerkleTree::keyBit(const crypto::Hash256& key, int position) {
    const auto byte = key.bytes()[static_cast<std::size_t>(position / 8)];
    return ((byte >> (7 - (position % 8))) & 1U) != 0;
}

int SparseMerkleTree::firstDifferentBit(
    const crypto::Hash256& a, const crypto::Hash256& b, int begin, int end) {
    for (int bit = begin; bit < end; ++bit)
        if (keyBit(a, bit) != keyBit(b, bit)) return bit;
    return end;
}

crypto::Hash256 SparseMerkleTree::hashAtDepth(
    const NodePtr& node, int depth, std::size_t* hashCount) {
    if (!node) return defaults()[DEPTH - depth];
    const int nodeDepth = node->leaf ? DEPTH : node->splitBit;
    if (depth > nodeDepth)
        throw std::logic_error("Sparse Merkle node depth is invalid.");
    crypto::Hash256 current = node->leaf ? node->value : node->hash;
    // Paths are compressed in memory. Restore each skipped level with its
    // empty sibling so the root matches a full 256-level tree.
    for (int bit = nodeDepth - 1; bit >= depth; --bit) {
        const auto& empty = defaults()[DEPTH - bit - 1];
        current = keyBit(node->key, bit)
            ? hashNode(empty, current)
            : hashNode(current, empty);
        if (hashCount) ++*hashCount;
    }
    return current;
}

SparseMerkleTree::NodePtr SparseMerkleTree::leafNode(
    const crypto::Hash256& key, const crypto::Hash256& value) {
    return std::make_shared<const Node>(
        Node{true, key, value, DEPTH, {}, {}, {}, {}, {}});
}

SparseMerkleTree::NodePtr SparseMerkleTree::branchNode(
    int splitBit, NodePtr left, NodePtr right, std::size_t* hashCount,
    std::optional<crypto::Hash256> cachedLeft,
    std::optional<crypto::Hash256> cachedRight) {
    if (!left || !right || keyBit(left->key, splitBit) ||
        !keyBit(right->key, splitBit))
        throw std::logic_error("Sparse Merkle branch is invalid.");
    const auto leftHash = cachedLeft ? *cachedLeft
        : hashAtDepth(left, splitBit + 1, hashCount);
    const auto rightHash = cachedRight ? *cachedRight
        : hashAtDepth(right, splitBit + 1, hashCount);
    const auto hash = hashNode(leftHash, rightHash);
    if (hashCount) ++*hashCount;
    return std::make_shared<const Node>(
        Node{false, left->key, {}, splitBit, std::move(left),
             std::move(right), leftHash, rightHash, hash});
}

SparseMerkleTree::NodePtr SparseMerkleTree::put(
    NodePtr node, const crypto::Hash256& key, const crypto::Hash256& value,
    int depth, std::size_t* hashCount, bool* inserted) {
    if (!node) {
        *inserted = true;
        return leafNode(key, value);
    }
    if (node->leaf) {
        if (node->key == key)
            return node->value == value ? node : leafNode(key, value);
        const int split = firstDifferentBit(node->key, key, depth, DEPTH);
        auto fresh = leafNode(key, value);
        *inserted = true;
        return keyBit(key, split)
            ? branchNode(split, node, std::move(fresh), hashCount)
            : branchNode(split, std::move(fresh), node, hashCount);
    }
    const int difference =
        firstDifferentBit(node->key, key, depth, node->splitBit);
    if (difference < node->splitBit) {
        auto fresh = leafNode(key, value);
        *inserted = true;
        return keyBit(key, difference)
            ? branchNode(difference, node, std::move(fresh), hashCount)
            : branchNode(difference, std::move(fresh), node, hashCount);
    }
    const bool right = keyBit(key, node->splitBit);
    auto changed = put(right ? node->right : node->left, key, value,
                       node->splitBit + 1, hashCount, inserted);
    if (changed == (right ? node->right : node->left)) return node;
    return right
        ? branchNode(node->splitBit, node->left, std::move(changed), hashCount,
                     node->leftHash)
        : branchNode(node->splitBit, std::move(changed), node->right, hashCount,
                     {}, node->rightHash);
}

SparseMerkleTree::NodePtr SparseMerkleTree::remove(
    NodePtr node, const crypto::Hash256& key, int depth,
    std::size_t* hashCount, bool* erased) {
    if (!node) return {};
    if (node->leaf) {
        if (node->key != key) return node;
        *erased = true;
        return {};
    }
    if (firstDifferentBit(node->key, key, depth, node->splitBit) <
        node->splitBit) return node;
    const bool right = keyBit(key, node->splitBit);
    auto changed = remove(right ? node->right : node->left, key,
                          node->splitBit + 1, hashCount, erased);
    if (!*erased) return node;
    if (!changed) return right ? node->left : node->right;
    return right
        ? branchNode(node->splitBit, node->left, std::move(changed), hashCount,
                     node->leftHash)
        : branchNode(node->splitBit, std::move(changed), node->right, hashCount,
                     {}, node->rightHash);
}

void SparseMerkleTree::update(
    const crypto::Hash256& key, const crypto::Hash256& valueHash) {
    if (valueHash.isZero() || valueHash == defaults()[0])
        throw std::invalid_argument("Invalid sparse Merkle leaf hash.");
    std::size_t hashes = 0;
    bool inserted = false;
    auto next = put(m_root, key, valueHash, 0, &hashes, &inserted);
    if (next == m_root) {
        m_lastHashCount = 0;
        return;
    }
    const auto nextRoot = hashAtDepth(next, 0, &hashes);
    m_root = std::move(next);
    m_rootHash = nextRoot;
    m_size += inserted ? 1 : 0;
    m_lastHashCount = hashes;
}

bool SparseMerkleTree::erase(const crypto::Hash256& key) {
    std::size_t hashes = 0;
    bool erased = false;
    auto next = remove(m_root, key, 0, &hashes, &erased);
    if (!erased) {
        m_lastHashCount = 0;
        return false;
    }
    const auto nextRoot = hashAtDepth(next, 0, &hashes);
    m_root = std::move(next);
    m_rootHash = nextRoot;
    --m_size;
    m_lastHashCount = hashes;
    return true;
}

std::optional<crypto::Hash256>
SparseMerkleTree::get(const crypto::Hash256& key) const {
    auto node = m_root;
    int depth = 0;
    while (node && !node->leaf) {
        if (firstDifferentBit(node->key, key, depth, node->splitBit) <
            node->splitBit) return std::nullopt;
        depth = node->splitBit + 1;
        node = keyBit(key, node->splitBit) ? node->right : node->left;
    }
    if (node && node->key == key) return node->value;
    return std::nullopt;
}

MerkleProof SparseMerkleTree::generateProof(
    const crypto::Hash256& key) const {
    std::vector<MerkleProofStep> steps;
    steps.reserve(DEPTH);
    auto node = m_root;
    for (int bit = 0; bit < DEPTH; ++bit) {
        const bool right = keyBit(key, bit);
        crypto::Hash256 sibling = defaults()[DEPTH - bit - 1];
        if (node && (node->leaf || node->splitBit > bit)) {
            if (right != keyBit(node->key, bit)) {
                // The query leaves the compressed path here. The whole
                // subtree is its sibling and every deeper step is empty.
                sibling = hashAtDepth(node, bit + 1);
                node.reset();
            }
        } else if (node) {
            sibling = right ? node->leftHash : node->rightHash;
            node = right ? node->right : node->left;
        }
        steps.push_back({sibling, right});
    }
    std::reverse(steps.begin(), steps.end());
    const auto value = node && node->leaf && node->key == key
        ? node->value : defaults()[0];
    return MerkleProof(value, std::move(steps));
}

bool SparseMerkleTree::verifyProof(
    const crypto::Hash256& key,
    std::optional<crypto::Hash256> valueHash,
    const crypto::Hash256& expectedRoot,
    const MerkleProof& proof) {
    if ((valueHash && (valueHash->isZero() || *valueHash == defaults()[0])) ||
        proof.isOrdered() || !proof.isValid() ||
        proof.steps().size() != DEPTH ||
        proof.leafHash() != valueHash.value_or(defaults()[0]))
        return false;
    for (int bit = 0; bit < DEPTH; ++bit)
        if (proof.steps()[DEPTH - bit - 1].siblingIsLeft != keyBit(key, bit))
            return false;
    return proof.verify(expectedRoot);
}

std::size_t SparseMerkleTree::countNodes(const NodePtr& node) {
    return node ? 1 + countNodes(node->left) + countNodes(node->right) : 0;
}

std::size_t SparseMerkleTree::nodeCount() const {
    return countNodes(m_root);
}

} // namespace nodo::core
