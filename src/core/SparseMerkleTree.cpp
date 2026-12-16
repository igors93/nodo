#include "core/SparseMerkleTree.hpp"

#include <algorithm>
#include <stdexcept>

namespace nodo::core {

SparseMerkleTree::SparseMerkleTree() {
    precomputeDefaultHashes();
    m_root = nullptr;
}

SparseMerkleTree::~SparseMerkleTree() = default;

void SparseMerkleTree::precomputeDefaultHashes() {
    m_defaultHashes[0] = crypto::sha256(std::string_view{});
    for (int i = 1; i <= DEPTH; ++i) {
        m_defaultHashes[i] = MerkleTree::hashNode(m_defaultHashes[i - 1], m_defaultHashes[i - 1]);
    }
}

const crypto::Hash256& SparseMerkleTree::defaultHash(int level) const {
    if (level < 0 || level > DEPTH) {
        throw std::out_of_range("Sparse Merkle level is out of range.");
    }
    return m_defaultHashes[level];
}

const crypto::Hash256& SparseMerkleTree::getNodeHash(const Node* node, int level) const {
    if (!node || !node->hasHash) {
        return m_defaultHashes[level];
    }
    return node->hash;
}

bool SparseMerkleTree::keyBit(const crypto::Hash256& key, int position) {
    const std::uint8_t byte = key.bytes()[static_cast<std::size_t>(position / 8)];
    return ((byte >> (7 - (position % 8))) & 1U) != 0;
}

void SparseMerkleTree::update(const crypto::Hash256& key, const crypto::Hash256& valueHash) {
    updateRecursive(m_root, key, DEPTH, valueHash);
}

void SparseMerkleTree::updateRecursive(
    std::unique_ptr<Node>& node,
    const crypto::Hash256& key,
    int level,
    const crypto::Hash256& valueHash
) {
    if (!node) {
        node = std::make_unique<Node>();
    }

    if (level == 0) {
        node->hash = valueHash;
        node->hasHash = true;
        return;
    }

    // Traverse down
    const bool bit = keyBit(key, DEPTH - level);
    if (!bit) {
        updateRecursive(node->left, key, level - 1, valueHash);
    } else {
        updateRecursive(node->right, key, level - 1, valueHash);
    }

    node->hash = MerkleTree::hashNode(getNodeHash(node->left.get(), level - 1),
                                      getNodeHash(node->right.get(), level - 1));
    node->hasHash = true;
}

crypto::Hash256 SparseMerkleTree::root() const {
    return getNodeHash(m_root.get(), DEPTH);
}

MerkleProof SparseMerkleTree::generateProof(const crypto::Hash256& key) const {
    std::vector<MerkleProofStep> steps;
    collectProofSteps(m_root.get(), key, DEPTH, steps);

    // Reverse the steps so they are from leaf to root
    std::reverse(steps.begin(), steps.end());

    // The leaf hash is what we reconstruct the proof from
    // If the leaf is not set, we start reconstruction from the default hash at level 0
    crypto::Hash256 leafHash = m_defaultHashes[0];
    const Node* current = m_root.get();
    for (int level = DEPTH; level > 0; --level) {
        if (!current) break;
        const bool bit = keyBit(key, DEPTH - level);
        current = bit ? current->right.get() : current->left.get();
    }
    if (current && current->hasHash) {
        leafHash = current->hash;
    }

    return MerkleProof(leafHash, steps);
}

void SparseMerkleTree::collectProofSteps(
    const Node* node,
    const crypto::Hash256& key,
    int level,
    std::vector<MerkleProofStep>& steps
) const {
    if (level == 0) {
        return;
    }

    const bool bit = keyBit(key, DEPTH - level);
    if (!bit) {
        // We went left. Sibling is right.
        const crypto::Hash256& siblingHash =
            getNodeHash(node ? node->right.get() : nullptr, level - 1);
        steps.push_back({siblingHash, false});
        collectProofSteps(node ? node->left.get() : nullptr, key, level - 1, steps);
    } else {
        // We went right. Sibling is left.
        const crypto::Hash256& siblingHash =
            getNodeHash(node ? node->left.get() : nullptr, level - 1);
        steps.push_back({siblingHash, true});
        collectProofSteps(node ? node->right.get() : nullptr, key, level - 1, steps);
    }
}

} // namespace nodo::core
