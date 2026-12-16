#ifndef NODO_CORE_SPARSE_MERKLE_TREE_HPP
#define NODO_CORE_SPARSE_MERKLE_TREE_HPP

#include "core/MerkleTree.hpp"
#include "crypto/Hash256.hpp"

#include <array>
#include <memory>

namespace nodo::core {

/*
 * SparseMerkleTree implements a binary trie of depth 256 for secure state commitment.
 * Key: 256-bit key digest, most significant bit of byte 0 first.
 * Value: Leaf hash of the account state.
 * Interior nodes use MerkleTree::hashNode over the raw child digests.
 */
class SparseMerkleTree {
public:
    static constexpr int DEPTH = 256;

    SparseMerkleTree();
    ~SparseMerkleTree();

    SparseMerkleTree(SparseMerkleTree&&) noexcept = default;
    SparseMerkleTree& operator=(SparseMerkleTree&&) noexcept = default;

    SparseMerkleTree(const SparseMerkleTree&) = delete;
    SparseMerkleTree& operator=(const SparseMerkleTree&) = delete;

    // Inserts or updates a leaf in the tree.
    void update(const crypto::Hash256& key, const crypto::Hash256& valueHash);

    // Returns the root hash of the 256-depth tree.
    crypto::Hash256 root() const;

    // Generates a Merkle Proof for the given key.
    MerkleProof generateProof(const crypto::Hash256& key) const;

    // The hash of an empty subtree whose root is `level` steps above a leaf.
    const crypto::Hash256& defaultHash(int level) const;

private:
    struct Node {
        bool hasHash = false;
        crypto::Hash256 hash;
        std::unique_ptr<Node> left;
        std::unique_ptr<Node> right;
        Node() = default;
    };

    std::unique_ptr<Node> m_root;
    std::array<crypto::Hash256, DEPTH + 1> m_defaultHashes;

    void precomputeDefaultHashes();
    const crypto::Hash256& getNodeHash(const Node* node, int level) const;
    void updateRecursive(std::unique_ptr<Node>& node, const crypto::Hash256& key, int level, const crypto::Hash256& valueHash);
    void collectProofSteps(const Node* node, const crypto::Hash256& key, int level, std::vector<MerkleProofStep>& steps) const;
    // Bit `position` (0 = most significant bit of byte 0) of the key.
    static bool keyBit(const crypto::Hash256& key, int position);
};

} // namespace nodo::core

#endif
