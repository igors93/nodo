#ifndef NODO_CORE_MERKLE_TREE_HPP
#define NODO_CORE_MERKLE_TREE_HPP

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core {

/*
 * MerkleTree builds a binary Merkle tree over a sorted set of leaf payloads
 * and returns the root hash.
 *
 * Properties:
 * - Leaves are sorted before hashing for determinism.
 * - Each leaf is hashed individually before insertion.
 * - Internal nodes are H(NODE_PREFIX || left || right) over the 32 raw bytes
 *   of each child digest; hash values are never re-encoded as text.
 * - An odd number of nodes at any level duplicates the last node (standard
 *   Bitcoin-style promotion; roadmap 2.4 replaces this shape).
 * - An empty tree returns the hash of EMPTY_PAYLOAD.
 *
 * Security principle:
 * Leaf and node hashes use a domain-separation prefix so a leaf value cannot
 * be confused with an internal node hash. This prevents second-preimage
 * attacks on the tree structure. A node preimage has the fixed length
 * NODE_PREFIX + 64 bytes.
 */
class MerkleTree {
public:
    static constexpr std::string_view LEAF_PREFIX   = "NODO_MERKLE_LEAF:";
    static constexpr std::string_view NODE_PREFIX   = "NODO_MERKLE_NODE:";
    static constexpr std::string_view EMPTY_PAYLOAD = "NODO_MERKLE_EMPTY";

    /*
     * Build a Merkle root from an arbitrary list of byte-string payloads.
     * Payloads are sorted lexicographically before hashing.
     */
    static crypto::Hash256 buildRoot(
        std::vector<std::string> leafPayloads
    );

    // Block records are an ordered execution sequence. Their commitment must
    // bind each record to its position, unlike buildRoot's sorted-set semantics.
    static crypto::Hash256 buildOrderedRoot(
        const std::vector<std::string>& leafPayloads
    );
    static crypto::Hash256 hashOrderedLeaf(std::size_t index,
                                           const std::string& payload);

    /*
     * Hash a single leaf payload with the leaf domain prefix.
     */
    static crypto::Hash256 hashLeaf(std::string_view payload);

    /*
     * Hash two child digests into a parent node:
     * H(NODE_PREFIX || left[32] || right[32]).
     */
    static crypto::Hash256 hashNode(
        const crypto::Hash256& left,
        const crypto::Hash256& right
    );

    static crypto::Hash256 emptyRoot();

private:
    static crypto::Hash256 hashLayer(
        const std::vector<crypto::Hash256>& hashes
    );
};

/*
 * MerkleProof holds the sibling hashes needed to reconstruct the root
 * from a single leaf, in order from the leaf to the root.
 */
struct MerkleProofStep {
    crypto::Hash256 siblingHash;
    bool siblingIsLeft;
};

class MerkleProof {
public:
    // An empty proof; isValid() is false and verify() always fails.
    MerkleProof() = default;

    MerkleProof(
        crypto::Hash256 leafHash,
        std::vector<MerkleProofStep> steps
    );

    const crypto::Hash256& leafHash() const;
    const std::vector<MerkleProofStep>& steps() const;

    crypto::Hash256 reconstructRoot() const;
    bool verify(const crypto::Hash256& expectedRoot) const;

    bool isValid() const;
    std::string serialize() const;

private:
    bool m_valid = false;
    crypto::Hash256 m_leafHash;
    std::vector<MerkleProofStep> m_steps;
};

} // namespace nodo::core

#endif
