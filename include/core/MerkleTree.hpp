#ifndef NODO_CORE_MERKLE_TREE_HPP
#define NODO_CORE_MERKLE_TREE_HPP

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core {

class MerkleProof;

/*
 * MerkleTree builds an ordered, count-committed RFC 6962-style tree.
 *
 * Properties:
 * - Leaves retain their caller-supplied order.
 * - Each leaf is hashed individually before insertion.
 * - Internal nodes are H(NODE_PREFIX || left || right) over the 32 raw bytes
 *   of each child digest; hash values are never re-encoded as text.
 * - A subtree splits at the largest power of two strictly below its size;
 *   no node is duplicated to fill an odd level.
 * - A nonempty root hashes ROOT_PREFIX || u64be(count) || tree hash.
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
    static constexpr std::string_view ROOT_PREFIX   = "NODO_MERKLE_ROOT:";
    static constexpr std::string_view EMPTY_PAYLOAD = "NODO_MERKLE_EMPTY";

    /*
     * Build a Merkle root from an arbitrary list of byte-string payloads.
     * The supplied order is consensus significant.
     */
    static crypto::Hash256 buildRoot(
        std::vector<std::string> leafPayloads
    );

    // Block records additionally bind each leaf to its execution index.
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

    // Inclusion proofs bind both the leaf position and the total leaf count.
    static MerkleProof prove(const std::vector<std::string>& leafPayloads,
                             std::size_t index);
    static MerkleProof proveOrdered(
        const std::vector<std::string>& leafPayloads, std::size_t index);

private:
    friend class MerkleProof;
    static crypto::Hash256 hashTree(const std::vector<crypto::Hash256>& hashes,
                                    std::size_t begin, std::size_t end);
    static crypto::Hash256 countedRoot(std::size_t count,
                                       const crypto::Hash256& treeHash);
    static crypto::Hash256 rootFromHashes(
        const std::vector<crypto::Hash256>& hashes);
    static MerkleProof proveHashes(
        const std::vector<crypto::Hash256>& hashes, std::size_t index);
};

/*
 * Ordered proofs carry the tree size and leaf index. Sparse-tree proofs use
 * the separate fixed-depth key path and retain their existing constructor.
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
    MerkleProof(crypto::Hash256 leafHash,
                std::vector<MerkleProofStep> steps,
                std::size_t treeSize, std::size_t leafIndex);

    const crypto::Hash256& leafHash() const;
    const std::vector<MerkleProofStep>& steps() const;
    bool isOrdered() const;
    std::size_t treeSize() const;
    std::size_t leafIndex() const;

    crypto::Hash256 reconstructRoot() const;
    bool verify(const crypto::Hash256& expectedRoot) const;

    bool isValid() const;
    std::string serialize() const;

private:
    bool m_valid = false;
    crypto::Hash256 m_leafHash;
    std::vector<MerkleProofStep> m_steps;
    bool m_ordered = false;
    std::size_t m_treeSize = 0;
    std::size_t m_leafIndex = 0;
};

} // namespace nodo::core

#endif
