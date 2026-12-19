#ifndef NODO_CORE_MERKLE_TREE_HPP
#define NODO_CORE_MERKLE_TREE_HPP

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core {

class MerkleProof;

// What the leaves of an ordered tree are. The kind is part of every hash
// domain, so a root over records can never equal a root over receipts.
enum class MerkleKind { RECORD, RECEIPT, STATE_DOMAIN };

/*
 * MerkleTree builds the ordered, count-committed tree of ADR 0008:
 *
 *   leaf  = H("MERKLE-LEAF/" + kind, u32(index) || element)
 *   node  = H("MERKLE-NODE/" + kind, left[32] || right[32])
 *   root  = H("MERKLE-ROOT/" + kind, u32(count) || tree hash)
 *   empty = H("MERKLE-EMPTY/" + kind, "")
 *
 * A subtree splits at the largest power of two strictly below its size (RFC
 * 6962); no node is duplicated to fill an odd level. Elements are canonical
 * bytes and every child is combined as 32 raw bytes. The four domains differ,
 * so a leaf can never be read as an interior node, nor a tree as another size.
 */
class MerkleTree {
public:
    static crypto::Hash256 hashLeaf(MerkleKind kind, std::size_t index,
                                    std::string_view element);
    // The leaf of the element head || tail.
    static crypto::Hash256 hashLeaf(MerkleKind kind, std::size_t index,
                                    std::string_view head, std::string_view tail);
    static crypto::Hash256 hashNode(MerkleKind kind,
                                    const crypto::Hash256& left,
                                    const crypto::Hash256& right);
    static crypto::Hash256 emptyRoot(MerkleKind kind);

    // The supplied order is consensus significant.
    static crypto::Hash256 buildRoot(MerkleKind kind,
                                     const std::vector<std::string>& elements);
    // The same root over leaf hashes that the caller keeps between versions.
    static crypto::Hash256 rootOfLeaves(MerkleKind kind,
                                        const std::vector<crypto::Hash256>& leaves);

    // Inclusion proofs bind the kind, the leaf position and the leaf count.
    // An index outside the list yields an empty, invalid proof.
    static MerkleProof prove(MerkleKind kind,
                             const std::vector<std::string>& elements,
                             std::size_t index);

private:
    friend class MerkleProof;
    static crypto::Hash256 hashTree(MerkleKind kind,
                                    const std::vector<crypto::Hash256>& hashes,
                                    std::size_t begin, std::size_t end);
    static crypto::Hash256 countedRoot(MerkleKind kind, std::size_t count,
                                       const crypto::Hash256& treeHash);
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
                std::vector<MerkleProofStep> steps, MerkleKind kind,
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
    MerkleKind m_kind = MerkleKind::RECORD;
    std::size_t m_treeSize = 0;
    std::size_t m_leafIndex = 0;
};

} // namespace nodo::core

#endif
