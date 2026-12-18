#include "core/MerkleProof.hpp"

#include "core/SparseMerkleTree.hpp"

namespace nodo::core {

PrunerMerkleProof::PrunerMerkleProof(
    const crypto::Hash256& leaf,
    const std::vector<PrunerMerkleProofNode>& path
) : m_leaf(leaf), m_path(path) {}

crypto::Hash256 PrunerMerkleProof::combine(const crypto::Hash256& left,
                                           const crypto::Hash256& right) {
    return SparseMerkleTree::hashNode(left, right);
}

bool PrunerMerkleProof::verify(const crypto::Hash256& rootHash) const {
    crypto::Hash256 currentHash = m_leaf;

    for (const auto& node : m_path) {
        if (node.isRight) {
            currentHash = combine(currentHash, node.hash);
        } else {
            currentHash = combine(node.hash, currentHash);
        }
    }

    return currentHash == rootHash;
}

const crypto::Hash256& PrunerMerkleProof::leaf() const {
    return m_leaf;
}

const std::vector<PrunerMerkleProofNode>& PrunerMerkleProof::path() const {
    return m_path;
}

} // namespace nodo::core
