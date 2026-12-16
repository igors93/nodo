#ifndef NODO_CORE_MERKLE_PROOF_HPP
#define NODO_CORE_MERKLE_PROOF_HPP

#include "crypto/Hash256.hpp"

#include <vector>

namespace nodo::core {

struct PrunerMerkleProofNode {
    bool isRight;
    crypto::Hash256 hash;
};

/*
 * Inclusion path used by the state pruner. Each step hashes the 64-byte
 * concatenation of the two raw child digests; hashes are never combined as
 * hexadecimal text.
 */
class PrunerMerkleProof {
public:
    PrunerMerkleProof(const crypto::Hash256& leaf,
                      const std::vector<PrunerMerkleProofNode>& path);

    static crypto::Hash256 combine(const crypto::Hash256& left,
                                   const crypto::Hash256& right);

    bool verify(const crypto::Hash256& rootHash) const;

    const crypto::Hash256& leaf() const;
    const std::vector<PrunerMerkleProofNode>& path() const;

private:
    crypto::Hash256 m_leaf;
    std::vector<PrunerMerkleProofNode> m_path;
};

} // namespace nodo::core

#endif
