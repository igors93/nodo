#include "core/MerkleTree.hpp"

#include <algorithm>
#include <cstdint>
#include <span>
#include <sstream>
#include <string>
#include <utility>

namespace nodo::core {

namespace {

std::span<const std::uint8_t> asBytes(std::string_view text) {
    return std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

} // namespace

crypto::Hash256 MerkleTree::hashLeaf(std::string_view payload) {
    return crypto::sha256Concat({asBytes(LEAF_PREFIX), asBytes(payload)});
}

crypto::Hash256 MerkleTree::hashNode(
    const crypto::Hash256& left,
    const crypto::Hash256& right
) {
    return crypto::sha256Concat(
        {asBytes(NODE_PREFIX), left.span(), right.span()});
}

crypto::Hash256 MerkleTree::emptyRoot() {
    return crypto::sha256(EMPTY_PAYLOAD);
}

crypto::Hash256 MerkleTree::hashLayer(
    const std::vector<crypto::Hash256>& hashes
) {
    if (hashes.empty()) {
        return emptyRoot();
    }
    if (hashes.size() == 1) {
        return hashes[0];
    }

    std::vector<crypto::Hash256> next;
    next.reserve((hashes.size() + 1) / 2);

    for (std::size_t i = 0; i < hashes.size(); i += 2) {
        const crypto::Hash256& left = hashes[i];
        const crypto::Hash256& right =
            (i + 1 < hashes.size()) ? hashes[i + 1] : hashes[i];
        next.push_back(hashNode(left, right));
    }

    return hashLayer(next);
}

crypto::Hash256 MerkleTree::buildRoot(
    std::vector<std::string> leafPayloads
) {
    if (leafPayloads.empty()) {
        return emptyRoot();
    }

    std::sort(leafPayloads.begin(), leafPayloads.end());

    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (const auto& p : leafPayloads) {
        leaves.push_back(hashLeaf(p));
    }

    return hashLayer(leaves);
}

crypto::Hash256 MerkleTree::hashOrderedLeaf(std::size_t index,
                                            const std::string& payload) {
    return hashLeaf("NODO_BLOCK_RECORD_0.6:" + std::to_string(index) + ":" +
                    std::to_string(payload.size()) + ":" + payload);
}

crypto::Hash256 MerkleTree::buildOrderedRoot(
    const std::vector<std::string>& leafPayloads) {
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (std::size_t i = 0; i < leafPayloads.size(); ++i) {
        leaves.push_back(hashOrderedLeaf(i, leafPayloads[i]));
    }
    return hashLayer(leaves);
}

MerkleProof::MerkleProof(
    crypto::Hash256 leafHash,
    std::vector<MerkleProofStep> steps
)
    : m_valid(true)
    , m_leafHash(leafHash)
    , m_steps(std::move(steps))
{}

const crypto::Hash256& MerkleProof::leafHash() const { return m_leafHash; }
const std::vector<MerkleProofStep>& MerkleProof::steps() const { return m_steps; }

crypto::Hash256 MerkleProof::reconstructRoot() const {
    crypto::Hash256 current = m_leafHash;
    for (const auto& step : m_steps) {
        if (step.siblingIsLeft) {
            current = MerkleTree::hashNode(step.siblingHash, current);
        } else {
            current = MerkleTree::hashNode(current, step.siblingHash);
        }
    }
    return current;
}

bool MerkleProof::verify(const crypto::Hash256& expectedRoot) const {
    return isValid() && reconstructRoot() == expectedRoot;
}

bool MerkleProof::isValid() const {
    return m_valid;
}

std::string MerkleProof::serialize() const {
    std::ostringstream oss;
    oss << "MerkleProof{leafHash=" << (m_valid ? m_leafHash.toHex() : "")
        << ";steps=" << m_steps.size() << "}";
    return oss.str();
}

} // namespace nodo::core
