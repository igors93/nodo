#include "core/MerkleTree.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <span>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {
namespace {
std::span<const std::uint8_t> asBytes(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

std::size_t splitPoint(std::size_t count) {
    std::size_t split = 1;
    while (split <= (count - 1) / 2) split *= 2;
    return split;
}

bool proofShapeValid(std::size_t count, std::size_t index,
                     const std::vector<MerkleProofStep>& steps) {
    if (count == 0 || index >= count ||
        steps.size() > std::numeric_limits<std::size_t>::digits) return false;
    std::size_t remaining = steps.size();
    while (count > 1) {
        if (remaining == 0) return false;
        const auto split = splitPoint(count);
        const bool right = index >= split;
        if (steps[--remaining].siblingIsLeft != right) return false;
        if (right) {
            count -= split;
            index -= split;
        } else {
            count = split;
        }
    }
    return remaining == 0;
}

// Siblings are leaf-first; consume them root-first to check the exact shape.
crypto::Hash256 rebuild(std::size_t count, std::size_t index,
                        const crypto::Hash256& leaf,
                        const std::vector<MerkleProofStep>& steps,
                        std::size_t& remaining) {
    if (count == 1) return leaf;
    if (remaining == 0) throw std::invalid_argument("Merkle proof is too short.");
    const auto& step = steps[--remaining];
    const auto split = splitPoint(count);
    if (index < split) {
        if (step.siblingIsLeft)
            throw std::invalid_argument("Merkle proof direction is invalid.");
        return MerkleTree::hashNode(
            rebuild(split, index, leaf, steps, remaining), step.siblingHash);
    }
    if (!step.siblingIsLeft)
        throw std::invalid_argument("Merkle proof direction is invalid.");
    return MerkleTree::hashNode(
        step.siblingHash,
        rebuild(count - split, index - split, leaf, steps, remaining));
}
} // namespace

crypto::Hash256 MerkleTree::hashLeaf(std::string_view payload) {
    return crypto::sha256Concat({asBytes(LEAF_PREFIX), asBytes(payload)});
}

crypto::Hash256 MerkleTree::hashNode(const crypto::Hash256& left,
                                    const crypto::Hash256& right) {
    return crypto::sha256Concat(
        {asBytes(NODE_PREFIX), left.span(), right.span()});
}

crypto::Hash256 MerkleTree::emptyRoot() {
    return crypto::sha256(EMPTY_PAYLOAD);
}

crypto::Hash256 MerkleTree::countedRoot(
    std::size_t count, const crypto::Hash256& treeHash) {
    std::array<std::uint8_t, 8> sizeBytes{};
    const auto value = static_cast<std::uint64_t>(count);
    for (std::size_t i = 0; i < sizeBytes.size(); ++i)
        sizeBytes[sizeBytes.size() - 1 - i] =
            static_cast<std::uint8_t>(value >> (i * 8));
    return crypto::sha256Concat(
        {asBytes(ROOT_PREFIX), sizeBytes, treeHash.span()});
}

crypto::Hash256 MerkleTree::hashTree(
    const std::vector<crypto::Hash256>& hashes,
    std::size_t begin, std::size_t end) {
    const auto count = end - begin;
    if (count == 1) return hashes[begin];
    const auto split = splitPoint(count);
    return hashNode(hashTree(hashes, begin, begin + split),
                    hashTree(hashes, begin + split, end));
}

crypto::Hash256 MerkleTree::rootFromHashes(
    const std::vector<crypto::Hash256>& hashes) {
    return hashes.empty() ? emptyRoot()
        : countedRoot(hashes.size(), hashTree(hashes, 0, hashes.size()));
}

crypto::Hash256 MerkleTree::buildRoot(
    std::vector<std::string> leafPayloads) {
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (const auto& payload : leafPayloads)
        leaves.push_back(hashLeaf(payload));
    return rootFromHashes(leaves);
}

crypto::Hash256 MerkleTree::hashOrderedLeaf(
    std::size_t index, const std::string& payload) {
    return hashLeaf("NODO_BLOCK_RECORD_0.6:" + std::to_string(index) + ":" +
                    std::to_string(payload.size()) + ":" + payload);
}

crypto::Hash256 MerkleTree::buildOrderedRoot(
    const std::vector<std::string>& leafPayloads) {
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (std::size_t i = 0; i < leafPayloads.size(); ++i)
        leaves.push_back(hashOrderedLeaf(i, leafPayloads[i]));
    return rootFromHashes(leaves);
}

MerkleProof MerkleTree::proveHashes(
    const std::vector<crypto::Hash256>& hashes, std::size_t index) {
    if (index >= hashes.size()) return {};
    std::vector<MerkleProofStep> steps;
    const auto descend = [&](const auto& self, std::size_t begin,
                             std::size_t end) -> void {
        const auto count = end - begin;
        if (count == 1) return;
        const auto split = splitPoint(count);
        if (index < begin + split) {
            self(self, begin, begin + split);
            steps.push_back({hashTree(hashes, begin + split, end), false});
        } else {
            self(self, begin + split, end);
            steps.push_back({hashTree(hashes, begin, begin + split), true});
        }
    };
    descend(descend, 0, hashes.size());
    return MerkleProof(hashes[index], std::move(steps), hashes.size(), index);
}

MerkleProof MerkleTree::prove(
    const std::vector<std::string>& leafPayloads, std::size_t index) {
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (const auto& payload : leafPayloads)
        leaves.push_back(hashLeaf(payload));
    return proveHashes(leaves, index);
}

MerkleProof MerkleTree::proveOrdered(
    const std::vector<std::string>& leafPayloads, std::size_t index) {
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(leafPayloads.size());
    for (std::size_t i = 0; i < leafPayloads.size(); ++i)
        leaves.push_back(hashOrderedLeaf(i, leafPayloads[i]));
    return proveHashes(leaves, index);
}

MerkleProof::MerkleProof(crypto::Hash256 leafHash,
                         std::vector<MerkleProofStep> steps)
    : m_valid(true), m_leafHash(leafHash), m_steps(std::move(steps)) {}

MerkleProof::MerkleProof(crypto::Hash256 leafHash,
                         std::vector<MerkleProofStep> steps,
                         std::size_t treeSize, std::size_t leafIndex)
    : m_valid(treeSize > 0 && leafIndex < treeSize), m_leafHash(leafHash),
      m_steps(std::move(steps)), m_ordered(true), m_treeSize(treeSize),
      m_leafIndex(leafIndex) {}

const crypto::Hash256& MerkleProof::leafHash() const { return m_leafHash; }
const std::vector<MerkleProofStep>& MerkleProof::steps() const { return m_steps; }
bool MerkleProof::isOrdered() const { return m_ordered; }
std::size_t MerkleProof::treeSize() const { return m_treeSize; }
std::size_t MerkleProof::leafIndex() const { return m_leafIndex; }

crypto::Hash256 MerkleProof::reconstructRoot() const {
    if (!isValid())
        throw std::invalid_argument("Merkle proof is invalid.");
    if (m_ordered) {
        std::size_t remaining = m_steps.size();
        const auto treeHash =
            rebuild(m_treeSize, m_leafIndex, m_leafHash, m_steps, remaining);
        if (remaining != 0)
            throw std::invalid_argument("Merkle proof has extra siblings.");
        return MerkleTree::countedRoot(m_treeSize, treeHash);
    }
    crypto::Hash256 current = m_leafHash;
    for (const auto& step : m_steps)
        current = step.siblingIsLeft
            ? MerkleTree::hashNode(step.siblingHash, current)
            : MerkleTree::hashNode(current, step.siblingHash);
    return current;
}

bool MerkleProof::verify(const crypto::Hash256& expectedRoot) const {
    try {
        return isValid() && reconstructRoot() == expectedRoot;
    } catch (const std::exception&) {
        return false;
    }
}

bool MerkleProof::isValid() const {
    if (!m_valid) return false;
    if (!m_ordered) return true;
    if (m_leafHash.isZero() ||
        !proofShapeValid(m_treeSize, m_leafIndex, m_steps)) return false;
    for (const auto& step : m_steps)
        if (step.siblingHash.isZero()) return false;
    return true;
}

std::string MerkleProof::serialize() const {
    std::ostringstream oss;
    oss << "MerkleProof{leafHash=" << (m_valid ? m_leafHash.toHex() : "")
        << ";steps=" << m_steps.size();
    if (m_ordered)
        oss << ";treeSize=" << m_treeSize << ";leafIndex=" << m_leafIndex;
    oss << "}";
    return oss.str();
}
} // namespace nodo::core
