#include "core/MerkleTree.hpp"

#include "core/SparseMerkleTree.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {
namespace {
constexpr std::size_t kMaxLeafCount = std::numeric_limits<std::uint32_t>::max();

std::string domain(std::string_view label, MerkleKind kind) {
    switch (kind) {
    case MerkleKind::RECORD:
        return std::string(label) + "record";
    case MerkleKind::RECEIPT:
        return std::string(label) + "receipt";
    case MerkleKind::STATE_DOMAIN:
        return std::string(label) + "state-domain";
    }
    throw std::invalid_argument("Unknown Merkle kind.");
}

std::size_t splitPoint(std::size_t count) {
    std::size_t split = 1;
    while (split <= (count - 1) / 2) split *= 2;
    return split;
}

bool proofShapeValid(std::size_t count, std::size_t index,
                     const std::vector<MerkleProofStep>& steps) {
    if (count == 0 || count > kMaxLeafCount || index >= count ||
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

// Proofs store siblings leaf first. Walk backwards while descending by
// index, then combine hashes as the recursion returns to the root.
crypto::Hash256 rebuild(MerkleKind kind, std::size_t count,
                        std::size_t index,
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
            kind, rebuild(kind, split, index, leaf, steps, remaining),
            step.siblingHash);
    }
    if (!step.siblingIsLeft)
        throw std::invalid_argument("Merkle proof direction is invalid.");
    return MerkleTree::hashNode(
        kind, step.siblingHash,
        rebuild(kind, count - split, index - split, leaf, steps, remaining));
}
} // namespace

crypto::Hash256 MerkleTree::hashLeaf(MerkleKind kind, std::size_t index,
                                     std::string_view element) {
    return hashLeaf(kind, index, element, {});
}

crypto::Hash256 MerkleTree::hashLeaf(MerkleKind kind, std::size_t index,
                                     std::string_view head,
                                     std::string_view tail) {
    if (index >= kMaxLeafCount)
        throw std::length_error("Merkle leaf index is out of range.");
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(index));
    return crypto::taggedHash(domain("MERKLE-LEAF/", kind),
                              {writer.byteString(), head, tail});
}

crypto::Hash256 MerkleTree::hashNode(MerkleKind kind,
                                     const crypto::Hash256& left,
                                     const crypto::Hash256& right) {
    serialization::CanonicalWriter writer;
    writer.writeHash(left);
    writer.writeHash(right);
    return crypto::taggedHash(domain("MERKLE-NODE/", kind), writer.bytes());
}

crypto::Hash256 MerkleTree::emptyRoot(MerkleKind kind) {
    return crypto::taggedHash(domain("MERKLE-EMPTY/", kind),
                              std::string_view{});
}

crypto::Hash256 MerkleTree::countedRoot(
    MerkleKind kind, std::size_t count, const crypto::Hash256& treeHash) {
    if (count > kMaxLeafCount)
        throw std::length_error("Merkle leaf count is out of range.");
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(count));
    writer.writeHash(treeHash);
    return crypto::taggedHash(domain("MERKLE-ROOT/", kind), writer.bytes());
}

crypto::Hash256 MerkleTree::hashTree(
    MerkleKind kind, const std::vector<crypto::Hash256>& hashes,
    std::size_t begin, std::size_t end) {
    const auto count = end - begin;
    if (count == 1) return hashes[begin];
    const auto split = splitPoint(count);
    return hashNode(kind, hashTree(kind, hashes, begin, begin + split),
                    hashTree(kind, hashes, begin + split, end));
}

namespace {
std::vector<crypto::Hash256> leafHashes(
    MerkleKind kind, const std::vector<std::string>& elements) {
    if (elements.size() > kMaxLeafCount)
        throw std::length_error("Merkle leaf count is out of range.");
    std::vector<crypto::Hash256> leaves;
    leaves.reserve(elements.size());
    for (std::size_t i = 0; i < elements.size(); ++i)
        leaves.push_back(MerkleTree::hashLeaf(kind, i, elements[i]));
    return leaves;
}
} // namespace

crypto::Hash256 MerkleTree::buildRoot(
    MerkleKind kind, const std::vector<std::string>& elements) {
    return rootOfLeaves(kind, leafHashes(kind, elements));
}

crypto::Hash256 MerkleTree::rootOfLeaves(
    MerkleKind kind, const std::vector<crypto::Hash256>& leaves) {
    if (leaves.empty()) return emptyRoot(kind);
    return countedRoot(kind, leaves.size(),
                       hashTree(kind, leaves, 0, leaves.size()));
}

MerkleProof MerkleTree::prove(
    MerkleKind kind, const std::vector<std::string>& elements,
    std::size_t index) {
    if (index >= elements.size()) return {};
    const auto hashes = leafHashes(kind, elements);
    std::vector<MerkleProofStep> steps;
    const auto descend = [&](const auto& self, std::size_t begin,
                             std::size_t end) -> void {
        const auto count = end - begin;
        if (count == 1) return;
        const auto split = splitPoint(count);
        if (index < begin + split) {
            self(self, begin, begin + split);
            steps.push_back(
                {hashTree(kind, hashes, begin + split, end), false});
        } else {
            self(self, begin + split, end);
            steps.push_back(
                {hashTree(kind, hashes, begin, begin + split), true});
        }
    };
    descend(descend, 0, hashes.size());
    return MerkleProof(hashes[index], std::move(steps), kind, hashes.size(),
                       index);
}

MerkleProof::MerkleProof(crypto::Hash256 leafHash,
                         std::vector<MerkleProofStep> steps)
    : m_valid(true), m_leafHash(leafHash), m_steps(std::move(steps)) {}

MerkleProof::MerkleProof(crypto::Hash256 leafHash,
                         std::vector<MerkleProofStep> steps, MerkleKind kind,
                         std::size_t treeSize, std::size_t leafIndex)
    : m_valid(treeSize > 0 && leafIndex < treeSize), m_leafHash(leafHash),
      m_steps(std::move(steps)), m_ordered(true), m_kind(kind),
      m_treeSize(treeSize),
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
            rebuild(m_kind, m_treeSize, m_leafIndex, m_leafHash, m_steps,
                    remaining);
        if (remaining != 0)
            throw std::invalid_argument("Merkle proof has extra siblings.");
        return MerkleTree::countedRoot(m_kind, m_treeSize, treeHash);
    }
    crypto::Hash256 current = m_leafHash;
    for (const auto& step : m_steps)
        current = step.siblingIsLeft
            ? SparseMerkleTree::hashNode(step.siblingHash, current)
            : SparseMerkleTree::hashNode(current, step.siblingHash);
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
