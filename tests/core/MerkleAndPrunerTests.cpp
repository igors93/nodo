#include "core/MerkleProof.hpp"
#include "core/StatePruner.hpp"
#include "crypto/Hash256.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::core::PrunerMerkleProof;
using nodo::core::PrunerMerkleProofNode;
using nodo::core::StatePruner;
using nodo::crypto::Hash256;

// Reference node hash: SHA-256 over the 64-byte concatenation of the two
// raw child digests (never their hexadecimal spelling).
Hash256 proofHash(const Hash256 &left, const Hash256 &right) {
    std::vector<std::uint8_t> combined(left.bytes().begin(), left.bytes().end());
    combined.insert(combined.end(), right.bytes().begin(), right.bytes().end());
    return nodo::crypto::sha256(combined);
}

void requireCondition(bool condition, const std::string& failureMessage) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

void testMerkleProofVerification() {
    // Leaves: L1="apple", L2="banana"
    // H1 = hash(L1), H2 = hash(L2)
    // Root = hash(H1 || H2) over raw digests.
    const Hash256 h1 = nodo::crypto::sha256(std::string_view("apple"));
    const Hash256 h2 = nodo::crypto::sha256(std::string_view("banana"));

    const Hash256 root = proofHash(h1, h2);

    // Proof for L1: the sibling h2 is on the right.
    std::vector<PrunerMerkleProofNode> path = {
        {true, h2}
    };

    PrunerMerkleProof proof(h1, path);
    requireCondition(proof.verify(root), "Merkle proof should verify successfully for L1");
    requireCondition(!proof.verify(nodo::crypto::sha256(std::string_view("invalid-root"))),
                     "Merkle proof should fail for incorrect root");
    requireCondition(
        !proof.verify(nodo::crypto::sha256(h1.toHex() + h2.toHex())),
        "Merkle proof must not accept the legacy hex-concatenation root");
}

void testMerkleProofHashesEveryDigestByte() {
    // Digests with zero bytes must be combined in full: a C-string style
    // truncation at the first zero byte would collapse distinct children.
    Hash256::Bytes leafBytes{};
    leafBytes[31] = 1;
    Hash256::Bytes siblingBytes{};
    siblingBytes[31] = 2;
    const Hash256 leaf(leafBytes);
    const Hash256 sibling(siblingBytes);

    const Hash256 root = proofHash(leaf, sibling);
    PrunerMerkleProof proof(leaf, {{true, sibling}});
    requireCondition(proof.verify(root),
                     "Merkle proof should verify digests that contain zero bytes.");

    Hash256::Bytes otherBytes{};
    otherBytes[31] = 3;
    PrunerMerkleProof other(leaf, {{true, Hash256(otherBytes)}});
    requireCondition(!other.verify(root),
                     "Digests differing after a zero byte must not collide.");
}

void testStatePruner() {
    StatePruner pruner(3); // Keep only 3 recent states

    const Hash256 root1 = nodo::crypto::sha256(std::string_view("root1"));
    pruner.recordStateRoot(1, root1);
    pruner.recordStateRoot(2, nodo::crypto::sha256(std::string_view("root2")));
    pruner.recordStateRoot(3, nodo::crypto::sha256(std::string_view("root3")));
    pruner.recordStateRoot(4, nodo::crypto::sha256(std::string_view("root4")));
    requireCondition(pruner.getStateRoot(1) == root1,
                     "Recorded state root must be returned unchanged");
    requireCondition(!pruner.getStateRoot(99).has_value(),
                     "A missing state root is absent, never an empty value");

    // Prune history at height 4. Since keep count is 3, threshold is 4 - 3 = 1.
    // So height < 1 (none) should be pruned.
    pruner.pruneHistory(4);
    requireCondition(pruner.hasStateRoot(1), "Height 1 should still exist");

    // Prune history at height 5. Threshold is 5 - 3 = 2.
    // So height < 2 (height 1) should be pruned.
    pruner.pruneHistory(5);
    requireCondition(!pruner.hasStateRoot(1), "Height 1 should be pruned");
    requireCondition(pruner.hasStateRoot(2), "Height 2 should still exist");
    requireCondition(pruner.hasStateRoot(3), "Height 3 should still exist");
    requireCondition(pruner.hasStateRoot(4), "Height 4 should still exist");
    requireCondition(pruner.prunedCount() == 1, "Should have pruned 1 state");
}

} // namespace

int main() {
    try {
        testMerkleProofVerification();
        testMerkleProofHashesEveryDigestByte();
        testStatePruner();
        std::cout << "Nodo Merkle and state pruner tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo Merkle and state pruner tests failed: " << error.what() << "\n";
        return 1;
    }
}
