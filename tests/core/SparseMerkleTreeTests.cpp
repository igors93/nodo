#include "core/SparseMerkleTree.hpp"
#include "crypto/Hash256.hpp"
#include <algorithm>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void requireCondition(
    bool condition,
    const std::string& message
) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

using nodo::crypto::Hash256;

Hash256 hashString(const std::string& input) {
    return nodo::crypto::sha256(input);
}

// Generate a 256-bit key from a seed
Hash256 makeKey(const std::string& seed) {
    return hashString(seed);
}

void testEmptyTree() {
    nodo::core::SparseMerkleTree smt;
    Hash256 emptyRoot = smt.root();
    
    requireCondition(!emptyRoot.isZero(), "Empty root should not be zero");
    
    // An empty SMT root should match proof verification of empty leaf
    Hash256 key = makeKey("non-existent");
    nodo::core::MerkleProof proof = smt.generateProof(key);
    requireCondition(proof.verify(emptyRoot), "Proof for empty tree should verify against empty root");
}

void testOrderIndependence() {
    Hash256 k1 = makeKey("key1");
    Hash256 k2 = makeKey("key2");
    Hash256 k3 = makeKey("key3");
    
    Hash256 v1 = hashString("val1");
    Hash256 v2 = hashString("val2");
    Hash256 v3 = hashString("val3");

    // SMT 1: 1, 2, 3
    nodo::core::SparseMerkleTree smt1;
    smt1.update(k1, v1);
    smt1.update(k2, v2);
    smt1.update(k3, v3);

    // SMT 2: 3, 2, 1
    nodo::core::SparseMerkleTree smt2;
    smt2.update(k3, v3);
    smt2.update(k2, v2);
    smt2.update(k1, v1);

    requireCondition(smt1.root() == smt2.root(), "SMT roots must be order-independent");
}

void testUpdateValue() {
    Hash256 k1 = makeKey("key1");
    Hash256 v1 = hashString("val1");
    Hash256 v2 = hashString("val2");

    nodo::core::SparseMerkleTree smt;
    smt.update(k1, v1);
    Hash256 root1 = smt.root();

    smt.update(k1, v2);
    Hash256 root2 = smt.root();

    requireCondition(root1 != root2, "Updating key value must change the root");

    // SMT starting with v2 directly
    nodo::core::SparseMerkleTree smtDirect;
    smtDirect.update(k1, v2);
    requireCondition(smtDirect.root() == root2, "Root with updated value must match root initialized with that value");
}

void testProofVerification() {
    Hash256 k1 = makeKey("key1");
    Hash256 k2 = makeKey("key2");
    
    Hash256 v1 = hashString("val1");
    Hash256 v2 = hashString("val2");

    nodo::core::SparseMerkleTree smt;
    smt.update(k1, v1);
    smt.update(k2, v2);

    Hash256 root = smt.root();

    // Verify inclusion proof for k1
    nodo::core::MerkleProof p1 = smt.generateProof(k1);
    requireCondition(p1.verify(root), "Inclusion proof for k1 must verify against the SMT root");
    requireCondition(p1.leafHash() == v1, "Proof leaf hash must be v1");

    // Verify inclusion proof for k2
    nodo::core::MerkleProof p2 = smt.generateProof(k2);
    requireCondition(p2.verify(root), "Inclusion proof for k2 must verify against the SMT root");
    requireCondition(p2.leafHash() == v2, "Proof leaf hash must be v2");

    // Verify non-inclusion proof for k3
    Hash256 k3 = makeKey("key3");
    nodo::core::MerkleProof p3 = smt.generateProof(k3);
    requireCondition(p3.verify(root), "Non-inclusion proof for k3 must verify against the SMT root");
    
    // Sibling proof steps must be exactly 256
    requireCondition(p1.steps().size() == 256, "SMT proof must have exactly 256 steps");
    requireCondition(p3.steps().size() == 256, "SMT non-inclusion proof must have exactly 256 steps");
}

// Independent full-depth reference: reconstruct every binary level from the
// key/value map, with no Patricia nodes or cached subtree hashes.
bool bitAt(const Hash256& key, int bit) {
    return (key.bytes()[bit / 8] & (0x80U >> (bit % 8))) != 0;
}

Hash256 referenceSubtree(
    const std::vector<std::pair<Hash256, Hash256>>& entries,
    int bit, const nodo::core::SparseMerkleTree& tree) {
    if (entries.empty()) return tree.defaultHash(256 - bit);
    if (bit == 256) return entries.front().second;
    std::vector<std::pair<Hash256, Hash256>> left, right;
    for (const auto& entry : entries)
        (bitAt(entry.first, bit) ? right : left).push_back(entry);
    return nodo::core::SparseMerkleTree::hashNode(
        referenceSubtree(left, bit + 1, tree),
        referenceSubtree(right, bit + 1, tree));
}

void testIncrementalEquivalenceAndBounds() {
    using nodo::core::SparseMerkleTree;
    SparseMerkleTree tree;
    std::map<Hash256, Hash256> values;
    auto check = [&] {
        const std::vector<std::pair<Hash256, Hash256>> entries(
            values.begin(), values.end());
        requireCondition(tree.root() == referenceSubtree(entries, 0, tree),
                         "Incremental root differs from full-depth rebuild.");
        requireCondition(tree.size() == values.size(), "Wrong leaf count.");
        requireCondition(tree.nodeCount() ==
                             (values.empty() ? 0 : 2 * values.size() - 1),
                         "Compact SMT retains too many nodes.");
    };
    check();
    for (int i = 0; i < 64; ++i) {
        const auto key = makeKey("key-" + std::to_string(i));
        const auto value = hashString("value-" + std::to_string(i));
        tree.update(key, value);
        values[key] = value;
        requireCondition(tree.lastMutationHashCount() <= 1024,
                         "Insertion rehashed more than a fixed key path.");
        if (i % 8 == 0) check();
    }
    check();
    SparseMerkleTree fork = tree;
    const auto forkRoot = fork.root();
    for (int i = 0; i < 64; i += 3) {
        const auto key = makeKey("key-" + std::to_string(i));
        const auto value = hashString("revised-" + std::to_string(i));
        tree.update(key, value);
        values[key] = value;
        requireCondition(tree.lastMutationHashCount() <= 1024,
                         "Update rehashed more than a fixed key path.");
    }
    check();
    for (int i = 0; i < 64; i += 2) {
        const auto key = makeKey("key-" + std::to_string(i));
        requireCondition(tree.erase(key), "Existing key was not erased.");
        values.erase(key);
        requireCondition(tree.lastMutationHashCount() <= 1024,
                         "Deletion rehashed more than a fixed key path.");
    }
    check();
    requireCondition(fork.root() == forkRoot && fork.size() == 64,
                     "Mutation changed an immutable snapshot.");
    const auto present = makeKey("key-1");
    requireCondition(SparseMerkleTree::verifyProof(
                         present, hashString("value-1"), forkRoot,
                         fork.generateProof(present)),
                     "Snapshot proof changed after a fork mutation.");
    const auto absent = makeKey("key-0");
    requireCondition(tree.get(present) == values.at(present) &&
                         !tree.get(absent).has_value(),
                     "Key lookup disagrees with incremental state.");
    const auto presentProof = tree.generateProof(present);
    const auto absentProof = tree.generateProof(absent);
    requireCondition(SparseMerkleTree::verifyProof(
                         present, values.at(present), tree.root(), presentProof),
                     "Bound inclusion proof failed.");
    requireCondition(SparseMerkleTree::verifyProof(
                         absent, std::nullopt, tree.root(), absentProof),
                     "Bound absence proof failed.");
    requireCondition(!SparseMerkleTree::verifyProof(
                         absent, values.at(present), tree.root(), presentProof),
                     "Proof accepted for a different key.");
    requireCondition(!SparseMerkleTree::verifyProof(
                         present, hashString("wrong"), tree.root(), presentProof),
                     "Proof accepted for a different value.");
    auto badSteps = presentProof.steps();
    badSteps.front().siblingIsLeft = !badSteps.front().siblingIsLeft;
    requireCondition(!SparseMerkleTree::verifyProof(
                         present, values.at(present), tree.root(),
                         nodo::core::MerkleProof(values.at(present), badSteps)),
                     "Proof accepted a reversed direction.");
    badSteps.pop_back();
    requireCondition(!SparseMerkleTree::verifyProof(
                         present, values.at(present), tree.root(),
                         nodo::core::MerkleProof(values.at(present), badSteps)),
                     "Proof accepted a truncated path.");
    const auto before = tree.root();
    requireCondition(!tree.erase(makeKey("missing")) && tree.root() == before,
                     "Missing deletion changed the tree.");
    tree.update(present, values.at(present));
    requireCondition(tree.lastMutationHashCount() == 0 && tree.root() == before,
                     "No-op update rehashed the tree.");
    bool rejectedZero = false;
    try { tree.update(present, Hash256::zero()); }
    catch (const std::invalid_argument&) { rejectedZero = true; }
    requireCondition(rejectedZero && tree.root() == before,
                     "Invalid leaf hash changed the tree.");
    bool rejectedDefault = false;
    try { tree.update(present, tree.defaultHash(0)); }
    catch (const std::invalid_argument&) { rejectedDefault = true; }
    requireCondition(rejectedDefault && tree.root() == before,
                     "Empty-leaf value was accepted as a real leaf.");
}

void testMutationCostAndResidentNodeBound() {
    using nodo::core::SparseMerkleTree;
    SparseMerkleTree tree;
    for (int i = 0; i < 512; ++i)
        tree.update(makeKey("scale-" + std::to_string(i)),
                    hashString("payload-" + std::to_string(i)));
    requireCondition(tree.size() == 512 && tree.nodeCount() == 1023,
                     "Resident node count must be linear in live leaves.");
    const auto changed = makeKey("scale-256");
    tree.update(changed, hashString("revised-payload"));
    requireCondition(tree.lastMutationHashCount() <= 1024,
                     "Single-leaf update must not rehash all 512 leaves.");
    requireCondition(tree.erase(changed) &&
                         tree.lastMutationHashCount() <= 1024 &&
                         tree.nodeCount() == 1021,
                     "Single-leaf deletion must not rebuild the tree.");
}

void testDeepSharedPrefix() {
    using nodo::core::SparseMerkleTree;
    Hash256::Bytes aBytes{}, bBytes{}, cBytes{};
    bBytes[31] = 1;
    cBytes[31] = 2;
    const Hash256 a(aBytes), b(bBytes), c(cBytes);
    SparseMerkleTree tree;
    std::vector<std::pair<Hash256, Hash256>> entries;
    for (const auto& key : {a, b, c}) {
        const auto value = hashString(key.toHex());
        tree.update(key, value);
        entries.emplace_back(key, value);
        requireCondition(tree.root() == referenceSubtree(entries, 0, tree),
                         "Deep-prefix insertion differs from reference.");
        requireCondition(SparseMerkleTree::verifyProof(
                             key, value, tree.root(), tree.generateProof(key)),
                         "Deep-prefix proof failed.");
    }
    requireCondition(tree.erase(b), "Deep-prefix deletion failed.");
    entries.erase(std::remove_if(entries.begin(), entries.end(),
                                 [&](const auto& item) { return item.first == b; }),
                  entries.end());
    requireCondition(tree.root() == referenceSubtree(entries, 0, tree),
                     "Deep-prefix deletion differs from reference.");
    requireCondition(SparseMerkleTree::verifyProof(
                         b, std::nullopt, tree.root(), tree.generateProof(b)),
                     "Deep-prefix absence proof failed.");
    requireCondition(tree.erase(a) && tree.erase(c) && tree.size() == 0 &&
                         tree.root() == tree.defaultHash(256),
                     "Deleting the final leaf did not restore the empty root.");
}

} // namespace

int main() {
    try {
        testEmptyTree();
        testOrderIndependence();
        testUpdateValue();
        testProofVerification();
        testIncrementalEquivalenceAndBounds();
        testMutationCostAndResidentNodeBound();
        testDeepSharedPrefix();

        std::cout << "SparseMerkleTree tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "SparseMerkleTree tests failed: " << error.what() << "\n";
        return 1;
    }
}
