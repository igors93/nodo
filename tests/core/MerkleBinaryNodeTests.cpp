#include "core/MerkleProof.hpp"
#include "core/MerkleTree.hpp"
#include "core/SparseMerkleTree.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::core::MerkleKind;
using nodo::core::MerkleProof;
using nodo::core::MerkleProofStep;
using nodo::core::MerkleTree;
using nodo::core::PrunerMerkleProof;
using nodo::core::PrunerMerkleProofNode;
using nodo::core::SparseMerkleTree;
using nodo::crypto::Hash256;

constexpr MerkleKind kKind = MerkleKind::RECORD;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

Hash256 label(const std::string &text) { return nodo::crypto::sha256(text); }

// The V1 rule, written out: SHA-256("NODO/V1/" || domain || 0x00 || bytes).
Hash256 tagged(const std::string &domain, const std::string &bytes) {
  return nodo::crypto::sha256("NODO/V1/" + domain + std::string(1, '\0') +
                              bytes);
}

void testNodeHashesTheRawChildDigests() {
  const Hash256 left = label("left");
  const Hash256 right = label("right");
  requireCondition(MerkleTree::hashNode(kKind, left, right) ==
                       tagged("MERKLE-NODE/record",
                              left.toBytes() + right.toBytes()),
                   "hashNode must hash its domain and 64 raw bytes.");
  requireCondition(MerkleTree::hashNode(kKind, left, right) !=
                       tagged("MERKLE-NODE/record",
                              left.toHex() + right.toHex()),
                   "hashNode must not hash the hexadecimal concatenation.");
  requireCondition(MerkleTree::hashNode(kKind, left, right) !=
                       MerkleTree::hashNode(kKind, right, left),
                   "Child order must be committed.");
}

void testLeafAndEmptyDomainsAreSeparate() {
  const Hash256 leaf = MerkleTree::hashLeaf(kKind, 1, "payload");
  requireCondition(leaf == tagged("MERKLE-LEAF/record",
                                  std::string("\0\0\0\1", 4) + "payload"),
                   "hashLeaf must hash its domain, u32 index and element.");
  requireCondition(MerkleTree::buildRoot(kKind, {}) ==
                           MerkleTree::emptyRoot(kKind) &&
                       MerkleTree::emptyRoot(kKind) ==
                           tagged("MERKLE-EMPTY/record", ""),
                   "The empty root is the hash of its domain alone.");
}

void testRootAndProofsUseBinaryNodes() {
  const std::vector<std::string> payloads = {"r0", "r1", "r2", "r3"};
  std::vector<Hash256> leaves;
  for (std::size_t i = 0; i < payloads.size(); ++i) {
    leaves.push_back(MerkleTree::hashLeaf(kKind, i, payloads[i]));
  }
  const Hash256 n01 = MerkleTree::hashNode(kKind, leaves[0], leaves[1]);
  const Hash256 n23 = MerkleTree::hashNode(kKind, leaves[2], leaves[3]);
  const Hash256 treeHash = MerkleTree::hashNode(kKind, n01, n23);
  const Hash256 root = MerkleTree::buildRoot(kKind, payloads);
  requireCondition(root == tagged("MERKLE-ROOT/record",
                                  std::string("\0\0\0\4", 4) +
                                      treeHash.toBytes()),
                   "The root must bind the u32 count to the tree hash.");

  const MerkleProof proof(leaves[2],
                          {MerkleProofStep{leaves[3], false},
                           MerkleProofStep{n01, true}},
                          kKind, 4, 2);
  requireCondition(proof.isValid() && proof.verify(root),
                   "A binary inclusion proof must verify.");
  requireCondition(!proof.verify(label("wrong-root")),
                   "A proof must not verify against another root.");
  requireCondition(!MerkleProof().isValid() && !MerkleProof().verify(root),
                   "An empty proof never verifies.");
}

void testPrunerProofCombinesRawDigests() {
  const Hash256 leaf = label("leaf");
  const Hash256 sibling = label("sibling");
  std::vector<std::uint8_t> joined(leaf.bytes().begin(), leaf.bytes().end());
  joined.insert(joined.end(), sibling.bytes().begin(), sibling.bytes().end());
  const Hash256 root = nodo::crypto::taggedHash("SMT-NODE", joined);
  requireCondition(PrunerMerkleProof::combine(leaf, sibling) == root,
                   "Pruner nodes use domain-separated hashing over the 64-byte raw digest pair.");
  requireCondition(
      PrunerMerkleProof(leaf, {PrunerMerkleProofNode{true, sibling}})
          .verify(root),
      "A right-sibling pruner path must verify.");
  requireCondition(
      !PrunerMerkleProof(leaf, {PrunerMerkleProofNode{false, sibling}})
           .verify(root),
      "Sibling side must be committed.");
}

void testSparseTreeKeysAreBinaryDigests() {
  SparseMerkleTree tree;
  const Hash256 emptyRoot = tree.root();
  requireCondition(emptyRoot == tree.defaultHash(SparseMerkleTree::DEPTH),
                   "An empty sparse tree has the default root.");
  requireCondition(tree.defaultHash(1) ==
                       SparseMerkleTree::hashNode(tree.defaultHash(0),
                                                  tree.defaultHash(0)),
                   "Default nodes are binary node hashes.");

  const Hash256 keyA = label("account-a");
  const Hash256 keyB = label("account-b");
  tree.update(keyA, label("value-a"));
  tree.update(keyB, label("value-b"));
  const Hash256 root = tree.root();
  requireCondition(root != emptyRoot, "Updates must change the root.");

  const MerkleProof proofA = tree.generateProof(keyA);
  requireCondition(proofA.leafHash() == label("value-a") &&
                       proofA.steps().size() ==
                           static_cast<std::size_t>(SparseMerkleTree::DEPTH) &&
                       proofA.verify(root),
                   "Sparse proof for A must verify against the root.");

  // Key bit 0 is the most significant bit of byte 0: the first proof step
  // from the root (last in leaf-to-root order) is on that bit's side.
  const bool firstBit = (keyA.bytes()[0] & 0x80U) != 0;
  requireCondition(proofA.steps().back().siblingIsLeft == firstBit,
                   "Sparse keys are read MSB-first from the raw digest.");

  const MerkleProof absent = tree.generateProof(label("absent"));
  requireCondition(absent.leafHash() == tree.defaultHash(0) &&
                       absent.verify(root),
                   "Absence proofs verify through default leaves.");
}

} // namespace

int main() {
  try {
    testNodeHashesTheRawChildDigests();
    testLeafAndEmptyDomainsAreSeparate();
    testRootAndProofsUseBinaryNodes();
    testPrunerProofCombinesRawDigests();
    testSparseTreeKeysAreBinaryDigests();
    std::cout << "Merkle binary node tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Merkle binary node tests failed: " << error.what() << "\n";
    return 1;
  }
}
