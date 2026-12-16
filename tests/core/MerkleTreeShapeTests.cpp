#include "core/MerkleTree.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using nodo::core::MerkleProof;
using nodo::core::MerkleTree;
using nodo::crypto::Hash256;

void require(bool ok, const char* message) {
  if (!ok) throw std::runtime_error(message);
}

void testOrderAndCount() {
  const std::vector<std::string> three{"a", "b", "c"};
  require(MerkleTree::buildRoot(three) !=
              MerkleTree::buildRoot({"b", "a", "c"}),
          "swapping leaves must change the root");
  require(MerkleTree::buildRoot(three) !=
              MerkleTree::buildRoot({"a", "b", "c", "c"}),
          "CVE-2012-2459: adding a duplicated odd leaf must change the root");
  require(MerkleTree::buildRoot({"a", "a"}) !=
              MerkleTree::buildRoot({"a", "a", "a"}),
          "repeating an identical leaf must change the root");
  require(MerkleTree::buildRoot({}) != MerkleTree::buildRoot({""}),
          "empty tree and empty leaf must differ");
  require(MerkleTree::buildRoot({"a"}) != MerkleTree::hashLeaf("a"),
          "singleton root must bind its count");
  require(MerkleTree::hashLeaf("a") !=
              MerkleTree::hashNode(MerkleTree::hashLeaf("a"),
                                   MerkleTree::hashLeaf("a")),
          "a leaf must not masquerade as an interior node");

  const auto h0 = MerkleTree::hashLeaf("a");
  const auto h1 = MerkleTree::hashLeaf("b");
  const auto h2 = MerkleTree::hashLeaf("c");
  const auto splitHash =
      MerkleTree::hashNode(MerkleTree::hashNode(h0, h1), h2);
  const auto duplicatedHash =
      MerkleTree::hashNode(MerkleTree::hashNode(h0, h1),
                           MerkleTree::hashNode(h2, h2));
  std::vector<std::uint8_t> rootPreimage(
      MerkleTree::ROOT_PREFIX.begin(), MerkleTree::ROOT_PREFIX.end());
  rootPreimage.insert(rootPreimage.end(), {0, 0, 0, 0, 0, 0, 0, 3});
  rootPreimage.insert(rootPreimage.end(), splitHash.bytes().begin(),
                      splitHash.bytes().end());
  require(MerkleTree::buildRoot(three) == nodo::crypto::sha256(rootPreimage),
          "root must hash its domain, big-endian count and RFC 6962 tree hash");
  require(splitHash != duplicatedHash,
          "three leaves must use the RFC 6962 split without duplication");
  const auto proof = MerkleTree::prove(three, 2);
  require(proof.isOrdered() && proof.treeSize() == 3 &&
              proof.leafIndex() == 2 && proof.steps().size() == 1 &&
              proof.steps()[0].siblingHash ==
                  MerkleTree::hashNode(h0, h1) &&
              proof.steps()[0].siblingIsLeft,
          "the last leaf must have one left sibling covering two leaves");
  require(proof.verify(MerkleTree::buildRoot(three)),
          "RFC 6962 split proof must reconstruct the counted root");
}

void testProofs() {
  for (std::size_t count = 1; count <= 17; ++count) {
    std::vector<std::string> values;
    for (std::size_t i = 0; i < count; ++i)
      values.push_back("leaf-" + std::to_string(i));
    const Hash256 root = MerkleTree::buildRoot(values);
    const Hash256 orderedRoot = MerkleTree::buildOrderedRoot(values);
    for (std::size_t index = 0; index < count; ++index) {
      const auto proof = MerkleTree::prove(values, index);
      require(proof.isValid() && proof.verify(root) &&
                  !proof.verify(orderedRoot),
              "ordinary proof must verify only its tree");
      const auto ordered = MerkleTree::proveOrdered(values, index);
      require(ordered.isValid() && ordered.verify(orderedRoot) &&
                  ordered.leafIndex() == index &&
                  ordered.treeSize() == count,
              "ordered record proof must bind count and index");
      require(!MerkleProof(ordered.leafHash(), ordered.steps(),
                           count + 1, index).verify(orderedRoot),
              "changed tree size must invalidate proof");
      require(!MerkleProof(ordered.leafHash(), ordered.steps(),
                           count, count).verify(orderedRoot),
              "out-of-range leaf index must invalidate proof");
      if (index + 1 < count)
        require(!MerkleProof(ordered.leafHash(), ordered.steps(),
                             count, index + 1).verify(orderedRoot),
                "changed leaf position must invalidate proof");
      if (count > 1) {
        auto wrong = ordered.steps();
        wrong[0].siblingIsLeft = !wrong[0].siblingIsLeft;
        require(!MerkleProof(ordered.leafHash(), wrong, count, index)
                     .verify(orderedRoot),
                "wrong sibling direction must invalidate proof");
        wrong = ordered.steps();
        wrong[0].siblingHash = MerkleTree::hashLeaf("forged");
        require(!MerkleProof(ordered.leafHash(), wrong, count, index)
                     .verify(orderedRoot),
                "changed sibling must invalidate proof");
        wrong = ordered.steps();
        wrong.pop_back();
        require(!MerkleProof(ordered.leafHash(), wrong, count, index)
                     .verify(orderedRoot),
                "short path must invalidate proof");
      }
      auto extra = ordered.steps();
      extra.push_back({MerkleTree::hashLeaf("extra"), false});
      require(!MerkleProof(ordered.leafHash(), extra, count, index)
                   .verify(orderedRoot),
              "extra sibling must invalidate proof");
      require(!MerkleProof(MerkleTree::hashLeaf("wrong"), ordered.steps(),
                           count, index).verify(orderedRoot),
              "changed leaf must invalidate proof");
      require(!MerkleProof(Hash256::zero(), ordered.steps(), count, index)
                   .verify(orderedRoot),
              "a zero placeholder leaf must invalidate proof");
      if (count > 1) {
        auto zeroSibling = ordered.steps();
        zeroSibling[0].siblingHash = Hash256::zero();
        require(!MerkleProof(ordered.leafHash(), zeroSibling, count, index)
                     .verify(orderedRoot),
                "a zero placeholder sibling must invalidate proof");
      }
    }
    require(!MerkleTree::prove(values, count).isValid(),
            "out-of-range proof generation must fail");
  }
  require(!MerkleTree::prove({}, 0).isValid(),
          "empty trees cannot prove inclusion");
}
} // namespace

int main() {
  try {
    testOrderAndCount();
    testProofs();
    std::cout << "Merkle shape tests passed.\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "Merkle shape tests failed: " << error.what() << "\n";
    return 1;
  }
}
