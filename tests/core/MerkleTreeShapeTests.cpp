#include "core/MerkleProof.hpp"
#include "core/MerkleTree.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using nodo::core::MerkleKind;
using nodo::core::MerkleProof;
using nodo::core::MerkleProofStep;
using nodo::core::MerkleTree;
using nodo::crypto::Hash256;

void require(bool ok, const char* message) {
  if (!ok) throw std::runtime_error(message);
}

constexpr MerkleKind kKind = MerkleKind::RECORD;

void testOrderAndCount() {
  const std::vector<std::string> three{"a", "b", "c"};
  const Hash256 root = MerkleTree::buildRoot(kKind, three);
  require(root != MerkleTree::buildRoot(kKind, {"b", "a", "c"}),
          "swapping leaves must change the root");
  require(root != MerkleTree::buildRoot(kKind, {"a", "b", "c", "c"}),
          "CVE-2012-2459: adding a duplicated odd leaf must change the root");
  require(MerkleTree::buildRoot(kKind, {"a", "a"}) !=
              MerkleTree::buildRoot(kKind, {"a", "a", "a"}),
          "repeating an identical leaf must change the root");
  require(MerkleTree::buildRoot(kKind, {}) == MerkleTree::emptyRoot(kKind) &&
              MerkleTree::emptyRoot(kKind) !=
                  MerkleTree::buildRoot(kKind, {""}),
          "empty tree and empty leaf must differ");
  require(MerkleTree::buildRoot(kKind, {"a"}) !=
              MerkleTree::hashLeaf(kKind, 0, "a"),
          "singleton root must bind its count");
  require(MerkleTree::hashLeaf(kKind, 0, "a") !=
              MerkleTree::hashLeaf(kKind, 1, "a"),
          "a leaf must bind its position");
  require(root != MerkleTree::buildRoot(MerkleKind::RECEIPT, three) &&
              MerkleTree::emptyRoot(kKind) !=
                  MerkleTree::emptyRoot(MerkleKind::RECEIPT),
          "trees of different kinds must never share a root");

  const auto h0 = MerkleTree::hashLeaf(kKind, 0, "a");
  const auto h1 = MerkleTree::hashLeaf(kKind, 1, "b");
  const auto h2 = MerkleTree::hashLeaf(kKind, 2, "c");
  const auto left = MerkleTree::hashNode(kKind, h0, h1);
  nodo::serialization::CanonicalWriter counted;
  counted.writeUInt32(3);
  counted.writeHash(MerkleTree::hashNode(kKind, left, h2));
  require(root == nodo::crypto::taggedHash("MERKLE-ROOT/record",
                                           counted.byteString()),
          "root must hash the u32 count and the RFC 6962 tree hash");
  const auto proof = MerkleTree::prove(kKind, three, 2);
  require(proof.isOrdered() && proof.treeSize() == 3 &&
              proof.leafIndex() == 2 && proof.steps().size() == 1 &&
              proof.steps()[0].siblingHash == left &&
              proof.steps()[0].siblingIsLeft,
          "the last leaf must have one left sibling covering two leaves");
  require(proof.verify(root),
          "RFC 6962 split proof must reconstruct the counted root");
}

void testCountEncodingLimit() {
  constexpr std::size_t maximum = std::numeric_limits<std::uint32_t>::max();
  const auto leaf = MerkleTree::hashLeaf(kKind, 0, "leaf");
  const auto sibling = MerkleTree::hashLeaf(kKind, 1, "sibling");
  // Index zero has only right siblings, even for a partially filled tree.
  std::vector<MerkleProofStep> path(32, {sibling, false});
  const MerkleProof largest(leaf, path, kKind, maximum, 0);
  const auto root = largest.reconstructRoot();
  require(largest.isValid() && largest.verify(root), "u32 maximum is valid");
  if constexpr (std::numeric_limits<std::size_t>::digits > 32) {
    for (const auto count : {maximum + 1, maximum + 2}) {
      const MerkleProof oversized(leaf, path, kKind, count, 0);
      require(!oversized.isValid() && !oversized.verify(root),
              "an ordered proof must have a representable count");
      try {
        (void)oversized.reconstructRoot();
        throw std::runtime_error("oversized proof reconstructed a root");
      } catch (const std::invalid_argument&) {
      }
      path.push_back({sibling, false});
    }
  }
}

void testProofs() {
  for (std::size_t count = 1; count <= 17; ++count) {
    std::vector<std::string> values;
    for (std::size_t i = 0; i < count; ++i)
      values.push_back("leaf-" + std::to_string(i));
    const Hash256 root = MerkleTree::buildRoot(kKind, values);
    const Hash256 otherKind = MerkleTree::buildRoot(MerkleKind::RECEIPT, values);
    for (std::size_t index = 0; index < count; ++index) {
      const auto proof = MerkleTree::prove(kKind, values, index);
      require(proof.isValid() && proof.verify(root) &&
                  !proof.verify(otherKind) && proof.leafIndex() == index &&
                  proof.treeSize() == count,
              "a proof must bind its kind, count and index");
      const auto rebuilt = [&](const Hash256 &leaf,
                               std::vector<MerkleProofStep> steps,
                               std::size_t size, std::size_t position) {
        return MerkleProof(leaf, std::move(steps), kKind, size, position);
      };
      require(!rebuilt(proof.leafHash(), proof.steps(), count + 1, index)
                   .verify(root),
              "changed tree size must invalidate proof");
      require(!rebuilt(proof.leafHash(), proof.steps(), count, count)
                   .verify(root),
              "out-of-range leaf index must invalidate proof");
      if (index + 1 < count)
        require(!rebuilt(proof.leafHash(), proof.steps(), count, index + 1)
                     .verify(root),
                "changed leaf position must invalidate proof");
      if (count > 1) {
        auto wrong = proof.steps();
        wrong[0].siblingIsLeft = !wrong[0].siblingIsLeft;
        require(!rebuilt(proof.leafHash(), wrong, count, index).verify(root),
                "wrong sibling direction must invalidate proof");
        wrong = proof.steps();
        wrong[0].siblingHash = MerkleTree::hashLeaf(kKind, 0, "forged");
        require(!rebuilt(proof.leafHash(), wrong, count, index).verify(root),
                "changed sibling must invalidate proof");
        wrong = proof.steps();
        wrong.pop_back();
        require(!rebuilt(proof.leafHash(), wrong, count, index).verify(root),
                "short path must invalidate proof");
        wrong = proof.steps();
        wrong[0].siblingHash = Hash256::zero();
        require(!rebuilt(proof.leafHash(), wrong, count, index).verify(root),
                "a zero placeholder sibling must invalidate proof");
      }
      auto extra = proof.steps();
      extra.push_back({MerkleTree::hashLeaf(kKind, 0, "extra"), false});
      require(!rebuilt(proof.leafHash(), extra, count, index).verify(root),
              "extra sibling must invalidate proof");
      require(!rebuilt(MerkleTree::hashLeaf(kKind, index, "wrong"),
                       proof.steps(), count, index)
                   .verify(root),
              "changed leaf must invalidate proof");
      require(!rebuilt(Hash256::zero(), proof.steps(), count, index)
                   .verify(root),
              "a zero placeholder leaf must invalidate proof");
    }
    require(!MerkleTree::prove(kKind, values, count).isValid(),
            "out-of-range proof generation must fail");
  }
  require(!MerkleTree::prove(kKind, {}, 0).isValid(),
          "empty trees cannot prove inclusion");
}
} // namespace

int main() {
  try {
    testOrderAndCount();
    testCountEncodingLimit();
    testProofs();
    std::cout << "Merkle shape tests passed.\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "Merkle shape tests failed: " << error.what() << "\n";
    return 1;
  }
}
