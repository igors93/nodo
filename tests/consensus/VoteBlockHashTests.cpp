#include "consensus/ValidatorVoteRecord.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "consensus/VotePool.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/KeyPair.hpp"

#include <cstdint>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>

namespace {

using nodo::consensus::ValidatorVoteDecision;
using nodo::consensus::ValidatorVoteRecord;
using nodo::consensus::VoteBlockHash;
using nodo::consensus::VotePoolBlockKey;
using nodo::crypto::Hash256;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

Hash256 label(const std::string &text) { return nodo::crypto::sha256(text); }

ValidatorVoteRecord signedVote(const VoteBlockHash &blockHash,
                               const VoteBlockHash &previousHash,
                               ValidatorVoteDecision decision) {
  const nodo::crypto::KeyPair keys =
      nodo::crypto::KeyPair::createDeterministicBls12381KeyPair(
          "vote-block-hash-test");
  const nodo::crypto::Bls12381SignatureProvider provider;
  return ValidatorVoteRecord::createVote(
      nodo::crypto::AddressDerivation::deriveFromPublicKey(keys.publicKey())
          .value(),
      keys.publicKey(), keys.privateKeyForSigningOnly(), 9, blockHash,
      previousHash, 2, decision, kTimestamp,
      provider);
}

void testTextFormIsTypedAtTheBoundary() {
  requireCondition(nodo::consensus::voteBlockHashToText(std::nullopt) == "nil",
                   "An absent block renders as nil in the text format.");
  requireCondition(!nodo::consensus::voteBlockHashFromText("nil", "f"),
                   "nil parses to an absent block.");
  const Hash256 block = label("block");
  requireCondition(nodo::consensus::voteBlockHashFromText(block.toHex(), "f") ==
                       block,
                   "A canonical hash parses to that block.");
  for (const std::string &text :
       {std::string("NIL"), std::string(""), std::string("GENESIS"),
        std::string("block-hash"), block.toHex().substr(1)}) {
    bool rejected = false;
    try {
      (void)nodo::consensus::voteBlockHashFromText(text, "blockHash");
    } catch (const std::invalid_argument &) {
      rejected = true;
    }
    requireCondition(rejected, "Vote block text '" + text + "' must fail.");
  }
}

void testNilVoteIsTypedAndRoundTrips() {
  const ValidatorVoteRecord nilVote = signedVote(
      std::nullopt, std::nullopt, ValidatorVoteDecision::PREVOTE);
  const ValidatorVoteRecord nilPrecommit = signedVote(
      std::nullopt, std::nullopt, ValidatorVoteDecision::PRECOMMIT);
  requireCondition(nilVote.reason() == nodo::consensus::VoteReason::nil() &&
                       nilPrecommit.reason() == nilVote.reason() &&
                       nilPrecommit.isNil() &&
                       nilVote.signingPayload() != nilPrecommit.signingPayload() &&
                       nilVote.deterministicId() != nilPrecommit.deterministicId(),
                   "Nil votes must authenticate their own phase.");
  requireCondition(nilVote.isNil() && !nilVote.blockHash().has_value(),
                   "A nil vote carries no block hash.");
  requireCondition(nilVote.signingPayload().size() > 16 &&
                       nilVote.signingPayload().compare(0, 4, "NODO") == 0 &&
                       nilVote.signingPayload().find("blockHash=nil") ==
                           std::string::npos &&
                       static_cast<unsigned char>(nilVote.signingPayload()[16]) == 0,
                   "The signed nil payload encodes absent blockHash as a canonical binary optional flag.");
  const nodo::crypto::Bls12381SignatureProvider provider;
  requireCondition(
      nilVote.verify(nodo::crypto::CryptoPolicy::developmentPolicy(), provider),
      "A nil vote signature must verify.");
  requireCondition(
      nilPrecommit.verify(nodo::crypto::CryptoPolicy::developmentPolicy(), provider),
      "A nil precommit signature must verify.");
  const auto policy = nodo::crypto::CryptoPolicy::developmentPolicy();
  nodo::consensus::VotePool pool;
  requireCondition(pool.submitVote(nilVote, policy, provider).accepted() &&
                       pool.submitVote(nilPrecommit, policy, provider).accepted(),
                   "Signing slots distinguish nil votes in different phases.");
  const nodo::consensus::DoubleVoteEvidence phases(nilVote, nilPrecommit, kTimestamp + 1);
  requireCondition(!phases.isConflictPair() &&
                       !nodo::consensus::SlashingEvidenceVerifier::verifyDoubleVoteEvidence(
                           phases, policy, provider).accepted(),
                   "An honest nil PREVOTE and PRECOMMIT cannot be slashed.");
  const auto other = signedVote(label("block"), label("parent"), ValidatorVoteDecision::PREVOTE);
  requireCondition(pool.submitVote(other, policy, provider).conflicting() &&
                       nodo::consensus::DoubleVoteEvidence(nilVote, other, kTimestamp + 1)
                           .isConflictPair(),
                   "The same phase cannot vote nil and a block.");
  const ValidatorVoteRecord decoded =
      ValidatorVoteRecord::decode(nilVote.encode());
  requireCondition(decoded.isNil() && decoded.encode() == nilVote.encode(),
                   "A nil vote must round-trip as nil.");
}

void testBlockVoteMatchesOnlyItsBinaryBlockId() {
  const Hash256 block = label("block");
  const Hash256 parent = label("parent");
  const ValidatorVoteRecord vote =
      signedVote(block, parent, ValidatorVoteDecision::PRECOMMIT);
  requireCondition(!vote.isNil() && vote.blockHash() == block &&
                       vote.previousHash() == parent,
                   "A block vote carries the 32-byte block and parent IDs.");
  requireCondition(vote.matchesBlock(9, block, 2) &&
                       !vote.matchesBlock(9, label("other"), 2),
                   "Vote matching compares binary block IDs.");
  const ValidatorVoteRecord decoded =
      ValidatorVoteRecord::decode(vote.encode());
  requireCondition(decoded.blockHash() == block &&
                       decoded.previousHash() == parent,
                   "A block vote must round-trip its typed IDs.");
}

void testVotePoolKeysOrderNilAfterBlocks() {
  const Hash256 low = Hash256::zero();
  const Hash256 high = label("high");
  std::set<VotePoolBlockKey> keys;
  keys.insert(VotePoolBlockKey(4, std::nullopt, 1));
  keys.insert(VotePoolBlockKey(4, high, 1));
  keys.insert(VotePoolBlockKey(4, low, 1));
  auto it = keys.begin();
  requireCondition(it->blockHash() == low, "Block IDs order by bytes.");
  ++it;
  requireCondition(it->blockHash() == high, "Block IDs order by bytes.");
  ++it;
  requireCondition(!it->blockHash().has_value() && it->isValid(),
                   "Nil keys are valid and order after every block ID.");
}

} // namespace

int main() {
  try {
    testTextFormIsTypedAtTheBoundary();
    testNilVoteIsTypedAndRoundTrips();
    testBlockVoteMatchesOnlyItsBinaryBlockId();
    testVotePoolKeysOrderNilAfterBlocks();
    std::cout << "Vote block hash tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Vote block hash tests failed: " << error.what() << "\n";
    return 1;
  }
}
