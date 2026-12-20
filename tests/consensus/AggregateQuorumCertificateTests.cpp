#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "config/ProtocolVersion.hpp"
#include "consensus/BftTime.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "consensus/VotePool.hpp"
#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyPair.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "node/FinalizedBlockRecordStore.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <blst.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using nodo::test::require;

constexpr std::int64_t kBaseTime = 1900000000;

struct TestValidator {
  crypto::KeyPair keyPair;
  std::string address;
  std::string pop;
  std::uint64_t stake;
};

template <typename Fn>
void requireThrows(Fn &&action, const std::string &message) {
  bool threw = false;
  try {
    action();
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, message);
}

TestValidator makeValidator(const std::string &seed, std::uint64_t weightUnits) {
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(seed);
  const std::string address =
      crypto::AddressDerivation::deriveFromPublicKey(key.publicKey()).value();
  const std::string pop =
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          key.publicKey(), key.privateKeyForSigningOnly());
  return TestValidator{
      key, address, pop,
      weightUnits * core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS};
}

core::ValidatorRegistry makeRegistry(const std::vector<TestValidator> &validators) {
  core::ValidatorRegistry registry;
  for (std::size_t i = 0; i < validators.size(); ++i) {
    const core::ValidatorRegistrationRecord rec(
        validators[i].address, validators[i].keyPair.publicKey(), 1,
        "agg-qc-meta-" + std::to_string(i), kBaseTime, validators[i].pop);
    require(registry
                .registerValidator(rec, validators[i].stake,
                                   validators[i].address)
                .accepted(),
            "Validator registration must succeed.");
  }
  return registry;
}

consensus::ValidatorVoteRecord makePrecommitVote(
    const TestValidator &validator, std::uint64_t blockIndex,
    const crypto::Hash256 &blockHash, const crypto::Hash256 &previousHash,
    std::uint64_t round, const std::string &token, std::int64_t createdAt,
    const crypto::Bls12381SignatureProvider &provider) {
  // Historical aggregates retain the original identifier. Production signers
  // derive one fixed identifier from phase and target presence.
  const auto reason = consensus::VoteReason::fromWire(token);
  const auto step = consensus::ValidatorVoteDecision::PRECOMMIT;
  const auto bytes = consensus::ValidatorVoteRecord::buildAggregateSigningPayload(
      blockIndex, blockHash, previousHash, round, step, reason, createdAt);
  const auto signature = validator.keyPair.sign(
      bytes, provider, crypto::SigningDomain::VALIDATOR_VOTE);
  return {validator.address, validator.keyPair.publicKey(), blockIndex,
          blockHash, previousHash, round, step, reason, createdAt, signature};
}

void testCanonicalAggregationOrderIndependenceAndRoundTrip() {
  const std::vector<TestValidator> validators = {
      makeValidator("agg-qc-v0", 1),
      makeValidator("agg-qc-v1", 2),
      makeValidator("agg-qc-v2", 1),
      makeValidator("agg-qc-v3", 1),
  };
  core::ValidatorRegistry registry = makeRegistry(validators);
  // Add a jailed validator to ensure non-eligible entries are excluded from
  // bitmap indexing.
  const TestValidator jailed = makeValidator("agg-qc-jailed", 1);
  require(registry
              .registerValidator(
                  core::ValidatorRegistrationRecord(
                      jailed.address, jailed.keyPair.publicKey(), 1,
                      "agg-qc-jailed", kBaseTime, jailed.pop),
                  jailed.stake, jailed.address)
              .accepted(),
          "Jailed validator initial registration must succeed.");
  require(registry.jailValidator(jailed.address, 5, kBaseTime + 1).success(),
          "Jailing validator must succeed.");

  const crypto::Hash256 blockHash = nodo::test::testHash("agg-qc-block-1");
  const crypto::Hash256 prevHash = nodo::test::testHash("agg-qc-prev-0");
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();

  // Select 3 validators whose combined weight (1+2+1=4) > 2*5/3 = 3.33 -> req=4.
  std::vector<consensus::ValidatorVoteRecord> votes = {
      makePrecommitVote(validators[0], 10, blockHash, prevHash, 1,
                        "runtime-block-pipeline-precommit", kBaseTime + 10,
                        provider),
      makePrecommitVote(validators[1], 10, blockHash, prevHash, 1,
                        "runtime-block-pipeline-precommit", kBaseTime + 11,
                        provider),
      makePrecommitVote(validators[2], 10, blockHash, prevHash, 1,
                        "runtime-block-pipeline-precommit", kBaseTime + 10,
                        provider),
  };

  const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
      10, blockHash, prevHash, 1, votes, registry, policy, provider);
  require(built.certified(), "Weighted supermajority must certify.");
  const consensus::QuorumCertificate &qc = built.certificate();

  require(qc.isStructurallyValid(), "Aggregate QC must be structurally valid.");
  require(qc.verify(registry, policy, provider),
          "Aggregate QC must verify against validator registry.");
  require(qc.signerCount() == 3U && qc.voteCount() == 3U,
          "Aggregate QC must report exact signer count.");
  require(qc.signerBitmap().size() == 1U,
          "4 eligible validators must encode into 1 bitmap byte.");
  require(qc.aggregateSignature().size() == 192U,
          "BLS12-381 aggregate signature must be 96 bytes (192 hex chars).");

  const auto resolved = qc.resolveSigners(registry);
  require(resolved.has_value() && resolved->size() == 3U,
          "Bitmap must resolve to the 3 participating signers.");
  require(std::find(resolved->begin(), resolved->end(), jailed.address) ==
              resolved->end(),
          "Jailed validator must never appear in resolved signers.");

  // Reversed input order must yield byte-identical canonical QC.
  std::reverse(votes.begin(), votes.end());
  const auto builtReversed = consensus::QuorumCertificateBuilder::buildFromVotes(
      10, blockHash, prevHash, 1, votes, registry, policy, provider);
  require(builtReversed.certified(), "Reversed vote order must certify.");
  require(builtReversed.certificate().encode() == qc.encode(),
          "Canonical aggregate QC must be independent of vote arrival order.");

  // Strict canonical binary serialization round-trip.
  const std::string encoded = qc.encode();
  require(encoded.find("votes=[") == std::string::npos,
          "Aggregate QC must not serialize legacy individual votes.");
  require(encoded.size() > 8 && encoded.compare(0, 4, "NODO") == 0 &&
              encoded.find("signerBitmap=") == std::string::npos &&
              encoded.find("aggregateSignature=") == std::string::npos,
          "Aggregate QC must use canonical binary encoding without text field labels.");
  const consensus::QuorumCertificate decoded =
      consensus::QuorumCertificate::decode(encoded);
  require(decoded.encode() == encoded &&
              decoded.verify(registry, policy, provider),
          "Deserialized aggregate QC must round-trip and verify.");

  // Legacy individual-vote QC text must fail closed.
  requireThrows(
      [&] {
        (void)consensus::QuorumCertificate::decode(
            "QuorumCertificate{blockIndex=1;blockHash=" + blockHash.toHex() +
            ";previousHash=" + prevHash.toHex() +
            ";round=1;requiredVotingWeight=1;totalVotingWeight=1;"
            "signedVotingWeight=1;validatorSetRoot=" +
            registry.validatorSetRoot().toHex() + ";votes=[]}");
      },
      "Legacy individual-vote QC format must be rejected.");
}

void testProofOfPossessionAndRogueKeyRejection() {
  const auto a = crypto::KeyPair::createDeterministicBls12381KeyPair("qc-rogue-a");
  const auto b = crypto::KeyPair::createDeterministicBls12381KeyPair("qc-rogue-b");
  const std::string popA =
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          a.publicKey(), a.privateKeyForSigningOnly());
  const std::string popB =
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          b.publicKey(), b.privateKeyForSigningOnly());

  // Construct rogue key P_rogue = P_b - P_a.
  const auto aBytes = crypto::hexDecode(a.publicKey().keyMaterial());
  const auto bBytes = crypto::hexDecode(b.publicKey().keyMaterial());
  blst_p1_affine aAff{}, bAff{};
  require(blst_p1_uncompress(&aAff, aBytes.data()) == BLST_SUCCESS &&
              blst_p1_uncompress(&bAff, bBytes.data()) == BLST_SUCCESS,
          "Test keys must uncompress.");
  blst_p1 negA{}, bPt{}, roguePt{};
  blst_p1_from_affine(&negA, &aAff);
  blst_p1_from_affine(&bPt, &bAff);
  blst_p1_cneg(&negA, true);
  blst_p1_add_or_double(&roguePt, &bPt, &negA);
  std::array<unsigned char, 48> rogueBytes{};
  blst_p1_compress(rogueBytes.data(), &roguePt);
  const crypto::PublicKey rogueKey(
      crypto::CryptoAlgorithm::BLS12_381,
      crypto::hexEncode(rogueBytes.data(), rogueBytes.size()));

  require(!crypto::VerifiedBlsPublicKey::tryVerify(rogueKey, popB).has_value(),
          "VerifiedBlsPublicKey must reject rogue key with attacker PoP.");
  require(!crypto::VerifiedBlsPublicKey::tryVerify(a.publicKey(), "").has_value(),
          "VerifiedBlsPublicKey must reject missing PoP.");
  require(!crypto::VerifiedBlsPublicKey::tryVerify(a.publicKey(), popB).has_value(),
          "VerifiedBlsPublicKey must reject mismatched PoP.");

  const crypto::Bls12381SignatureProvider provider;
  const auto sigB = provider.sign("rogue-msg", b.publicKey(),
                                  b.privateKeyForSigningOnly(),
                                  crypto::SigningDomain::VALIDATOR_VOTE);
  require(!crypto::Bls12381SignatureProvider::verifyAggregateSignature(
               "rogue-msg", {a.publicKey(), rogueKey}, {popA, popB},
               sigB.signatureHex(), crypto::SigningDomain::VALIDATOR_VOTE)
               .success(),
          "Aggregate verification must reject rogue key without valid PoP.");
}

void testFullVoteContentAuthenticationAndTampering() {
  const std::vector<TestValidator> validators = {
      makeValidator("tamper-v0", 1),
      makeValidator("tamper-v1", 2),
      makeValidator("tamper-v2", 1),
      makeValidator("tamper-v3", 1),
  };
  const core::ValidatorRegistry registry = makeRegistry(validators);
  const crypto::Hash256 blockHash = nodo::test::testHash("tamper-block");
  const crypto::Hash256 prevHash = nodo::test::testHash("tamper-prev");
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();

  const std::vector<consensus::ValidatorVoteRecord> votes = {
      makePrecommitVote(validators[0], 5, blockHash, prevHash, 2,
                        "runtime-block-pipeline-precommit", kBaseTime + 10,
                        provider),
      makePrecommitVote(validators[1], 5, blockHash, prevHash, 2,
                        "runtime-block-pipeline-precommit", kBaseTime + 20,
                        provider),
      makePrecommitVote(validators[2], 5, blockHash, prevHash, 2,
                        "runtime-block-pipeline-precommit", kBaseTime + 30,
                        provider),
      makePrecommitVote(validators[3], 5, blockHash, prevHash, 2,
                        "runtime-block-pipeline-precommit", kBaseTime + 40,
                        provider),
  };

  const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
      5, blockHash, prevHash, 2, votes, registry, policy, provider);
  require(built.certified(), "Fixture QC must certify.");
  const consensus::QuorumCertificate &qc = built.certificate();

  // 1. Tamper blockIndex
  const consensus::QuorumCertificate badHeight(
      qc.blockIndex() + 1, qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!badHeight.verify(registry, policy, provider),
          "Altered blockIndex must invalidate aggregate QC.");

  // 2. Tamper blockHash
  const consensus::QuorumCertificate badBlockHash(
      qc.blockIndex(), nodo::test::testHash("other-block"), qc.previousHash(),
      qc.round(), qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!badBlockHash.verify(registry, policy, provider),
          "Altered blockHash must invalidate aggregate QC.");

  // 3. Tamper previousHash
  const consensus::QuorumCertificate badPrevHash(
      qc.blockIndex(), qc.blockHash(), nodo::test::testHash("other-prev"),
      qc.round(), qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!badPrevHash.verify(registry, policy, provider),
          "Altered previousHash must invalidate aggregate QC.");

  // 4. Tamper round
  const consensus::QuorumCertificate badRound(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round() + 1,
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!badRound.verify(registry, policy, provider),
          "Altered round must invalidate aggregate QC.");

  // 5. Tamper validatorSetRoot
  const consensus::QuorumCertificate badSetRoot(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), nodo::test::testHash("other-set-root"),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!badSetRoot.verify(registry, policy, provider),
          "Altered validatorSetRoot must invalidate aggregate QC.");

  // 6. Tamper a single timestamp by 1 second
  auto alteredTimes = qc.voteTimestamps();
  alteredTimes[0] += 1;
  const consensus::QuorumCertificate badTime(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), alteredTimes, qc.voteReason(),
      qc.aggregateSignature());
  require(!badTime.verify(registry, policy, provider),
          "Altered vote timestamp must invalidate aggregate QC.");

  // 7. Swap two signers' timestamps (BFT-time median manipulation attempt)
  auto swappedTimes = qc.voteTimestamps();
  std::swap(swappedTimes[0], swappedTimes[1]);
  const consensus::QuorumCertificate swappedTimeQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), swappedTimes, qc.voteReason(),
      qc.aggregateSignature());
  require(!swappedTimeQc.verify(registry, policy, provider),
          "Swapped vote timestamps between signers must invalidate aggregate QC.");

  // 8. Tamper vote reason token on QC, and reject mixed reason token in builder.
  const consensus::QuorumCertificate badReasonQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), nodo::consensus::VoteReason::fromWire("tampered-reason"),
      qc.aggregateSignature());
  require(!badReasonQc.verify(registry, policy, provider),
          "Altered vote reason token must invalidate aggregate QC.");

  auto mixedReasonVotes = votes;
  mixedReasonVotes[0] = makePrecommitVote(
      validators[0], 5, blockHash, prevHash, 2, "other-reason", kBaseTime + 10,
      provider);
  const auto mixedReasonResult =
      consensus::QuorumCertificateBuilder::buildFromVotes(
          5, blockHash, prevHash, 2, mixedReasonVotes, registry, policy,
          provider);
  require(!mixedReasonResult.certified() &&
              mixedReasonResult.status() ==
                  consensus::QuorumCertificateBuildStatus::INVALID_VOTE,
          "Mixed reason token votes must fail closed in QuorumCertificateBuilder.");
}

void testSignedHistoricalReasonsRequireHistoricalVerification() {
  using namespace consensus;
  const auto validator = makeValidator("historical-voter", 1);
  const auto registry = makeRegistry({validator});
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const auto block = test::testHash("historical-block");
  const auto parent = test::testHash("historical-parent");
  const auto historical = VoteProfile::HISTORICAL;
  const auto phase = ValidatorVoteDecision::PRECOMMIT;
  VotePool pool;
  const auto vote = makePrecommitVote(validator, 4, block, parent, 1, "NONE",
                                       kBaseTime, provider);
  const auto conflicting = makePrecommitVote(
      validator, 4, test::testHash("historical-fork"), parent, 1, "NONE",
      kBaseTime, provider);
  const auto decoded = ValidatorVoteRecord::decode(vote.encode());
  require(decoded.encode() == vote.encode() &&
              decoded.verify(policy, provider, historical) &&
              !decoded.verify(policy, provider) &&
              pool.submitVote(decoded, policy, provider).status() == VotePoolStatus::INVALID_VOTE,
          "A signed old reason survives decoding but fails current vote admission.");
  require(!QuorumCertificateBuilder::buildFromVotes(
               4, block, parent, 1, {vote}, registry, policy, provider).certified(),
          "Even unanimous signers cannot select a custom QC reason.");

  // With one eligible validator its signature is also the aggregate.
  const auto weight = registry.totalConsensusWeight();
  const QuorumCertificate qc(
      4, block, parent, 1, QuorumCertificateBuilder::requiredVotingWeight(weight, 2, 3),
      weight, weight, registry.validatorSetRoot(), {1}, {kBaseTime},
      vote.reason(), vote.signatureBundle().signatures().front().signatureHex());
  const auto reloaded = QuorumCertificate::decode(qc.encode());
  const FinalizedBlockRecord record(4, block, parent, 1, kBaseTime + 1, reloaded);
  require(reloaded.encode() == qc.encode() &&
              reloaded.verify(registry, policy, provider, phase, historical) &&
              !reloaded.verify(registry, policy, provider) &&
              record.verify(registry, policy, provider, historical) &&
              !record.verify(registry, policy, provider),
          "Historical finality preserves its signed bytes and cannot enter live verification.");
  const DoubleVoteEvidence evidence(vote, conflicting, kBaseTime + 2);
  const auto proof = DoubleVoteEvidence::decode(evidence.encode());
  require(proof.encode() == evidence.encode() &&
              SlashingEvidenceVerifier::verifyDoubleVoteEvidence(
                  proof, policy, provider, historical).accepted() &&
              !SlashingEvidenceVerifier::verifyDoubleVoteEvidence(
                  proof, policy, provider).accepted(),
          "Only authenticated historical replay accepts the old proof.");
}

void testBitmapManipulationInsufficientQuorumAndInvalidSignatures() {
  const std::vector<TestValidator> validators = {
      makeValidator("bmp-v0", 1),
      makeValidator("bmp-v1", 1),
      makeValidator("bmp-v2", 1),
      makeValidator("bmp-v3", 1),
  };
  const core::ValidatorRegistry registry = makeRegistry(validators);
  const crypto::Hash256 blockHash = nodo::test::testHash("bmp-block");
  const crypto::Hash256 prevHash = nodo::test::testHash("bmp-prev");
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();

  // Exactly 2 of 4 (50% < 2/3): insufficient quorum.
  const std::vector<consensus::ValidatorVoteRecord> twoVotes = {
      makePrecommitVote(validators[0], 3, blockHash, prevHash, 1, consensus::VoteReason::precommit().wire(),
                        kBaseTime + 5, provider),
      makePrecommitVote(validators[1], 3, blockHash, prevHash, 1, consensus::VoteReason::precommit().wire(),
                        kBaseTime + 5, provider),
  };
  const auto insufficient = consensus::QuorumCertificateBuilder::buildFromVotes(
      3, blockHash, prevHash, 1, twoVotes, registry, policy, provider);
  require(!insufficient.certified() &&
              insufficient.status() ==
                  consensus::QuorumCertificateBuildStatus::NOT_ENOUGH_VALID_VOTES,
          "Sub-quorum votes must be rejected.");

  // 3 of 4 (75% > 2/3): valid quorum.
  std::vector<consensus::ValidatorVoteRecord> threeVotes = twoVotes;
  threeVotes.push_back(makePrecommitVote(validators[2], 3, blockHash, prevHash,
                                         1, consensus::VoteReason::precommit().wire(), kBaseTime + 5, provider));
  const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
      3, blockHash, prevHash, 1, threeVotes, registry, policy, provider);
  require(built.certified(), "3 of 4 votes must certify.");
  const consensus::QuorumCertificate &qc = built.certificate();

  // 1. Padding bit set beyond eligible.size() (bit 4 set for 4 validators).
  std::vector<std::uint8_t> paddedBitmap = qc.signerBitmap();
  paddedBitmap[0] |= 0x10U;
  auto paddedTimes = qc.voteTimestamps();
  paddedTimes.push_back(kBaseTime + 5);
  const consensus::QuorumCertificate paddingBitQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      paddedBitmap, paddedTimes, qc.voteReason(), qc.aggregateSignature());
  require(!paddingBitQc.verify(registry, policy, provider) &&
              !paddingBitQc.resolveSigners(registry).has_value(),
          "Bitmap with non-zero padding bit beyond validator count must fail.");

  // 2. Extra trailing zero byte in bitmap.
  std::vector<std::uint8_t> extraByteBitmap = qc.signerBitmap();
  extraByteBitmap.push_back(0x00U);
  const consensus::QuorumCertificate extraByteQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      extraByteBitmap, qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!extraByteQc.verify(registry, policy, provider) &&
              !extraByteQc.resolveSigners(registry).has_value(),
          "Bitmap with extra trailing zero byte must fail.");

  // 3. Swap signer bit (claim all 4 signed using only 3 signatures).
  std::vector<std::uint8_t> allFourBitmap = {0x0FU};
  auto fourTimes = qc.voteTimestamps();
  fourTimes.push_back(kBaseTime + 5);
  const consensus::QuorumCertificate addedSignerQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      registry.totalConsensusWeight(), qc.validatorSetRoot(),
      allFourBitmap, fourTimes, qc.voteReason(), qc.aggregateSignature());
  require(!addedSignerQc.verify(registry, policy, provider),
          "Adding an unsigned validator bit to the bitmap must fail verification.");

  // 4. Swap one participating signer bit for the non-participating validator.
  std::uint8_t swappedMask = static_cast<std::uint8_t>(qc.signerBitmap()[0] ^ 0x0FU);
  // Find one set bit and one clear bit in [0..3] and toggle both.
  std::uint8_t toggledBitmapByte = qc.signerBitmap()[0];
  int setBit = -1;
  int clearBit = -1;
  for (int b = 0; b < 4; ++b) {
    if ((toggledBitmapByte & (1U << b)) != 0U) {
      setBit = b;
    } else {
      clearBit = b;
    }
  }
  require(setBit >= 0 && clearBit >= 0, "Fixture must have 3 set and 1 clear bit.");
  toggledBitmapByte ^= static_cast<std::uint8_t>((1U << setBit) | (1U << clearBit));
  (void)swappedMask;
  const consensus::QuorumCertificate swappedSignerQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      {toggledBitmapByte}, qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!swappedSignerQc.verify(registry, policy, provider),
          "Swapping one signer bit for another validator must fail verification.");

  // 5. All-zero bitmap and mismatched timestamp count.
  const consensus::QuorumCertificate emptyBitmapQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      {0x00U}, qc.voteTimestamps(), qc.voteReason(),
      qc.aggregateSignature());
  require(!emptyBitmapQc.isStructurallyValid() &&
              !emptyBitmapQc.verify(registry, policy, provider),
          "All-zero signer bitmap must be rejected.");

  // 6. Corrupted / non-canonical / wrong-domain aggregate signature.
  std::string flippedSig = qc.aggregateSignature();
  flippedSig[10] = (flippedSig[10] == 'a') ? 'b' : 'a';
  const consensus::QuorumCertificate flippedSigQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(), flippedSig);
  require(!flippedSigQc.verify(registry, policy, provider),
          "Corrupted aggregate signature must fail verification.");

  std::string upperSig = qc.aggregateSignature();
  for (char &c : upperSig) {
    if (c >= 'a' && c <= 'f') {
      c = static_cast<char>(c - ('a' - 'A'));
      break;
    }
  }
  const consensus::QuorumCertificate upperSigQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(), upperSig);
  require(!upperSigQc.isStructurallyValid() &&
              !upperSigQc.verify(registry, policy, provider),
          "Non-canonical uppercase signature hex must fail.");

  // Point at infinity / zero G2 hex
  const consensus::QuorumCertificate zeroSigQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      std::string(192, '0'));
  require(!zeroSigQc.isStructurallyValid() &&
              !zeroSigQc.verify(registry, policy, provider),
          "Invalid/zero G2 signature point must fail.");

  // Wrong signing domain (VALIDATOR_BLOCK_PROPOSAL instead of VALIDATOR_VOTE)
  const std::string voteMsg =
      consensus::ValidatorVoteRecord::buildAggregateSigningPayload(
          3, blockHash, prevHash, 1, consensus::ValidatorVoteDecision::PRECOMMIT,
          qc.voteReason(), kBaseTime + 5);
  std::vector<crypto::Signature> wrongDomainSigs;
  std::vector<std::string> wrongDomainPops;
  const auto eligible = registry.eligibleValidatorAddresses();
  for (const std::size_t idx : qc.signerIndices()) {
    const auto it = std::find_if(validators.begin(), validators.end(),
                                 [&](const TestValidator &v) {
                                   return v.address == eligible[idx];
                                 });
    require(it != validators.end(), "Signer must be found.");
    wrongDomainSigs.push_back(provider.sign(
        voteMsg, it->keyPair.publicKey(), it->keyPair.privateKeyForSigningOnly(),
        crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL));
    wrongDomainPops.push_back(it->pop);
  }
  const std::string wrongDomainAgg =
      crypto::Bls12381SignatureProvider::aggregateSignatureHex(wrongDomainSigs,
                                                               wrongDomainPops);
  const consensus::QuorumCertificate wrongDomainQc(
      qc.blockIndex(), qc.blockHash(), qc.previousHash(), qc.round(),
      qc.requiredVotingWeight(), qc.totalVotingWeight(),
      qc.signedVotingWeight(), qc.validatorSetRoot(),
      qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(),
      wrongDomainAgg);
  require(!wrongDomainQc.verify(registry, policy, provider),
          "Aggregate signature from BLOCK_PROPOSAL domain must not verify as QC.");

  // Wrong provider (Ed25519 does not support BLS aggregate signatures)
  const crypto::Ed25519SignatureProvider edProvider;
  require(!qc.verify(registry, policy, edProvider),
          "Ed25519 provider must fail closed on aggregate QC verification.");
  require(!consensus::QuorumCertificateBuilder::buildFromVotes(
               3, blockHash, prevHash, 1, threeVotes, registry, policy,
               edProvider)
               .certified(),
          "Ed25519 provider must fail closed on QC build.");
}

void testIndividualSlashingEvidencePreservedAndStorageRoundTrip() {
  const std::vector<TestValidator> validators = {
      makeValidator("slash-v0", 1),
      makeValidator("slash-v1", 1),
      makeValidator("slash-v2", 1),
  };
  const core::ValidatorRegistry registry = makeRegistry(validators);
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();

  // Conflicting individual votes from validator 0 at height 4, round 1.
  const crypto::Hash256 blockA = nodo::test::testHash("slash-block-a");
  const crypto::Hash256 blockB = nodo::test::testHash("slash-block-b");
  const crypto::Hash256 prevHash = nodo::test::testHash("slash-prev");

  const auto voteA = makePrecommitVote(validators[0], 4, blockA, prevHash, 1,
                                       "runtime-block-pipeline-precommit",
                                       kBaseTime + 10, provider);
  const auto voteB = makePrecommitVote(validators[0], 4, blockB, prevHash, 1,
                                       "runtime-block-pipeline-precommit",
                                       kBaseTime + 11, provider);
  require(voteA.verify(policy, provider) && voteB.verify(policy, provider),
          "Individual V2 votes must verify for accountability.");

  const consensus::DoubleVoteEvidence evidence(voteA, voteB, kBaseTime + 12);
  require(evidence.isConflictPair(), "Double-vote conflict must be detected.");
  const auto decodedEvidence =
      consensus::DoubleVoteEvidence::decode(evidence.encode());
  require(decodedEvidence.encode() == evidence.encode(),
          "DoubleVoteEvidence must preserve full canonical individual votes.");
  const auto verifyEvidence =
      consensus::SlashingEvidenceVerifier::verifyDoubleVoteEvidence(
          decodedEvidence, policy, provider);
  require(verifyEvidence.accepted(),
          "DoubleVoteEvidence over V2 individual votes must pass verification.");

  // Storage round-trip via FinalizedBlockRecordStore + tamper rejection.
  const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
      4, blockA, prevHash, 1,
      {voteA,
       makePrecommitVote(validators[1], 4, blockA, prevHash, 1,
                         "runtime-block-pipeline-precommit", kBaseTime + 10,
                         provider),
       makePrecommitVote(validators[2], 4, blockA, prevHash, 1,
                         "runtime-block-pipeline-precommit", kBaseTime + 10,
                         provider)},
      registry, policy, provider);
  require(built.certified(), "Valid 3/3 votes must certify.");

  const consensus::FinalizedBlockRecord record(4, blockA, prevHash, 1,
                                               kBaseTime + 15,
                                               built.certificate());
  const std::filesystem::path tempDir =
      std::filesystem::temp_directory_path() / "nodo-agg-qc-store-test";
  std::error_code ec;
  std::filesystem::remove_all(tempDir, ec);

  const node::FinalizedBlockRecordStore store(tempDir);
  require(store.save(record), "FinalizedBlockRecordStore must save aggregate QC.");
  const auto loaded = store.load(4);
  require(loaded.has_value() &&
              loaded->encode() == record.encode() &&
              loaded->verify(registry, policy, provider),
          "Reloaded aggregate QC record must verify identically.");

  // Tamper stored record on disk -> load must reject.
  std::string diskContent =
      storage::AtomicFile::readTextFile(store.recordFilePath(4));
  const std::vector<unsigned char> bitmapBytes =
      crypto::hexDecode(built.certificate().signerBitmapHex());
  const std::string target(bitmapBytes.begin(), bitmapBytes.end());
  require(!target.empty() && diskContent.size() > 16,
          "Stored binary record must be non-empty.");
  diskContent[diskContent.size() - 1] ^= 0xff;
  storage::AtomicFile::writeTextFile(store.recordFilePath(4), diskContent);
  require(!store.load(4).has_value() ||
              !store.load(4)->verify(registry, policy, provider),
          "Corrupted stored QC record on disk must fail closed.");

  std::filesystem::remove_all(tempDir, ec);

  // Protocol version check & V1 Ed25519 codec isolation check.
  require(std::string(config::kProtocolVersion) == "nodo/0.17",
          "Development protocol version must advance to nodo/0.17.");

  serialization::V1CanonicalCodec::QuorumCertificate v1Qc;
  v1Qc.chainId = "nodo-v1";
  v1Qc.genesisHash.fill(0x33);
  v1Qc.height = 1;
  v1Qc.round = 0;
  v1Qc.step = 2;
  v1Qc.blockId = serialization::V1CanonicalCodec::Digest{};
  v1Qc.blockId->fill(0x11);
  v1Qc.setRoot.fill(0x22);
  v1Qc.totalWeight = 1;
  v1Qc.requiredWeight = 1;
  v1Qc.signedWeight = 1;
  serialization::V1CanonicalCodec::QcVote v1Vote;
  v1Vote.validatorId.fill(0x44);
  v1Vote.voteTime = 1700000000;
  v1Vote.signature.fill(0x55);
  v1Qc.votes.push_back(v1Vote);
  const auto v1Bytes = serialization::V1CanonicalCodec::encodeQuorumCertificate(v1Qc);
  const auto v1Decoded = serialization::V1CanonicalCodec::decodeQuorumCertificate(v1Bytes);
  require(serialization::V1CanonicalCodec::encodeQuorumCertificate(v1Decoded) == v1Bytes,
          "Normative V1 Ed25519 QC codec must remain intact and isolated.");
}

void testPerformanceAndCompactness() {
  constexpr std::size_t kValidatorCount = 64;
  constexpr std::size_t kSignerCount = 48; // 75% > 2/3

  std::vector<TestValidator> validators;
  validators.reserve(kValidatorCount);
  for (std::size_t i = 0; i < kValidatorCount; ++i) {
    validators.push_back(makeValidator("perf-v-" + std::to_string(i), 1));
  }
  const core::ValidatorRegistry registry = makeRegistry(validators);
  const crypto::Hash256 blockHash = nodo::test::testHash("perf-block-64");
  const crypto::Hash256 prevHash = nodo::test::testHash("perf-prev-63");
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();

  // Case 1: Same-timestamp quorum (true O(1) single-pairing verification).
  std::vector<consensus::ValidatorVoteRecord> sameTimeVotes;
  sameTimeVotes.reserve(kSignerCount);
  std::size_t individualBytes = 0;
  for (std::size_t i = 0; i < kSignerCount; ++i) {
    sameTimeVotes.push_back(makePrecommitVote(
        validators[i], 100, blockHash, prevHash, 1,
        "runtime-block-pipeline-precommit", kBaseTime + 100, provider));
    individualBytes += sameTimeVotes.back().encode().size();
  }

  const auto builtSame = consensus::QuorumCertificateBuilder::buildFromVotes(
      100, blockHash, prevHash, 1, sameTimeVotes, registry, policy, provider);
  require(builtSame.certified(), "64-validator same-time QC must certify.");
  const consensus::QuorumCertificate &sameQc = builtSame.certificate();
  const std::size_t aggBytes = sameQc.encode().size();

  require(sameQc.signerBitmap().size() == 8U,
          "64 eligible validators must encode in exactly 8 bitmap bytes.");
  require(aggBytes * 10U < individualBytes,
          "Aggregate QC must be at least 10x smaller than individual votes.");

  const auto indivStart = std::chrono::steady_clock::now();
  for (const auto &v : sameTimeVotes) {
    require(v.verify(policy, provider), "Individual vote must verify.");
  }
  const auto indivEnd = std::chrono::steady_clock::now();

  const auto aggStart = std::chrono::steady_clock::now();
  require(sameQc.verify(registry, policy, provider),
          "Aggregate QC must verify.");
  const auto aggEnd = std::chrono::steady_clock::now();

  const auto indivUs =
      std::chrono::duration_cast<std::chrono::microseconds>(indivEnd - indivStart)
          .count();
  const auto aggUs =
      std::chrono::duration_cast<std::chrono::microseconds>(aggEnd - aggStart)
          .count();
  require(aggUs < indivUs,
          "Single-pairing aggregate QC verification must be faster than O(n) "
          "individual vote verification.");

  // Case 2: Multi-timestamp quorum (3 distinct timestamps across 48 signers ->
  // grouped into 3 Miller loops + 1 final exponentiation).
  std::vector<consensus::ValidatorVoteRecord> multiTimeVotes;
  multiTimeVotes.reserve(kSignerCount);
  for (std::size_t i = 0; i < kSignerCount; ++i) {
    multiTimeVotes.push_back(makePrecommitVote(
        validators[i], 101, nodo::test::testHash("perf-block-101"), blockHash,
        1, "runtime-block-pipeline-precommit",
        kBaseTime + 100 + static_cast<std::int64_t>(i % 3U), provider));
  }
  const auto builtMulti = consensus::QuorumCertificateBuilder::buildFromVotes(
      101, nodo::test::testHash("perf-block-101"), blockHash, 1, multiTimeVotes,
      registry, policy, provider);
  require(builtMulti.certified(), "64-validator multi-time QC must certify.");
  const auto multiStart = std::chrono::steady_clock::now();
  require(builtMulti.certificate().verify(registry, policy, provider),
          "Multi-timestamp grouped aggregate QC must verify.");
  const auto multiEnd = std::chrono::steady_clock::now();
  const auto multiUs =
      std::chrono::duration_cast<std::chrono::microseconds>(multiEnd - multiStart)
          .count();
  require(multiUs < indivUs,
          "Grouped multi-timestamp aggregate QC verification must be faster "
          "than O(n) individual vote verification.");

  std::cout << "Aggregate QC benchmark (64 validators, 48 signers): "
            << "size=" << aggBytes << "B vs individual=" << individualBytes
            << "B; verify same-ts=" << aggUs << "us, grouped-3ts=" << multiUs
            << "us vs individual=" << indivUs << "us\n";
}

} // namespace

int main() {
  try {
    testCanonicalAggregationOrderIndependenceAndRoundTrip();
    testProofOfPossessionAndRogueKeyRejection();
    testFullVoteContentAuthenticationAndTampering();
    testSignedHistoricalReasonsRequireHistoricalVerification();
    testBitmapManipulationInsufficientQuorumAndInvalidSignatures();
    testIndividualSlashingEvidencePreservedAndStorageRoundTrip();
    testPerformanceAndCompactness();
    std::cout << "Aggregate quorum certificate tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Aggregate quorum certificate tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
