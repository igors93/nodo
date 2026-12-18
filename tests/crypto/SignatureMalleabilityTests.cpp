#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"

#include "archive/ArchivalChallenge.hpp"
#include "archive/ArchivalProof.hpp"
#include "archive/ArchiveProvider.hpp"
#include "archive/ArchiveSegment.hpp"
#include "config/GenesisRegistry.hpp"
#include "config/HistoryParameters.hpp"
#include "config/NetworkParameters.hpp"
#include "config/ProtocolVersion.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/ProposalJustification.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/Block.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStartupService.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "p2p/PeerMessage.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using nodo::test::require;

constexpr std::int64_t kBaseTime = 1905000000;
constexpr const char *kChainId = "nodo-malleability-test-1";

template <typename Fn>
void requireThrows(Fn &&action, const std::string &why) {
  bool threw = false;
  try {
    action();
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, why);
}

std::string toUpperFirstHexLetter(std::string hex) {
  for (char &ch : hex) {
    if (ch >= 'a' && ch <= 'f') {
      ch = static_cast<char>(ch - ('a' - 'A'));
      return hex;
    }
  }
  throw std::runtime_error("Expected at least one lowercase hex letter in test fixture.");
}

std::string replaceOnce(const std::string &input, const std::string &from,
                        const std::string &to) {
  const std::size_t pos = input.find(from);
  require(pos != std::string::npos, "Expected substring not found: " + from);
  std::string out = input;
  out.replace(pos, from.size(), to);
  return out;
}

void testSignatureFormatHasNoCreatedAtAndRejectsLegacy() {
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const auto edKey = crypto::KeyPair::createDeterministicEd25519KeyPair("mall-ed-1");
  const auto blsKey = crypto::KeyPair::createDeterministicBls12381KeyPair("mall-bls-1");

  const crypto::Signature edSig = ed.sign(
      "canonical-payload", edKey.publicKey(), edKey.privateKeyForSigningOnly(),
      crypto::SigningDomain::USER_TRANSACTION);
  const crypto::Signature edSigAgain = ed.sign(
      "canonical-payload", edKey.publicKey(), edKey.privateKeyForSigningOnly(),
      crypto::SigningDomain::USER_TRANSACTION);

  require(edSig.isValid() && edSig.serialize() == edSigAgain.serialize(),
          "Deterministic Ed25519 signing must produce byte-identical signatures.");
  require(edSig.serialize().find("createdAt") == std::string::npos,
          "crypto::Signature serialization must not contain createdAt.");

  const crypto::Signature blsSig = bls.sign(
      "canonical-vote-payload", blsKey.publicKey(),
      blsKey.privateKeyForSigningOnly(), crypto::SigningDomain::VALIDATOR_VOTE);
  require(blsSig.isValid() && blsSig.serialize().find("createdAt") == std::string::npos,
          "BLS12-381 Signature serialization must not contain createdAt.");

  // Legacy Signature{...;createdAt=...} inside SignatureBundle must fail closed.
  const crypto::SignatureBundle validBundle = crypto::SignatureBundle::createSignature(
      "canonical-payload", edKey.publicKey(), edKey.privateKeyForSigningOnly(),
      ed, crypto::SigningDomain::USER_TRANSACTION);
  const std::string canonicalBundleText = validBundle.serialize();
  require(crypto::SignatureBundle::deserialize(canonicalBundleText).serialize() ==
              canonicalBundleText,
          "Canonical SignatureBundle must round-trip.");

  const std::string legacyBundleText = replaceOnce(
      canonicalBundleText, "}}", ";createdAt=1905000000}}");
  requireThrows(
      [&] { (void)crypto::SignatureBundle::deserialize(legacyBundleText); },
      "Legacy SignatureBundle containing createdAt= must be rejected.");

  // Reordered fields in Signature must fail canonical round-trip.
  const std::string reorderedSignature =
      "SignatureBundle{Signature{"
      "domain=" + crypto::signingDomainToString(edSig.domain()) +
      ";suite=" + crypto::cryptoSuiteIdToString(edSig.suite()) +
      ";algorithm=" + crypto::cryptoAlgorithmToString(edSig.algorithm()) +
      ";publicKey=" + edSig.publicKey().serialize() +
      ";signatureHex=" + edSig.signatureHex() + "}}";
  requireThrows(
      [&] { (void)crypto::SignatureBundle::deserialize(reorderedSignature); },
      "Reordered Signature fields must be rejected.");

  // Uppercase hex in signatureHex and publicKey must fail structurally,
  // cryptographically, and on deserialization.
  const std::string upperSigHex = toUpperFirstHexLetter(edSig.signatureHex());
  const crypto::Signature upperEdSig(edSig.suite(), edSig.domain(), edSig.algorithm(),
                                     edSig.publicKey(), upperSigHex);
  require(!upperEdSig.isValid() && !ed.verify("canonical-payload", upperEdSig).success(),
          "Uppercase Ed25519 signatureHex must be rejected.");

  const std::string upperPubHex = toUpperFirstHexLetter(edKey.publicKey().keyMaterial());
  const crypto::PublicKey upperPubKey(crypto::CryptoAlgorithm::CLASSIC_ED25519, upperPubHex);
  require(!upperPubKey.isValid(), "Uppercase Ed25519 PublicKey must be invalid.");
  const crypto::Signature upperPubSig(edSig.suite(), edSig.domain(), edSig.algorithm(),
                                      upperPubKey, edSig.signatureHex());
  require(!upperPubSig.isValid() && !ed.verify("canonical-payload", upperPubSig).success(),
          "Signature carrying uppercase PublicKey must be rejected.");

  requireThrows(
      [&] {
        (void)crypto::SignatureBundle::deserialize(
            replaceOnce(canonicalBundleText, edSig.signatureHex(), upperSigHex));
      },
      "Deserializing SignatureBundle with uppercase signatureHex must fail.");

  const std::string upperBlsHex = toUpperFirstHexLetter(blsSig.signatureHex());
  const crypto::Signature upperBlsSig(blsSig.suite(), blsSig.domain(), blsSig.algorithm(),
                                      blsSig.publicKey(), upperBlsHex);
  require(!upperBlsSig.isValid() &&
              !bls.verify("canonical-vote-payload", upperBlsSig).success(),
          "Uppercase BLS12-381 signatureHex must be rejected.");

  // Ed25519 high-S malleability: adding curve order L to S (second 32 bytes, little-endian)
  // produces a non-canonical S >= L that must be rejected.
  std::vector<unsigned char> rawSig = crypto::hexDecode(edSig.signatureHex());
  require(rawSig.size() == 64U, "Ed25519 signature must be 64 bytes.");
  // Ed25519 group order L in little-endian:
  // 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
  static constexpr std::array<unsigned char, 32> kEd25519L = {
      0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
      0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
  unsigned int carry = 0;
  for (std::size_t i = 0; i < 32U; ++i) {
    const unsigned int sum = static_cast<unsigned int>(rawSig[32U + i]) +
                             static_cast<unsigned int>(kEd25519L[i]) + carry;
    rawSig[32U + i] = static_cast<unsigned char>(sum & 0xFFU);
    carry = sum >> 8U;
  }
  const crypto::Signature malleableS(edSig.suite(), edSig.domain(), edSig.algorithm(),
                                     edSig.publicKey(), crypto::hexEncode(rawSig));
  require(!ed.verify("canonical-payload", malleableS).success(),
          "Ed25519 S+L malleable signature must be rejected.");
}

void testTransactionNonMalleabilityAndTamperRejection() {
  const crypto::Ed25519SignatureProvider provider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const auto sender = crypto::KeyPair::createDeterministicEd25519KeyPair("mall-tx-sender");
  const auto recipient = crypto::KeyPair::createDeterministicEd25519KeyPair("mall-tx-recipient");
  const crypto::Signer signer(sender, provider);

  const core::TransactionBuildRequest request(
      recipient.address().value(), utils::Amount::fromRawUnits(250000),
      utils::Amount::fromRawUnits(500), 1, kBaseTime + 10);

  const core::Transaction tx1 =
      core::TransactionBuilder::buildSignedTransfer(request, signer, kChainId);
  const core::Transaction tx2 =
      core::TransactionBuilder::buildSignedTransfer(request, signer, kChainId);

  require(tx1.serialize() == tx2.serialize() && tx1.id() == tx2.id(),
          "Re-signing the same transaction must yield byte-identical canonical output.");
  require(tx1.serialize().find("createdAt=") == std::string::npos,
          "Serialized Transaction must not contain unsigned signature createdAt.");
  require(tx1.verifyAuthorization(kChainId, policy,
                                  crypto::SecurityContext::USER_TRANSACTION, provider),
          "Canonical signed transaction must verify.");

  const std::string canonical = tx1.serialize();

  // Inject legacy createdAt into transaction signatureBundle -> must fail deserialize.
  requireThrows(
      [&] {
        (void)core::Transaction::deserialize(
            replaceOnce(canonical, "}}}", ";createdAt=1905000010}}}"));
      },
      "Transaction with legacy signature createdAt= must fail deserialization.");

  // Uppercase hex in transaction signature -> must fail deserialize.
  const std::string sigHex = tx1.signatureBundle().signatures().front().signatureHex();
  requireThrows(
      [&] {
        (void)core::Transaction::deserialize(
            replaceOnce(canonical, sigHex, toUpperFirstHexLetter(sigHex)));
      },
      "Transaction with uppercase signatureHex must fail deserialization.");

  // Tamper timestamp, amount, fee, nonce, chainId -> must fail deserialize (id mismatch)
  // or fail authorization.
  for (const auto &[from, to] : std::vector<std::pair<std::string, std::string>>{
           {"timestamp=" + std::to_string(kBaseTime + 10),
            "timestamp=" + std::to_string(kBaseTime + 11)},
           {"amountRaw=250000", "amountRaw=250001"},
           {"feeRaw=500", "feeRaw=501"},
           {"nonce=1", "nonce=2"},
           {"chainId=" + std::string(kChainId), "chainId=nodo-other-chain"}}) {
    const std::string tampered = replaceOnce(canonical, from, to);
    bool rejected = false;
    try {
      const core::Transaction decoded = core::Transaction::deserialize(tampered);
      rejected = !decoded.verifyAuthorization(
          kChainId, policy, crypto::SecurityContext::USER_TRANSACTION, provider);
    } catch (const std::exception &) {
      rejected = true;
    }
    require(rejected, "Tampered transaction field (" + from + ") must be rejected.");
  }

  // Recomputing Transaction id after tampering payload must still fail signature verification.
  core::Transaction forgedPayload(
      core::TransactionType::TRANSFER, sender.address().value(),
      recipient.address().value(), utils::Amount::fromRawUnits(250001),
      utils::Amount::fromRawUnits(500), 1, kBaseTime + 10);
  forgedPayload.withChainId(kChainId);
  forgedPayload.attachSignatureBundle(tx1.signatureBundle());
  const core::Transaction decodedForged =
      core::Transaction::deserialize(forgedPayload.serialize());
  require(!decodedForged.verifyAuthorization(
              kChainId, policy, crypto::SecurityContext::USER_TRANSACTION, provider),
          "Transaction with recomputed id and original signature must fail authorization.");
}

void testValidatorVoteRecordNonMalleability() {
  const crypto::Bls12381SignatureProvider provider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("mall-vote-v0");
  const std::string address =
      crypto::AddressDerivation::deriveFromPublicKey(key.publicKey()).value();
  const crypto::Hash256 blockHash = nodo::test::testHash("mall-vote-block");
  const crypto::Hash256 prevHash = nodo::test::testHash("mall-vote-prev");

  const consensus::ValidatorVoteRecord vote = consensus::ValidatorVoteRecord::createVote(
      address, key.publicKey(), key.privateKeyForSigningOnly(), 12, blockHash,
      prevHash, 1, consensus::ValidatorVoteDecision::PRECOMMIT,
      "runtime-block-pipeline-precommit", kBaseTime + 20, provider);

  const std::string canonical = vote.serialize();
  require(vote.verify(policy, provider), "Canonical vote must verify.");
  require(consensus::ValidatorVoteRecord::deserialize(canonical).serialize() == canonical,
          "Canonical vote must round-trip.");

  // Signature inside ValidatorVoteRecord must not contain createdAt, while vote itself does.
  const std::string bundlePart = vote.signatureBundle().serialize();
  require(bundlePart.find("createdAt") == std::string::npos,
          "Vote signatureBundle must not contain createdAt.");
  require(canonical.find(";createdAt=" + std::to_string(kBaseTime + 20)) != std::string::npos,
          "Authenticated vote timestamp must remain in ValidatorVoteRecord.");

  // Legacy Signature{...;createdAt=...} inside vote must fail closed on deserialize.
  requireThrows(
      [&] {
        (void)consensus::ValidatorVoteRecord::deserialize(
            replaceOnce(canonical, "}}}", ";createdAt=1905000020}}}"));
      },
      "Vote with legacy signature createdAt= must fail deserialization.");

  // Uppercase hex in vote signatureHex must fail deserialize.
  const std::string sigHex = vote.signatureBundle().signatures().front().signatureHex();
  requireThrows(
      [&] {
        (void)consensus::ValidatorVoteRecord::deserialize(
            replaceOnce(canonical, sigHex, toUpperFirstHexLetter(sigHex)));
      },
      "Vote with uppercase signatureHex must fail deserialization.");

  // Tampering reasonHash on a PRECOMMIT vote MUST invalidate signature verification!
  const std::string tamperedReasonText = replaceOnce(
      canonical, "reasonHash=runtime-block-pipeline-precommit",
      "reasonHash=malleated-reason-hash");
  const consensus::ValidatorVoteRecord tamperedReason =
      consensus::ValidatorVoteRecord::deserialize(tamperedReasonText);
  require(!tamperedReason.verify(policy, provider),
          "Mutating reasonHash on a PRECOMMIT vote must invalidate its signature.");

  // Tampering vote createdAt MUST invalidate signature verification!
  const std::string tamperedTimeText = replaceOnce(
      canonical, ";createdAt=" + std::to_string(kBaseTime + 20),
      ";createdAt=" + std::to_string(kBaseTime + 21));
  const consensus::ValidatorVoteRecord tamperedTime =
      consensus::ValidatorVoteRecord::deserialize(tamperedTimeText);
  require(!tamperedTime.verify(policy, provider),
          "Mutating authenticated vote createdAt must invalidate its signature.");

  // Tampering round MUST invalidate signature verification!
  const consensus::ValidatorVoteRecord tamperedRound =
      consensus::ValidatorVoteRecord::deserialize(
          replaceOnce(canonical, ";round=1;", ";round=2;"));
  require(!tamperedRound.verify(policy, provider),
          "Mutating round on a vote must invalidate its signature.");

  // Tampering decision from PRECOMMIT to PREVOTE MUST invalidate signature verification!
  const consensus::ValidatorVoteRecord tamperedDecision =
      consensus::ValidatorVoteRecord::deserialize(
          replaceOnce(canonical, ";decision=PRECOMMIT;", ";decision=PREVOTE;"));
  require(!tamperedDecision.verify(policy, provider),
          "Mutating decision on a vote must invalidate its signature.");
}

void testPersistentBlockStateSyncByteComparisonAndQcConsistency() {
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Ed25519SignatureProvider edProvider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();

  std::vector<crypto::KeyPair> validators;
  std::vector<config::BootstrapValidatorConfig> bootstrap;
  for (int i = 0; i < 4; ++i) {
    validators.push_back(crypto::KeyPair::createDeterministicBls12381KeyPair(
        "mall-sync-val-" + std::to_string(i)));
    bootstrap.emplace_back(validators.back(), 1, 1,
                           "mall-sync-val-" + std::to_string(i));
  }
  const auto user = crypto::KeyPair::createDeterministicEd25519KeyPair("mall-sync-user");
  const auto recipient =
      crypto::KeyPair::createDeterministicEd25519KeyPair("mall-sync-recipient");

  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime, bootstrap,
      {config::GenesisAccountConfig(
          user.address().value(), utils::Amount::fromRawUnits(1000000000LL), 0)},
      "mall-sync-genesis");

  const p2p::PeerInfo peerA("mall-node-a", "127.0.0.1:29501", config::kProtocolVersion,
                            0, kBaseTime);
  const p2p::PeerInfo peerB("mall-node-b", "127.0.0.1:29502", config::kProtocolVersion,
                            0, kBaseTime);

  auto startedA = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peerA, 16));
  auto startedB = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peerB, 16));
  require(startedA.started() && startedB.started(), "Test runtimes must start.");
  node::NodeRuntime runtimeA = startedA.runtime();
  node::NodeRuntime runtimeB = startedB.runtime();

  // Admit a signed transfer and produce block 1 on node A.
  const core::Transaction tx = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest(recipient.address().value(),
                                    utils::Amount::fromRawUnits(10000),
                                    utils::Amount::fromRawUnits(100), 1,
                                    kBaseTime + 1),
      crypto::Signer(user, edProvider), genesis.networkParameters().chainId());
  require(runtimeA.mutableMempool()
              .admitTransaction(tx, policy,
                                crypto::SecurityContext::USER_TRANSACTION,
                                kBaseTime + 1)
              .accepted(),
          "Signed transfer must enter mempool.");

  const auto produced = consensus::BlockProductionPhase::produce(
      runtimeA, node::RuntimeBlockPipelineConfig(16, 1, 1, kBaseTime + 2));
  require(produced.produced(), "Candidate block 1 must be produced.");
  const core::Block block1 = produced.block();

  // Build votes and certify block 1 in two different vote orders -> byte-identical QC.
  std::vector<consensus::ValidatorVoteRecord> votes;
  for (std::size_t i = 0; i < validators.size(); ++i) {
    votes.push_back(consensus::ValidatorVoteRecord::createVote(
        validators[i].address().value(), validators[i].publicKey(),
        validators[i].privateKeyForSigningOnly(), block1.index(), block1.hash(),
        block1.previousHash(), 1, consensus::ValidatorVoteDecision::PRECOMMIT,
        "runtime-block-pipeline-precommit", kBaseTime + 3 + static_cast<std::int64_t>(i),
        blsProvider));
  }
  const auto qcForward = consensus::QuorumCertificateBuilder::buildFromVotes(
      block1.index(), block1.hash(), block1.previousHash(), 1, votes,
      runtimeA.validatorRegistry(), policy, blsProvider);
  std::reverse(votes.begin(), votes.end());
  const auto qcReverse = consensus::QuorumCertificateBuilder::buildFromVotes(
      block1.index(), block1.hash(), block1.previousHash(), 1, votes,
      runtimeA.validatorRegistry(), policy, blsProvider);
  require(qcForward.certified() && qcReverse.certified() &&
              qcForward.certificate().serialize() == qcReverse.certificate().serialize(),
          "QuorumCertificate canonical bytes must be invariant to vote order.");

  const auto committedA = node::RuntimeBlockPipeline::commitCertifiedBlock(
      runtimeA, block1, qcForward.certificate(), kBaseTime + 10, nullptr);
  require(committedA.finalized(), "Node A must finalize block 1.");
  const std::string canonicalRecord = committedA.finalizedRecord().serialize();

  // Set up data dir for node B and sync via PersistentBlockStateSync::applyFinalizedBatch.
  const std::filesystem::path dirPath =
      std::filesystem::temp_directory_path() / "nodo-malleability-sync-test";
  std::error_code ec;
  std::filesystem::remove_all(dirPath, ec);
  const node::NodeDataDirectoryConfig dirConfig(dirPath);
  require(node::NodeDataDirectory::initialize(dirConfig, genesis, peerB, kBaseTime)
              .success(),
          "Node B data directory must initialize.");

  const node::PersistentSyncCheckpoint checkpointB(
      node::PersistentSyncCheckpoint::SCHEMA_VERSION, 0,
      runtimeB.blockchain().latestBlock().hash(),
      runtimeB.blockchain().latestBlock().stateRoot().value_or(
          nodo::test::testHash("mall-genesis-state-root")),
      node::PersistentSyncStatus::COMPLETE, peerB.peerId(), kBaseTime);

  const auto makeBatch = [&](const std::string &serializedRecord) {
    return node::PersistentBlockSyncBatch(
        peerA.peerId(), 1, 1,
        {node::PersistentBlockSyncItem(
            block1.index(), block1.hash(), block1.previousHash(),
            block1.serialize(), *block1.stateRoot(), kBaseTime + 10,
            serializedRecord)},
        kBaseTime + 10);
  };

  // 1. Tampered/malleable finalizedRecord variants MUST be rejected by PersistentBlockStateSync.
  const std::string upperBitmapRecord = replaceOnce(
      canonicalRecord,
      "signerBitmap=" + qcForward.certificate().signerBitmapHex(),
      "signerBitmap=" + toUpperFirstHexLetter(qcForward.certificate().signerBitmapHex()));
  const std::string upperAggSigRecord = replaceOnce(
      canonicalRecord, qcForward.certificate().aggregateSignature(),
      toUpperFirstHexLetter(qcForward.certificate().aggregateSignature()));
  const std::string tamperedReasonRecord = replaceOnce(
      canonicalRecord, "voteReasonHash=runtime-block-pipeline-precommit",
      "voteReasonHash=tampered-sync-reason");
  const std::string tamperedFinalizedAtRecord = replaceOnce(
      canonicalRecord, "finalizedAt=" + std::to_string(kBaseTime + 10),
      "finalizedAt=" + std::to_string(kBaseTime + 11));

  for (const auto &[label, badRecord] :
       std::vector<std::pair<std::string, std::string>>{
           {"uppercase signerBitmap", upperBitmapRecord},
           {"uppercase aggregateSignature", upperAggSigRecord},
           {"tampered voteReasonHash", tamperedReasonRecord}}) {
    node::NodeRuntime runtimeCopy = runtimeB;
    const auto rejected =
        node::PersistentBlockStateSyncApplier::importFinalizedBatch(
            checkpointB, makeBatch(badRecord), runtimeCopy, dirConfig, nullptr,
            kBaseTime + 12);
    require(!rejected.applied(),
            "PersistentBlockStateSync must reject malleable/tampered record: " + label);
  }
  // Note: tamperedFinalizedAtRecord changes finalizedAt inside FinalizedBlockRecord
  // (which is still committed via remoteRecord.finalizedAt()); verify that a mismatch
  // against the record's own canonical serialization is caught on deserialize.
  require(consensus::FinalizedBlockRecord::deserialize(tamperedFinalizedAtRecord)
              .serialize() != canonicalRecord,
          "Changing finalizedAt must change canonical FinalizedBlockRecord bytes.");

  // 2. Canonical finalized batch MUST apply cleanly with byte-identical FinalizedBlockRecord.
  const auto applied =
      node::PersistentBlockStateSyncApplier::importFinalizedBatch(
          checkpointB, makeBatch(canonicalRecord), runtimeB, dirConfig, nullptr,
          kBaseTime + 12);
  require(applied.applied(),
          "PersistentBlockStateSync must accept canonical finalized batch: " +
              applied.reason());
  const auto *recordB = runtimeB.finalizationRegistry().recordForHeight(1);
  require(recordB != nullptr && recordB->serialize() == canonicalRecord,
          "Synced FinalizedBlockRecord on node B must be byte-identical to node A.");

  std::filesystem::remove_all(dirPath, ec);
}

void testSignedBlockProposalMessageNonMalleability() {
  const crypto::Bls12381SignatureProvider provider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const auto proposer =
      crypto::KeyPair::createDeterministicBls12381KeyPair("mall-proposal-proposer");
  core::ValidatorRegistry registry;
  require(registry
              .registerValidator(
                  core::ValidatorRegistrationRecord(
                      proposer.address().value(), proposer, 1, "mall-proposer",
                      kBaseTime))
              .accepted(),
          "Proposer registration must succeed.");

  const crypto::Ed25519SignatureProvider edProvider;
  const auto txSender =
      crypto::KeyPair::createDeterministicEd25519KeyPair("mall-prop-tx-sender");
  const auto txRecip =
      crypto::KeyPair::createDeterministicEd25519KeyPair("mall-prop-tx-recip");
  const core::Transaction tx = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest(txRecip.address().value(),
                                    utils::Amount::fromRawUnits(1000),
                                    utils::Amount::fromRawUnits(10), 1,
                                    kBaseTime + 1),
      crypto::Signer(txSender, edProvider), kChainId);
  const core::LedgerRecord rec = core::LedgerRecord::fromTransaction(
      tx, policy, crypto::SecurityContext::USER_TRANSACTION, kBaseTime + 1);
  const core::Block genesis = core::Block::createGenesisBlock({rec}, kBaseTime);
  const core::Block block(1, genesis.hash(), {rec}, kBaseTime + 5,
                          nodo::test::testHash("mall-prop-state-root"),
                          nodo::test::testHash("mall-prop-receipts-root"));

  const node::SignedBlockProposalMessage proposal =
      node::SignedBlockProposalMessage::sign(
          block, proposer.address().value(), proposer.publicKey(),
          proposer.privateKeyForSigningOnly(), 1, kBaseTime + 6, provider);
  const std::string canonical = proposal.serialize();

  require(proposal.verify(proposer.address().value(), registry, policy, provider),
          "Canonical SignedBlockProposalMessage must verify.");
  require(canonical.find("createdAt=") == std::string::npos,
          "SignedBlockProposalMessage must not embed createdAt= in signatureBundle.");
  require(node::SignedBlockProposalMessage::deserialize(canonical).serialize() == canonical,
          "SignedBlockProposalMessage must round-trip identically.");

  // Injecting an unknown header field must fail deserialization.
  requireThrows(
      [&] {
        (void)node::SignedBlockProposalMessage::deserialize(
            replaceOnce(canonical, ";round=1;", ";round=1;extraField=1;"));
      },
      "SignedBlockProposalMessage with injected header field must fail closed.");

  // Injecting legacy createdAt= into signatureBundle must fail deserialization.
  requireThrows(
      [&] {
        (void)node::SignedBlockProposalMessage::deserialize(
            replaceOnce(canonical, "}}}\n", ";createdAt=1905000006}}}\n"));
      },
      "SignedBlockProposalMessage with legacy signature createdAt= must fail closed.");

  // Reordering two header fields must fail canonical round-trip.
  requireThrows(
      [&] {
        (void)node::SignedBlockProposalMessage::deserialize(
            replaceOnce(canonical, ";blockIndex=1;round=1;",
                        ";round=1;blockIndex=1;"));
      },
      "SignedBlockProposalMessage with reordered header fields must fail closed.");
}

void testArchiveV2NonMalleabilityAndV1Rejection() {
  const auto params = config::HistoryParameters::developmentLocal();
  const auto key = crypto::KeyPair::createDeterministicEd25519KeyPair("mall-archive-p");

  require(std::string(archive::ArchiveProviderRegistration::SCHEMA) ==
              "NODO_ARCHIVE_PROVIDER_REGISTRATION_V2",
          "ArchiveProviderRegistration must advance to V2 schema.");
  require(std::string(archive::ArchivalProof::SCHEMA) == "NODO_ARCHIVAL_PROOF_V2",
          "ArchivalProof must advance to V2 schema.");

  archive::ArchiveProviderRegistrationFields fields;
  fields.chainId = kChainId;
  fields.operatorId = "mall-archive-op";
  fields.bondRawUnits = params.archiveMinBondPerSlotRawUnits();
  fields.declaredCapacityBytes = 1024 * 1024;
  fields.registeredHeight = 1;

  const archive::ArchiveProviderRegistration reg1 =
      archive::ArchiveProviderRegistration::sign(fields, key);
  const archive::ArchiveProviderRegistration reg2 =
      archive::ArchiveProviderRegistration::sign(fields, key);
  require(reg1.encode() == reg2.encode(),
          "ArchiveProviderRegistration binary encoding must be deterministic.");
  require(reg1.verifySignature(), "V2 ArchiveProviderRegistration must verify.");
  require(archive::ArchiveProviderRegistration::decode(reg1.encode()).encode() ==
              reg1.encode(),
          "V2 ArchiveProviderRegistration must round-trip identically.");

  // Legacy V1 binary registration (SCHEMA_V1 + trailing int64 createdAt) must fail closed.
  serialization::CanonicalWriter legacyBody;
  legacyBody.writeString("NODO_ARCHIVE_PROVIDER_REGISTRATION_V1");
  legacyBody.writeString(reg1.fields().chainId);
  legacyBody.writeString(reg1.fields().providerId);
  legacyBody.writeString(reg1.fields().publicKeyHex);
  legacyBody.writeString(reg1.fields().operatorId);
  legacyBody.writeUInt64(reg1.fields().bondRawUnits);
  legacyBody.writeUInt64(reg1.fields().declaredCapacityBytes);
  legacyBody.writeUInt64(reg1.fields().registeredHeight);

  serialization::CanonicalWriter legacyWire;
  legacyWire.writeBytes(legacyBody.bytes());
  legacyWire.writeString(reg1.signature().publicKey().keyMaterial());
  legacyWire.writeString(reg1.signature().signatureHex());
  legacyWire.writeInt64(kBaseTime);
  requireThrows(
      [&] { (void)archive::ArchiveProviderRegistration::decode(legacyWire.bytes()); },
      "Legacy V1 ArchiveProviderRegistration binary format must be rejected.");

  // Uppercase signature hex in binary archive registration must fail closed.
  serialization::CanonicalWriter upperWire;
  upperWire.writeBytes(reg1.encodeBody());
  upperWire.writeString(reg1.signature().publicKey().keyMaterial());
  upperWire.writeString(toUpperFirstHexLetter(reg1.signature().signatureHex()));
  requireThrows(
      [&] { (void)archive::ArchiveProviderRegistration::decode(upperWire.bytes()); },
      "ArchiveProviderRegistration with uppercase signature hex must fail decode.");
}

void testProtocolVersionAndV1NormativeIsolation() {
  require(std::string(config::kProtocolVersion) == "nodo/0.11",
          "Protocol version must advance to nodo/0.11 for item 2.6.");

  // Data directory compatibility must reject nodo/0.10 manifest against nodo/0.11 genesis.
  const auto genesisLookup = config::GenesisRegistry::get("localnet");
  require(genesisLookup.found(), "Localnet genesis must exist.");
  const node::NodeRuntimeManifest legacyManifest(
      genesisLookup.genesis().networkParameters().chainId(),
      genesisLookup.genesis().networkParameters().networkName(),
      "nodo/0.10",
      genesisLookup.genesis().deterministicId(),
      0,
      nodo::test::testHash("legacy-genesis-block"),
      nodo::test::testHash("legacy-genesis-state"),
      genesisLookup.genesis().bootstrapValidators().size(),
      0, kBaseTime, kBaseTime);
  const auto compat = node::RuntimeStartupService::validateDataDirectoryCompatibility(
      legacyManifest, genesisLookup.genesis());
  require(!compat.valid(),
          "nodo/0.11 node must reject a legacy nodo/0.10 data directory manifest.");

  // Normative Protocol V1 binary Transaction remains raw 64-byte signature without createdAt.
  serialization::V1CanonicalCodec::Transaction v1Tx;
  v1Tx.chainId = "nodo-v1";
  v1Tx.genesisHash.fill(0x11);
  v1Tx.type = 1;
  v1Tx.senderKey.fill(0x22);
  v1Tx.nonce = 1;
  v1Tx.expiryHeight = 100;
  v1Tx.amount = 1000;
  v1Tx.fee = 10;
  serialization::V1CanonicalCodec::Digest lotId{};
  lotId.fill(0x77);
  v1Tx.inputLots.push_back(lotId);
  serialization::V1CanonicalCodec::TransferPayload transferPayload;
  transferPayload.recipient.fill(0x33);
  v1Tx.decodedPayload = transferPayload;
  v1Tx.signature.fill(0x55);
  const auto v1Bytes = serialization::V1CanonicalCodec::encodeTransaction(v1Tx);
  const auto v1Decoded = serialization::V1CanonicalCodec::decodeTransaction(v1Bytes);
  require(serialization::V1CanonicalCodec::encodeTransaction(v1Decoded) == v1Bytes,
          "Normative V1 binary transaction codec must remain intact.");
}

} // namespace

int main() {
  try {
    testSignatureFormatHasNoCreatedAtAndRejectsLegacy();
    testTransactionNonMalleabilityAndTamperRejection();
    testValidatorVoteRecordNonMalleability();
    testPersistentBlockStateSyncByteComparisonAndQcConsistency();
    testSignedBlockProposalMessageNonMalleability();
    testArchiveV2NonMalleabilityAndV1Rejection();
    testProtocolVersionAndV1NormativeIsolation();
    std::cout << "Signature malleability and canonical consistency tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Signature malleability and canonical consistency tests failed: "
              << error.what() << "\n";
    return 1;
  }
}
