#include "../common/ProposerEquivocationFixtures.hpp"
#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "economics/StakeAccount.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/AccountabilityWindow.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/FinalizedSlashingEvidenceAudit.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/StakingRegistry.hpp"

#include "config/NetworkParameters.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/SignatureProvider.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900000000LL;
using nodo::test::require;

class TestBlsSignatureProvider final : public crypto::SignatureProvider {
public:
  crypto::CryptoAlgorithm algorithm() const override {
    return crypto::CryptoAlgorithm::BLS12_381;
  }

  crypto::Signature sign(const std::string &,
                         const crypto::PublicKey &publicKey,
                         const crypto::PrivateKey &,
                         crypto::SigningDomain domain) const override {
    return crypto::Signature(crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
                             domain, algorithm(), publicKey,
                             std::string(192, 'c'));
  }

  crypto::SignatureVerificationResult
  verify(const std::string &message,
         const crypto::Signature &signature) const override {
    return !message.empty() && signature.isValid() &&
                   signature.algorithm() == algorithm()
               ? crypto::SignatureVerificationResult::valid()
               : crypto::SignatureVerificationResult::invalid(
                     "Invalid deterministic test signature.");
  }
};

crypto::KeyPair validatorKey() {
  return crypto::KeyPair::createDeterministicBls12381KeyPair(
      "canonical-slashing-validator");
}

consensus::DoubleVoteEvidence
evidenceFor(const crypto::KeyPair &key,
            const TestBlsSignatureProvider &provider) {
  const auto makeVote = [&](const std::string &blockHash) {
    return consensus::ValidatorVoteRecord::createVote(
        key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
        1, nodo::test::testHash(blockHash),
        nodo::test::testHash("previous-block"), 1,
        consensus::ValidatorVoteDecision::PRECOMMIT,
        kTimestamp + 1, provider);
  };
  return consensus::DoubleVoteEvidence(makeVote("block-a"), makeVote("block-b"),
                                       kTimestamp + 2);
}

void testHistoricalDoubleVoteRuleIsRestrictedToHistoricalReplay() {
  using Step = consensus::ValidatorVoteDecision;
  const auto key = validatorKey();
  const crypto::Bls12381SignatureProvider provider;
  const auto vote = [&](Step step) {
    return consensus::ValidatorVoteRecord::createVote(
        key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
        1, nodo::test::testHash("same-block"), nodo::test::testHash("parent"), 1,
        step, kTimestamp + 1, provider);
  };
  const consensus::DoubleVoteEvidence pair(vote(Step::PREVOTE), vote(Step::PRECOMMIT),
                                            kTimestamp + 2);
  require(!pair.isConflictPair(), "Different phases are separate signing slots.");
  const auto record = core::LedgerRecord::fromSlashingEvidencePayload(
      pair.evidenceId(), pair.encode(), kTimestamp + 3);
  for (bool legacy : {false, true}) {
    core::ValidatorRegistry validators;
    require(validators.registerValidator(
                {key.address().value(), key, 1, "profile", kTimestamp}).accepted(),
            "Register historical validator.");
    core::ValidatorSetHistory history;
    require(history.recordSet(1, validators), "Register historical set.");
    consensus::ValidatorPenaltyLedger ledger;
    auto staking = legacy ? node::StakingRegistry::historical() : node::StakingRegistry{};
    staking.setAccount(key.address().value(),
                       economics::StakeAccount(key.address().value(), utils::Amount::fromRawUnits(
                           core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS)));
    bool applied = false;
    try {
      node::CanonicalSlashingTransition::applyEvidenceRecords(
          {record}, 2, kTimestamp + 3, history, config::NetworkParameters::developmentLocal(),
          nodo::test::testHash("genesis"), crypto::CryptoPolicy::developmentPolicy(),
          provider, ledger, validators, staking);
      applied = true;
    } catch (const std::invalid_argument &) {
    }
    require(applied == legacy && ledger.containsEvidence(pair.evidenceId()) == legacy,
            "Only historical replay may apply the original cross-phase rule.");
  }
}

void testAppliesVerifiedEvidenceOnce() {
  const crypto::KeyPair key = validatorKey();
  const TestBlsSignatureProvider provider;
  const consensus::DoubleVoteEvidence evidence = evidenceFor(key, provider);

  core::ValidatorRegistry validators;
  const core::ValidatorRegistrationRecord registration(
      key.address().value(), key, 1, "canonical-slashing-validator",
      kTimestamp);
  require(validators.registerValidator(registration).success(),
          "Test validator must register.");

  core::ValidatorSetHistory history;
  require(history.recordSet(1, validators),
          "Historical validator set must be recorded.");

  consensus::ValidatorPenaltyLedger ledger;
  node::StakingRegistry staking;
  staking.setAccount(
      key.address().value(),
      economics::StakeAccount(
          key.address().value(),
          utils::Amount::fromRawUnits(static_cast<std::int64_t>(
              core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS))));
  const core::LedgerRecord record =
      node::CanonicalSlashingTransition::buildEvidenceRecord(evidence,
                                                             kTimestamp + 3);
  const core::LedgerRecord restored =
      core::LedgerRecord::decode(record.encode());
  require(restored.encode() == record.encode(),
          "Slashing evidence ledger records must round-trip canonically.");
  node::CanonicalSlashingTransition::applyEvidenceRecords(
      {record}, 2, kTimestamp + 3, history,
      config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
      crypto::CryptoPolicy::developmentPolicy(), provider, ledger, validators,
      staking);

  require(ledger.size() == 1 && ledger.containsEvidence(evidence.evidenceId()),
          "Verified evidence must create one canonical penalty.");
  const core::ValidatorRegistryEntry *entry =
      validators.entryForAddress(key.address().value());
  require(entry != nullptr && entry->jailed(),
          "Double-voting validator must be jailed.");
  const economics::StakeAccount *stakeAccount =
      staking.accountFor(key.address().value());
  require(stakeAccount != nullptr && stakeAccount->jailed() &&
              stakeAccount->slashedAmount().rawUnits() == 50000,
          "Double-voting validator must be slashed and jailed in staking.");

  bool duplicateRejected = false;
  try {
    node::CanonicalSlashingTransition::applyEvidenceRecords(
        {record}, 3, kTimestamp + 4, history,
        config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(), provider, ledger, validators,
        staking);
  } catch (const std::invalid_argument &) {
    duplicateRejected = true;
  }
  require(duplicateRejected,
          "The same evidence must not produce a second penalty.");
}

consensus::ProposerEquivocationEvidence
proposerEvidenceFor(const crypto::KeyPair &key,
                    const crypto::SignatureProvider &provider) {
  const auto parent = nodo::test::testHash("previous-proposal-block");
  const auto firstBlock = nodo::test::maxSizeProposalBlock(parent, kTimestamp + 4, 'a');
  const auto secondBlock = nodo::test::maxSizeProposalBlock(parent, kTimestamp + 5, 'b');
  const node::SignedBlockProposalMessage firstProposal =
      node::SignedBlockProposalMessage::sign(
          firstBlock, key.address().value(), key.publicKey(),
          key.privateKeyForSigningOnly(), 1, kTimestamp + 6, provider, nodo::test::testHash("genesis"));
  const node::SignedBlockProposalMessage secondProposal =
      node::SignedBlockProposalMessage::sign(
          secondBlock, key.address().value(), key.publicKey(),
          key.privateKeyForSigningOnly(), 1, kTimestamp + 7, provider, nodo::test::testHash("genesis"));
  return consensus::ProposerEquivocationEvidence(
      firstProposal.signedHeader(), secondProposal.signedHeader(),
      kTimestamp + 8);
}

void testAppliesProposerEquivocationAsTombstoneAndStakeSlash() {
  const crypto::KeyPair key = validatorKey();
  const crypto::Bls12381SignatureProvider provider;
  const consensus::ProposerEquivocationEvidence evidence =
      proposerEvidenceFor(key, provider);

  core::ValidatorRegistry validators;
  const core::ValidatorRegistrationRecord registration(
      key.address().value(), key, 1,
      "canonical-proposer-equivocation-validator", kTimestamp);
  require(validators.registerValidator(registration).success(),
          "Test proposer must register.");

  core::ValidatorSetHistory history;
  require(history.recordSet(1, validators),
          "Historical proposer validator set must be recorded.");
  require(!consensus::SlashingEvidenceVerifier::verifyProposerEquivocationForHistory(
               evidence, 1, history, config::NetworkParameters::developmentLocal().chainId(),
               nodo::test::testHash("foreign-genesis"),
               crypto::CryptoPolicy::developmentPolicy(), provider).accepted(),
          "an intact proof from another genesis must be rejected");

  consensus::ValidatorPenaltyLedger ledger;
  node::StakingRegistry staking;
  staking.setAccount(
      key.address().value(),
      economics::StakeAccount(
          key.address().value(),
          utils::Amount::fromRawUnits(static_cast<std::int64_t>(
              core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS))));

  const core::LedgerRecord record =
      node::CanonicalSlashingTransition::buildEvidenceRecord(evidence,
                                                             kTimestamp + 9);
  auto forgedHeader = evidence.firstHeader();
  forgedHeader.signature = evidence.secondHeader().signature;
  const auto forgedRecord = node::CanonicalSlashingTransition::buildEvidenceRecord(
      consensus::ProposerEquivocationEvidence(forgedHeader, evidence.secondHeader(),
                                               evidence.detectedAt()),
      kTimestamp + 9);
  bool rejected = false;
  try {
    node::CanonicalSlashingTransition::applyEvidenceRecords(
        {forgedRecord}, 2, kTimestamp + 9, history,
        config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(), provider, ledger, validators, staking);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected && ledger.size() == 0,
          "an invalid proposer signature must never apply a penalty");

  const core::Block incorporating(2, nodo::test::testHash("inclusion-parent"),
                                 {record}, kTimestamp + 9);
  const auto restored = core::Block::decode(incorporating.encode());
  const auto embedded = node::CanonicalSlashingTransition::proposerEquivocationEvidenceFromBlock(restored);
  require(embedded.size() == 1 && embedded.front().encode() == evidence.encode(),
          "evidence from maximum blocks must fit and survive block replay");
  node::CanonicalSlashingTransition::applyBlockEvidence(
      restored, history,
      config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
      crypto::CryptoPolicy::developmentPolicy(), provider, ledger, validators,
      staking);

  require(ledger.size() == 1 &&
              ledger.validatorIsTombstoned(key.address().value()),
          "Proposer equivocation must create one tombstone penalty.");
  const core::ValidatorRegistryEntry *entry =
      validators.entryForAddress(key.address().value());
  require(entry != nullptr && entry->exited(),
          "Equivocating proposer must be removed from consensus.");
  const economics::StakeAccount *stakeAccount =
      staking.accountFor(key.address().value());
  require(stakeAccount != nullptr && stakeAccount->tombstoned() &&
              stakeAccount->slashedAmount().rawUnits() == 100000,
          "Equivocating proposer must be tombstoned and partially slashed.");
}

void testHistoricalKeyRemainsSlashableAfterRotation() {
  const crypto::KeyPair oldKey = validatorKey();
  const crypto::KeyPair newKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair(
          "canonical-slashing-rotated-key");
  const TestBlsSignatureProvider provider;
  const auto evidence = evidenceFor(oldKey, provider);
  const std::string oldAddress = oldKey.address().value();
  const std::string newAddress = newKey.address().value();

  core::ValidatorRegistry validators;
  require(validators.registerValidator(core::ValidatorRegistrationRecord(
              oldAddress, oldKey, 1, "rotating", kTimestamp))
              .success(),
          "Original validator must register.");
  core::ValidatorSetHistory history;
  require(history.recordSet(1, validators), "Original voting set is required.");

  node::StakingRegistry staking;
  staking.setAccount(oldAddress, economics::StakeAccount(
                                     oldAddress,
                                     utils::Amount::fromRawUnits(1'000'000)));
  require(validators.rotateValidatorKey(
              oldAddress,
              core::ValidatorRegistrationRecord(newAddress, newKey,
                                                3, "rotated", kTimestamp + 1),
              kTimestamp + 1)
              .success(),
          "Validator key must rotate.");
  staking.rotateValidatorAddress(oldAddress, newAddress, oldAddress, 2,
                                 nodo::test::testHash("rotation-tx"));
  require(staking.currentAddressFor(oldAddress) == newAddress &&
              staking.isValid(),
          "Rotated stake must retain a canonical predecessor mapping.");
  staking = node::StakingDomainCodec::decode(
      node::StakingDomainCodec::encode(staking));
  require(staking.currentAddressFor(oldAddress) == newAddress,
          "Rotation liability must survive canonical persistence.");

  consensus::ValidatorPenaltyLedger ledger;
  const auto record = node::CanonicalSlashingTransition::buildEvidenceRecord(
      evidence, kTimestamp + 3);
  node::CanonicalSlashingTransition::applyEvidenceRecords(
      {record}, 3, kTimestamp + 3, history,
      config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
      crypto::CryptoPolicy::developmentPolicy(), provider, ledger, validators,
      staking);
  const auto *account = staking.accountFor(newAddress);
  require(account != nullptr && account->jailed() &&
              account->slashedAmount().rawUnits() == 50'000 &&
              validators.entryForAddress(newAddress)->jailed(),
          "Evidence against the old key must slash and jail its successor.");
  const core::Block finalized(3, nodo::test::testHash("previous-rotated-block"), {record},
                              kTimestamp + 3, nodo::test::repeatedHash('a'),
                              nodo::test::repeatedHash('b'));
  require(node::FinalizedSlashingEvidenceAudit::auditBlockEffects(
              finalized, ledger, validators, staking)
              .passed(),
          "Finalized evidence audit must follow the rotated staking key.");
}

void testExpiredEvidenceCannotBeFinalized() {
  const crypto::KeyPair key = validatorKey();
  const TestBlsSignatureProvider provider;
  const auto evidence = evidenceFor(key, provider);
  core::ValidatorRegistry validators;
  require(validators.registerValidator(core::ValidatorRegistrationRecord(
              key.address().value(), key, 1, "expiry", kTimestamp))
              .success(),
          "Expiry fixture requires a validator.");
  core::ValidatorSetHistory history;
  require(history.recordSet(1, validators), "Expiry fixture requires history.");
  node::StakingRegistry staking;
  staking.setAccount(key.address().value(), economics::StakeAccount(
                                                key.address().value(),
                                                utils::Amount::fromRawUnits(
                                                    1'000'000)));
  consensus::ValidatorPenaltyLedger ledger;
  const auto record = node::CanonicalSlashingTransition::buildEvidenceRecord(
      evidence, kTimestamp + 3);
  bool rejected = false;
  try {
    node::CanonicalSlashingTransition::applyEvidenceRecords(
        {record}, node::AccountabilityWindow::kEvidenceMaxAgeBlocks + 2,
        kTimestamp + 3, history,
        config::NetworkParameters::developmentLocal(), nodo::test::testHash("genesis"),
        crypto::CryptoPolicy::developmentPolicy(), provider, ledger,
        validators, staking);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected && ledger.size() == 0,
          "Evidence older than the fixed height window must be rejected.");
}

} // namespace

int main() {
  try {
    testAppliesVerifiedEvidenceOnce();
    testHistoricalDoubleVoteRuleIsRestrictedToHistoricalReplay();
    testAppliesProposerEquivocationAsTombstoneAndStakeSlash();
    testHistoricalKeyRemainsSlashableAfterRotation();
    testExpiredEvidenceCannotBeFinalized();
    std::cout << "Canonical slashing transition tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Canonical slashing transition tests FAILED: " << error.what()
              << "\n";
    return 1;
  }
}
