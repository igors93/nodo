#include "../common/TestFramework.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "core/TransactionPayload.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "node/StakingRegistry.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/ValidatorStakeWeightUpdater.hpp"
#include "core/AccountStateView.hpp"
#include "mempool/Mempool.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::core::Transaction;
using nodo::core::TransactionBuilder;
using nodo::core::TransactionBuildRequest;
using nodo::core::TransactionType;
using nodo::core::ValidatorKeyRotationPayload;
using nodo::core::ValidatorRegistrationRecord;
using nodo::core::ValidatorRegistry;
using nodo::core::ValidatorRegistryUpdateStatus;
using nodo::crypto::AddressDerivation;
using nodo::crypto::Bls12381SignatureProvider;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::KeyPair;
using nodo::crypto::Signer;
using nodo::node::StakingRegistry;
using nodo::utils::Amount;

constexpr std::int64_t kNow = 1900000000;
using nodo::test::require;

ValidatorRegistrationRecord recordFor(const KeyPair &key,
                                      std::uint64_t activationEpoch,
                                      const std::string &metadataHash,
                                      std::int64_t timestamp) {
  return ValidatorRegistrationRecord(
      AddressDerivation::deriveFromPublicKey(key.publicKey()).value(),
      key, activationEpoch, metadataHash, timestamp);
}

void testValidatorKeyRotationPayloadRoundTrip() {
  const KeyPair oldKey =
      KeyPair::createDeterministicBls12381KeyPair("old-validator");
  const KeyPair newKey =
      KeyPair::createDeterministicBls12381KeyPair("new-validator");
  const std::string oldAddress =
      AddressDerivation::deriveFromPublicKey(oldKey.publicKey()).value();

  const ValidatorKeyRotationPayload payload(oldAddress, newKey.publicKey(),
                                            nodo::core::ValidatorMetadataId{"rotation-metadata"}, 7,
                                            nodo::core::RotationReasonId{"operator-approved-rotation"},
                                            Bls12381SignatureProvider::createProofOfPossession(
                                                newKey.publicKey(), newKey.privateKeyForSigningOnly()));

  require(payload.isValid(), "Rotation payload should be valid.");
  require(
      payload.newValidatorAddress() ==
          AddressDerivation::deriveFromPublicKey(newKey.publicKey()).value(),
      "Rotation payload should derive the new validator address.");

  const ValidatorKeyRotationPayload decoded =
      ValidatorKeyRotationPayload::decode(payload.encode());
  require(decoded.metadataId().wire == "rotation-metadata" &&
              decoded.rotationReasonId().wire == "operator-approved-rotation",
          "Rotation identifiers must remain separate from each other and from hashes.");
  require(decoded.encode() == payload.encode(),
          "Rotation payload should serialize canonically.");
}

void testValidatorRegistryRotatesKeyAndPreservesOwnerStakeAndStatus() {
  const KeyPair oldKey =
      KeyPair::createDeterministicBls12381KeyPair("registry-old");
  const KeyPair newKey =
      KeyPair::createDeterministicBls12381KeyPair("registry-new");
  const std::string owner = "owner-address";

  ValidatorRegistry registry;
  const auto registered = registry.registerValidator(
      recordFor(oldKey, 1, "old-metadata", kNow),
      ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS, owner);
  require(registered.accepted(), "Original validator should register.");

  const auto rotated = registry.rotateValidatorKey(
      registered.entry().registrationRecord().validatorAddress(),
      recordFor(newKey, 2, "new-metadata", kNow + 10), kNow + 10);

  require(rotated.status() == ValidatorRegistryUpdateStatus::KEY_ROTATED,
          "Registry should report key rotation.");
  require(!registry.hasValidator(
              registered.entry().registrationRecord().validatorAddress()),
          "Old validator address should leave the active registry map.");
  require(registry.hasValidator(
              rotated.entry().registrationRecord().validatorAddress()),
          "New validator address should enter the registry map.");
  require(rotated.entry().ownerAddress() == owner,
          "Rotation must preserve owner address.");
  require(rotated.entry().stakeAmount() ==
              ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS,
          "Rotation must preserve validator stake.");
  require(registry.isValid(), "Registry should remain valid after rotation.");
}

void testStakingRegistryRotatesValidatorAddress() {
  StakingRegistry staking;
  staking.deposit("owner-a", "validator-old", Amount::fromRawUnits(2'000'000),
                  10, false, nodo::test::testHash("tx-deposit"));
  const std::uint64_t activation =
      nodo::node::ValidatorSetSchedule::activationHeight(10);
  staking.activatePending(activation);

  staking.rotateValidatorAddress("validator-old", "validator-new", "owner-a",
                                 activation + 1, nodo::test::testHash("tx-rotate"));

  require(!staking.hasAccount("validator-old"),
          "Old validator stake account should be removed.");
  require(staking.hasAccount("validator-new"),
          "New validator stake account should exist.");
  require(staking.activeStake("owner-a", "validator-new").rawUnits() ==
              2'000'000,
          "Owner active stake should move to the new validator address.");
  require(staking.activeStake("owner-a", "validator-old").isZero(),
          "Old validator address should no longer own active stake.");
  require(staking.isValid(),
          "Staking registry should remain valid after rotation.");
}

void testBuilderCreatesSignedValidatorKeyRotationTransaction() {
  const KeyPair ownerKey =
      KeyPair::createDeterministicEd25519KeyPair("owner-key");
  const KeyPair oldValidatorKey =
      KeyPair::createDeterministicBls12381KeyPair("builder-old-validator");
  const KeyPair newValidatorKey =
      KeyPair::createDeterministicBls12381KeyPair("builder-new-validator");
  const Ed25519SignatureProvider provider;
  const Signer signer(ownerKey, provider);
  const std::string oldAddress =
      AddressDerivation::deriveFromPublicKey(oldValidatorKey.publicKey())
          .value();

  const Transaction tx = TransactionBuilder::buildSignedValidatorKeyRotation(
      TransactionBuildRequest(oldAddress, Amount(), Amount::fromRawUnits(10'000),
                              1, kNow),
      newValidatorKey.publicKey(), nodo::core::ValidatorMetadataId{"rotation-metadata"}, 4, nodo::core::RotationReasonId{"operator-approved"},
      Bls12381SignatureProvider::createProofOfPossession(
          newValidatorKey.publicKey(), newValidatorKey.privateKeyForSigningOnly()),
      signer, "chain-test");

  require(tx.type() == TransactionType::VALIDATOR_KEY_ROTATE,
          "Transaction type should be VALIDATOR_KEY_ROTATE.");
  require(tx.toAddress() == oldAddress,
          "Rotation transaction target should be old validator address.");
  const ValidatorKeyRotationPayload payload =
      ValidatorKeyRotationPayload::decode(tx.data());
  require(
      payload.newValidatorAddress() ==
          AddressDerivation::deriveFromPublicKey(newValidatorKey.publicKey())
              .value(),
      "Signed transaction should carry the new validator public key.");
  require(tx.hasSignatureBundle(),
          "Rotation transaction should be signed by owner key.");
}

void testAdmissionReservesSupersededValidatorKeys() {
  const auto owner = KeyPair::createDeterministicEd25519KeyPair("rotation-owner");
  const Ed25519SignatureProvider provider;
  const Signer signer(owner, provider);
  const auto oldKey = KeyPair::createDeterministicBls12381KeyPair("rotation-old");
  const auto current = KeyPair::createDeterministicBls12381KeyPair("rotation-current");
  const auto fresh = KeyPair::createDeterministicBls12381KeyPair("rotation-fresh");
  const auto oldAddress = oldKey.address().value();
  const auto currentAddress = current.address().value();
  constexpr auto minimum = ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS;
  const auto stake = Amount::fromRawUnits(minimum);
  const auto activation = nodo::node::ValidatorSetSchedule::activationHeight(1);
  const auto rotationEpoch = nodo::node::ValidatorSetSchedule::activationEpoch(activation + 1);
  ValidatorRegistry validators;
  require(validators.registerValidator(recordFor(oldKey, 1, "old", kNow),
                                       minimum, signer.address()).accepted(),
          "Original validator should register.");
  const auto rotated = validators.rotateValidatorKey(
      oldAddress, recordFor(current, rotationEpoch, "current", kNow + 1), kNow + 1);
  require(rotated.success(),
          "Validator should rotate to its current key.");
  StakingRegistry staking;
  staking.deposit(signer.address(), oldAddress, stake, 1, false,
                  nodo::test::testHash("admission-deposit"));
  staking.activatePending(activation);
  staking.rotateValidatorAddress(oldAddress, currentAddress, signer.address(),
                                 activation + 1, nodo::test::testHash("admission-rotate"));
  const auto restored = StakingRegistry::decode(staking.encode());
  require(!validators.hasValidator(oldAddress) && !restored.hasAccount(oldAddress) &&
              restored.isSupersededAddress(oldAddress),
          "Only the staking history should reserve the old key after reload.");

  const nodo::core::AccountStateView accounts;
  const nodo::mempool::Mempool mempool;
  const nodo::node::GovernanceExecutor governance;
  const nodo::node::TransactionAdmissionContext context(
      accounts, mempool, restored, validators, governance, activation + 2, kNow + 2);
  const auto checkTarget = [&](const KeyPair &target, bool allowed) {
    const auto proof = Bls12381SignatureProvider::createProofOfPossession(
        target.publicKey(), target.privateKeyForSigningOnly());
    const auto fee = Amount::fromRawUnits(10'000);
    const nodo::core::ValidatorMetadataId metadata{"target"};
    const auto registration = TransactionBuilder::buildSignedValidatorRegistration(
        TransactionBuildRequest(target.address().value(), stake, fee, 1, kNow + 2),
        target.publicKey(), metadata, proof, signer, "chain-test");
    const auto rotation = TransactionBuilder::buildSignedValidatorKeyRotation(
        TransactionBuildRequest(currentAddress, Amount(), fee, 1, kNow + 2),
        target.publicKey(), metadata,
        nodo::node::ValidatorSetSchedule::activationEpoch(context.nextBlockHeight()),
        nodo::core::RotationReasonId{"replacement"}, proof, signer, "chain-test");
    std::string reason;
    require(nodo::node::TransactionAdmissionPolicy::checkDomainRules(
                registration, context, reason) == allowed,
            "Registration must accept fresh keys and reject superseded keys.");
    require(nodo::node::TransactionAdmissionPolicy::checkDomainRules(
                rotation, context, reason) == allowed,
            "Rotation must accept fresh keys and reject superseded keys.");
  };
  checkTarget(fresh, true);
  checkTarget(oldKey, false);
}

void testDepositToSupersededAddressRejectedAcrossRotationChainAndReload() {
  // R04: deposit at A -> activate -> rotate A -> B -> deposit at A must fail
  // without mutating state; deposit at B succeeds; rotate B -> C -> deposits at
  // A and B fail, deposit at C succeeds, encode/decode reload preserves chain
  // and historical liability resolution.
  StakingRegistry staking;
  staking.deposit("owner-a", "validator-a", Amount::fromRawUnits(2'000'000), 10,
                  false, nodo::test::testHash("r04-deposit-a"));
  const std::uint64_t act1 =
      nodo::node::ValidatorSetSchedule::activationHeight(10);
  staking.activatePending(act1);

  staking.rotateValidatorAddress("validator-a", "validator-b", "owner-a",
                                 act1 + 1, nodo::test::testHash("r04-rot-ab"));
  require(staking.isValid(), "Registry must be valid after A -> B rotation.");
  require(staking.isSupersededAddress("validator-a") &&
              !staking.isSupersededAddress("validator-b"),
          "Only A should be marked superseded after A -> B.");

  const std::string encodedAfterAB = staking.encode();
  bool rejectedDepositA = false;
  try {
    staking.deposit("owner-a", "validator-a", Amount::fromRawUnits(500'000),
                    act1 + 2, false, nodo::test::testHash("r04-bad-dep-a"));
  } catch (const std::invalid_argument &) {
    rejectedDepositA = true;
  }
  require(rejectedDepositA,
          "Deposit to superseded address A must be rejected.");
  require(staking.isValid() && staking.encode() == encodedAfterAB,
          "Rejected deposit to A must leave staking state byte-identical.");

  // Deposit to current successor B must succeed and survive encode/decode.
  staking.deposit("owner-a", "validator-b", Amount::fromRawUnits(500'000),
                  act1 + 2, false, nodo::test::testHash("r04-dep-b"));
  require(staking.isValid(), "Deposit to current successor B must remain valid.");
  const StakingRegistry reloadedAfterB =
      StakingRegistry::decode(staking.encode());
  require(reloadedAfterB.isValid() &&
              reloadedAfterB.encode() == staking.encode(),
          "Registry with deposit at B must survive encode/decode round trip.");

  // Activate and rotate B -> C.
  const std::uint64_t act2 =
      nodo::node::ValidatorSetSchedule::activationHeight(act1 + 2);
  staking.activatePending(act2);
  staking.rotateValidatorAddress("validator-b", "validator-c", "owner-a",
                                 act2 + 1, nodo::test::testHash("r04-rot-bc"));
  require(staking.isValid(), "Registry must be valid after B -> C rotation.");
  require(staking.isSupersededAddress("validator-a") &&
              staking.isSupersededAddress("validator-b") &&
              !staking.isSupersededAddress("validator-c"),
          "Both A and B must be superseded after A -> B -> C.");
  require(staking.currentAddressFor("validator-a") == "validator-c" &&
              staking.currentAddressFor("validator-b") == "validator-c" &&
              staking.currentAddressFor("validator-c") == "validator-c",
          "Rotation chain A -> B -> C must resolve to C.");

  const std::string encodedAfterBC = staking.encode();
  for (const std::string &oldAddr :
       std::vector<std::string>{"validator-a", "validator-b"}) {
    bool rejected = false;
    try {
      staking.deposit("owner-a", oldAddr, Amount::fromRawUnits(100'000),
                      act2 + 2, false,
                      nodo::test::testHash("r04-bad-dep-" + oldAddr));
    } catch (const std::invalid_argument &) {
      rejected = true;
    }
    require(rejected, "Deposit to superseded address " + oldAddr +
                          " must be rejected after A -> B -> C.");
    require(staking.encode() == encodedAfterBC,
            "Rejected deposit after A -> B -> C must not change state.");
  }

  // Deposit to current successor C succeeds.
  staking.deposit("owner-a", "validator-c", Amount::fromRawUnits(250'000),
                  act2 + 2, false, nodo::test::testHash("r04-dep-c"));
  require(staking.isValid(), "Deposit to C must keep registry valid.");

  // Reload from canonical encoding and resolve historical liability targeting A.
  StakingRegistry reloaded = StakingRegistry::decode(staking.encode());
  require(reloaded.isValid(), "Reloaded A -> B -> C registry must be valid.");
  require(reloaded.currentAddressFor("validator-a") == "validator-c" &&
              reloaded.currentAddressFor("validator-b") == "validator-c",
          "Reloaded registry must preserve A -> B -> C resolution.");

  const std::string liableAddress = reloaded.currentAddressFor("validator-a");
  reloaded.applyPenaltyState(liableAddress, Amount::fromRawUnits(100'000), true,
                             false, act2 + 3);
  require(reloaded.isValid(),
          "Historical slashing resolved via A -> C must keep registry valid.");
  require(reloaded.accountOrDefault("validator-c").slashedAmount().rawUnits() ==
              100'000,
          "Slashing resolved from historical address A must apply to C.");
  require(StakingRegistry::decode(reloaded.encode()).isValid(),
          "Slashed reloaded registry must survive another encode/decode.");
}

void testFundedExecutionRejectsSupersededKeys() {
  using namespace nodo;
  const Ed25519SignatureProvider provider;
  const Signer owner(KeyPair::createDeterministicEd25519KeyPair("r04-owner"), provider);
  const auto first = KeyPair::createDeterministicBls12381KeyPair("r04-validator-a");
  const auto second = KeyPair::createDeterministicBls12381KeyPair("r04-validator-b");
  const auto current = KeyPair::createDeterministicBls12381KeyPair("r04-validator-c");
  const auto params = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis{
      params, kNow,
      {config::BootstrapValidatorConfig::funded(first, 1, 2'000'000, "first", owner.address())},
      {config::GenesisAccountConfig(owner.address(), Amount(10'000'000), 0)}, "rotation-test"};
  auto state = node::ProtocolStateTransition::initialReplayState(genesis);
  auto tracker = std::make_shared<node::ProtocolExecutionState>(state.execution);
  auto executor = node::makeProtocolDomainExecutorFactory(
      *tracker, state.validatorSetHistory, params, genesis.deterministicId(), tracker)();
  const Amount fee(10'000);
  const auto execute = [&](const Transaction &tx, std::uint64_t height) {
    const auto result = core::TransactionExecutionRouter::execute(
        tx, core::TransactionExecutionContext(state.accounts, height, kNow + static_cast<std::int64_t>(height), true,
                                              false, true, "", executor.get()));
    if (result.success()) state.accounts = result.accounts();
    return result;
  };
  const auto rotate = [&](const KeyPair &from, const KeyPair &to, std::uint64_t nonce) {
    const auto tx = TransactionBuilder::buildSignedValidatorKeyRotation(
        TransactionBuildRequest(from.address().value(), {}, fee, nonce, kNow + 1), to.publicKey(),
        core::ValidatorMetadataId{"rotated"}, node::ValidatorSetSchedule::activationEpoch(1),
        core::RotationReasonId{"maintenance"}, Bls12381SignatureProvider::createProofOfPossession(
            to.publicKey(), to.privateKeyForSigningOnly()), owner, params.chainId());
    const auto result = execute(tx, 1);
    require(result.success(), result.reason());
  };
  rotate(first, second, 1);
  rotate(second, current, 2);
  const auto settled = executor->finalizeBlock(state.accounts, fee + fee, {}, 1, kNow + 1);
  require(settled.applied(), settled.reason());
  state.accounts = settled.accounts();
  executor->publish();
  const auto before = node::ProtocolDomainCodec::encodeState(*tracker);
  *tracker = node::ProtocolDomainCodec::decodeState(before);
  tracker->lots.verify(state.accounts, *tracker, 1, &genesis);
  require(state.validatorSetHistory.recordSet(2, state.execution.validators), "Cannot record set.");
  executor = node::makeProtocolDomainExecutorFactory(
      *tracker, state.validatorSetHistory, params, genesis.deterministicId(), tracker)();

  mempool::Mempool pool;
  const node::TransactionAdmissionContext admission(
      state.accounts, pool, tracker->staking, tracker->validators, tracker->governance, 2, kNow + 1);
  const auto deposit = [&](const KeyPair &target) {
    return TransactionBuilder::buildSignedStakeDeposit(
        TransactionBuildRequest(target.address().value(), Amount(500'000), fee, 3, kNow + 2),
        owner, params.chainId());
  };
  for (const auto *old : {&first, &second}) {
    const auto tx = deposit(*old);
    std::string reason;
    require(!node::TransactionAdmissionPolicy::checkDomainRules(tx, admission, reason),
            "Admission accepted a superseded validator.");
    const auto result = execute(tx, 2);
    executor->publish();
    require(!result.success() && node::ProtocolDomainCodec::encodeState(*tracker) == before,
            "Rejected deposit to an old key must leave every domain unchanged.");
  }
  const auto accepted = execute(deposit(current), 2);
  require(accepted.success(), "Valid successor deposit failed: " + accepted.reason());
  executor->publish();
  tracker->lots.verify(state.accounts, *tracker, 2, &genesis, fee);
}

} // namespace

int main() {
  try {
    testValidatorKeyRotationPayloadRoundTrip();
    testValidatorRegistryRotatesKeyAndPreservesOwnerStakeAndStatus();
    testStakingRegistryRotatesValidatorAddress();
    testBuilderCreatesSignedValidatorKeyRotationTransaction();
    testAdmissionReservesSupersededValidatorKeys();
    testDepositToSupersededAddressRejectedAcrossRotationChainAndReload();
    testFundedExecutionRejectsSupersededKeys();
    std::cout << "Nodo validator key rotation tests passed.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Nodo validator key rotation tests failed: " << e.what()
              << "\n";
    return 1;
  }
}
