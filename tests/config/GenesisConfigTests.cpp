#include "config/NetworkParameters.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PublicKey.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisAccountConfig;
using nodo::config::GenesisBuilder;
using nodo::config::GenesisBuildStatus;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::crypto::AddressDerivation;
using nodo::crypto::KeyPair;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;
constexpr auto minimum = nodo::core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

BootstrapValidatorConfig validator(const std::string &suffix) {
  return BootstrapValidatorConfig::funded(
      KeyPair::createDeterministicBls12381KeyPair("genesis-config-validator-key-" + suffix),
      1, minimum, "genesis-validator-metadata-" + suffix);
}

GenesisConfig validGenesisConfig() {
  return GenesisConfig(NetworkParameters::developmentLocal(), kTimestamp,
                       {validator("a"), validator("b")}, "nodo-devnet-genesis");
}

void testNetworkParametersAreValidAndDeterministic() {
  const NetworkParameters params = NetworkParameters::developmentLocal();

  requireCondition(params.isValid(),
                   "Development network parameters should be valid.");

  requireCondition(!params.deterministicId().isZero(),
                   "Valid network parameters should have deterministic id.");

  const NetworkParameters invalid(nodo::config::NetworkParameterValues{
      .chainId = "bad chain id with spaces", .networkName = "nodo",
      .protocolVersion = "nodo/0.11", .epochDurationSeconds = 60,
      .minimumValidatorCount = 1, .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3, .maxTransactionsPerBlock = 100,
      .maxPeerCount = 10});

  requireCondition(!invalid.isValid(), "Unsafe chain id should be invalid.");

  nodo::config::NetworkParameterValues values{
      .chainId = params.chainId(), .networkName = params.networkName(),
      .protocolVersion = params.protocolVersion(), .epochDurationSeconds = 60,
      .minimumValidatorCount = 1, .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3, .maxTransactionsPerBlock = 100,
      .maxPeerCount = 10, .minimumFeeRawUnits = Amount::MAX_RAW_UNITS};
  requireCondition(NetworkParameters(values).isValid(), "Maximum monetary limits must fit.");
  for (auto *field : {&values.minimumFeeRawUnits, &values.treasuryMaxSpendPerEpochRawUnits,
                      &values.treasuryMaxSpendPerProposalRawUnits}) {
    *field = Amount::MAX_RAW_UNITS + 1;
    requireCondition(!NetworkParameters(values).isValid(), "Oversized monetary limit accepted.");
    *field = Amount::MAX_RAW_UNITS;
  }
  values.doubleVoteSlashFractionBasisPoints = 10'001;
  requireCondition(!NetworkParameters(values).isValid(), "Excessive slash fraction accepted.");
}

void testGenesisConfigBuildsBlockchainAndValidatorRegistry() {
  const GenesisConfig config = validGenesisConfig();

  requireCondition(config.isValid(), "Valid genesis config should pass audit.");

  requireCondition(!config.deterministicId().isZero(),
                   "Valid genesis config should have deterministic id.");

  const auto result = GenesisBuilder::build(config);

  requireCondition(result.built(),
                   "Genesis builder should build valid chain and registry.");

  requireCondition(result.blockchain().size() == 1U,
                   "Genesis blockchain should have exactly one block.");

  requireCondition(result.validatorRegistry().activeCount() == 2U,
                   "Validator registry should include bootstrap validators.");
}

void testGenesisRejectsTooFewValidators() {
  const NetworkParameters params(nodo::config::NetworkParameterValues{
      .chainId = "nodo-devnet-2", .networkName = "nodo-devnet",
      .protocolVersion = "nodo/0.11", .epochDurationSeconds = 60,
      .minimumValidatorCount = 3, .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3, .maxTransactionsPerBlock = 100,
      .maxPeerCount = 10});

  const GenesisConfig config(params, kTimestamp, {validator("only-one")},
                             "nodo-devnet-genesis");

  requireCondition(!config.isValid(),
                   "Genesis config with too few validators should be invalid.");

  requireCondition(GenesisBuilder::build(config).status() ==
                       GenesisBuildStatus::INVALID_CONFIG,
                   "Genesis builder should reject invalid config.");
}

void testGenesisRejectsDuplicateBootstrapValidator() {
  const BootstrapValidatorConfig bootstrap = validator("duplicate");

  const GenesisConfig config(NetworkParameters::developmentLocal(), kTimestamp,
                             {bootstrap, bootstrap}, "nodo-devnet-genesis");

  requireCondition(!config.isValid(),
                   "Duplicate bootstrap validators should be invalid.");
}

void testGenesisAccountAllocationChangesDeterministicId() {
  const GenesisConfig withoutAccount = validGenesisConfig();

  const GenesisConfig withAccount(
      NetworkParameters::developmentLocal(), kTimestamp,
      {validator("a"), validator("b")},
      {GenesisAccountConfig("genesis-account-a", Amount::fromRawUnits(1000),
                            0)},
      "nodo-devnet-genesis");

  requireCondition(withAccount.isValid() && withoutAccount.deterministicId() !=
                                                withAccount.deterministicId(),
                   "Genesis account allocation should participate in "
                   "deterministic genesis id.");
  auto staged = withAccount;
  requireCondition(&staged.genesisAccounts() == &withAccount.genesisAccounts() &&
                       &staged.bootstrapValidators() == &withAccount.bootstrapValidators() &&
                       staged.deterministicId() == nodo::crypto::taggedHash("GENESIS", staged.encode()) &&
                       staged.initialSupply().rawUnits() == 2 * minimum + 1000 &&
                       staged.balanceAtGenesis("genesis-account-a").rawUnits() == 1000,
                   "Copies must share a complete, independently verifiable document.");
  staged = withoutAccount;
  requireCondition(staged.balanceAtGenesis("genesis-account-a").rawUnits() == 0 &&
                       staged.initialSupply().rawUnits() == 2 * minimum &&
                       withAccount.initialSupply().rawUnits() == 2 * minimum + 1000,
                   "Replacing the document must also replace its derived balances.");
}

void testOverflowNeverPublishesPartialGenesisSupply() {
  const GenesisConfig config(
      NetworkParameters::developmentLocal(), kTimestamp, {validator("a"), validator("b")},
      {GenesisAccountConfig("a", Amount::fromRawUnits(std::numeric_limits<std::int64_t>::max()), 0),
       GenesisAccountConfig("b", Amount::fromRawUnits(1), 0)},
      "genesis-overflow");
  requireCondition(!config.isValid(), "An overflowing allocation cannot form a genesis.");
  for (int attempt = 0; attempt < 2; ++attempt) {
    bool rejected = false;
    try {
      (void)config.initialSupply();
    } catch (const std::overflow_error &) {
      rejected = true;
    }
    requireCondition(rejected, "A failed supply calculation must fail again on retry.");
  }
}

void testGenesisRejectsDuplicateAccountAllocation() {
  const GenesisConfig config(
      NetworkParameters::developmentLocal(), kTimestamp,
      {validator("a"), validator("b")},
      {GenesisAccountConfig("same-account", Amount::fromRawUnits(1000), 0),
       GenesisAccountConfig("same-account", Amount::fromRawUnits(2000), 0)},
      "nodo-devnet-genesis");

  requireCondition(
      !config.isValid(),
      "Genesis config should reject duplicate account allocations.");
}

void testBootstrapValidatorOwnerDefaultsToSelf() {
  const BootstrapValidatorConfig withoutOwner = validator("no-owner");

  requireCondition(withoutOwner.ownerAddress() == withoutOwner.stakeLot().ownerAddress &&
                       !withoutOwner.ownerAddress().empty(),
                   "The local fixture must record its owner explicitly.");
  requireCondition(withoutOwner.effectiveOwnerAddress() ==
                       withoutOwner.validatorAddress(),
                   "Effective owner should fall back to the validator's own "
                   "address when none is configured.");
}

void testBootstrapValidatorOwnerRegistersDistinctOwner() {
  const std::string ownerAddress =
      AddressDerivation::deriveFromPublicKey(
          KeyPair::createDeterministicEd25519KeyPair("genesis-config-owner-a")
              .publicKey())
          .value();
  const auto withOwner = BootstrapValidatorConfig::funded(
      KeyPair::createDeterministicBls12381KeyPair(
          "genesis-config-validator-key-owner-a"),
      1, minimum, "genesis-validator-owner-a", ownerAddress);

  requireCondition(withOwner.effectiveOwnerAddress() == ownerAddress,
                   "Effective owner should be the explicitly configured "
                   "owner address.");
  requireCondition(withOwner.effectiveOwnerAddress() !=
                       withOwner.validatorAddress(),
                   "Governance transactions require a separate Ed25519 owner.");

  const GenesisConfig config(NetworkParameters::developmentLocal(), kTimestamp,
                             {withOwner, validator("b")},
                             "nodo-devnet-genesis");
  const auto result = GenesisBuilder::build(config);
  requireCondition(result.built(),
                   "Genesis with an explicitly-owned validator should build.");

  const auto *entry =
      result.validatorRegistry().entryForAddress(withOwner.validatorAddress());
  requireCondition(entry != nullptr && entry->ownerAddress() == ownerAddress,
                   "Validator registry should record the explicitly "
                   "configured owner, not the validator's own address.");
}

void testExactLockedGenesisIssuance() {
  const auto key = KeyPair::createDeterministicBls12381KeyPair("exact-genesis-lock");
  const auto other = KeyPair::createDeterministicBls12381KeyPair("second-genesis-lock");
  const auto owner = AddressDerivation::deriveFromPublicKey(
      KeyPair::createDeterministicEd25519KeyPair("genesis-owner").publicKey()).value();
  const auto valid = [&](std::uint64_t value) {
    return BootstrapValidatorConfig::funded(key, 1, value, "a", owner);
  };
  const auto second = BootstrapValidatorConfig::funded(other, 1, minimum + 17, "b", owner);
  constexpr auto large = (std::uint64_t{1} << 32) + 123;
  const auto first = valid(large);
  const auto create = [&](const BootstrapValidatorConfig &entry) {
    return GenesisConfig(NetworkParameters::developmentLocal(), kTimestamp,
                         {entry, second}, {GenesisAccountConfig(owner, Amount(91), 0)}, "funded");
  };
  const auto genesis = create(first);
  const auto built = GenesisBuilder::build(genesis);
  requireCondition(genesis.isValid() && built.built() &&
                       first.stakeLot().amount == Amount(large) &&
                       first.stakeLot().id != second.stakeLot().id &&
                       built.validatorRegistry().consensusWeightFor(first.validatorAddress()) == large &&
                       built.validatorRegistry().consensusWeightFor(second.validatorAddress()) == minimum + 17 &&
                       genesis.balanceAtGenesis(owner) == Amount(91) &&
                       genesis.initialSupply() == Amount(large + minimum + 17 + 91),
                   "One owner may allocate two separate lots with exact 64-bit weights.");
  const auto enlarged = create(valid(large + 1));
  requireCondition(enlarged.deterministicId() != genesis.deterministicId() &&
                       enlarged.bootstrapValidators().front().stakeLot().id != first.stakeLot().id &&
                       GenesisBuilder::build(enlarged).blockchain().tipHash() != built.blockchain().tipHash(),
                   "The lot, genesis and first block must bind the full amount.");
  const auto reject = [&](const BootstrapValidatorConfig &entry) {
    const auto invalid = create(entry);
    requireCondition(!invalid.isValid() && !GenesisBuilder::build(invalid).built(),
                     "A mismatched allocation produced voting weight.");
  };
  reject(BootstrapValidatorConfig(key, 1, large, "a", owner));
  reject(valid(0));
  reject(valid(minimum - 1));
  reject(BootstrapValidatorConfig::funded(key, 2, large, "a", owner));
  reject(BootstrapValidatorConfig(key, 1, large + 1, "a", owner, first.stakeLot()));
  reject(BootstrapValidatorConfig(key, 1, large - 1, "a", owner, first.stakeLot()));
  reject(BootstrapValidatorConfig(key, 1, minimum + 17, "a", owner, second.stakeLot()));
  reject(BootstrapValidatorConfig(key, 1, large, "a", second.validatorAddress(), first.stakeLot()));
  auto stolen = first.stakeLot();
  stolen.id = second.stakeLot().id;
  reject(BootstrapValidatorConfig(key, 1, large, "a", owner, stolen));
  stolen.id = {};
  reject(BootstrapValidatorConfig(key, 1, large, "a", owner, stolen));
  const auto max = Amount::MAX_RAW_UNITS - minimum - 17 - 91;
  requireCondition(create(valid(max)).initialSupply() == Amount(Amount::MAX_RAW_UNITS),
                   "A genesis at the exact supply limit should be valid.");
  reject(valid(max + 1));
  reject(valid(Amount::MAX_RAW_UNITS));
}

} // namespace

int main() {
  try {
    testNetworkParametersAreValidAndDeterministic();
    testGenesisConfigBuildsBlockchainAndValidatorRegistry();
    testExactLockedGenesisIssuance();
    testGenesisRejectsTooFewValidators();
    testGenesisRejectsDuplicateBootstrapValidator();
    testGenesisAccountAllocationChangesDeterministicId();
    testOverflowNeverPublishesPartialGenesisSupply();
    testGenesisRejectsDuplicateAccountAllocation();
    testBootstrapValidatorOwnerDefaultsToSelf();
    testBootstrapValidatorOwnerRegistersDistinctOwner();

    std::cout << "Nodo genesis config tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo genesis config tests failed: " << error.what() << "\n";
    return 1;
  }
}
