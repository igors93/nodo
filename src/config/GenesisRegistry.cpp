#include "config/GenesisRegistry.hpp"

#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PublicKey.hpp"
#include "utils/Amount.hpp"

#include <stdexcept>

namespace nodo::config {

namespace {

crypto::PublicKey deterministicValidatorKey(const std::string &seed) {
  return crypto::KeyPair::createDeterministicBls12381KeyPair(seed).publicKey();
}

std::string deterministicValidatorProof(const std::string &seed) {
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(seed);
  return crypto::Bls12381SignatureProvider::createProofOfPossession(
      key.publicKey(), key.privateKeyForSigningOnly());
}

crypto::PublicKey deterministicUserKey(const std::string &seed) {
  return crypto::KeyPair::createDeterministicEd25519KeyPair(seed).publicKey();
}

std::string ownerAddressForSeed(const std::string &seed) {
  return crypto::AddressDerivation::deriveFromPublicKey(
             deterministicUserKey(seed))
      .value();
}

GenesisConfig buildSoakGenesis() {
  const NetworkParameters params = NetworkParameters::developmentSoak();
  std::vector<BootstrapValidatorConfig> validators;
  validators.reserve(params.minimumValidatorCount());
  for (std::size_t index = 0; index < params.minimumValidatorCount(); ++index) {
    validators.push_back(BootstrapValidatorConfig::funded(
        deterministicValidatorKey(GenesisRegistry::soakValidatorKeySeed(index)),
        1, 1'000'000, "localnet-soak-validator-" + std::to_string(index),
        ownerAddressForSeed(
            GenesisRegistry::soakValidatorOwnerKeySeed(index)),
        deterministicValidatorProof(GenesisRegistry::soakValidatorKeySeed(index))));
  }

  const std::string userAddress =
      crypto::AddressDerivation::deriveFromPublicKey(
          deterministicUserKey(GenesisRegistry::soakUserKeySeed()))
          .value();

  return GenesisConfig(
      params, 1700000000, std::move(validators),
      {GenesisAccountConfig(
          userAddress, utils::Amount::fromRawUnits(2'000'000'000'000LL), 0)},
      "nodo-localnet-soak-genesis");
}

GenesisConfig buildLocalnetGenesis() {
  const NetworkParameters params = NetworkParameters::developmentLocal();

  const std::string userAddress =
      crypto::AddressDerivation::deriveFromPublicKey(
          deterministicUserKey(GenesisRegistry::localnetUserKeySeed()))
          .value();

  return GenesisConfig(
      params, 1900000000,
      {BootstrapValidatorConfig::funded(
          deterministicValidatorKey("nodo-localnet-validator-seed"), 1, 1'000'000,
          "localnet-genesis-validator",
          ownerAddressForSeed(GenesisRegistry::localnetValidatorOwnerKeySeed()),
          deterministicValidatorProof("nodo-localnet-validator-seed"))},
      {GenesisAccountConfig(userAddress,
                            utils::Amount::fromRawUnits(1000000000000), 0)},
      "nodo-localnet-genesis");
}

bool isLocalnetName(const std::string &name) { return name == "localnet"; }

bool isSoakName(const std::string &name) { return name == "localnet-soak"; }

bool isTestnetCandidateName(const std::string &name) {
  return name == "testnet-candidate";
}

} // namespace

// ---------------------------------------------------------------------------
// GenesisLookupResult
// ---------------------------------------------------------------------------

GenesisLookupResult::GenesisLookupResult()
    : m_found(false), m_genesis(),
      m_reason("Uninitialized genesis lookup result.") {}

GenesisLookupResult GenesisLookupResult::found(GenesisConfig genesis) {
  GenesisLookupResult r;
  r.m_found = true;
  r.m_genesis = std::move(genesis);
  r.m_reason = "";
  return r;
}

GenesisLookupResult GenesisLookupResult::missing(std::string reason) {
  GenesisLookupResult r;
  r.m_found = false;
  r.m_reason = std::move(reason);
  return r;
}

bool GenesisLookupResult::found() const { return m_found; }

const GenesisConfig &GenesisLookupResult::genesis() const {
  if (!m_found) {
    throw std::logic_error("GenesisLookupResult: genesis not found.");
  }
  return m_genesis;
}

const std::string &GenesisLookupResult::reason() const { return m_reason; }

// ---------------------------------------------------------------------------
// GenesisRegistry
// ---------------------------------------------------------------------------

GenesisLookupResult GenesisRegistry::get(const std::string &networkName) {
  if (isLocalnetName(networkName)) {
    return GenesisLookupResult::found(buildLocalnetGenesis());
  }

  if (isSoakName(networkName)) {
    return GenesisLookupResult::found(buildSoakGenesis());
  }

  if (requiresOperatorGenesis(networkName)) {
    return GenesisLookupResult::missing(
        "Network '" + networkName +
        "' has no built-in genesis: its validator and account keys must be "
        "created outside the code. Build a genesis document with 'nodo "
        "genesis create' and initialize with 'nodo init --genesis-file "
        "PATH'.");
  }

  if (networkName == "mainnet") {
    return GenesisLookupResult::missing(
        "mainnet does not have a registered genesis in this build. "
        "mainnet startup is not permitted until an audited genesis "
        "configuration is registered.");
  }

  return GenesisLookupResult::missing(
      "No registered genesis for network '" + networkName +
      "'. "
      "Unknown network profiles cannot start a runtime.");
}

bool GenesisRegistry::requiresOperatorGenesis(const std::string &networkName) {
  return isTestnetCandidateName(networkName);
}

bool GenesisRegistry::hasRegisteredGenesis(const std::string &networkName) {
  return get(networkName).found();
}

std::optional<crypto::Hash256>
GenesisRegistry::registeredGenesisId(const std::string &networkName) {
  const GenesisLookupResult result = get(networkName);
  if (!result.found()) {
    return std::nullopt;
  }
  return result.genesis().deterministicId();
}

std::string GenesisRegistry::localnetUserKeySeed() {
  return "nodo-localnet-user-seed";
}

std::string GenesisRegistry::soakUserKeySeed() { return "soak-funded-user"; }

std::string GenesisRegistry::soakValidatorKeySeed(std::size_t index) {
  if (index >= 3) {
    throw std::out_of_range("Soak validator index is out of range.");
  }
  return "soak-validator-" + std::string(1, static_cast<char>('a' + index));
}

std::string GenesisRegistry::localnetValidatorOwnerKeySeed() {
  return "nodo-localnet-validator-owner-seed";
}

std::string GenesisRegistry::soakValidatorOwnerKeySeed(std::size_t index) {
  if (index >= 3) {
    throw std::out_of_range("Soak validator index is out of range.");
  }
  return "soak-validator-owner-" +
         std::string(1, static_cast<char>('a' + index));
}

} // namespace nodo::config
