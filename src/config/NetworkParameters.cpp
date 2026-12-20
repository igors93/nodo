#include "utils/SafeScalar.hpp"
#include "config/NetworkParameters.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "config/ProtocolVersion.hpp"

#include "consensus/QuorumThreshold.hpp"
#include "core/Block.hpp"
#include "core/BlockCapacity.hpp"
#include "core/LedgerRecord.hpp"
#include "crypto/Address.hpp"
#include "crypto/AddressDerivation.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::config {

std::string networkClassToString(NetworkClass nc) {
  switch (nc) {
  case NetworkClass::DEVELOPMENT_LOCAL:
    return "DEVELOPMENT_LOCAL";
  case NetworkClass::STAGING_CANDIDATE:
    return "STAGING_CANDIDATE";
  case NetworkClass::LOCKED_PRODUCTION:
    return "LOCKED_PRODUCTION";
  default:
    return "UNKNOWN";
  }
}

namespace {

bool isSafeScalar(const std::string &value) {
  return utils::isSafeIdentifier(value, std::string::npos, "_-.:/");
}

// Only for the pinned 0.13 replay path. The old QC signs the historical
// weight schedule. It cannot authorize a live validator in the new profile.
std::uint64_t historicalVotingStake(const BootstrapValidatorConfig &validator) {
  return std::max<std::uint64_t>(validator.historicalWeight(),
                                 core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS);
}

core::LedgerRecord
genesisValidatorLedgerRecord(const GenesisConfig &config,
                             const BootstrapValidatorConfig &validator) {
  // The target commits the whole document and the evidence hash binds the
  // complete allocation. A work record counts one registration. Stake is a
  // monetary amount and cannot be narrowed to the 32-bit work counter.
  economics::ValidationWorkRecord record(
      validator.validatorAddress(), 1,
      economics::ValidationWorkType::VALIDATE_BLOCK,
      economics::ValidationWorkResult::ACCEPTED, config.deterministicId(),
      crypto::taggedHash("GENESIS-VALIDATOR", validator.encode()),
      validator.isHistorical() ? validator.historicalWeight() : 1U,
      config.genesisTimestamp());

  return core::LedgerRecord::fromValidationWorkRecord(
      record, config.genesisTimestamp());
}

} // namespace

NetworkParameters::NetworkParameters()
    : m_chainId(""), m_networkName(""), m_protocolVersion(""),
      m_epochDurationSeconds(0), m_minimumValidatorCount(0),
      m_quorumThresholdNumerator(0), m_quorumThresholdDenominator(0),
      m_maxTransactionsPerBlock(0), m_maxPeerCount(0),
      m_maxMempoolTransactions(0), m_minimumFeeRawUnits(0),
      m_targetBlockTimeSeconds(0), m_finalityDepth(0), m_signatureAlgorithm(""),
      m_storageFormatVersion(""), m_proposalTimeoutMs(0), m_prevoteTimeoutMs(0),
      m_precommitTimeoutMs(0), m_maxGossipMessagesPerPeerWindow(0),
      m_maxTransactionGossipPerPeerWindow(0), m_maxTransactionRelayPerSecond(0),
      m_doubleVoteSlashFractionBasisPoints(0),
      m_proposerEquivocationSlashFractionBasisPoints(0),
      m_epochSlashCapBasisPoints(0), m_treasuryTimelockBlocks(0),
      m_treasuryMaxSpendPerProposalRawUnits(0),
      m_treasuryMaxSpendPerEpochRawUnits(0) {}

NetworkParameters::NetworkParameters(NetworkParameterValues values)
    : m_chainId(std::move(values.chainId)),
      m_networkName(std::move(values.networkName)),
      m_protocolVersion(std::move(values.protocolVersion)),
      m_epochDurationSeconds(values.epochDurationSeconds),
      m_minimumValidatorCount(values.minimumValidatorCount),
      m_quorumThresholdNumerator(values.quorumThresholdNumerator),
      m_quorumThresholdDenominator(values.quorumThresholdDenominator),
      m_maxTransactionsPerBlock(values.maxTransactionsPerBlock),
      m_maxPeerCount(values.maxPeerCount),
      m_maxMempoolTransactions(values.maxMempoolTransactions),
      m_minimumFeeRawUnits(values.minimumFeeRawUnits),
      m_targetBlockTimeSeconds(values.targetBlockTimeSeconds),
      m_finalityDepth(values.finalityDepth),
      m_signatureAlgorithm(std::move(values.signatureAlgorithm)),
      m_storageFormatVersion(std::move(values.storageFormatVersion)),
      m_proposalTimeoutMs(values.proposalTimeoutMs),
      m_prevoteTimeoutMs(values.prevoteTimeoutMs),
      m_precommitTimeoutMs(values.precommitTimeoutMs),
      m_maxGossipMessagesPerPeerWindow(values.maxGossipMessagesPerPeerWindow),
      m_maxTransactionGossipPerPeerWindow(values.maxTransactionGossipPerPeerWindow),
      m_maxTransactionRelayPerSecond(values.maxTransactionRelayPerSecond),
      m_doubleVoteSlashFractionBasisPoints(values.doubleVoteSlashFractionBasisPoints),
      m_proposerEquivocationSlashFractionBasisPoints(values.proposerEquivocationSlashFractionBasisPoints),
      m_epochSlashCapBasisPoints(values.epochSlashCapBasisPoints),
      m_treasuryTimelockBlocks(values.treasuryTimelockBlocks),
      m_treasuryMaxSpendPerProposalRawUnits(values.treasuryMaxSpendPerProposalRawUnits),
      m_treasuryMaxSpendPerEpochRawUnits(values.treasuryMaxSpendPerEpochRawUnits) {}

const std::string &NetworkParameters::chainId() const { return m_chainId; }

const std::string &NetworkParameters::networkName() const {
  return m_networkName;
}

const std::string &NetworkParameters::protocolVersion() const {
  return m_protocolVersion;
}

std::uint64_t NetworkParameters::epochDurationSeconds() const {
  return m_epochDurationSeconds;
}

std::uint64_t NetworkParameters::minimumValidatorCount() const {
  return m_minimumValidatorCount;
}

std::uint64_t NetworkParameters::quorumThresholdNumerator() const {
  return m_quorumThresholdNumerator;
}

std::uint64_t NetworkParameters::quorumThresholdDenominator() const {
  return m_quorumThresholdDenominator;
}

std::uint64_t NetworkParameters::maxTransactionsPerBlock() const {
  return m_maxTransactionsPerBlock;
}

std::uint64_t NetworkParameters::maxPeerCount() const { return m_maxPeerCount; }

std::uint64_t NetworkParameters::maxMempoolTransactions() const {
  return m_maxMempoolTransactions;
}

std::uint64_t NetworkParameters::minimumFeeRawUnits() const {
  return m_minimumFeeRawUnits;
}

std::uint64_t NetworkParameters::targetBlockTimeSeconds() const {
  return m_targetBlockTimeSeconds;
}

std::uint64_t NetworkParameters::finalityDepth() const {
  return m_finalityDepth;
}

const std::string &NetworkParameters::signatureAlgorithm() const {
  return m_signatureAlgorithm;
}

const std::string &NetworkParameters::storageFormatVersion() const {
  return m_storageFormatVersion;
}

std::uint64_t NetworkParameters::proposalTimeoutMs() const {
  return m_proposalTimeoutMs;
}

std::uint64_t NetworkParameters::prevoteTimeoutMs() const {
  return m_prevoteTimeoutMs;
}

std::uint64_t NetworkParameters::precommitTimeoutMs() const {
  return m_precommitTimeoutMs;
}

std::uint32_t NetworkParameters::maxGossipMessagesPerPeerWindow() const {
  return m_maxGossipMessagesPerPeerWindow;
}

std::uint32_t NetworkParameters::maxTransactionGossipPerPeerWindow() const {
  return m_maxTransactionGossipPerPeerWindow;
}

std::uint32_t NetworkParameters::maxTransactionRelayPerSecond() const {
  return m_maxTransactionRelayPerSecond;
}

std::uint32_t NetworkParameters::doubleVoteSlashFractionBasisPoints() const {
  return m_doubleVoteSlashFractionBasisPoints;
}

std::uint32_t
NetworkParameters::proposerEquivocationSlashFractionBasisPoints() const {
  return m_proposerEquivocationSlashFractionBasisPoints;
}

std::uint32_t NetworkParameters::epochSlashCapBasisPoints() const {
  return m_epochSlashCapBasisPoints;
}

std::uint64_t NetworkParameters::treasuryTimelockBlocks() const {
  return m_treasuryTimelockBlocks;
}

std::uint64_t NetworkParameters::treasuryMaxSpendPerProposalRawUnits() const {
  return m_treasuryMaxSpendPerProposalRawUnits;
}

std::uint64_t NetworkParameters::treasuryMaxSpendPerEpochRawUnits() const {
  return m_treasuryMaxSpendPerEpochRawUnits;
}

NetworkClass NetworkParameters::networkClass() const {
  if (m_networkName == "localnet" || m_networkName == "localnet-soak") {
    return NetworkClass::DEVELOPMENT_LOCAL;
  }
  if (m_networkName == "testnet-candidate") {
    return NetworkClass::STAGING_CANDIDATE;
  }
  return NetworkClass::LOCKED_PRODUCTION;
}

NetworkParameters NetworkParameters::historicalReplay() const {
  if (!isValid() || m_historicalReplay) {
    throw std::invalid_argument("Expected a current network profile.");
  }
  auto copy = *this;
  copy.m_historicalReplay = true;
  copy.m_protocolVersion = kHistoricalProtocolVersion;
  return copy;
}

bool NetworkParameters::isValid() const {
  if (!isSafeScalar(m_chainId) || !isSafeScalar(m_networkName) ||
      m_protocolVersion != (m_historicalReplay ? kHistoricalProtocolVersion : kProtocolVersion) ||
      !isSafeScalar(m_signatureAlgorithm) ||
      !isSafeScalar(m_storageFormatVersion)) {
    return false;
  }

  if (m_epochDurationSeconds == 0 || m_minimumValidatorCount == 0 ||
      m_maxTransactionsPerBlock == 0 || m_maxPeerCount == 0 ||
      m_maxMempoolTransactions == 0 || m_targetBlockTimeSeconds == 0 ||
      m_finalityDepth == 0) {
    return false;
  }

  if (m_minimumFeeRawUnits > utils::Amount::MAX_RAW_UNITS ||
      m_treasuryMaxSpendPerProposalRawUnits > utils::Amount::MAX_RAW_UNITS ||
      m_treasuryMaxSpendPerEpochRawUnits > utils::Amount::MAX_RAW_UNITS ||
      m_doubleVoteSlashFractionBasisPoints > 10'000 ||
      m_proposerEquivocationSlashFractionBasisPoints > 10'000 ||
      m_epochSlashCapBasisPoints > 10'000) {
    return false;
  }

  if (!consensus::QuorumThreshold::isCanonicalFraction(
          m_quorumThresholdNumerator, m_quorumThresholdDenominator)) {
    return false;
  }

  if (m_proposalTimeoutMs == 0 || m_prevoteTimeoutMs == 0 ||
      m_precommitTimeoutMs == 0) {
    return false;
  }

  return true;
}

crypto::Hash256 NetworkParameters::deterministicId() const {
  if (!isValid()) {
    throw std::logic_error("An invalid NetworkParameters has no identifier.");
  }
  return crypto::taggedHash("PARAMS", encode());
}

std::string NetworkParameters::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::NETWORK_PARAMETERS);
  writer.writeString(m_chainId);
  writer.writeString(m_networkName);
  writer.writeString(m_protocolVersion);
  writer.writeUInt64(m_epochDurationSeconds);
  writer.writeUInt64(m_minimumValidatorCount);
  writer.writeUInt64(m_quorumThresholdNumerator);
  writer.writeUInt64(m_quorumThresholdDenominator);
  writer.writeUInt64(m_maxTransactionsPerBlock);
  writer.writeUInt64(m_maxPeerCount);
  writer.writeUInt64(m_maxMempoolTransactions);
  writer.writeUInt64(m_minimumFeeRawUnits);
  writer.writeUInt64(m_targetBlockTimeSeconds);
  writer.writeUInt64(m_finalityDepth);
  writer.writeString(m_signatureAlgorithm);
  writer.writeString(m_storageFormatVersion);
  writer.writeUInt64(m_proposalTimeoutMs);
  writer.writeUInt64(m_prevoteTimeoutMs);
  writer.writeUInt64(m_precommitTimeoutMs);
  writer.writeUInt32(m_maxGossipMessagesPerPeerWindow);
  writer.writeUInt32(m_maxTransactionGossipPerPeerWindow);
  writer.writeUInt32(m_maxTransactionRelayPerSecond);
  writer.writeUInt32(m_doubleVoteSlashFractionBasisPoints);
  writer.writeUInt32(m_proposerEquivocationSlashFractionBasisPoints);
  writer.writeUInt32(m_epochSlashCapBasisPoints);
  writer.writeUInt64(m_treasuryTimelockBlocks);
  writer.writeUInt64(m_treasuryMaxSpendPerProposalRawUnits);
  writer.writeUInt64(m_treasuryMaxSpendPerEpochRawUnits);
  return writer.byteString();
}

NetworkParameters NetworkParameters::developmentLocal() {
  return NetworkParameters(NetworkParameterValues{
      .chainId = "nodo-localnet-1",
      .networkName = "localnet",
      .protocolVersion = kProtocolVersion,
      .epochDurationSeconds = 60,
      .minimumValidatorCount = 1,
      .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3,
      .maxTransactionsPerBlock = 1000,
      .maxPeerCount = 128,
      .maxMempoolTransactions = 10000,
      .minimumFeeRawUnits = 0,
      .targetBlockTimeSeconds = 60,
      .finalityDepth = 1,
  });
}

NetworkParameters NetworkParameters::developmentSoak() {
  return NetworkParameters(NetworkParameterValues{
      .chainId = "nodo-localnet-soak-1",
      .networkName = "localnet-soak",
      .protocolVersion = kProtocolVersion,
      .epochDurationSeconds = 60,
      .minimumValidatorCount = 3,
      .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3,
      .maxTransactionsPerBlock = 1000,
      .maxPeerCount = 128,
      .maxMempoolTransactions = 10000,
      .minimumFeeRawUnits = 0,
      .targetBlockTimeSeconds = 60,
      .finalityDepth = 1,
  });
}

NetworkParameters NetworkParameters::testnetCandidate() {
  return NetworkParameters(NetworkParameterValues{
      .chainId = "nodo-testnet-1",
      .networkName = "testnet-candidate",
      .protocolVersion = kProtocolVersion,
      .epochDurationSeconds = 300,
      .minimumValidatorCount = 4,
      .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3,
      .maxTransactionsPerBlock = 500,
      .maxPeerCount = 64,
      .maxMempoolTransactions = 5000,
      .minimumFeeRawUnits = 1000,
      .targetBlockTimeSeconds = 30,
      .finalityDepth = 3,
  });
}

crypto::Hash256 GenesisStakeLot::deriveId(const std::string &ownerAddress,
                                           const std::string &validatorAddress,
                                           utils::Amount amount) {
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, ownerAddress);
  serialization::writeAccount(writer, validatorAddress);
  writer.writeAmount(amount);
  return crypto::taggedHash("GENESIS-STAKE-LOT", writer.bytes());
}

BootstrapValidatorConfig::BootstrapValidatorConfig()
    : m_activationEpoch(0), m_stakeRaw(0), m_verifiedPossession(false) {}

BootstrapValidatorConfig::BootstrapValidatorConfig(
    crypto::PublicKey validatorPublicKey, std::uint64_t activationEpoch,
    std::uint64_t stakeRaw, std::string metadataId, std::string ownerAddress,
    std::string proofOfPossession, GenesisStakeLot stakeLot)
    : m_validatorPublicKey(std::move(validatorPublicKey)),
      m_activationEpoch(activationEpoch), m_stakeRaw(stakeRaw),
      m_stakeLot(std::move(stakeLot)), m_metadataId(std::move(metadataId)),
      m_ownerAddress(std::move(ownerAddress)),
      m_proofOfPossession(std::move(proofOfPossession)),
      m_verifiedPossession(
          crypto::Bls12381SignatureProvider::verifyProofOfPossession(
              m_validatorPublicKey, m_proofOfPossession)) {}

BootstrapValidatorConfig::BootstrapValidatorConfig(
    const crypto::KeyPair &validatorKeyPair, std::uint64_t activationEpoch,
    std::uint64_t stakeRaw, std::string metadataId, std::string ownerAddress,
    GenesisStakeLot stakeLot)
    : BootstrapValidatorConfig(
          validatorKeyPair.publicKey(), activationEpoch, stakeRaw,
          std::move(metadataId), std::move(ownerAddress),
          crypto::Bls12381SignatureProvider::createProofOfPossession(
              validatorKeyPair.publicKey(), validatorKeyPair.privateKeyForSigningOnly()),
          std::move(stakeLot)) {}

BootstrapValidatorConfig BootstrapValidatorConfig::funded(
    crypto::PublicKey validatorPublicKey, std::uint64_t activationEpoch,
    std::uint64_t stakeRaw, std::string metadataId, std::string ownerAddress,
    std::string proofOfPossession) {
  const auto address =
      crypto::AddressDerivation::deriveFromPublicKey(validatorPublicKey).value();
  const auto amount = utils::Amount::fromRawUnits(stakeRaw);
  GenesisStakeLot lot{GenesisStakeLot::deriveId(ownerAddress, address, amount),
                      ownerAddress, address, amount};
  return BootstrapValidatorConfig(
      std::move(validatorPublicKey), activationEpoch, stakeRaw,
      std::move(metadataId), std::move(ownerAddress),
      std::move(proofOfPossession), std::move(lot));
}

BootstrapValidatorConfig BootstrapValidatorConfig::funded(
    const crypto::KeyPair &validatorKeyPair, std::uint64_t activationEpoch,
    std::uint64_t stakeRaw, std::string metadataId, std::string ownerAddress) {
  if (ownerAddress.empty()) {
    ownerAddress = crypto::AddressDerivation::deriveFromPublicKey(
                       validatorKeyPair.publicKey()).value();
  }
  return funded(validatorKeyPair.publicKey(), activationEpoch, stakeRaw,
                std::move(metadataId), std::move(ownerAddress),
                crypto::Bls12381SignatureProvider::createProofOfPossession(
                    validatorKeyPair.publicKey(), validatorKeyPair.privateKeyForSigningOnly()));
}

const crypto::PublicKey &BootstrapValidatorConfig::validatorPublicKey() const {
  return m_validatorPublicKey;
}

std::uint64_t BootstrapValidatorConfig::activationEpoch() const {
  return m_activationEpoch;
}

const std::string &BootstrapValidatorConfig::metadataId() const {
  return m_metadataId;
}

const std::string &BootstrapValidatorConfig::ownerAddress() const {
  return m_ownerAddress;
}

const std::string &BootstrapValidatorConfig::proofOfPossession() const {
  return m_proofOfPossession;
}

std::string BootstrapValidatorConfig::validatorAddress() const {
  if (!m_validatorPublicKey.isValid()) {
    return "";
  }

  return crypto::AddressDerivation::deriveFromPublicKey(m_validatorPublicKey)
      .value();
}

std::string BootstrapValidatorConfig::effectiveOwnerAddress() const {
  return m_ownerAddress.empty() ? validatorAddress() : m_ownerAddress;
}

bool BootstrapValidatorConfig::isValid() const {
  if (!m_validatorPublicKey.isValid() || !m_verifiedPossession ||
      !isSafeScalar(m_metadataId)) {
    return false;
  }
  const auto address = validatorAddress();
  if (isHistorical()) {
    return m_activationEpoch > 0 && historicalWeight() > 0 && !address.empty() &&
           (m_ownerAddress.empty() || isSafeScalar(m_ownerAddress));
  }
  return m_activationEpoch == 1 && !address.empty() &&
         crypto::Address(m_ownerAddress).isValid() &&
         m_stakeRaw >= core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS &&
         m_stakeLot.amount.rawUnits() == m_stakeRaw &&
         m_stakeLot.ownerAddress == m_ownerAddress &&
         m_stakeLot.validatorAddress == address && !m_stakeLot.id.isZero() &&
         m_stakeLot.id == GenesisStakeLot::deriveId(m_ownerAddress, address, m_stakeLot.amount);
}

std::string BootstrapValidatorConfig::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::BOOTSTRAP_VALIDATOR);
  serialization::writePublicKey(writer, m_validatorPublicKey);
  writer.writeUInt64(m_activationEpoch);
  if (isHistorical()) writer.writeUInt32(historicalWeight());
  else writer.writeUInt64(m_stakeRaw);
  writer.writeString(m_metadataId);
  writer.writeString(m_ownerAddress);
  serialization::writeHexBytes(writer, m_proofOfPossession);
  if (!isHistorical()) {
    writer.writeHash(m_stakeLot.id);
    serialization::writeAccount(writer, m_stakeLot.ownerAddress);
    serialization::writeAccount(writer, m_stakeLot.validatorAddress);
    writer.writeAmount(m_stakeLot.amount);
  }
  return writer.byteString();
}

GenesisAccountConfig::GenesisAccountConfig()
    : m_address(""), m_balance(), m_nonce(0) {}

GenesisAccountConfig::GenesisAccountConfig(std::string address,
                                           utils::Amount balance,
                                           std::uint64_t nonce)
    : m_address(std::move(address)), m_balance(balance), m_nonce(nonce) {}

const std::string &GenesisAccountConfig::address() const { return m_address; }

utils::Amount GenesisAccountConfig::balance() const { return m_balance; }

std::uint64_t GenesisAccountConfig::nonce() const { return m_nonce; }

bool GenesisAccountConfig::isValid() const {
  return isSafeScalar(m_address);
}

std::string GenesisAccountConfig::encode() const {
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, m_address);
  writer.writeAmount(m_balance);
  writer.writeUInt64(m_nonce);
  return writer.byteString();
}

struct GenesisConfig::Data {
  NetworkParameters network;
  std::int64_t timestamp = 0;
  std::vector<BootstrapValidatorConfig> validators;
  std::vector<GenesisAccountConfig> accounts;
  std::string memo;
  // The keys refer to the immutable account vector above.
  std::map<std::string_view, utils::Amount> balances;
  bool valid = false;
  std::optional<utils::Amount> supply = utils::Amount{};
  mutable std::mutex idMutex;
  mutable std::optional<crypto::Hash256> id;

  Data() = default;
  Data(const NetworkParameters &parameters, std::int64_t time,
       const std::vector<BootstrapValidatorConfig> &bootstrap,
       const std::vector<GenesisAccountConfig> &allocations,
       const std::string &description)
      : network(parameters), timestamp(time), validators(bootstrap),
        accounts(allocations), memo(description) {
    if (!network.isValid() || timestamp <= 0 || !isSafeScalar(memo) ||
        validators.size() < network.minimumValidatorCount() ||
        !core::BlockCapacity::supportsEpoch(validators.size())) {
      return;
    }
    std::set<std::string> addresses;
    std::set<crypto::Hash256> locked;
    for (const auto &validator : validators) {
      if (validator.isHistorical() != network.isHistoricalReplay() ||
          !validator.isValid() || !addresses.insert(validator.validatorAddress()).second) {
        return;
      }
      if (!network.isHistoricalReplay()) {
        const auto &lot = validator.stakeLot();
        if (!locked.insert(lot.id).second) return;
        supply = supply->tryAdd(lot.amount);
        if (!supply) return;
      }
    }
    for (const auto &account : accounts) {
      if (!account.isValid() || !balances.emplace(account.address(), account.balance()).second) {
        return;
      }
      supply = supply->tryAdd(account.balance());
      if (!supply) return;
    }
    valid = true;
  }
};

GenesisConfig::GenesisConfig() = default;

const GenesisConfig::Data &GenesisConfig::data() const {
  static const Data empty;
  return m_data ? *m_data : empty;
}

GenesisConfig::GenesisConfig(
    NetworkParameters networkParameters, std::int64_t genesisTimestamp,
    std::vector<BootstrapValidatorConfig> bootstrapValidators,
    std::string genesisMemo)
    : GenesisConfig(std::move(networkParameters), genesisTimestamp,
                    std::move(bootstrapValidators), {},
                    std::move(genesisMemo)) {}

GenesisConfig::GenesisConfig(
    NetworkParameters networkParameters, std::int64_t genesisTimestamp,
    std::vector<BootstrapValidatorConfig> bootstrapValidators,
    std::vector<GenesisAccountConfig> genesisAccounts, std::string genesisMemo)
    : m_data(std::make_shared<const Data>(networkParameters, genesisTimestamp,
                                          bootstrapValidators, genesisAccounts,
                                          genesisMemo)) {}

const NetworkParameters &GenesisConfig::networkParameters() const {
  return data().network;
}

std::int64_t GenesisConfig::genesisTimestamp() const {
  return data().timestamp;
}

const std::vector<BootstrapValidatorConfig> &
GenesisConfig::bootstrapValidators() const {
  return data().validators;
}

const std::vector<GenesisAccountConfig> &
GenesisConfig::genesisAccounts() const {
  return data().accounts;
}

const std::string &GenesisConfig::genesisMemo() const { return data().memo; }

bool GenesisConfig::isValid() const { return data().valid; }

utils::Amount GenesisConfig::balanceAtGenesis(std::string_view address) const {
  if (!isValid()) {
    throw std::invalid_argument("Cannot read a balance from invalid genesis.");
  }
  const auto it = data().balances.find(address);
  return it == data().balances.end() ? utils::Amount{} : it->second;
}

utils::Amount GenesisConfig::initialSupply() const {
  if (!data().supply) {
    throw std::overflow_error("Genesis supply exceeds the monetary limit.");
  }
  if (!isValid()) {
    throw std::invalid_argument("Cannot calculate supply from invalid genesis config.");
  }
  return *data().supply;
}

crypto::Hash256 GenesisConfig::deterministicId() const {
  if (!isValid()) {
    throw std::logic_error("An invalid GenesisConfig has no identifier.");
  }
  const auto &document = data();
  const std::lock_guard guard(document.idMutex);
  if (!document.id) {
    document.id = crypto::taggedHash("GENESIS", encode());
  }
  return *document.id;
}

std::string GenesisConfig::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::GENESIS);
  writer.writeString(networkParameters().encode());
  writer.writeInt64(genesisTimestamp());
  writer.writeUInt32(static_cast<std::uint32_t>(bootstrapValidators().size()));
  for (const auto &item : bootstrapValidators()) {
    writer.writeString(item.encode());
  }
  writer.writeUInt32(static_cast<std::uint32_t>(genesisAccounts().size()));
  for (const auto &item : genesisAccounts()) {
    writer.writeString(item.encode());
  }
  writer.writeString(genesisMemo());
  return writer.byteString();
}

std::string genesisBuildStatusToString(GenesisBuildStatus status) {
  switch (status) {
  case GenesisBuildStatus::BUILT:
    return "BUILT";
  case GenesisBuildStatus::INVALID_CONFIG:
    return "INVALID_CONFIG";
  case GenesisBuildStatus::INVALID_VALIDATOR_REGISTRY:
    return "INVALID_VALIDATOR_REGISTRY";
  case GenesisBuildStatus::INVALID_BLOCKCHAIN:
    return "INVALID_BLOCKCHAIN";
  default:
    return "INVALID_CONFIG";
  }
}

GenesisBuildResult::GenesisBuildResult()
    : m_status(GenesisBuildStatus::INVALID_CONFIG),
      m_reason("Uninitialized genesis build result."), m_blockchain(),
      m_validatorRegistry() {}

GenesisBuildResult
GenesisBuildResult::built(core::Blockchain blockchain,
                          core::ValidatorRegistry validatorRegistry) {
  GenesisBuildResult result;
  result.m_status = GenesisBuildStatus::BUILT;
  result.m_reason = "";
  result.m_blockchain = std::move(blockchain);
  result.m_validatorRegistry = std::move(validatorRegistry);
  return result;
}

GenesisBuildResult GenesisBuildResult::rejected(GenesisBuildStatus status,
                                                std::string reason) {
  GenesisBuildResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

GenesisBuildStatus GenesisBuildResult::status() const { return m_status; }

const std::string &GenesisBuildResult::reason() const { return m_reason; }

bool GenesisBuildResult::built() const {
  return m_status == GenesisBuildStatus::BUILT && !m_blockchain.empty() &&
         m_blockchain.isValid() && m_validatorRegistry.isValid();
}

const core::Blockchain &GenesisBuildResult::blockchain() const {
  return m_blockchain;
}

const core::ValidatorRegistry &GenesisBuildResult::validatorRegistry() const {
  return m_validatorRegistry;
}

std::string GenesisBuildResult::serialize() const {
  std::ostringstream oss;

  oss << "GenesisBuildResult{"
      << "status=" << genesisBuildStatusToString(m_status)
      << ";reason=" << m_reason << ";blockchainSize=" << m_blockchain.size()
      << ";validatorRegistrySize=" << m_validatorRegistry.size() << "}";

  return oss.str();
}

GenesisBuildResult GenesisBuilder::build(const GenesisConfig &genesisConfig) {
  if (!genesisConfig.isValid()) {
    return GenesisBuildResult::rejected(GenesisBuildStatus::INVALID_CONFIG,
                                        "Genesis config is invalid.");
  }

  core::ValidatorRegistry validatorRegistry;
  std::vector<core::LedgerRecord> genesisRecords;

  for (const auto &validator : genesisConfig.bootstrapValidators()) {
    const core::ValidatorRegistrationRecord registration(
        validator.validatorAddress(), validator.validatorPublicKey(),
        validator.activationEpoch(), validator.metadataId(),
        genesisConfig.genesisTimestamp(), validator.proofOfPossession());

    const auto stake = genesisConfig.networkParameters().isHistoricalReplay()
        ? historicalVotingStake(validator)
        : validator.stakeLot().amount.rawUnits();

    const auto result = validatorRegistry.registerValidator(
        registration, stake, validator.effectiveOwnerAddress());

    if (!result.accepted()) {
      return GenesisBuildResult::rejected(
          GenesisBuildStatus::INVALID_VALIDATOR_REGISTRY,
          "Bootstrap validator registration failed: " + result.reason());
    }

    genesisRecords.push_back(
        genesisValidatorLedgerRecord(genesisConfig, validator));
  }

  if (!validatorRegistry.isValid()) {
    return GenesisBuildResult::rejected(
        GenesisBuildStatus::INVALID_VALIDATOR_REGISTRY,
        "Validator registry failed genesis audit.");
  }

  const core::Block genesisBlock = core::Block::createGenesisBlock(
      genesisRecords, genesisConfig.genesisTimestamp());

  core::Blockchain blockchain;
  blockchain.addGenesisBlock(genesisBlock);

  if (blockchain.empty() || !blockchain.isValid()) {
    return GenesisBuildResult::rejected(GenesisBuildStatus::INVALID_BLOCKCHAIN,
                                        "Genesis blockchain failed audit.");
  }

  return GenesisBuildResult::built(blockchain, validatorRegistry);
}

} // namespace nodo::config
