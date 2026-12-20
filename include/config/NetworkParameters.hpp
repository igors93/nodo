#ifndef NODO_CONFIG_NETWORK_PARAMETERS_HPP
#define NODO_CONFIG_NETWORK_PARAMETERS_HPP

#include "crypto/Hash256.hpp"
#include "core/Blockchain.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/KeyPair.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::config {

/*
 * NetworkClass classifies the intended operational scope of a network profile.
 *
 * Security principle:
 * Code that is only safe on development networks must be guarded by network
 * class rather than by a fragile string comparison. Readiness and key policy
 * checks must also consult network class.
 */
enum class NetworkClass {
  DEVELOPMENT_LOCAL,
  STAGING_CANDIDATE,
  LOCKED_PRODUCTION
};

std::string networkClassToString(NetworkClass nc);

// Named fields prevent silent swaps between adjacent consensus parameters.
struct NetworkParameterValues {
  std::string chainId;
  std::string networkName;
  std::string protocolVersion;
  std::uint64_t epochDurationSeconds = 0;
  std::uint64_t minimumValidatorCount = 0;
  // Canonical protocol fraction 2/3; the actual threshold is strictly above it.
  std::uint64_t quorumThresholdNumerator = 0;
  std::uint64_t quorumThresholdDenominator = 0;
  std::uint64_t maxTransactionsPerBlock = 0;
  std::uint64_t maxPeerCount = 0;
  std::uint64_t maxMempoolTransactions = 10000;
  std::uint64_t minimumFeeRawUnits = 0;
  std::uint64_t targetBlockTimeSeconds = 60;
  std::uint64_t finalityDepth = 1;
  std::string signatureAlgorithm = "NODO_CRYPTO_SUITE_V1";
  std::string storageFormatVersion = "NODO_STORAGE_V3";
  std::uint64_t proposalTimeoutMs = 3000;
  std::uint64_t prevoteTimeoutMs = 3000;
  std::uint64_t precommitTimeoutMs = 3000;
  std::uint32_t maxGossipMessagesPerPeerWindow = 100;
  std::uint32_t maxTransactionGossipPerPeerWindow = 50;
  std::uint32_t maxTransactionRelayPerSecond = 20;
  std::uint32_t doubleVoteSlashFractionBasisPoints = 500;
  std::uint32_t proposerEquivocationSlashFractionBasisPoints = 1000;
  std::uint32_t epochSlashCapBasisPoints = 5000;
  std::uint64_t treasuryTimelockBlocks = 0;
  std::uint64_t treasuryMaxSpendPerProposalRawUnits =
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  std::uint64_t treasuryMaxSpendPerEpochRawUnits =
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
};

/*
 * NetworkParameters defines the immutable safety limits for one Nodo network.
 *
 * Security principle:
 * Nodes must agree on these parameters before they trust each other's blocks,
 * votes and sync messages.
 */
class NetworkParameters {
public:
  NetworkParameters();

  explicit NetworkParameters(NetworkParameterValues values);

  // A TreasuryPolicy limit of zero means "no spending permitted" (see
  // economics::TreasuryPolicy), so networks that do not configure explicit
  // per-proposal/per-epoch treasury limits default to this practical ceiling
  // instead — the largest amount utils::Amount can represent.
  static constexpr std::uint64_t kUnlimitedTreasurySpendRawUnits =
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

  const std::string &chainId() const;
  const std::string &networkName() const;
  const std::string &protocolVersion() const;
  std::uint64_t epochDurationSeconds() const;
  std::uint64_t minimumValidatorCount() const;
  std::uint64_t quorumThresholdNumerator() const;
  std::uint64_t quorumThresholdDenominator() const;
  std::uint64_t maxTransactionsPerBlock() const;
  std::uint64_t maxPeerCount() const;
  std::uint64_t maxMempoolTransactions() const;
  std::uint64_t minimumFeeRawUnits() const;
  std::uint64_t targetBlockTimeSeconds() const;
  std::uint64_t finalityDepth() const;
  const std::string &signatureAlgorithm() const;
  const std::string &storageFormatVersion() const;
  std::uint64_t proposalTimeoutMs() const;
  std::uint64_t prevoteTimeoutMs() const;
  std::uint64_t precommitTimeoutMs() const;
  std::uint32_t maxGossipMessagesPerPeerWindow() const;
  std::uint32_t maxTransactionGossipPerPeerWindow() const;
  std::uint32_t maxTransactionRelayPerSecond() const;
  std::uint32_t doubleVoteSlashFractionBasisPoints() const;
  std::uint32_t proposerEquivocationSlashFractionBasisPoints() const;
  std::uint32_t epochSlashCapBasisPoints() const;
  std::uint64_t treasuryTimelockBlocks() const;
  std::uint64_t treasuryMaxSpendPerProposalRawUnits() const;
  std::uint64_t treasuryMaxSpendPerEpochRawUnits() const;

  bool isValid() const;

  // Derived from networkName. No storage overhead.
  NetworkClass networkClass() const;

  // H("PARAMS", encode()). Throws std::logic_error for invalid parameters.
  crypto::Hash256 deterministicId() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;

  static NetworkParameters developmentLocal();
  static NetworkParameters developmentSoak();
  static NetworkParameters testnetCandidate();
  // A replay context can only be derived from a complete current profile.
  // A peer or a genesis document cannot select historical consensus rules.
  NetworkParameters historicalReplay() const;
  bool metered() const { return !m_historicalReplay; }
  bool isHistoricalReplay() const { return m_historicalReplay; }

private:
  bool m_historicalReplay = false;
  std::string m_chainId;
  std::string m_networkName;
  std::string m_protocolVersion;
  std::uint64_t m_epochDurationSeconds;
  std::uint64_t m_minimumValidatorCount;
  std::uint64_t m_quorumThresholdNumerator;
  std::uint64_t m_quorumThresholdDenominator;
  std::uint64_t m_maxTransactionsPerBlock;
  std::uint64_t m_maxPeerCount;
  std::uint64_t m_maxMempoolTransactions;
  std::uint64_t m_minimumFeeRawUnits;
  std::uint64_t m_targetBlockTimeSeconds;
  std::uint64_t m_finalityDepth;
  std::string m_signatureAlgorithm;
  std::string m_storageFormatVersion;
  std::uint64_t m_proposalTimeoutMs;
  std::uint64_t m_prevoteTimeoutMs;
  std::uint64_t m_precommitTimeoutMs;
  std::uint32_t m_maxGossipMessagesPerPeerWindow;
  std::uint32_t m_maxTransactionGossipPerPeerWindow;
  std::uint32_t m_maxTransactionRelayPerSecond;
  std::uint32_t m_doubleVoteSlashFractionBasisPoints;
  std::uint32_t m_proposerEquivocationSlashFractionBasisPoints;
  std::uint32_t m_epochSlashCapBasisPoints;
  std::uint64_t m_treasuryTimelockBlocks;
  std::uint64_t m_treasuryMaxSpendPerProposalRawUnits;
  std::uint64_t m_treasuryMaxSpendPerEpochRawUnits;
};

// One non-spendable allocation in the genesis issuance. The owner may
// separately receive a liquid allocation in GenesisAccountConfig.
struct GenesisStakeLot {
  crypto::Hash256 id;
  std::string ownerAddress;
  std::string validatorAddress;
  utils::Amount amount;

  static crypto::Hash256 deriveId(const std::string &ownerAddress,
                                  const std::string &validatorAddress,
                                  utils::Amount amount);
};

// The declared validator stake and the independently serialized allocation
// must agree. Only the explicit historical reader can admit weight-only keys.
class BootstrapValidatorConfig {
public:
  BootstrapValidatorConfig();

  BootstrapValidatorConfig(crypto::PublicKey validatorPublicKey,
                           std::uint64_t activationEpoch,
                           std::uint64_t stakeRaw,
                           std::string metadataId,
                           std::string ownerAddress,
                           std::string proofOfPossession,
                           GenesisStakeLot stakeLot = {});

  BootstrapValidatorConfig(const crypto::KeyPair &validatorKeyPair,
                           std::uint64_t activationEpoch,
                           std::uint64_t stakeRaw,
                           std::string metadataId,
                           std::string ownerAddress = "",
                           GenesisStakeLot stakeLot = {});

  // Explicit genesis issuance for the operator ceremony and local fixtures.
  // GenesisConfig, the decoder and GenesisBuilder never synthesize a lot.
  static BootstrapValidatorConfig funded(
      crypto::PublicKey validatorPublicKey, std::uint64_t activationEpoch,
      std::uint64_t stakeRaw, std::string metadataId,
      std::string ownerAddress, std::string proofOfPossession);
  static BootstrapValidatorConfig funded(
      const crypto::KeyPair &validatorKeyPair, std::uint64_t activationEpoch,
      std::uint64_t stakeRaw, std::string metadataId,
      std::string ownerAddress = "");

  const crypto::PublicKey &validatorPublicKey() const;
  std::uint64_t activationEpoch() const;
  std::uint64_t stakeRaw() const { return m_stakeRaw; }
  const GenesisStakeLot &stakeLot() const { return m_stakeLot; }
  bool isHistorical() const { return m_historicalWeight.has_value(); }
  std::uint32_t historicalWeight() const { return m_historicalWeight.value(); }
  const std::string &metadataId() const;
  const std::string &ownerAddress() const;
  const std::string &proofOfPossession() const;

  std::string validatorAddress() const;

  // Only historical documents may omit the owner. A self-owned fixture
  // has no separate Ed25519 key for owner-authorized transactions.
  std::string effectiveOwnerAddress() const;

  bool isValid() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;

private:
  friend class GenesisDocumentCodec;

  crypto::PublicKey m_validatorPublicKey;
  std::uint64_t m_activationEpoch;
  std::uint64_t m_stakeRaw;
  GenesisStakeLot m_stakeLot;
  std::optional<std::uint32_t> m_historicalWeight;
  std::string m_metadataId;
  std::string m_ownerAddress;
  std::string m_proofOfPossession;
  // Verified at construction and copied only with the immutable key/proof.
  bool m_verifiedPossession;
};

class GenesisAccountConfig {
public:
  GenesisAccountConfig();

  GenesisAccountConfig(std::string address, utils::Amount balance,
                       std::uint64_t nonce);

  const std::string &address() const;
  utils::Amount balance() const;
  std::uint64_t nonce() const;

  bool isValid() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;

private:
  std::string m_address;
  utils::Amount m_balance;
  std::uint64_t m_nonce;
};

class GenesisConfig {
public:
  GenesisConfig();

  GenesisConfig(NetworkParameters networkParameters,
                std::int64_t genesisTimestamp,
                std::vector<BootstrapValidatorConfig> bootstrapValidators,
                std::string genesisMemo);

  GenesisConfig(NetworkParameters networkParameters,
                std::int64_t genesisTimestamp,
                std::vector<BootstrapValidatorConfig> bootstrapValidators,
                std::vector<GenesisAccountConfig> genesisAccounts,
                std::string genesisMemo);

  const NetworkParameters &networkParameters() const;
  std::int64_t genesisTimestamp() const;
  const std::vector<BootstrapValidatorConfig> &bootstrapValidators() const;
  const std::vector<GenesisAccountConfig> &genesisAccounts() const;
  const std::string &genesisMemo() const;
  // Liquid balances exclude the separately committed stake allocations.
  utils::Amount balanceAtGenesis(std::string_view address) const;
  // Includes liquid balances and each initially locked lot exactly once.
  utils::Amount initialSupply() const;

  bool isValid() const;

  // The genesis ID, H("GENESIS", encode()): validators, accounts and parameters
  // in document order. Throws std::logic_error for an invalid genesis.
  crypto::Hash256 deterministicId() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;

private:
  // Every staged runtime shares one immutable document and its derived data.
  struct Data;
  const Data &data() const;
  std::shared_ptr<const Data> m_data;
};

enum class GenesisBuildStatus {
  BUILT,
  INVALID_CONFIG,
  INVALID_VALIDATOR_REGISTRY,
  INVALID_BLOCKCHAIN
};

std::string genesisBuildStatusToString(GenesisBuildStatus status);

class GenesisBuildResult {
public:
  GenesisBuildResult();

  static GenesisBuildResult built(core::Blockchain blockchain,
                                  core::ValidatorRegistry validatorRegistry);

  static GenesisBuildResult rejected(GenesisBuildStatus status,
                                     std::string reason);

  GenesisBuildStatus status() const;
  const std::string &reason() const;
  bool built() const;

  const core::Blockchain &blockchain() const;
  const core::ValidatorRegistry &validatorRegistry() const;

  std::string serialize() const;

private:
  GenesisBuildStatus m_status;
  std::string m_reason;
  core::Blockchain m_blockchain;
  core::ValidatorRegistry m_validatorRegistry;
};

/*
 * GenesisBuilder creates the first local chain and validator registry from a
 * deterministic genesis config.
 */
class GenesisBuilder {
public:
  static GenesisBuildResult build(const GenesisConfig &genesisConfig);
};

} // namespace nodo::config

#endif
