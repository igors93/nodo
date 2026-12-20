#ifndef NODO_NODE_STAKING_REGISTRY_HPP
#define NODO_NODE_STAKING_REGISTRY_HPP

#include "crypto/Hash256.hpp"
#include "economics/StakeAccount.hpp"
#include "node/AccountabilityWindow.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::core { class DomainTree; }

namespace nodo::node {

enum class StakePositionStatus {
  PENDING_ACTIVATION,
  ACTIVE,
  UNBONDING,
  WITHDRAWN,
  TOMBSTONED
};

std::string stakePositionStatusToString(StakePositionStatus status);

// Lot identity survives key rotation and retirement. The five buckets
// partition originalAmount, including coins no longer locked.
struct StakeLot {
  crypto::Hash256 lotId;
  std::string ownerAddress;
  std::string originalValidatorAddress;
  std::string validatorAddress;
  bool registration = false;
  std::uint64_t lockHeight = 0; // Zero only for genesis allocations.
  utils::Amount originalAmount;
  utils::Amount activeAmount;
  utils::Amount pendingActivationAmount;
  utils::Amount pendingUnbondingAmount;
  utils::Amount withdrawnAmount;
  utils::Amount slashedAmount;

  utils::Amount lockedAmount() const {
    return activeAmount + pendingActivationAmount + pendingUnbondingAmount;
  }
  bool operator==(const StakeLot &) const = default;
};

struct StakePositionView {
  crypto::Hash256 positionId;
  std::string ownerAddress;
  std::string validatorAddress;
  utils::Amount activeAmount;
  utils::Amount pendingActivationAmount;
  utils::Amount pendingUnbondingAmount;
  utils::Amount withdrawnAmount;
  utils::Amount slashedAmount;
  utils::Amount rewardsPending;
  std::uint64_t lockHeight = 0;
  std::uint64_t activationHeight = 0;
  std::uint64_t unbondingStartHeight = 0;
  std::uint64_t withdrawableHeight = 0;
  std::int64_t unbondingStartTime = 0;
  std::int64_t withdrawableTime = 0;
  StakePositionStatus status = StakePositionStatus::PENDING_ACTIVATION;

  utils::Amount availableAmount() const;
  // Canonical bytes; the position ID is derived, so it is not part of them.
  std::string encode() const;
};

enum class StakeAction : std::uint8_t {
  UNKNOWN = 0,
  DEPOSIT = 1,
  TOP_UP = 2,
  UNLOCK = 3,
  WITHDRAW = 4,
  VALIDATOR_EXIT_UNBOND = 5,
  ACTIVATE = 6,
  SLASH = 7,
  SLASH_AND_TOMBSTONE = 8,
  VALIDATOR_KEY_ROTATE = 9,
  REGISTER = 10
};

struct StakeLifecycleRecord {
  crypto::Hash256 recordId;
  StakeAction action = StakeAction::UNKNOWN;
  // The transaction that caused the change; absent for protocol actions.
  std::optional<crypto::Hash256> transactionId;
  std::string ownerAddress;
  std::string validatorAddress;
  std::string previousValidatorAddress;
  utils::Amount amount;
  utils::Amount activeAfter;
  utils::Amount pendingActivationAfter;
  utils::Amount pendingUnbondingAfter;
  utils::Amount slashedAfter;
  std::uint64_t blockHeight = 0;
  std::uint64_t activationHeight = 0;
  std::uint64_t withdrawableHeight = 0;

  bool isValid() const;
  // Only backed unlock, exit and withdrawal events carry a time.
  std::int64_t blockTimestamp() const { return m_blockTimestamp; }
  // Canonical bytes used to derive the record ID in the owning registry.
  std::string encode() const;

private:
  friend class StakingRegistry;
  void deriveId(std::size_t sequence, bool historical);
  bool m_historical = false;
  std::int64_t m_blockTimestamp = 0;
};

/*
 * StakingRegistry is the authoritative in-memory store for validator stake
 * accounts and positions. It tracks bonded, active, pending activation,
 * unbonding, withdrawn, slashed, jail and tombstone state for every validator
 * that has ever received protocol stake.
 *
 * The registry is captured by value into the DeterministicStateDomainTransition
 * closure so that block validation is deterministic and stateless from the
 * caller's perspective.
 */
class StakingRegistry {
public:
  static constexpr std::uint64_t UNBONDING_DELAY_BLOCKS =
      AccountabilityWindow::kUnbondingBlocks;

  struct Position {
    crypto::Hash256 positionId;
    utils::Amount activeAmount;
    utils::Amount pendingActivationAmount;
    utils::Amount pendingUnbondingAmount;
    utils::Amount withdrawnAmount;
    utils::Amount slashedAmount;
    utils::Amount rewardsPending;
    std::uint64_t lockHeight = 0;
    std::uint64_t activationHeight = 0;
    std::uint64_t unbondingStartHeight = 0;
    std::uint64_t withdrawableHeight = 0;
    std::int64_t unbondingStartTime = 0;
    std::int64_t withdrawableTime = 0;
    StakePositionStatus status = StakePositionStatus::PENDING_ACTIVATION;

    bool operator==(const Position &) const = default;
  };
  using Accounts = utils::PersistentMap<std::string, economics::StakeAccount>;
  using Positions = utils::PersistentMap<std::string, Position>; // By owner.

  StakingRegistry() = default;

  // The default and historical profiles retain their original encodings for
  // offline replay. Live backed state can only issue a lot from an explicit
  // genesis allocation or a distinct deposit transaction.
  using StakeLots = utils::PersistentMap<crypto::Hash256, StakeLot>;
  static StakingRegistry backed();
  bool isBacked() const { return static_cast<bool>(m_backing); }
  const StakeLots &stakeLots() const;
  const StakeLot *registrationLot(const std::string &validatorAddress) const;
  void seedGenesis(const std::string &ownerAddress,
                   const std::string &validatorAddress, utils::Amount amount,
                   const crypto::Hash256 &lotId);

  /*
   * Rebuilds a registry directly from its flattened field data, bypassing the
   * normal deposit/unlock/withdraw lifecycle methods. Used exclusively by
   * StakingDomainCodec to reconstruct a registry from a decoded canonical
   * payload (e.g. fast-sync snapshot import), where every account, position
   * and lifecycle record is already fully known. Positions are regrouped by
   * (validatorAddress, ownerAddress). Position IDs and lifecycle IDs are
   * recomputed for the typed profile. Throws std::invalid_argument if the
   * reconstructed registry fails isValid().
   */
  static StakingRegistry
  restore(std::map<std::string, economics::StakeAccount> accounts,
         std::vector<StakePositionView> positions,
         std::vector<StakeLifecycleRecord> lifecycleRecords);

  // H("STAKE-POSITION", validator || owner).
  static crypto::Hash256 stakePositionId(const std::string &ownerAddress,
                                         const std::string &validatorAddress);

  bool hasAccount(const std::string &validatorAddress) const;

  // Returns nullptr if the validator has no entry.
  const economics::StakeAccount *
  accountFor(const std::string &validatorAddress) const;

  // Returns a default-constructed (zero-bonded) StakeAccount for unknown
  // addresses.
  economics::StakeAccount
  accountOrDefault(const std::string &validatorAddress) const;

  // Legacy profiles only. Backed accounts always derive from positions.
  void setAccount(const std::string &validatorAddress,
                  economics::StakeAccount account);

  void deposit(const std::string &ownerAddress,
               const std::string &validatorAddress, utils::Amount amount,
               std::uint64_t blockHeight, bool requireExistingPosition,
               const std::optional<crypto::Hash256> &transactionId =
                   std::nullopt,
               bool registration = false);

  void requestUnlock(const std::string &ownerAddress,
                     const std::string &validatorAddress, utils::Amount amount,
                     std::uint64_t blockHeight, std::int64_t blockTimestamp,
                     const std::optional<crypto::Hash256> &transactionId =
                   std::nullopt);

  void withdraw(const std::string &ownerAddress,
                const std::string &validatorAddress, utils::Amount amount,
                std::uint64_t blockHeight, std::int64_t blockTimestamp,
                const std::optional<crypto::Hash256> &transactionId =
                   std::nullopt);

  void requestValidatorExit(const std::string &ownerAddress,
                            const std::string &validatorAddress,
                            std::uint64_t blockHeight,
                            std::int64_t blockTimestamp,
                            const std::optional<crypto::Hash256> &transactionId =
                   std::nullopt);

  bool activatePending(std::uint64_t boundaryHeight);

  void applyPenaltyState(const std::string &validatorAddress,
                         utils::Amount totalSlashedAmount, bool jailed,
                         bool tombstoned, std::uint64_t blockHeight);

  utils::Amount ownedStake(const std::string &ownerAddress,
                           const std::string &validatorAddress) const;
  utils::Amount activeStake(const std::string &ownerAddress,
                            const std::string &validatorAddress) const;
  utils::Amount
  pendingActivationStake(const std::string &ownerAddress,
                         const std::string &validatorAddress) const;
  utils::Amount
  pendingUnbondingStake(const std::string &ownerAddress,
                        const std::string &validatorAddress) const;
  utils::Amount withdrawableStake(const std::string &ownerAddress,
                                  const std::string &validatorAddress,
                                  std::uint64_t blockHeight) const;
  utils::Amount withdrawableStake(const std::string &ownerAddress,
                                  const std::string &validatorAddress,
                                  std::uint64_t blockHeight,
                                  std::int64_t blockTimestamp) const;
  utils::Amount activeStakeFor(const std::string &validatorAddress) const;
  utils::Amount bondedStakeFor(const std::string &validatorAddress) const;
  std::uint64_t unlockHeight(const std::string &ownerAddress,
                             const std::string &validatorAddress) const;
  void unjail(const std::string &validatorAddress);

  void rotateValidatorAddress(const std::string &oldValidatorAddress,
                              const std::string &newValidatorAddress,
                              const std::string &ownerAddress,
                              std::uint64_t blockHeight,
                              const std::optional<crypto::Hash256> &transactionId =
                   std::nullopt);
  // Follow the canonical key-rotation chain to the staking account that now
  // backs votes signed by a historical validator key.
  std::string currentAddressFor(const std::string &historicalAddress) const;
  // Include the live key and each earlier key whose penalties it backs.
  std::vector<std::string>
  addressesForStake(const std::string &currentAddress) const;
  bool isSupersededAddress(const std::string &validatorAddress) const;

  const Accounts &accounts() const;
  std::vector<StakePositionView> positions() const;
  std::vector<StakePositionView>
  positionsForOwner(const std::string &ownerAddress) const;
  const utils::PersistentVector<StakeLifecycleRecord> &lifecycleRecords() const;

  std::size_t size() const;

  bool isValid() const;

  // True only if both are the same immutable version, hence equal bytes.
  bool sharesWith(const StakingRegistry &other) const {
    return m_historical == other.m_historical && m_backing == other.m_backing &&
           m_accounts.sharesWith(other.m_accounts) &&
           m_positionsByValidatorAndOwner.sharesWith(
               other.m_positionsByValidatorAndOwner) &&
           m_lifecycleRecords.sharesWith(other.m_lifecycleRecords);
  }

  // Accounts, positions, lots and lifecycle events have distinct key prefixes.
  void updateTree(core::DomainTree &tree, const StakingRegistry *previous) const;
  static StakingRegistry fromTree(const core::DomainTree &tree);

  std::string encode() const;
  // Throws for anything but the canonical bytes of one valid registry.
  static StakingRegistry decode(std::string_view bytes);
  // Historical decoding is selected by the authenticated profile. A typed
  // reader never retries the old format on failure.
  static StakingRegistry historical();
  static StakingRegistry decodeHistorical(std::string_view bytes);
  bool isHistorical() const { return m_historical; }
  void activateTypedEncoding();

private:
  friend class StakeBacking;
  struct LotLedger;
  struct CollateralCache;
  struct CollateralIndex;
  std::shared_ptr<const LotLedger> m_backing;
  std::shared_ptr<CollateralCache> m_collateral;
  void replaceBacking(std::shared_ptr<const LotLedger> ledger);
  const CollateralIndex &collateralIndex() const;
  void checkStakeEvent(std::uint64_t height,
                       const std::optional<crypto::Hash256> &transactionId) const;
  void advanceBacking(const StakeLifecycleRecord &record);
  void restoreBacking(const StakeLots &lots);
  bool backingIsValid() const;
  static StakeLifecycleRecord readLifecycle(const std::string &bytes, bool historical,
                                            bool hasLots);
  static StakingRegistry decodeProfile(std::string_view bytes, bool historical);
  static StakingRegistry restoreProfile(
      std::map<std::string, economics::StakeAccount> accounts,
      std::vector<StakePositionView> positions,
      std::vector<StakeLifecycleRecord> lifecycleRecords, bool historical);
  bool m_historical = false;
  Accounts m_accounts;
  utils::PersistentMap<std::string, Positions> m_positionsByValidatorAndOwner;
  // Earliest possible activation. Top-ups and slashing can leave this bound
  // early. The next due scan recalculates it from the remaining positions.
  std::optional<std::uint64_t> m_nextActivation;
  void noteActivation(std::uint64_t height);
  utils::PersistentVector<StakeLifecycleRecord> m_lifecycleRecords;
  utils::PersistentMap<std::string, std::string> m_rotationSuccessors;
  utils::PersistentMap<std::string, utils::PersistentVector<std::string>>
      m_rotationPredecessors;
  void indexRotation(const std::string &previous, const std::string &successor);

  // An empty set if the validator has none. A change must be stored back.
  Positions positionsFor(const std::string &validatorAddress) const;

  StakePositionView viewFor(const std::string &validatorAddress,
                            const std::string &ownerAddress,
                            const Position &position) const;

  void appendLifecycleRecord(StakeAction action,
                             const std::optional<crypto::Hash256> &transactionId,
                             const std::string &ownerAddress,
                             const std::string &validatorAddress,
                             utils::Amount amount, std::uint64_t blockHeight,
                             const Position &position,
                             std::string previousValidatorAddress = "",
                             std::int64_t blockTimestamp = 0);

  void rewriteAccountFromPositions(const std::string &validatorAddress,
                                   bool preserveJailed,
                                   bool preserveTombstoned);
};

} // namespace nodo::node

#endif
