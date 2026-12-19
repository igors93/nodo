#include "utils/SafeScalar.hpp"
#include "node/StakingRegistry.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

bool isSafeScalar(const std::string &value) {
  return utils::isSafeDelimitedText(value, std::string::npos, ";{}[],\n\r\t");
}

utils::Amount safeAvailable(const economics::StakeAccount &account) {
  if (account.bondedAmount() < account.slashedAmount()) {
    throw std::logic_error(
        "Invalid stake account has slash above bonded amount.");
  }
  return account.bondedAmount() - account.slashedAmount();
}

utils::Amount positionAvailable(const StakingRegistry::Position &position) {
  return position.activeAmount + position.pendingActivationAmount +
         position.pendingUnbondingAmount;
}

std::int64_t withdrawableTime(std::int64_t blockTimestamp) {
  constexpr std::int64_t delay =
      AccountabilityWindow::kUnbondingSeconds +
      AccountabilityWindow::kFutureBlockSkewSeconds;
  if (blockTimestamp <= 0 ||
      blockTimestamp > std::numeric_limits<std::int64_t>::max() - delay)
    throw std::overflow_error("Stake withdrawable time would overflow.");
  return blockTimestamp + delay;
}

StakePositionStatus statusFor(const StakingRegistry::Position &position) {
  if (position.status == StakePositionStatus::TOMBSTONED) {
    return StakePositionStatus::TOMBSTONED;
  }
  if ((position.activeAmount + position.pendingActivationAmount +
       position.pendingUnbondingAmount)
          .isZero()) {
    return StakePositionStatus::WITHDRAWN;
  }
  if (position.activeAmount.isPositive() ||
      position.pendingUnbondingAmount.isPositive()) {
    return position.pendingUnbondingAmount.isPositive() &&
                   position.activeAmount.isZero()
               ? StakePositionStatus::UNBONDING
               : StakePositionStatus::ACTIVE;
  }
  return StakePositionStatus::PENDING_ACTIVATION;
}

void requireValidOperationInput(const std::string &ownerAddress,
                                const std::string &validatorAddress,
                                utils::Amount amount,
                                std::uint64_t blockHeight) {
  if (!isSafeScalar(ownerAddress) || !isSafeScalar(validatorAddress) ||
      !amount.isPositive() || blockHeight == 0) {
    throw std::invalid_argument("Invalid staking lifecycle operation.");
  }
}

} // namespace

std::string stakePositionStatusToString(StakePositionStatus status) {
  switch (status) {
  case StakePositionStatus::PENDING_ACTIVATION:
    return "PENDING_ACTIVATION";
  case StakePositionStatus::ACTIVE:
    return "ACTIVE";
  case StakePositionStatus::UNBONDING:
    return "UNBONDING";
  case StakePositionStatus::WITHDRAWN:
    return "WITHDRAWN";
  case StakePositionStatus::TOMBSTONED:
    return "TOMBSTONED";
  default:
    return "PENDING_ACTIVATION";
  }
}

namespace {
// Frozen legacy wire grammar. These are the exact byte sequences written by
// the old engine. The typed engine never accepts or renders these strings.
struct HistoricalStakeTag {
  StakeAction action;
  const char *token;
  const char *suffix;
};

constexpr std::array<HistoricalStakeTag, 9> historicalStakeTags{{
    {StakeAction::DEPOSIT, "DEPOSIT", "stake deposit pending activation"},
    {StakeAction::TOP_UP, "TOP_UP", "stake top-up pending activation"},
    {StakeAction::UNLOCK, "UNLOCK", "stake moved to unbonding"},
    {StakeAction::WITHDRAW, "WITHDRAW", "withdrawable stake credited to liquid account"},
    {StakeAction::VALIDATOR_EXIT_UNBOND, "VALIDATOR_EXIT_UNBOND",
     "validator exit moved active stake to unbonding"},
    {StakeAction::ACTIVATE, "ACTIVATE", "pending stake activated at deterministic height"},
    {StakeAction::SLASH, "SLASH", "stake slashed"},
    {StakeAction::SLASH_AND_TOMBSTONE, "SLASH", "stake slashed and validator tombstoned"},
    {StakeAction::VALIDATOR_KEY_ROTATE, "VALIDATOR_KEY_ROTATE", "validator key rotation from "},
}};

StakeAction readHistoricalStakeTag(const std::string &token,
                                   const std::string &suffix,
                                   const std::string &previousAddress) {
  for (const auto &tag : historicalStakeTags) {
    if (token == tag.token && suffix == tag.suffix + previousAddress) {
      return tag.action;
    }
  }
  throw std::invalid_argument("Unrecognized historical stake event.");
}

std::string encodeLifecycle(const StakeLifecycleRecord &record, bool historical) {
  if (record.action < StakeAction::DEPOSIT || record.action > StakeAction::VALIDATOR_KEY_ROTATE ||
      (record.action == StakeAction::VALIDATOR_KEY_ROTATE) !=
          !record.previousValidatorAddress.empty()) {
    throw std::invalid_argument("Invalid stake action or predecessor.");
  }
  serialization::CanonicalWriter writer;
  if (historical) {
    writer.writeString(historicalStakeTags[static_cast<unsigned>(record.action) - 1].token);
  } else {
    writer.writeUInt8(static_cast<std::uint8_t>(record.action));
  }
  serialization::writeOptionalHash(writer, record.transactionId);
  serialization::writeAccount(writer, record.ownerAddress);
  serialization::writeAccount(writer, record.validatorAddress);
  if (historical) {
    writer.writeString(record.previousValidatorAddress);
  } else if (record.action == StakeAction::VALIDATOR_KEY_ROTATE) {
    serialization::writeAccount(writer, record.previousValidatorAddress);
  }
  writer.writeInt64(record.amount.rawUnits());
  writer.writeInt64(record.activeAfter.rawUnits());
  writer.writeInt64(record.pendingActivationAfter.rawUnits());
  writer.writeInt64(record.pendingUnbondingAfter.rawUnits());
  writer.writeInt64(record.slashedAfter.rawUnits());
  writer.writeUInt64(record.blockHeight);
  writer.writeUInt64(record.activationHeight);
  writer.writeUInt64(record.withdrawableHeight);
  if (historical) {
    const auto &tag = historicalStakeTags[static_cast<unsigned>(record.action) - 1];
    writer.writeString(tag.suffix + record.previousValidatorAddress);
  }
  return writer.byteString();
}

} // namespace

// The position in the log keeps identical actions in one block distinct.
void StakeLifecycleRecord::deriveId(std::size_t sequence, bool historical) {
  m_historical = historical;
  serialization::CanonicalWriter writer;
  writer.writeUInt64(sequence);
  writer.writeRaw(encode());
  recordId = crypto::taggedHash("STAKE-LIFECYCLE", writer.bytes());
}

utils::Amount StakePositionView::availableAmount() const {
  return activeAmount + pendingActivationAmount + pendingUnbondingAmount;
}

std::string StakePositionView::encode() const {
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, ownerAddress);
  serialization::writeAccount(writer, validatorAddress);
  writer.writeInt64(activeAmount.rawUnits());
  writer.writeInt64(pendingActivationAmount.rawUnits());
  writer.writeInt64(pendingUnbondingAmount.rawUnits());
  writer.writeInt64(withdrawnAmount.rawUnits());
  writer.writeInt64(slashedAmount.rawUnits());
  writer.writeInt64(rewardsPending.rawUnits());
  writer.writeUInt64(lockHeight);
  writer.writeUInt64(activationHeight);
  writer.writeUInt64(unbondingStartHeight);
  writer.writeUInt64(withdrawableHeight);
  writer.writeInt64(unbondingStartTime);
  writer.writeInt64(withdrawableTime);
  writer.writeUInt8(static_cast<std::uint8_t>(status));
  return writer.byteString();
}

bool StakeLifecycleRecord::isValid() const {
  return !recordId.isZero() && action >= StakeAction::DEPOSIT &&
         action <= StakeAction::VALIDATOR_KEY_ROTATE && isSafeScalar(ownerAddress) &&
         isSafeScalar(validatorAddress) &&
         (previousValidatorAddress.empty() ||
          isSafeScalar(previousValidatorAddress)) &&
         ((action == StakeAction::VALIDATOR_KEY_ROTATE) ==
          !previousValidatorAddress.empty()) &&
         (previousValidatorAddress.empty() ||
          previousValidatorAddress != validatorAddress) &&
         !amount.isNegative() &&
         !activeAfter.isNegative() && !pendingActivationAfter.isNegative() &&
         !pendingUnbondingAfter.isNegative() && !slashedAfter.isNegative() &&
         blockHeight > 0;
}

std::string StakeLifecycleRecord::encode() const {
  return encodeLifecycle(*this, m_historical);
}

StakingRegistry StakingRegistry::restore(
    std::map<std::string, economics::StakeAccount> accounts,
    std::vector<StakePositionView> positions,
    std::vector<StakeLifecycleRecord> lifecycleRecords) {
  return restoreProfile(std::move(accounts), std::move(positions),
                        std::move(lifecycleRecords), false);
}

StakingRegistry StakingRegistry::restoreProfile(
    std::map<std::string, economics::StakeAccount> accounts,
    std::vector<StakePositionView> positions,
    std::vector<StakeLifecycleRecord> lifecycleRecords, bool historical) {
  StakingRegistry registry;
  registry.m_historical = historical;
  registry.m_accounts = std::move(accounts);

  for (const StakePositionView &view : positions) {
    Position position;
    position.positionId =
        stakePositionId(view.ownerAddress, view.validatorAddress);
    position.activeAmount = view.activeAmount;
    position.pendingActivationAmount = view.pendingActivationAmount;
    position.pendingUnbondingAmount = view.pendingUnbondingAmount;
    position.withdrawnAmount = view.withdrawnAmount;
    position.slashedAmount = view.slashedAmount;
    position.rewardsPending = view.rewardsPending;
    position.lockHeight = view.lockHeight;
    position.activationHeight = view.activationHeight;
    position.unbondingStartHeight = view.unbondingStartHeight;
    position.withdrawableHeight = view.withdrawableHeight;
    position.unbondingStartTime = view.unbondingStartTime;
    position.withdrawableTime = view.withdrawableTime;
    position.status = view.status;
    registry.m_positionsByValidatorAndOwner[view.validatorAddress]
                                            [view.ownerAddress] = position;
  }

  registry.m_lifecycleRecords = std::move(lifecycleRecords);
  for (std::size_t i = 0; i < registry.m_lifecycleRecords.size(); ++i) {
    auto &record = registry.m_lifecycleRecords[i];
    record.deriveId(i, historical);
    if (record.action != StakeAction::VALIDATOR_KEY_ROTATE)
      continue;
    const auto [it, inserted] = registry.m_rotationSuccessors.emplace(
        record.previousValidatorAddress, record.validatorAddress);
    if (!inserted && it->second != record.validatorAddress)
      throw std::invalid_argument("Conflicting restored validator key rotations.");
  }

  if (!registry.isValid()) {
    throw std::invalid_argument(
        "Restored StakingRegistry failed structural validation.");
  }
  return registry;
}

crypto::Hash256
StakingRegistry::stakePositionId(const std::string &ownerAddress,
                                 const std::string &validatorAddress) {
  if (!isSafeScalar(ownerAddress) || !isSafeScalar(validatorAddress)) {
    throw std::invalid_argument("Stake position address is invalid.");
  }
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, validatorAddress);
  serialization::writeAccount(writer, ownerAddress);
  return crypto::taggedHash("STAKE-POSITION", writer.bytes());
}

bool StakingRegistry::hasAccount(const std::string &validatorAddress) const {
  return m_accounts.count(validatorAddress) > 0;
}

const economics::StakeAccount *
StakingRegistry::accountFor(const std::string &validatorAddress) const {
  const auto it = m_accounts.find(validatorAddress);
  if (it == m_accounts.end())
    return nullptr;
  return &it->second;
}

economics::StakeAccount
StakingRegistry::accountOrDefault(const std::string &validatorAddress) const {
  const auto *ptr = accountFor(validatorAddress);
  if (ptr != nullptr)
    return *ptr;
  return economics::StakeAccount(validatorAddress, utils::Amount());
}

void StakingRegistry::setAccount(const std::string &validatorAddress,
                                 economics::StakeAccount account) {
  if (!isSafeScalar(validatorAddress) || !account.isValid() ||
      account.validatorAddress() != validatorAddress) {
    throw std::invalid_argument(
        "Staking registry key does not match a valid stake account.");
  }
  if (isSupersededAddress(validatorAddress)) {
    throw std::invalid_argument(
        "Cannot modify staking state for a superseded rotated validator address.");
  }
  m_accounts[validatorAddress] = std::move(account);

  auto &positions = m_positionsByValidatorAndOwner[validatorAddress];
  utils::Amount materializedAvailable;
  utils::Amount materializedSlashed;
  for (const auto &[owner, position] : positions) {
    (void)owner;
    materializedAvailable = materializedAvailable + positionAvailable(position);
    materializedSlashed = materializedSlashed + position.slashedAmount;
  }
  const economics::StakeAccount &stored = m_accounts.at(validatorAddress);
  if (!positions.empty() &&
      (stored.bondedAmount() != materializedAvailable + materializedSlashed ||
       stored.slashedAmount() != materializedSlashed)) {
    positions.clear();
  }

  if (positions.empty()) {
    const utils::Amount available = safeAvailable(stored);
    if (available.isPositive() || stored.slashedAmount().isPositive()) {
      Position position;
      position.positionId = stakePositionId(validatorAddress, validatorAddress);
      position.activeAmount = available;
      position.slashedAmount = stored.slashedAmount();
      position.lockHeight = 1;
      position.activationHeight = 1;
      position.status =
          stored.tombstoned()
              ? StakePositionStatus::TOMBSTONED
              : (available.isPositive() ? StakePositionStatus::ACTIVE
                                        : StakePositionStatus::WITHDRAWN);
      positions[validatorAddress] = position;
    }
  }
}

void StakingRegistry::deposit(const std::string &ownerAddress,
                              const std::string &validatorAddress,
                              utils::Amount amount, std::uint64_t blockHeight,
                              bool requireExistingPosition,
                              const std::optional<crypto::Hash256> &transactionId) {
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);
  if (isSupersededAddress(validatorAddress)) {
    throw std::invalid_argument(
        "Cannot deposit into a superseded rotated validator address.");
  }
  const std::uint64_t activationHeight =
      ValidatorSetSchedule::activationHeight(blockHeight);

  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  if (current.tombstoned()) {
    throw std::invalid_argument("Cannot deposit into a tombstoned validator.");
  }

  auto &positions = m_positionsByValidatorAndOwner[validatorAddress];
  auto found = positions.find(ownerAddress);
  if (requireExistingPosition && found == positions.end()) {
    throw std::invalid_argument(
        "Stake top-up requires an existing owner position.");
  }
  if (found != positions.end() &&
      (found->second.status == StakePositionStatus::TOMBSTONED ||
       found->second.pendingUnbondingAmount.isPositive())) {
    throw std::invalid_argument(
        "Stake top-up requires a non-unbonding live position.");
  }

  Position next = found == positions.end() ? Position{} : found->second;
  if (next.positionId.isZero()) {
    next.positionId = stakePositionId(ownerAddress, validatorAddress);
    next.lockHeight = blockHeight;
  }
  next.pendingActivationAmount = next.pendingActivationAmount + amount;
  next.activationHeight = activationHeight;
  next.status = statusFor(next);
  positions[ownerAddress] = next;

  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(requireExistingPosition ? StakeAction::TOP_UP : StakeAction::DEPOSIT,
                        transactionId, ownerAddress, validatorAddress, amount,
                        blockHeight, positions.at(ownerAddress));
}

void StakingRegistry::requestUnlock(const std::string &ownerAddress,
                                    const std::string &validatorAddress,
                                    utils::Amount amount,
                                    std::uint64_t blockHeight,
                                    std::int64_t blockTimestamp,
                                    const std::optional<crypto::Hash256> &transactionId) {
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);
  if (blockHeight >
      std::numeric_limits<std::uint64_t>::max() - UNBONDING_DELAY_BLOCKS) {
    throw std::overflow_error("Stake withdrawable height would overflow.");
  }
  const std::int64_t deadline = withdrawableTime(blockTimestamp);

  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  if (current.jailed() || current.tombstoned()) {
    throw std::invalid_argument(
        "Jailed or tombstoned validator stake cannot be unlocked.");
  }

  auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end()) {
    throw std::invalid_argument("Validator has no staking positions.");
  }
  auto owner = validator->second.find(ownerAddress);
  if (owner == validator->second.end() || owner->second.activeAmount < amount) {
    throw std::invalid_argument("Stake unlock exceeds active owner stake.");
  }

  owner->second.activeAmount = owner->second.activeAmount - amount;
  owner->second.pendingUnbondingAmount =
      owner->second.pendingUnbondingAmount + amount;
  owner->second.unbondingStartHeight = blockHeight;
  owner->second.withdrawableHeight = blockHeight + UNBONDING_DELAY_BLOCKS;
  owner->second.unbondingStartTime = blockTimestamp;
  owner->second.withdrawableTime = deadline;
  owner->second.status = statusFor(owner->second);
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::UNLOCK, transactionId, ownerAddress, validatorAddress,
                        amount, blockHeight, owner->second);
}

void StakingRegistry::withdraw(const std::string &ownerAddress,
                               const std::string &validatorAddress,
                               utils::Amount amount, std::uint64_t blockHeight,
                               std::int64_t blockTimestamp,
                               const std::optional<crypto::Hash256> &transactionId) {
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);

  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  if (current.jailed() || current.tombstoned()) {
    throw std::invalid_argument(
        "Jailed or tombstoned validator stake cannot be withdrawn.");
  }

  auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end()) {
    throw std::invalid_argument("Validator has no staking positions.");
  }
  auto owner = validator->second.find(ownerAddress);
  if (owner == validator->second.end() ||
      owner->second.pendingUnbondingAmount < amount) {
    throw std::invalid_argument(
        "Stake withdrawal exceeds the owner's unbonding position.");
  }
  if (owner->second.withdrawableHeight == 0 ||
      owner->second.withdrawableTime == 0 ||
      blockHeight < owner->second.withdrawableHeight ||
      blockTimestamp < owner->second.withdrawableTime) {
    throw std::invalid_argument("Stake unbonding cooldown has not elapsed.");
  }

  owner->second.pendingUnbondingAmount =
      owner->second.pendingUnbondingAmount - amount;
  owner->second.withdrawnAmount = owner->second.withdrawnAmount + amount;
  owner->second.status = statusFor(owner->second);
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::WITHDRAW, transactionId, ownerAddress,
                        validatorAddress, amount, blockHeight, owner->second);
}

void StakingRegistry::requestValidatorExit(const std::string &ownerAddress,
                                           const std::string &validatorAddress,
                                           std::uint64_t blockHeight,
                                           std::int64_t blockTimestamp,
                                           const std::optional<crypto::Hash256> &transactionId) {
  if (!isSafeScalar(ownerAddress) || !isSafeScalar(validatorAddress) ||
      blockHeight == 0) {
    throw std::invalid_argument("Invalid validator exit staking operation.");
  }
  if (blockHeight >
      std::numeric_limits<std::uint64_t>::max() - UNBONDING_DELAY_BLOCKS) {
    throw std::overflow_error("Stake withdrawable height would overflow.");
  }
  const std::int64_t deadline = withdrawableTime(blockTimestamp);
  auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end()) {
    return;
  }
  auto owner = validator->second.find(ownerAddress);
  if (owner == validator->second.end() || owner->second.activeAmount.isZero()) {
    return;
  }
  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  const utils::Amount amount = owner->second.activeAmount;
  owner->second.activeAmount = utils::Amount();
  owner->second.pendingUnbondingAmount =
      owner->second.pendingUnbondingAmount + amount;
  owner->second.unbondingStartHeight = blockHeight;
  owner->second.withdrawableHeight = blockHeight + UNBONDING_DELAY_BLOCKS;
  owner->second.unbondingStartTime = blockTimestamp;
  owner->second.withdrawableTime = deadline;
  owner->second.status = statusFor(owner->second);
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::VALIDATOR_EXIT_UNBOND, transactionId, ownerAddress,
                        validatorAddress, amount, blockHeight, owner->second);
}

bool StakingRegistry::activatePending(std::uint64_t boundaryHeight) {
  if (boundaryHeight == 0)
    return false;

  bool changed = false;
  for (auto &[validator, positions] : m_positionsByValidatorAndOwner) {
    const economics::StakeAccount current = accountOrDefault(validator);
    if (current.tombstoned())
      continue;
    for (auto &[owner, position] : positions) {
      (void)owner;
      if (position.pendingActivationAmount.isPositive() &&
          position.activationHeight <= boundaryHeight) {
        const utils::Amount activated = position.pendingActivationAmount;
        position.activeAmount = position.activeAmount + activated;
        position.pendingActivationAmount = utils::Amount();
        position.status = statusFor(position);
        appendLifecycleRecord(
            StakeAction::ACTIVATE, std::nullopt, owner, validator, activated,
            boundaryHeight, position);
        changed = true;
      }
    }
    if (changed) {
      rewriteAccountFromPositions(validator, current.jailed(),
                                  current.tombstoned());
    }
  }
  return changed;
}

void StakingRegistry::applyPenaltyState(const std::string &validatorAddress,
                                        utils::Amount totalSlashedAmount,
                                        bool jailed, bool tombstoned,
                                        std::uint64_t blockHeight) {
  if (!isSafeScalar(validatorAddress) || totalSlashedAmount.isNegative() ||
      blockHeight == 0) {
    throw std::invalid_argument("Invalid staking penalty state.");
  }

  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  if (totalSlashedAmount < current.slashedAmount()) {
    throw std::invalid_argument("Canonical slashing total cannot decrease.");
  }

  utils::Amount remainingSlash = totalSlashedAmount - current.slashedAmount();
  auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator != m_positionsByValidatorAndOwner.end()) {
    for (auto &[owner, position] : validator->second) {
      if (remainingSlash.isZero())
        break;

      utils::Amount fromActive;
      if (position.activeAmount < remainingSlash) {
        fromActive = position.activeAmount;
      } else {
        fromActive = remainingSlash;
      }
      if (fromActive.isPositive()) {
        position.activeAmount = position.activeAmount - fromActive;
        position.slashedAmount = position.slashedAmount + fromActive;
        remainingSlash = remainingSlash - fromActive;
      }

      utils::Amount fromPendingActivation;
      if (remainingSlash.isPositive()) {
        fromPendingActivation =
            position.pendingActivationAmount < remainingSlash
                ? position.pendingActivationAmount
                : remainingSlash;
        if (fromPendingActivation.isPositive()) {
          position.pendingActivationAmount =
              position.pendingActivationAmount - fromPendingActivation;
          position.slashedAmount =
              position.slashedAmount + fromPendingActivation;
          remainingSlash = remainingSlash - fromPendingActivation;
        }
      }

      utils::Amount fromUnbonding;
      if (remainingSlash.isPositive()) {
        fromUnbonding = position.pendingUnbondingAmount < remainingSlash
                            ? position.pendingUnbondingAmount
                            : remainingSlash;
        if (fromUnbonding.isPositive()) {
          position.pendingUnbondingAmount =
              position.pendingUnbondingAmount - fromUnbonding;
          position.slashedAmount = position.slashedAmount + fromUnbonding;
          remainingSlash = remainingSlash - fromUnbonding;
        }
      }

      if (tombstoned) {
        position.status = StakePositionStatus::TOMBSTONED;
      } else {
        position.status = statusFor(position);
      }
      const utils::Amount applied =
          fromActive + fromPendingActivation + fromUnbonding;
      if (applied.isPositive()) {
        appendLifecycleRecord(tombstoned ? StakeAction::SLASH_AND_TOMBSTONE
                                         : StakeAction::SLASH,
                              std::nullopt, owner, validatorAddress, applied,
                              blockHeight, position);
      }
    }
  }

  if (remainingSlash.isPositive()) {
    throw std::invalid_argument(
        "Canonical slashing total exceeds remaining stake positions.");
  }

  rewriteAccountFromPositions(validatorAddress, jailed || tombstoned,
                              tombstoned);
  const economics::StakeAccount rewritten = accountOrDefault(validatorAddress);
  if (rewritten.slashedAmount() != totalSlashedAmount) {
    setAccount(validatorAddress,
               economics::StakeAccount(
                   validatorAddress, rewritten.bondedAmount(),
                   totalSlashedAmount, jailed || tombstoned, tombstoned));
  }
}

utils::Amount
StakingRegistry::ownedStake(const std::string &ownerAddress,
                            const std::string &validatorAddress) const {
  return activeStake(ownerAddress, validatorAddress) +
         pendingActivationStake(ownerAddress, validatorAddress) +
         pendingUnbondingStake(ownerAddress, validatorAddress);
}

utils::Amount
StakingRegistry::activeStake(const std::string &ownerAddress,
                             const std::string &validatorAddress) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return utils::Amount();
  const auto owner = validator->second.find(ownerAddress);
  return owner == validator->second.end() ? utils::Amount()
                                          : owner->second.activeAmount;
}

utils::Amount StakingRegistry::pendingActivationStake(
    const std::string &ownerAddress,
    const std::string &validatorAddress) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return utils::Amount();
  const auto owner = validator->second.find(ownerAddress);
  return owner == validator->second.end()
             ? utils::Amount()
             : owner->second.pendingActivationAmount;
}

utils::Amount StakingRegistry::pendingUnbondingStake(
    const std::string &ownerAddress,
    const std::string &validatorAddress) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return utils::Amount();
  const auto owner = validator->second.find(ownerAddress);
  return owner == validator->second.end()
             ? utils::Amount()
             : owner->second.pendingUnbondingAmount;
}

utils::Amount
StakingRegistry::withdrawableStake(const std::string &ownerAddress,
                                   const std::string &validatorAddress,
                                   std::uint64_t blockHeight) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return utils::Amount();
  const auto owner = validator->second.find(ownerAddress);
  if (owner == validator->second.end() ||
      owner->second.withdrawableHeight == 0 ||
      blockHeight < owner->second.withdrawableHeight) {
    return utils::Amount();
  }
  return owner->second.pendingUnbondingAmount;
}

utils::Amount StakingRegistry::withdrawableStake(
    const std::string &ownerAddress, const std::string &validatorAddress,
    std::uint64_t blockHeight, std::int64_t blockTimestamp) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return utils::Amount();
  const auto owner = validator->second.find(ownerAddress);
  if (owner == validator->second.end() ||
      owner->second.withdrawableTime == 0 ||
      blockTimestamp < owner->second.withdrawableTime)
    return utils::Amount();
  return withdrawableStake(ownerAddress, validatorAddress, blockHeight);
}

utils::Amount
StakingRegistry::activeStakeFor(const std::string &validatorAddress) const {
  const auto account = m_accounts.find(validatorAddress);
  if (account != m_accounts.end() &&
      (account->second.jailed() || account->second.tombstoned())) {
    return utils::Amount();
  }
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end() ||
      validator->second.empty()) {
    return account == m_accounts.end() ? utils::Amount()
                                       : safeAvailable(account->second);
  }
  utils::Amount total;
  for (const auto &[owner, position] : validator->second) {
    (void)owner;
    if (position.status != StakePositionStatus::TOMBSTONED) {
      total = total + position.activeAmount;
    }
  }
  return total;
}

utils::Amount
StakingRegistry::bondedStakeFor(const std::string &validatorAddress) const {
  return accountOrDefault(validatorAddress).bondedAmount();
}

std::uint64_t
StakingRegistry::unlockHeight(const std::string &ownerAddress,
                              const std::string &validatorAddress) const {
  const auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  if (validator == m_positionsByValidatorAndOwner.end())
    return 0;
  const auto owner = validator->second.find(ownerAddress);
  return owner == validator->second.end() ? 0
                                          : owner->second.withdrawableHeight;
}

void StakingRegistry::unjail(const std::string &validatorAddress) {
  economics::StakeAccount account = accountOrDefault(validatorAddress);
  if (!account.isValid() || !account.jailed() || account.tombstoned()) {
    throw std::invalid_argument("Validator staking state cannot be unjailed.");
  }
  account.unjail();
  setAccount(validatorAddress, std::move(account));
}

void StakingRegistry::rotateValidatorAddress(
    const std::string &oldValidatorAddress,
    const std::string &newValidatorAddress, const std::string &ownerAddress,
    std::uint64_t blockHeight, const std::optional<crypto::Hash256> &transactionId) {
  if (!isSafeScalar(oldValidatorAddress) ||
      !isSafeScalar(newValidatorAddress) || !isSafeScalar(ownerAddress) ||
      oldValidatorAddress == newValidatorAddress || blockHeight == 0) {
    throw std::invalid_argument(
        "Invalid validator key rotation staking input.");
  }
  if (m_accounts.find(newValidatorAddress) != m_accounts.end() ||
      m_positionsByValidatorAndOwner.find(newValidatorAddress) !=
          m_positionsByValidatorAndOwner.end() ||
      m_rotationSuccessors.contains(newValidatorAddress)) {
    throw std::invalid_argument(
        "New validator address already has staking history or state.");
  }

  auto accountIt = m_accounts.find(oldValidatorAddress);
  auto positionsIt = m_positionsByValidatorAndOwner.find(oldValidatorAddress);
  if (accountIt == m_accounts.end() ||
      positionsIt == m_positionsByValidatorAndOwner.end()) {
    throw std::invalid_argument(
        "Old validator has no staking state to rotate.");
  }

  const economics::StakeAccount oldAccount = accountIt->second;
  auto movedPositions = positionsIt->second;
  if (movedPositions.find(ownerAddress) == movedPositions.end()) {
    throw std::invalid_argument(
        "Validator key rotation owner has no stake position.");
  }

  m_accounts.erase(accountIt);
  m_positionsByValidatorAndOwner.erase(positionsIt);

  for (auto &[owner, position] : movedPositions) {
    position.positionId = stakePositionId(owner, newValidatorAddress);
    appendLifecycleRecord(StakeAction::VALIDATOR_KEY_ROTATE, transactionId, owner,
                          newValidatorAddress, positionAvailable(position),
                          blockHeight, position,
                          oldValidatorAddress);
  }

  m_positionsByValidatorAndOwner.emplace(newValidatorAddress,
                                         std::move(movedPositions));
  m_accounts.emplace(
      newValidatorAddress,
      economics::StakeAccount(newValidatorAddress, oldAccount.bondedAmount(),
                              oldAccount.slashedAmount(), oldAccount.jailed(),
                              oldAccount.tombstoned()));
  // Evidence still names the historical key. Keep the predecessor reserved
  // so each past address resolves to exactly one live staking account.
  m_rotationSuccessors.emplace(oldValidatorAddress, newValidatorAddress);

  if (!isValid()) {
    throw std::logic_error("Staking registry failed post key-rotation audit.");
  }
}

std::string StakingRegistry::currentAddressFor(
    const std::string &historicalAddress) const {
  std::string current = historicalAddress;
  for (std::size_t i = 0; i <= m_rotationSuccessors.size(); ++i) {
    const auto found = m_rotationSuccessors.find(current);
    if (found == m_rotationSuccessors.end())
      return current;
    current = found->second;
  }
  throw std::logic_error("Validator key-rotation chain contains a cycle.");
}

bool StakingRegistry::isSupersededAddress(
    const std::string &validatorAddress) const {
  return m_rotationSuccessors.contains(validatorAddress);
}

const std::map<std::string, economics::StakeAccount> &
StakingRegistry::accounts() const {
  return m_accounts;
}

std::vector<StakePositionView> StakingRegistry::positions() const {
  std::vector<StakePositionView> result;
  for (const auto &[validator, ownerPositions] :
       m_positionsByValidatorAndOwner) {
    for (const auto &[owner, position] : ownerPositions) {
      result.push_back(viewFor(validator, owner, position));
    }
  }
  return result;
}

std::vector<StakePositionView>
StakingRegistry::positionsForOwner(const std::string &ownerAddress) const {
  std::vector<StakePositionView> result;
  for (const auto &[validator, ownerPositions] :
       m_positionsByValidatorAndOwner) {
    const auto found = ownerPositions.find(ownerAddress);
    if (found != ownerPositions.end()) {
      result.push_back(viewFor(validator, ownerAddress, found->second));
    }
  }
  return result;
}

const std::vector<StakeLifecycleRecord> &
StakingRegistry::lifecycleRecords() const {
  return m_lifecycleRecords;
}

std::size_t StakingRegistry::size() const { return m_accounts.size(); }

bool StakingRegistry::isValid() const {
  for (const auto &[addr, account] : m_accounts) {
    if (!isSafeScalar(addr) || !account.isValid() ||
        account.validatorAddress() != addr) {
      return false;
    }
  }
  for (const auto &[validator, positions] : m_positionsByValidatorAndOwner) {
    if (!isSafeScalar(validator))
      return false;
    utils::Amount availableTotal;
    utils::Amount slashedTotal;
    for (const auto &[owner, position] : positions) {
      if (!isSafeScalar(owner) ||
          position.positionId != stakePositionId(owner, validator) ||
          position.lockHeight == 0 || position.activationHeight == 0 ||
          position.activeAmount.isNegative() ||
          position.pendingActivationAmount.isNegative() ||
          position.pendingUnbondingAmount.isNegative() ||
          position.withdrawnAmount.isNegative() ||
          position.slashedAmount.isNegative() ||
          position.rewardsPending.isNegative() ||
          position.unbondingStartTime < 0 ||
          position.withdrawableTime < 0) {
        return false;
      }
      if (position.pendingUnbondingAmount.isPositive() &&
          (position.unbondingStartHeight == 0 ||
           position.unbondingStartTime <= 0 ||
           position.unbondingStartHeight >
               std::numeric_limits<std::uint64_t>::max() -
                   UNBONDING_DELAY_BLOCKS ||
           position.withdrawableHeight !=
               position.unbondingStartHeight + UNBONDING_DELAY_BLOCKS ||
           position.unbondingStartTime >
               std::numeric_limits<std::int64_t>::max() -
                   AccountabilityWindow::kUnbondingSeconds -
                   AccountabilityWindow::kFutureBlockSkewSeconds ||
           position.withdrawableTime !=
               position.unbondingStartTime +
                   AccountabilityWindow::kUnbondingSeconds +
                   AccountabilityWindow::kFutureBlockSkewSeconds))
        return false;
      availableTotal = availableTotal + positionAvailable(position);
      slashedTotal = slashedTotal + position.slashedAmount;
    }
    const auto account = m_accounts.find(validator);
    if (account == m_accounts.end())
      return false;
    if (account->second.slashedAmount() != slashedTotal)
      return false;
    if (account->second.bondedAmount() != availableTotal + slashedTotal)
      return false;
  }
  std::map<std::string, std::string> expectedRotations;
  for (const auto &record : m_lifecycleRecords) {
    if (record.m_historical != m_historical || !record.isValid())
      return false;
    if (record.action == StakeAction::VALIDATOR_KEY_ROTATE) {
      const auto [it, inserted] = expectedRotations.emplace(
          record.previousValidatorAddress, record.validatorAddress);
      if (!inserted && it->second != record.validatorAddress)
        return false;
    }
  }
  if (expectedRotations != m_rotationSuccessors)
    return false;
  for (const auto &[oldAddress, newAddress] : m_rotationSuccessors) {
    (void)newAddress;
    try {
      const std::string current = currentAddressFor(oldAddress);
      if (current == oldAddress || m_accounts.contains(oldAddress) ||
          !m_accounts.contains(current))
        return false;
    } catch (const std::logic_error &) {
      return false;
    }
  }
  return true;
}

std::string StakingRegistry::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      m_historical ? serialization::ObjectKind::STAKING_STATE
                   : serialization::ObjectKind::TYPED_STAKING_STATE);
  writer.writeUInt32(static_cast<std::uint32_t>(m_accounts.size()));
  for (const auto &[address, account] : m_accounts) {
    serialization::writeAccount(writer, address);
    writer.writeInt64(account.bondedAmount().rawUnits());
    writer.writeInt64(account.slashedAmount().rawUnits());
    writer.writeBool(account.jailed());
    writer.writeBool(account.tombstoned());
  }
  const std::vector<StakePositionView> allPositions = positions();
  writer.writeUInt32(static_cast<std::uint32_t>(allPositions.size()));
  for (const StakePositionView &position : allPositions) {
    writer.writeString(position.encode());
  }
  writer.writeUInt32(static_cast<std::uint32_t>(m_lifecycleRecords.size()));
  for (const StakeLifecycleRecord &record : m_lifecycleRecords) {
    writer.writeString(record.encode());
  }
  return writer.byteString();
}

StakingRegistry StakingRegistry::decode(std::string_view bytes) {
  return decodeProfile(bytes, false);
}

StakingRegistry StakingRegistry::historical() {
  StakingRegistry registry;
  registry.m_historical = true;
  return registry;
}

StakingRegistry StakingRegistry::decodeHistorical(std::string_view bytes) {
  return decodeProfile(bytes, true);
}

void StakingRegistry::activateTypedEncoding() {
  if (!m_historical) {
    return;
  }
  auto typed = m_lifecycleRecords;
  for (std::size_t i = 0; i < typed.size(); ++i) {
    typed[i].deriveId(i, false);
  }
  m_lifecycleRecords.swap(typed);
  m_historical = false;
}

StakingRegistry StakingRegistry::decodeProfile(std::string_view bytes, bool historical) {
  serialization::CanonicalReader reader = serialization::openObject(
      historical ? serialization::ObjectKind::STAKING_STATE
                 : serialization::ObjectKind::TYPED_STAKING_STATE, bytes);
  const auto readAmount = [](serialization::CanonicalReader &source) {
    return utils::Amount::fromRawUnits(source.readInt64());
  };

  const std::uint32_t accountCount = reader.readCount(23);
  std::map<std::string, economics::StakeAccount> accounts;
  for (std::uint32_t index = 0; index < accountCount; ++index) {
    const std::string address = serialization::readAccount(reader);
    const utils::Amount bonded = readAmount(reader);
    const utils::Amount slashed = readAmount(reader);
    const bool jailed = reader.readBool();
    const bool tombstoned = reader.readBool();
    if (!accounts
             .emplace(address, economics::StakeAccount(address, bonded, slashed,
                                                       jailed, tombstoned))
             .second) {
      throw std::invalid_argument("Duplicate stake account.");
    }
  }

  const std::uint32_t positionCount = reader.readCount(4);
  std::vector<StakePositionView> positions;
  positions.reserve(positionCount);
  for (std::uint32_t index = 0; index < positionCount; ++index) {
    serialization::CanonicalReader item(reader.readString());
    StakePositionView view;
    view.ownerAddress = serialization::readAccount(item);
    view.validatorAddress = serialization::readAccount(item);
    view.activeAmount = readAmount(item);
    view.pendingActivationAmount = readAmount(item);
    view.pendingUnbondingAmount = readAmount(item);
    view.withdrawnAmount = readAmount(item);
    view.slashedAmount = readAmount(item);
    view.rewardsPending = readAmount(item);
    view.lockHeight = item.readUInt64();
    view.activationHeight = item.readUInt64();
    view.unbondingStartHeight = item.readUInt64();
    view.withdrawableHeight = item.readUInt64();
    view.unbondingStartTime = item.readInt64();
    view.withdrawableTime = item.readInt64();
    view.status =
        serialization::readEnum(item, StakePositionStatus::TOMBSTONED);
    item.requireFullyConsumed();
    view.positionId = stakePositionId(view.ownerAddress, view.validatorAddress);
    positions.push_back(std::move(view));
  }

  const std::uint32_t recordCount = reader.readCount(4);
  std::vector<StakeLifecycleRecord> records;
  records.reserve(recordCount);
  for (std::uint32_t index = 0; index < recordCount; ++index) {
    serialization::CanonicalReader item(reader.readString());
    StakeLifecycleRecord record;
    std::string historicalToken;
    if (historical) {
      historicalToken = item.readString();
    } else {
      record.action = serialization::readEnum(item, StakeAction::VALIDATOR_KEY_ROTATE);
    }
    record.transactionId = serialization::readOptionalHash(item);
    record.ownerAddress = serialization::readAccount(item);
    record.validatorAddress = serialization::readAccount(item);
    if (historical) {
      record.previousValidatorAddress = item.readString();
    } else if (record.action == StakeAction::VALIDATOR_KEY_ROTATE) {
      record.previousValidatorAddress = serialization::readAccount(item);
    }
    record.amount = readAmount(item);
    record.activeAfter = readAmount(item);
    record.pendingActivationAfter = readAmount(item);
    record.pendingUnbondingAfter = readAmount(item);
    record.slashedAfter = readAmount(item);
    record.blockHeight = item.readUInt64();
    record.activationHeight = item.readUInt64();
    record.withdrawableHeight = item.readUInt64();
    if (historical) {
      record.action = readHistoricalStakeTag(historicalToken, item.readString(),
                                             record.previousValidatorAddress);
    }
    item.requireFullyConsumed();
    records.push_back(std::move(record));
  }
  reader.requireFullyConsumed();

  StakingRegistry registry = restoreProfile(
      std::move(accounts), std::move(positions), std::move(records), historical);
  if (registry.encode() != bytes) {
    throw std::invalid_argument("Encoded staking state is not canonical.");
  }
  return registry;
}

StakePositionView StakingRegistry::viewFor(const std::string &validatorAddress,
                                           const std::string &ownerAddress,
                                           const Position &position) const {
  StakePositionView view;
  view.positionId = position.positionId;
  view.ownerAddress = ownerAddress;
  view.validatorAddress = validatorAddress;
  view.activeAmount = position.activeAmount;
  view.pendingActivationAmount = position.pendingActivationAmount;
  view.pendingUnbondingAmount = position.pendingUnbondingAmount;
  view.withdrawnAmount = position.withdrawnAmount;
  view.slashedAmount = position.slashedAmount;
  view.rewardsPending = position.rewardsPending;
  view.lockHeight = position.lockHeight;
  view.activationHeight = position.activationHeight;
  view.unbondingStartHeight = position.unbondingStartHeight;
  view.withdrawableHeight = position.withdrawableHeight;
  view.unbondingStartTime = position.unbondingStartTime;
  view.withdrawableTime = position.withdrawableTime;
  view.status = position.status;
  return view;
}

void StakingRegistry::appendLifecycleRecord(
    StakeAction action, const std::optional<crypto::Hash256> &transactionId,
    const std::string &ownerAddress, const std::string &validatorAddress,
    utils::Amount amount, std::uint64_t blockHeight, const Position &position,
    std::string previousValidatorAddress) {
  StakeLifecycleRecord record;
  record.action = action;
  record.transactionId = transactionId;
  record.ownerAddress = ownerAddress;
  record.validatorAddress = validatorAddress;
  record.previousValidatorAddress = std::move(previousValidatorAddress);
  record.amount = amount;
  record.activeAfter = position.activeAmount;
  record.pendingActivationAfter = position.pendingActivationAmount;
  record.pendingUnbondingAfter = position.pendingUnbondingAmount;
  record.slashedAfter = position.slashedAmount;
  record.blockHeight = blockHeight;
  record.activationHeight = position.activationHeight;
  record.withdrawableHeight = position.withdrawableHeight;
  record.deriveId(m_lifecycleRecords.size(), m_historical);
  if (!record.isValid()) {
    throw std::logic_error("Generated invalid stake lifecycle record.");
  }
  m_lifecycleRecords.push_back(std::move(record));
}

void StakingRegistry::rewriteAccountFromPositions(
    const std::string &validatorAddress, bool preserveJailed,
    bool preserveTombstoned) {
  auto validator = m_positionsByValidatorAndOwner.find(validatorAddress);
  utils::Amount availableTotal;
  utils::Amount slashedTotal;
  if (validator != m_positionsByValidatorAndOwner.end()) {
    for (auto &[owner, position] : validator->second) {
      (void)owner;
      if (preserveTombstoned) {
        position.status = StakePositionStatus::TOMBSTONED;
      } else {
        position.status = statusFor(position);
      }
      availableTotal = availableTotal + positionAvailable(position);
      slashedTotal = slashedTotal + position.slashedAmount;
    }
  }
  setAccount(validatorAddress,
             economics::StakeAccount(
                 validatorAddress, availableTotal + slashedTotal, slashedTotal,
                 preserveJailed || preserveTombstoned, preserveTombstoned));
}

} // namespace nodo::node
