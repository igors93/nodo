#include "core/DomainTree.hpp"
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
  if (position.activeAmount.isZero() && position.pendingActivationAmount.isZero() &&
      position.pendingUnbondingAmount.isZero()) {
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

bool timedStakeEvent(StakeAction action) {
  return action == StakeAction::UNLOCK || action == StakeAction::WITHDRAW ||
         action == StakeAction::VALIDATOR_EXIT_UNBOND;
}

std::string encodeLifecycle(const StakeLifecycleRecord &record, bool historical) {
  if (record.action < StakeAction::DEPOSIT || record.action > StakeAction::REGISTER ||
      (historical && record.action == StakeAction::REGISTER) ||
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
  writer.writeAmount(record.amount);
  writer.writeAmount(record.activeAfter);
  writer.writeAmount(record.pendingActivationAfter);
  writer.writeAmount(record.pendingUnbondingAfter);
  writer.writeAmount(record.slashedAfter);
  writer.writeUInt64(record.blockHeight);
  writer.writeUInt64(record.activationHeight);
  writer.writeUInt64(record.withdrawableHeight);
  if (record.blockTimestamp() != 0) writer.writeInt64(record.blockTimestamp());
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
  writer.writeAmount(activeAmount);
  writer.writeAmount(pendingActivationAmount);
  writer.writeAmount(pendingUnbondingAmount);
  writer.writeAmount(withdrawnAmount);
  writer.writeAmount(slashedAmount);
  writer.writeAmount(rewardsPending);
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
         action <= StakeAction::REGISTER && isSafeScalar(ownerAddress) &&
         isSafeScalar(validatorAddress) &&
         (previousValidatorAddress.empty() ||
          isSafeScalar(previousValidatorAddress)) &&
         ((action == StakeAction::VALIDATOR_KEY_ROTATE) ==
          !previousValidatorAddress.empty()) &&
         (previousValidatorAddress.empty() ||
          previousValidatorAddress != validatorAddress) &&
         blockHeight > 0;
}

std::string StakeLifecycleRecord::encode() const {
  return encodeLifecycle(*this, m_historical);
}

StakingRegistry StakingRegistry::restore(
    std::map<std::string, economics::StakeAccount> accounts,
    std::vector<StakePositionView> positions,
    std::vector<StakeLifecycleRecord> lifecycleRecords) {
  for (const auto &record : lifecycleRecords) {
    if (record.action == StakeAction::REGISTER || record.blockTimestamp()) {
      throw std::invalid_argument("A backed staking event requires its lot ledger.");
    }
  }
  return restoreProfile(std::move(accounts), std::move(positions),
                        std::move(lifecycleRecords), false);
}

StakingRegistry StakingRegistry::restoreProfile(
    std::map<std::string, economics::StakeAccount> accounts,
    std::vector<StakePositionView> positions,
    std::vector<StakeLifecycleRecord> lifecycleRecords, bool historical) {
  StakingRegistry registry;
  registry.m_historical = historical;
  registry.m_accounts = Accounts(accounts);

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
    if (position.pendingActivationAmount.isPositive()) {
      registry.noteActivation(position.activationHeight);
    }
    position.unbondingStartHeight = view.unbondingStartHeight;
    position.withdrawableHeight = view.withdrawableHeight;
    position.unbondingStartTime = view.unbondingStartTime;
    position.withdrawableTime = view.withdrawableTime;
    position.status = view.status;
    auto owned = registry.positionsFor(view.validatorAddress);
    if (!owned.emplace(view.ownerAddress, position)) {
      throw std::invalid_argument("Duplicate stake position in restored state.");
    }
    registry.m_positionsByValidatorAndOwner.insert_or_assign(
        view.validatorAddress, std::move(owned));
  }

  for (std::size_t i = 0; i < lifecycleRecords.size(); ++i) {
    auto &record = lifecycleRecords[i];
    if (historical && record.action == StakeAction::REGISTER)
      throw std::invalid_argument("Unsupported historical registration event.");
    record.deriveId(i, historical);
    if (record.action != StakeAction::VALIDATOR_KEY_ROTATE)
      continue;
    registry.indexRotation(record.previousValidatorAddress, record.validatorAddress);
  }
  registry.m_lifecycleRecords =
      utils::PersistentVector<StakeLifecycleRecord>(std::move(lifecycleRecords));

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
  if (isBacked()) {
    throw std::invalid_argument("Backed stake accounts require explicit locked lots.");
  }
  if (!isSafeScalar(validatorAddress) || !account.isValid() ||
      account.validatorAddress() != validatorAddress) {
    throw std::invalid_argument(
        "Staking registry key does not match a valid stake account.");
  }
  if (isSupersededAddress(validatorAddress)) {
    throw std::invalid_argument(
        "Cannot modify staking state for a superseded rotated validator address.");
  }
  const economics::StakeAccount stored = account;
  if (const auto *previous = accountFor(validatorAddress);
      !previous || *previous != stored) {
    m_accounts.insert_or_assign(validatorAddress, std::move(account));
  }

  auto positions = positionsFor(validatorAddress);
  bool changed = !m_positionsByValidatorAndOwner.contains(validatorAddress);
  utils::Amount materializedAvailable;
  utils::Amount materializedSlashed;
  for (const auto &[owner, position] : positions) {
    (void)owner;
    if (!stored.tombstoned() && position.pendingActivationAmount.isPositive()) {
      noteActivation(position.activationHeight);
    }
    materializedAvailable = materializedAvailable + positionAvailable(position);
    materializedSlashed = materializedSlashed + position.slashedAmount;
  }
  if (!positions.empty() &&
      (stored.bondedAmount() != materializedAvailable + materializedSlashed ||
       stored.slashedAmount() != materializedSlashed)) {
    positions.clear();
    changed = true;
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
      positions.insert_or_assign(validatorAddress, position);
      changed = true;
    }
  }
  if (changed) {
    m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                    std::move(positions));
  }
}

StakingRegistry::Positions
StakingRegistry::positionsFor(const std::string &validatorAddress) const {
  const auto *positions = m_positionsByValidatorAndOwner.get(validatorAddress);
  return positions ? *positions : Positions();
}

void StakingRegistry::deposit(const std::string &ownerAddress,
                              const std::string &validatorAddress,
                              utils::Amount amount, std::uint64_t blockHeight,
                              bool requireExistingPosition,
                              const std::optional<crypto::Hash256> &transactionId,
                              bool registration) {
  if (registration && (!isBacked() || requireExistingPosition ||
                       registrationLot(validatorAddress) ||
                       amount.rawUnits() < core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS)) {
    throw std::invalid_argument("Invalid or duplicate validator registration stake.");
  }
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);
  checkStakeEvent(blockHeight, transactionId);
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

  auto positions = positionsFor(validatorAddress);
  const auto found = positions.find(ownerAddress);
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

  // Check the validator aggregate before publishing this owner's position
  // or scheduling activation. A top-up can fit one position but overflow the sum.
  if (!current.bondedAmount().tryAdd(amount)) {
    throw std::overflow_error("Aggregate validator stake exceeds the monetary limit.");
  }
  Position next = found == positions.end() ? Position{} : found->second;
  if (next.positionId.isZero()) {
    next.positionId = stakePositionId(ownerAddress, validatorAddress);
    next.lockHeight = blockHeight;
  }
  if (isBacked() && next.pendingActivationAmount.isPositive()) {
    if (next.activationHeight <= blockHeight)
      throw std::invalid_argument("Mature stake must activate before another deposit.");
    // Keep the earliest pending lot in the scheduler. A top-up has its
    // own deadline and cannot restart an older lot's waiting period.
    next.activationHeight = std::min(next.activationHeight, activationHeight);
  } else {
    next.activationHeight = activationHeight;
  }
  next.pendingActivationAmount = next.pendingActivationAmount + amount;
  noteActivation(next.activationHeight);
  next.status = statusFor(next);
  positions.insert_or_assign(ownerAddress, next);
  m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                  std::move(positions));

  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(registration ? StakeAction::REGISTER :
                        requireExistingPosition ? StakeAction::TOP_UP : StakeAction::DEPOSIT,
                        transactionId, ownerAddress, validatorAddress, amount,
                        blockHeight,
                        positionsFor(validatorAddress).at(ownerAddress));
}

void StakingRegistry::requestUnlock(const std::string &ownerAddress,
                                    const std::string &validatorAddress,
                                    utils::Amount amount,
                                    std::uint64_t blockHeight,
                                    std::int64_t blockTimestamp,
                                    const std::optional<crypto::Hash256> &transactionId) {
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);
  checkStakeEvent(blockHeight, transactionId);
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

  if (!m_positionsByValidatorAndOwner.contains(validatorAddress)) {
    throw std::invalid_argument("Validator has no staking positions.");
  }
  auto positions = positionsFor(validatorAddress);
  const Position *owned = positions.get(ownerAddress);
  if (!owned || owned->activeAmount < amount) {
    throw std::invalid_argument("Stake unlock exceeds active owner stake.");
  }
  Position position = *owned;

  position.activeAmount = position.activeAmount - amount;
  position.pendingUnbondingAmount =
      position.pendingUnbondingAmount + amount;
  position.unbondingStartHeight = blockHeight;
  position.withdrawableHeight = blockHeight + UNBONDING_DELAY_BLOCKS;
  position.unbondingStartTime = blockTimestamp;
  position.withdrawableTime = deadline;
  position.status = statusFor(position);
  positions.insert_or_assign(ownerAddress, position);
  m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                  std::move(positions));
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::UNLOCK, transactionId, ownerAddress, validatorAddress,
                        amount, blockHeight,
                        positionsFor(validatorAddress).at(ownerAddress), {}, blockTimestamp);
}

void StakingRegistry::withdraw(const std::string &ownerAddress,
                               const std::string &validatorAddress,
                               utils::Amount amount, std::uint64_t blockHeight,
                               std::int64_t blockTimestamp,
                               const std::optional<crypto::Hash256> &transactionId) {
  requireValidOperationInput(ownerAddress, validatorAddress, amount,
                             blockHeight);
  checkStakeEvent(blockHeight, transactionId);

  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  if (current.jailed() || current.tombstoned()) {
    throw std::invalid_argument(
        "Jailed or tombstoned validator stake cannot be withdrawn.");
  }

  if (!m_positionsByValidatorAndOwner.contains(validatorAddress)) {
    throw std::invalid_argument("Validator has no staking positions.");
  }
  auto positions = positionsFor(validatorAddress);
  const Position *owned = positions.get(ownerAddress);
  if (!owned || owned->pendingUnbondingAmount < amount) {
    throw std::invalid_argument(
        "Stake withdrawal exceeds the owner's unbonding position.");
  }
  Position position = *owned;
  if (position.withdrawableHeight == 0 ||
      position.withdrawableTime == 0 ||
      blockHeight < position.withdrawableHeight ||
      blockTimestamp < position.withdrawableTime) {
    throw std::invalid_argument("Stake unbonding cooldown has not elapsed.");
  }

  position.pendingUnbondingAmount =
      position.pendingUnbondingAmount - amount;
  position.withdrawnAmount = position.withdrawnAmount + amount;
  position.status = statusFor(position);
  positions.insert_or_assign(ownerAddress, position);
  m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                  std::move(positions));
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::WITHDRAW, transactionId, ownerAddress,
                        validatorAddress, amount, blockHeight,
                        positionsFor(validatorAddress).at(ownerAddress), {}, blockTimestamp);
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
  checkStakeEvent(blockHeight, transactionId);
  if (isBacked()) {
    const auto *lot = registrationLot(validatorAddress);
    if (!lot || lot->ownerAddress != ownerAddress || accountOrDefault(validatorAddress).tombstoned()) {
      throw std::invalid_argument("Stake exit requires the registration owner.");
    }
  }
  if (blockHeight >
      std::numeric_limits<std::uint64_t>::max() - UNBONDING_DELAY_BLOCKS) {
    throw std::overflow_error("Stake withdrawable height would overflow.");
  }
  const std::int64_t deadline = withdrawableTime(blockTimestamp);
  auto positions = positionsFor(validatorAddress);
  const Position *owned = positions.get(ownerAddress);
  if (!owned || owned->activeAmount.isZero()) {
    return;
  }
  Position position = *owned;
  const economics::StakeAccount current = accountOrDefault(validatorAddress);
  const utils::Amount amount = position.activeAmount;
  position.activeAmount = utils::Amount();
  position.pendingUnbondingAmount =
      position.pendingUnbondingAmount + amount;
  position.unbondingStartHeight = blockHeight;
  position.withdrawableHeight = blockHeight + UNBONDING_DELAY_BLOCKS;
  position.unbondingStartTime = blockTimestamp;
  position.withdrawableTime = deadline;
  position.status = statusFor(position);
  positions.insert_or_assign(ownerAddress, position);
  m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                  std::move(positions));
  rewriteAccountFromPositions(validatorAddress, current.jailed(),
                              current.tombstoned());
  appendLifecycleRecord(StakeAction::VALIDATOR_EXIT_UNBOND, transactionId, ownerAddress,
                        validatorAddress, amount, blockHeight,
                        positionsFor(validatorAddress).at(ownerAddress), {}, blockTimestamp);
}

void StakingRegistry::noteActivation(std::uint64_t height) {
  if (!m_nextActivation || height < *m_nextActivation) {
    m_nextActivation = height;
  }
}

void StakingRegistry::applyPenaltyState(const std::string &validatorAddress,
                                        utils::Amount totalSlashedAmount,
                                        bool jailed, bool tombstoned,
                                        std::uint64_t blockHeight) {
  if (!isSafeScalar(validatorAddress) || blockHeight == 0) {
    throw std::invalid_argument("Invalid staking penalty state.");
  }

  const auto *current = accountFor(validatorAddress);
  if (isBacked() && (!current || (current->tombstoned() && !tombstoned) ||
                     (!m_lifecycleRecords.empty() && m_lifecycleRecords.back().blockHeight > blockHeight))) {
    throw std::invalid_argument("A penalty must preserve an existing stake lineage.");
  }
  const auto previousSlash = current ? current->slashedAmount() : utils::Amount{};
  if (totalSlashedAmount > (current ? current->bondedAmount() : utils::Amount{})) {
    throw std::invalid_argument("Canonical slashing total exceeds remaining stake positions.");
  }
  if (totalSlashedAmount < previousSlash) {
    throw std::invalid_argument("Canonical slashing total cannot decrease.");
  }

  // Block synchronization revisits every staking account. Only a changed
  // penalty or status requires rewriting the owner's positions.
  if (current && totalSlashedAmount == previousSlash &&
      current->jailed() == (jailed || tombstoned) &&
      current->tombstoned() == tombstoned)
    return;

  utils::Amount remainingSlash = totalSlashedAmount - previousSlash;
  if (isBacked() && tombstoned && !current->tombstoned() && remainingSlash.isZero()) {
    // A saturated slash may still impose a permanent tombstone. Commit a
    // single zero-debit transition even when all collateral is exhausted.
    const auto positions = positionsFor(validatorAddress);
    const auto &[owner, position] = *positions.begin();
    appendLifecycleRecord(StakeAction::SLASH_AND_TOMBSTONE, std::nullopt, owner,
                          validatorAddress, {}, blockHeight, position);
  }
  if (remainingSlash.isPositive()) {
    const auto stored = positionsFor(validatorAddress);
    auto positions = stored;
    for (const auto &[owner, before] : stored) {
      if (remainingSlash.isZero())
        break;

      Position position = before;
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
      positions.insert_or_assign(owner, position);
    }
    if (!stored.empty()) {
      m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                      std::move(positions));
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
  if (isBacked()) {
    m_accounts.insert_or_assign(validatorAddress, std::move(account));
  } else {
    setAccount(validatorAddress, std::move(account));
  }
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
  checkStakeEvent(blockHeight, transactionId);
  if (isBacked()) {
    const auto *registration = registrationLot(oldValidatorAddress);
    if (!registration || registration->ownerAddress != ownerAddress)
      throw std::invalid_argument("The registration owner must authorize a key rotation.");
  }
  if (m_accounts.find(newValidatorAddress) != m_accounts.end() ||
      m_positionsByValidatorAndOwner.find(newValidatorAddress) !=
          m_positionsByValidatorAndOwner.end() ||
      m_rotationSuccessors.contains(newValidatorAddress)) {
    throw std::invalid_argument(
        "New validator address already has staking history or state.");
  }

  const auto accountIt = m_accounts.find(oldValidatorAddress);
  const auto positionsIt = m_positionsByValidatorAndOwner.find(oldValidatorAddress);
  if (accountIt == m_accounts.end() ||
      positionsIt == m_positionsByValidatorAndOwner.end()) {
    throw std::invalid_argument(
        "Old validator has no staking state to rotate.");
  }

  const economics::StakeAccount oldAccount = accountIt->second;
  if (isBacked() && oldAccount.tombstoned()) {
    throw std::invalid_argument("A tombstone forbids key rotation.");
  }
  const auto oldPositions = positionsIt->second;
  auto movedPositions = oldPositions;
  if (movedPositions.find(ownerAddress) == movedPositions.end()) {
    throw std::invalid_argument(
        "Validator key rotation owner has no stake position.");
  }

  m_accounts.erase(oldValidatorAddress);
  m_positionsByValidatorAndOwner.erase(oldValidatorAddress);

  for (const auto &[owner, before] : oldPositions) {
    Position position = before;
    position.positionId = stakePositionId(owner, newValidatorAddress);
    movedPositions.insert_or_assign(owner, position);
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
  indexRotation(oldValidatorAddress, newValidatorAddress);

  if (!isValid()) {
    throw std::logic_error("Staking registry failed post key-rotation audit.");
  }
}

void StakingRegistry::indexRotation(const std::string &previous,
                                    const std::string &successor) {
  // A rotation emits a lifecycle record per owner but moves the stake once.
  if (!m_rotationSuccessors.emplace(previous, successor)) {
    if (m_rotationSuccessors.at(previous) != successor)
      throw std::invalid_argument("Conflicting validator key rotations.");
    return;
  }
  const auto *existing = m_rotationPredecessors.get(successor);
  auto sources = existing ? *existing : utils::PersistentVector<std::string>{};
  sources.push_back(previous);
  m_rotationPredecessors.insert_or_assign(successor, std::move(sources));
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

std::vector<std::string> StakingRegistry::addressesForStake(
    const std::string &currentAddress) const {
  std::vector<std::string> addresses{currentAddress};
  for (std::size_t i = 0; i < addresses.size(); ++i) {
    const auto *sources = m_rotationPredecessors.get(addresses[i]);
    if (!sources)
      continue;
    for (const auto &source : *sources) {
      if (addresses.size() > m_rotationSuccessors.size())
        throw std::logic_error("Validator key-rotation chain contains a cycle.");
      addresses.push_back(source);
    }
  }
  return addresses;
}

bool StakingRegistry::isSupersededAddress(
    const std::string &validatorAddress) const {
  return m_rotationSuccessors.contains(validatorAddress);
}

const StakingRegistry::Accounts &StakingRegistry::accounts() const {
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

const utils::PersistentVector<StakeLifecycleRecord> &
StakingRegistry::lifecycleRecords() const {
  return m_lifecycleRecords;
}

std::size_t StakingRegistry::size() const { return m_accounts.size(); }

bool StakingRegistry::isValid() const {
  for (const auto &[addr, account] : m_accounts) {
    if (!isSafeScalar(addr) || !account.isValid() ||
        account.validatorAddress() != addr ||
        (account.bondedAmount().isPositive() && !m_positionsByValidatorAndOwner.contains(addr))) {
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
          position.unbondingStartTime < 0 ||
          position.withdrawableTime < 0) {
        return false;
      }
      if (isBacked()) {
        const auto *account = accountFor(validator);
        if (!account || account->tombstoned() != (position.status == StakePositionStatus::TOMBSTONED) ||
            statusFor(position) != position.status) return false;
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
      for (const auto amount : {position.activeAmount, position.pendingActivationAmount,
                                position.pendingUnbondingAmount}) {
        const auto sum = availableTotal.tryAdd(amount);
        if (!sum) return false;
        availableTotal = *sum;
      }
      const auto slashSum = slashedTotal.tryAdd(position.slashedAmount);
      if (!slashSum) return false;
      slashedTotal = *slashSum;
    }
    const auto account = m_accounts.find(validator);
    if (account == m_accounts.end())
      return false;
    if (account->second.slashedAmount() != slashedTotal)
      return false;
    if (availableTotal.tryAdd(slashedTotal) != account->second.bondedAmount())
      return false;
  }
  utils::PersistentMap<std::string, std::string> expectedRotations;
  for (const auto &record : m_lifecycleRecords) {
    if (record.m_historical != m_historical || !record.isValid())
      return false;
    if (record.action == StakeAction::VALIDATOR_KEY_ROTATE) {
      if (!expectedRotations.emplace(record.previousValidatorAddress,
                                     record.validatorAddress) &&
          expectedRotations.at(record.previousValidatorAddress) !=
              record.validatorAddress)
        return false;
    }
  }
  if (!(expectedRotations == m_rotationSuccessors))
    return false;
  for (const auto &[successor, sources] : m_rotationPredecessors) {
    if (sources.empty())
      return false;
    for (const auto &source : sources) {
      const auto *expected = expectedRotations.get(source);
      if (!expected || *expected != successor || !expectedRotations.erase(source))
        return false;
    }
  }
  if (!expectedRotations.empty())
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
  return !isBacked() || backingIsValid();
}

namespace {
void writeStakeAccount(serialization::CanonicalWriter &writer, const std::string &address,
                       const economics::StakeAccount &account) {
  serialization::writeAccount(writer, address);
  writer.writeAmount(account.bondedAmount());
  writer.writeAmount(account.slashedAmount());
  writer.writeBool(account.jailed());
  writer.writeBool(account.tombstoned());
}

economics::StakeAccount readStakeAccount(serialization::CanonicalReader &reader,
                                        const std::string &address) {
  const utils::Amount bonded = reader.readAmount();
  const utils::Amount slashed = reader.readAmount();
  const bool jailed = reader.readBool();
  const bool tombstoned = reader.readBool();
  return economics::StakeAccount(address, bonded, slashed, jailed, tombstoned);
}

void writeStakeLot(serialization::CanonicalWriter &writer, const crypto::Hash256 &id,
                   const StakeLot &lot) {
  writer.writeHash(id);
  serialization::writeAccount(writer, lot.ownerAddress);
  serialization::writeAccount(writer, lot.originalValidatorAddress);
  serialization::writeAccount(writer, lot.validatorAddress);
  writer.writeBool(lot.registration);
  writer.writeUInt64(lot.lockHeight);
  writer.writeAmount(lot.originalAmount);
  writer.writeAmount(lot.activeAmount);
  writer.writeAmount(lot.pendingActivationAmount);
  writer.writeAmount(lot.pendingUnbondingAmount);
  writer.writeAmount(lot.withdrawnAmount);
  writer.writeAmount(lot.slashedAmount);
}

StakeLot readStakeLot(serialization::CanonicalReader &reader) {
  StakeLot lot;
  lot.lotId = reader.readHash();
  lot.ownerAddress = serialization::readAccount(reader);
  lot.originalValidatorAddress = serialization::readAccount(reader);
  lot.validatorAddress = serialization::readAccount(reader);
  lot.registration = reader.readBool();
  lot.lockHeight = reader.readUInt64();
  lot.originalAmount = reader.readAmount();
  lot.activeAmount = reader.readAmount();
  lot.pendingActivationAmount = reader.readAmount();
  lot.pendingUnbondingAmount = reader.readAmount();
  lot.withdrawnAmount = reader.readAmount();
  lot.slashedAmount = reader.readAmount();
  return lot;
}

StakePositionView readStakePosition(serialization::CanonicalReader &item) {
  StakePositionView view;
  view.ownerAddress = serialization::readAccount(item);
  view.validatorAddress = serialization::readAccount(item);
  view.activeAmount = item.readAmount();
  view.pendingActivationAmount = item.readAmount();
  view.pendingUnbondingAmount = item.readAmount();
  view.withdrawnAmount = item.readAmount();
  view.slashedAmount = item.readAmount();
  view.rewardsPending = item.readAmount();
  view.lockHeight = item.readUInt64();
  view.activationHeight = item.readUInt64();
  view.unbondingStartHeight = item.readUInt64();
  view.withdrawableHeight = item.readUInt64();
  view.unbondingStartTime = item.readInt64();
  view.withdrawableTime = item.readInt64();
  view.status =
      serialization::readEnum(item, StakePositionStatus::TOMBSTONED);
  item.requireFullyConsumed();
  view.positionId = StakingRegistry::stakePositionId(view.ownerAddress, view.validatorAddress);
  return view;
}

std::string eventKey(std::uint64_t sequence) {
  serialization::CanonicalWriter key;
  key.writeUInt8('E');
  key.writeUInt64(sequence);
  return key.byteString();
}
} // namespace

StakeLifecycleRecord StakingRegistry::readLifecycle(const std::string &bytes, bool historical,
                                                    bool hasLots) {
  serialization::CanonicalReader item(bytes);
  StakeLifecycleRecord record;
  std::string historicalToken;
  if (historical) {
    historicalToken = item.readString();
  } else {
    record.action = serialization::readEnum(item, hasLots ? StakeAction::REGISTER
                                                          : StakeAction::VALIDATOR_KEY_ROTATE);
  }
  record.transactionId = serialization::readOptionalHash(item);
  record.ownerAddress = serialization::readAccount(item);
  record.validatorAddress = serialization::readAccount(item);
  if (historical) {
    record.previousValidatorAddress = item.readString();
  } else if (record.action == StakeAction::VALIDATOR_KEY_ROTATE) {
    record.previousValidatorAddress = serialization::readAccount(item);
  }
  record.amount = item.readAmount();
  record.activeAfter = item.readAmount();
  record.pendingActivationAfter = item.readAmount();
  record.pendingUnbondingAfter = item.readAmount();
  record.slashedAfter = item.readAmount();
  record.blockHeight = item.readUInt64();
  record.activationHeight = item.readUInt64();
  record.withdrawableHeight = item.readUInt64();
  if (hasLots && timedStakeEvent(record.action)) record.m_blockTimestamp = item.readInt64();
  if (historical) {
    record.action = readHistoricalStakeTag(historicalToken, item.readString(),
                                           record.previousValidatorAddress);
  }
  item.requireFullyConsumed();
  return record;
}

void StakingRegistry::updateTree(core::DomainTree &tree, const StakingRegistry *previous) const {
  if (!isBacked() || (previous && !previous->isBacked()))
    throw std::invalid_argument("The stake tree requires funded stake lots.");
  if (!previous) tree = {};
  const StakingRegistry empty;
  const auto &before = previous ? *previous : empty;
  Accounts::difference(before.m_accounts, m_accounts, [&](const auto *old, const auto *now) {
    if (!now && !old) throw std::logic_error("Missing stake account change.");
    if (!now) return tree.erase("A" + old->first);
    serialization::CanonicalWriter value;
    writeStakeAccount(value, now->first, now->second);
    tree.set("A" + now->first, value.byteString());
  });

  // A validator can have many delegators. Only visit changed positions,
  // even when the outer validator map is updated in the same transaction.
  const Positions absent;
  decltype(m_positionsByValidatorAndOwner)::difference(
      before.m_positionsByValidatorAndOwner, m_positionsByValidatorAndOwner,
      [&](const auto *old, const auto *now) {
        Positions::difference(old ? old->second : absent, now ? now->second : absent,
            [&](const auto *prior, const auto *current) {
              if ((!current && !prior) || (current && !now))
                throw std::logic_error("Invalid stake position change.");
              if (!current) return tree.erase("P" + prior->second.positionId.toBytes());
              const auto view = viewFor(now->first, current->first, current->second);
              tree.set("P" + view.positionId.toBytes(), view.encode());
            });
      });
  decltype(m_lifecycleRecords)::difference(
      before.m_lifecycleRecords, m_lifecycleRecords, [&](const auto *old, const auto *now) {
        if (!now && !old) throw std::logic_error("Missing stake event change.");
        if (!now) return tree.erase(eventKey(old->first));
        tree.set(eventKey(now->first), now->second.encode());
      });
  const StakeLots noLots;
  StakeLots::difference(previous ? previous->stakeLots() : noLots, stakeLots(),
      [&](const auto *old, const auto *now) {
        if (!now && !old) throw std::logic_error("Missing stake lot change.");
        if (!now) return tree.erase("L" + old->first.toBytes());
        serialization::CanonicalWriter value;
        writeStakeLot(value, now->first, now->second);
        tree.set("L" + now->first.toBytes(), value.byteString());
      });
}

StakingRegistry StakingRegistry::fromTree(const core::DomainTree &tree) {
  std::map<std::string, economics::StakeAccount> accounts;
  std::vector<StakePositionView> positions;
  std::map<std::uint64_t, StakeLifecycleRecord> events;
  StakeLots lots;
  tree.forEach([&](const std::string &key, const std::string &bytes) {
    if (key.empty()) throw std::invalid_argument("Empty staking row key.");
    if (key.front() == 'E') {
      serialization::CanonicalReader index(key);
      index.readUInt8();
      const auto sequence = index.readUInt64();
      index.requireFullyConsumed();
      auto event = readLifecycle(bytes, false, true);
      if (sequence >= tree.size() || event.encode() != bytes ||
          !events.emplace(sequence, std::move(event)).second)
        throw std::invalid_argument("Invalid staking lifecycle row.");
      return;
    }
    serialization::CanonicalReader reader(bytes);
    serialization::CanonicalWriter value;
    if (key.front() == 'A') {
      const auto address = serialization::readAccount(reader);
      const auto account = readStakeAccount(reader, address);
      writeStakeAccount(value, address, account);
      if (key != "A" + address || !accounts.emplace(address, account).second)
        throw std::invalid_argument("Invalid staking account row.");
    } else if (key.front() == 'P') {
      auto view = readStakePosition(reader);
      if (key != "P" + view.positionId.toBytes() || view.encode() != bytes)
        throw std::invalid_argument("Invalid stake position row.");
      positions.push_back(std::move(view));
      return;
    } else if (key.front() == 'L') {
      const auto lot = readStakeLot(reader);
      writeStakeLot(value, lot.lotId, lot);
      if (key != "L" + lot.lotId.toBytes() || !lots.emplace(lot.lotId, lot))
        throw std::invalid_argument("Invalid stake lot row.");
    } else {
      throw std::invalid_argument("Unknown staking row type.");
    }
    reader.requireFullyConsumed();
    if (bytes != value.byteString()) throw std::invalid_argument("Noncanonical staking row.");
  });

  std::vector<StakeLifecycleRecord> records;
  records.reserve(events.size());
  for (auto &[sequence, record] : events) {
    if (sequence != records.size()) throw std::invalid_argument("Missing staking event.");
    records.push_back(std::move(record));
  }
  auto registry = restoreProfile(std::move(accounts), std::move(positions), std::move(records), false);
  registry.restoreBacking(lots);
  return registry;
}

std::string StakingRegistry::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      isBacked() ? serialization::ObjectKind::BACKED_STAKING_STATE :
      m_historical ? serialization::ObjectKind::STAKING_STATE
                   : serialization::ObjectKind::TYPED_STAKING_STATE);
  writer.writeUInt32(static_cast<std::uint32_t>(m_accounts.size()));
  for (const auto &[address, account] : m_accounts) {
    writeStakeAccount(writer, address, account);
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
  if (isBacked()) {
    writer.writeUInt32(static_cast<std::uint32_t>(stakeLots().size()));
    for (const auto &[id, lot] : stakeLots()) {
      writeStakeLot(writer, id, lot);
    }
  }
  if (writer.size() > serialization::kMaxObjectBytes)
    throw std::length_error("StakingRegistry exceeds the single-object archive limit.");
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
  auto typed = m_lifecycleRecords.toVector();
  for (std::size_t i = 0; i < typed.size(); ++i) {
    typed[i].deriveId(i, false);
  }
  m_lifecycleRecords = utils::PersistentVector<StakeLifecycleRecord>(std::move(typed));
  m_historical = false;
}

StakingRegistry StakingRegistry::decodeProfile(std::string_view bytes, bool historical) {
  const bool hasLots = !historical &&
      serialization::isObject(serialization::ObjectKind::BACKED_STAKING_STATE, bytes);
  serialization::CanonicalReader reader = serialization::openObject(
      hasLots ? serialization::ObjectKind::BACKED_STAKING_STATE :
      historical ? serialization::ObjectKind::STAKING_STATE
                 : serialization::ObjectKind::TYPED_STAKING_STATE, bytes);
  const std::uint32_t accountCount = reader.readCount(23);
  std::map<std::string, economics::StakeAccount> accounts;
  for (std::uint32_t index = 0; index < accountCount; ++index) {
    const std::string address = serialization::readAccount(reader);
    if (!accounts
             .emplace(address, readStakeAccount(reader, address))
             .second) {
      throw std::invalid_argument("Duplicate stake account.");
    }
  }

  const std::uint32_t positionCount = reader.readCount(111);
  std::vector<StakePositionView> positions;
  positions.reserve(positionCount);
  for (std::uint32_t index = 0; index < positionCount; ++index) {
    serialization::CanonicalReader item(reader.readString());
    auto view = readStakePosition(item);
    positions.push_back(std::move(view));
  }

  const std::uint32_t recordCount = reader.readCount(80);
  std::vector<StakeLifecycleRecord> records;
  records.reserve(recordCount);
  for (std::uint32_t index = 0; index < recordCount; ++index) {
    auto record = readLifecycle(reader.readString(), historical, hasLots);
    records.push_back(std::move(record));
  }
  StakeLots lots;
  if (hasLots) {
    const auto lotCount = reader.readCount(104);
    for (std::uint32_t i = 0; i < lotCount; ++i) {
      auto lot = readStakeLot(reader);
      if (!lots.emplace(lot.lotId, lot)) throw std::invalid_argument("Duplicate stake lot.");
    }
  }
  reader.requireFullyConsumed();

  StakingRegistry registry = restoreProfile(
      std::move(accounts), std::move(positions), std::move(records), historical);
  if (hasLots) registry.restoreBacking(lots);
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
    std::string previousValidatorAddress, std::int64_t blockTimestamp) {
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
  if (isBacked() && timedStakeEvent(action)) record.m_blockTimestamp = blockTimestamp;
  record.deriveId(m_lifecycleRecords.size(), m_historical);
  if (!record.isValid()) {
    throw std::logic_error("Generated invalid stake lifecycle record.");
  }
  if (isBacked()) advanceBacking(record);
  m_lifecycleRecords.push_back(std::move(record));
}

void StakingRegistry::rewriteAccountFromPositions(
    const std::string &validatorAddress, bool preserveJailed,
    bool preserveTombstoned) {
  const auto stored = positionsFor(validatorAddress);
  auto positions = stored;
  bool changed = false;
  utils::Amount availableTotal;
  utils::Amount slashedTotal;
  for (const auto &[owner, before] : stored) {
    Position position = before;
    position.status = preserveTombstoned ? StakePositionStatus::TOMBSTONED
                                         : statusFor(position);
    availableTotal = availableTotal + positionAvailable(position);
    slashedTotal = slashedTotal + position.slashedAmount;
    if (position != before) {
      positions.insert_or_assign(owner, position);
      changed = true;
    }
  }
  if (changed) {
    m_positionsByValidatorAndOwner.insert_or_assign(validatorAddress,
                                                    std::move(positions));
  }
  economics::StakeAccount account(
      validatorAddress, availableTotal + slashedTotal, slashedTotal,
      preserveJailed || preserveTombstoned, preserveTombstoned);
  if (isBacked()) {
    // Only this derivation may update backed account totals. The legacy
    // setter can create a position and is never used for a live lot.
    m_accounts.insert_or_assign(validatorAddress, std::move(account));
  } else {
    setAccount(validatorAddress, std::move(account));
  }
}

} // namespace nodo::node
