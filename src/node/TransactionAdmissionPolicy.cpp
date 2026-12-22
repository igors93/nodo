#include "node/TransactionAdmissionPolicy.hpp"

#include "core/BlockCapacity.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "core/TransactionPayload.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "crypto/AddressDerivation.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/StakeBacking.hpp"
#include "node/ValidatorLifecycle.hpp"

#include <algorithm>
#include <optional>

namespace nodo::node {

namespace {

bool governanceVoterAuthorized(const core::ValidatorRegistryEntry &entry,
                               const std::string &validatorAddress,
                               const std::string &senderAddress) {
  return entry.ownerAddress() == senderAddress ||
         (entry.ownerAddress().empty() && validatorAddress == senderAddress);
}

std::uint64_t
governanceVotingWeight(const core::ValidatorRegistryEntry &entry) {
  return entry.eligibleForConsensus() ? entry.consensusWeight() : 0;
}

// Replay the retained sender queue on a disposable overlay. A replacement
// changes the IDs of its outputs, so a balance check alone cannot establish
// that subsequent transactions can still spend their named inputs.
bool simulate(const core::Transaction &incoming,
              const TransactionAdmissionContext &context, std::string &reason) {
  const auto *runtime = context.runtime();
  if (!runtime || runtime->isHalted() || !runtime->isValid() ||
      context.nextBlockHeight() != runtime->blockchain().nextHeight() ||
      context.finalizedBlockTimestamp() != runtime->blockchain().tipTimestamp() ||
      runtime->config().genesisConfig().networkParameters().isHistoricalReplay()) {
    reason = "Missing or stale finalized admission context.";
    return false;
  }
  const auto price = runtime->nextBaseFeePerUnit();
  const auto minimum = utils::Amount::fromRawUnits(runtime->effectiveMinimumFeeRawUnits());
  const auto preview = ProtocolStateTransition::contextForNextBlock(
      *runtime, minimum.signedRawUnits());
  auto executor = preview.createDomainExecutor();
  if (!price || !executor || !executor->hasMonetaryLedger() ||
      context.accounts().stateRoot() != preview.accountStateView().stateRoot() ||
      preview.baseFeePerUnit() != price ||
      preview.minimumFeeRawUnits() != minimum.signedRawUnits() ||
      context.finalizedBlockTimestamp() == INT64_MAX) {
    reason = "Next block execution unavailable.";
    return false;
  }
  auto accounts = preview.accountStateView();
  auto timestamp = std::max(context.finalizedBlockTimestamp() + 1, incoming.timestamp());
  const auto queue = context.mempool().pendingForSender(incoming.fromAddress());
  for (const auto *pending : queue) {
    if (pending->transaction().nonce() != incoming.nonce())
      timestamp = std::max(timestamp, pending->transaction().timestamp());
  }
  core::BlockCapacity meter;
  const auto apply = [&](const core::Transaction &tx) {
    const core::TransactionExecutionContext step(
        accounts, context.nextBlockHeight(), timestamp, true, false, true,
        preview.feeRecipientAddress(), executor.get());
    const auto execution = core::TransactionExecutionRouter::execute(tx, step);
    if (!execution.success()) {
      reason = "Admission preview failed: " + execution.reason();
      return false;
    }
    const auto estimate = core::BlockCapacity::estimate(tx);
    if (!estimate || !meter.charge(tx, execution) || meter.lastUnits() != *estimate ||
        !core::BlockCapacity::feeCovered(tx, *estimate, price, minimum.rawUnits())) {
      reason = "Executed resource charge differs from estimate or exceeds the offered fee.";
      return false;
    }
    accounts = execution.accounts();
    return true;
  };
  for (const auto *pending : queue) {
    if (pending->transaction().nonce() >= incoming.nonce()) break;
    if (!apply(pending->transaction())) return false;
  }
  if (!apply(incoming)) return false;
  for (const auto *pending : queue) {
    if (pending->transaction().nonce() > incoming.nonce() &&
        !apply(pending->transaction())) return false;
  }
  return true;
}

} // namespace

TransactionAdmissionContext::TransactionAdmissionContext(
    const core::AccountStateView &accounts, const NodeRuntime &runtime)
    : TransactionAdmissionContext(accounts, runtime.mempool(), runtime.stakingRegistry(),
                                  runtime.validatorRegistry(), runtime.governanceExecutor(),
                                  runtime.blockchain().nextHeight(),
                                  runtime.blockchain().tipTimestamp()) {
  m_runtime = &runtime;
}

TransactionAdmissionContext TransactionAdmissionContext::withMempool(
    const mempool::Mempool &pool) const {
  auto copy = *this;
  copy.m_mempool = &pool;
  return copy;
}

TransactionAdmissionContext::TransactionAdmissionContext(
    const core::AccountStateView &accounts, const mempool::Mempool &mempool,
    const StakingRegistry &staking, const core::ValidatorRegistry &validators,
    const GovernanceExecutor &governance, std::uint64_t nextBlockHeight,
    std::int64_t finalizedBlockTimestamp)
    : m_accounts(&accounts), m_mempool(&mempool), m_staking(&staking),
      m_validators(&validators), m_governance(&governance),
      m_nextBlockHeight(nextBlockHeight),
      m_finalizedBlockTimestamp(finalizedBlockTimestamp) {}

const core::AccountStateView &TransactionAdmissionContext::accounts() const {
  return *m_accounts;
}
const mempool::Mempool &TransactionAdmissionContext::mempool() const {
  return *m_mempool;
}
const StakingRegistry &TransactionAdmissionContext::staking() const {
  return *m_staking;
}
const core::ValidatorRegistry &TransactionAdmissionContext::validators() const {
  return *m_validators;
}
const GovernanceExecutor &TransactionAdmissionContext::governance() const {
  return *m_governance;
}
std::uint64_t TransactionAdmissionContext::nextBlockHeight() const {
  return m_nextBlockHeight;
}
std::int64_t TransactionAdmissionContext::finalizedBlockTimestamp() const {
  return m_finalizedBlockTimestamp;
}

bool TransactionAdmissionPolicy::validateTypeAndPayload(
    const core::Transaction &transaction, std::string &reason) {
  if (!core::TransactionTypePolicyRegistry::isMempoolType(transaction.type()) ||
      !core::TransactionTypePolicyRegistry::validateShape(transaction,
                                                          reason)) {
    if (reason.empty())
      reason = "Transaction type is not accepted by the user mempool.";
    return false;
  }
  try {
    if (transaction.type() == core::TransactionType::VALIDATOR_REGISTER) {
      (void)core::ValidatorRegistrationPayload::decode(transaction.data());
    } else if (transaction.type() == core::TransactionType::VALIDATOR_KEY_ROTATE) {
      (void)core::ValidatorKeyRotationPayload::decode(transaction.data());
    } else if (transaction.type() == core::TransactionType::GOVERNANCE_VOTE) {
      (void)core::GovernanceVotePayload::decode(transaction.data());
    } else if (transaction.type() ==
               core::TransactionType::GOVERNANCE_PROPOSE) {
      std::string detail;
      if (!GovernanceExecutor::validateProposalPayload(transaction.data(),
                                                       detail)) {
        reason = detail;
        return false;
      }
    }
  } catch (const std::exception &error) {
    reason = error.what();
    return false;
  }
  reason.clear();
  return true;
}

bool TransactionAdmissionPolicy::checkDomainRules(
    const core::Transaction &transaction,
    const TransactionAdmissionContext &context, std::string &reason) {
  try {
    const auto replacement = [&](const core::Transaction &queued) {
      return queued.fromAddress() == transaction.fromAddress() &&
             queued.nonce() == transaction.nonce();
    };
    switch (transaction.type()) {
    case core::TransactionType::STAKE_DEPOSIT:
      if (context.staking().isSupersededAddress(transaction.toAddress())) {
        reason = "Cannot add stake to a superseded rotated validator address.";
        return false;
      }
      if (context.staking()
              .accountOrDefault(transaction.toAddress())
              .tombstoned()) {
        reason = "Cannot add stake to a tombstoned validator.";
        return false;
      }
      break;
    case core::TransactionType::STAKE_TOP_UP:
      if (context.staking().isSupersededAddress(transaction.toAddress())) {
        reason = "Cannot add stake to a superseded rotated validator address.";
        return false;
      }
      if (!context.staking()
               .ownedStake(transaction.fromAddress(), transaction.toAddress())
               .isPositive() ||
          context.staking()
              .accountOrDefault(transaction.toAddress())
              .tombstoned()) {
        reason = "Stake top-up requires an existing owner position.";
        return false;
      }
      break;
    case core::TransactionType::STAKE_UNLOCK: {
      const auto account =
          context.staking().accountOrDefault(transaction.toAddress());
      if (account.jailed() || account.tombstoned()) {
        reason = "Jailed or tombstoned validator stake cannot be unlocked.";
        return false;
      }
      const utils::Amount active = context.staking().activeStake(
          transaction.fromAddress(), transaction.toAddress());
      utils::Amount reserved;
      for (const auto *entry : context.mempool().pendingForSender(transaction.fromAddress())) {
        const auto &queued = entry->transaction();
        if (queued.type() == core::TransactionType::STAKE_UNLOCK &&
            queued.fromAddress() == transaction.fromAddress() &&
            queued.toAddress() == transaction.toAddress() &&
            !replacement(queued)) {
          reserved = reserved + queued.amount();
        }
      }
      if (active < reserved + transaction.amount()) {
        reason = "Stake unlock exceeds active ownership.";
        return false;
      }
      const auto *entry =
          context.validators().entryForAddress(transaction.toAddress());
      if (entry != nullptr && entry->eligibleForConsensus()) {
        const auto remaining = context.staking().activeStakeFor(transaction.toAddress())
                                   .trySubtract(reserved + transaction.amount());
        if (!remaining || remaining->rawUnits() <
                              core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS) {
          reason = "Active validator stake cannot be unlocked below the "
                   "protocol minimum.";
          return false;
        }
      }
      break;
    }
    case core::TransactionType::STAKE_WITHDRAW: {
      // The next block's timestamp is unknown at admission. Use the last
      // finalized timestamp conservatively; execution checks the candidate.
      const utils::Amount withdrawable = context.staking().withdrawableStake(
          transaction.fromAddress(), transaction.toAddress(),
          context.nextBlockHeight(), context.finalizedBlockTimestamp());
      utils::Amount reserved;
      for (const auto *entry : context.mempool().pendingForSender(transaction.fromAddress())) {
        const auto &queued = entry->transaction();
        if (queued.type() == core::TransactionType::STAKE_WITHDRAW &&
            queued.fromAddress() == transaction.fromAddress() &&
            queued.toAddress() == transaction.toAddress() &&
            !replacement(queued)) {
          reserved = reserved + queued.amount();
        }
      }
      if (withdrawable < reserved + transaction.amount()) {
        reason = "Stake withdrawal exceeds withdrawable unbonded stake or is "
                 "still cooling down.";
        return false;
      }
      const auto account =
          context.staking().accountOrDefault(transaction.toAddress());
      if (account.jailed() || account.tombstoned()) {
        reason = "Jailed or tombstoned validator stake cannot be withdrawn.";
        return false;
      }
      break;
    }
    case core::TransactionType::VALIDATOR_REGISTER: {
      const auto payload =
          core::ValidatorRegistrationPayload::decode(transaction.data());
      const std::string address =
          crypto::AddressDerivation::deriveFromPublicKey(
              payload.validatorPublicKey())
              .value();
      if (transaction.toAddress() != address ||
          context.validators().hasValidator(address) ||
          context.staking().isSupersededAddress(address) ||
          transaction.amount().rawUnits() <
              core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS) {
        reason = "Validator registration target, uniqueness, or minimum stake "
                 "is invalid.";
        return false;
      }
      for (const auto *pending : context.mempool().pendingForType(transaction.type())) {
        const auto &queued = pending->transaction();
        if (queued.type() == core::TransactionType::VALIDATOR_REGISTER &&
            queued.toAddress() == address &&
            !replacement(queued)) {
          reason = "Validator already has a pending registration transaction.";
          return false;
        }
      }
      break;
    }
    case core::TransactionType::VALIDATOR_EXIT_REQUEST:
    case core::TransactionType::VALIDATOR_UNJAIL_REQUEST: {
      const auto *entry =
          context.validators().entryForAddress(transaction.toAddress());
      if (entry == nullptr ||
          entry->ownerAddress() != transaction.fromAddress()) {
        reason = "Validator lifecycle request is not authorized by its owner.";
        return false;
      }
      if (transaction.type() == core::TransactionType::VALIDATOR_EXIT_REQUEST &&
          entry->status() != core::ValidatorRegistrationStatus::ACTIVE &&
          entry->status() != core::ValidatorRegistrationStatus::JAILED) {
        reason = "Validator is not in a state that permits exit.";
        return false;
      }
      if (transaction.type() ==
              core::TransactionType::VALIDATOR_UNJAIL_REQUEST &&
          !entry->jailed()) {
        reason = "Validator is not jailed.";
        return false;
      }
      if (transaction.type() ==
              core::TransactionType::VALIDATOR_UNJAIL_REQUEST &&
          (context.nextBlockHeight() == 0 ||
           ValidatorLifecycle::epochIndexForBlock(context.nextBlockHeight()) <
               entry->jailUntilEpoch())) {
        reason = "Validator unjail cooldown has not elapsed.";
        return false;
      }
      if (transaction.type() ==
              core::TransactionType::VALIDATOR_UNJAIL_REQUEST &&
          context.staking()
              .accountOrDefault(transaction.toAddress())
              .tombstoned()) {
        reason = "Tombstoned validator cannot be unjailed.";
        return false;
      }
      for (const auto *pending : context.mempool().pendingForType(transaction.type())) {
        const auto &queued = pending->transaction();
        if (queued.type() == transaction.type() &&
            queued.toAddress() == transaction.toAddress() &&
            !replacement(queued)) {
          reason =
              "Validator lifecycle operation already has a pending conflict.";
          return false;
        }
      }
      break;
    }

    case core::TransactionType::VALIDATOR_KEY_ROTATE: {
      const core::ValidatorKeyRotationPayload payload =
          core::ValidatorKeyRotationPayload::decode(transaction.data());
      const auto *entry =
          context.validators().entryForAddress(transaction.toAddress());
      const std::string newValidatorAddress = payload.newValidatorAddress();
      if (payload.oldValidatorAddress() != transaction.toAddress() ||
          entry == nullptr || entry->ownerAddress() != transaction.fromAddress() ||
          entry->exited() ||
          entry->status() == core::ValidatorRegistrationStatus::EXIT_REQUESTED ||
          newValidatorAddress.empty() ||
          context.validators().hasValidator(newValidatorAddress) ||
          context.staking().isSupersededAddress(newValidatorAddress) ||
          context.staking().hasAccount(newValidatorAddress)) {
        reason = "Validator key rotation ownership, state, or uniqueness is invalid.";
        return false;
      }
      for (const auto *pending : context.mempool().pendingForType(transaction.type())) {
        const auto &queued = pending->transaction();
        if (queued.type() == core::TransactionType::VALIDATOR_KEY_ROTATE &&
            (queued.toAddress() == transaction.toAddress() ||
             core::ValidatorKeyRotationPayload::decode(queued.data()).newValidatorAddress() == newValidatorAddress) &&
            !replacement(queued)) {
          reason = "Validator already has a pending key rotation conflict.";
          return false;
        }
      }
      break;
    }
    case core::TransactionType::GOVERNANCE_PROPOSE:
      // A governance proposal is identified by its transaction ID.
      if (context.governance().hasProposal(transaction.id())) {
        reason = "Governance proposal already exists.";
        return false;
      }
      break;
    case core::TransactionType::GOVERNANCE_VOTE: {
      const auto vote =
          core::GovernanceVotePayload::decode(transaction.data());
      if (vote.proposalId() != crypto::Hash256::fromHex(transaction.toAddress())) {
        reason = "Governance vote target does not match payload proposal id.";
        return false;
      }
      const auto *entry =
          context.validators().entryForAddress(vote.validatorAddress());
      const std::uint64_t votingWeight =
          entry == nullptr ? 0 : governanceVotingWeight(*entry);
      if (!context.governance().hasProposal(vote.proposalId()) ||
          entry == nullptr || !entry->eligibleForConsensus() ||
          !governanceVoterAuthorized(*entry, vote.validatorAddress(),
                                     transaction.fromAddress()) ||
          votingWeight == 0 ||
          StakeBacking::hasVoted(context.staking(), context.governance(),
                                 vote.proposalId(), vote.validatorAddress())) {
        reason = "Governance vote proposal, validator authorization, or "
                 "uniqueness is invalid.";
        return false;
      }
      if (context.staking().isBacked()) {
        const auto *lot = context.staking().registrationLot(vote.validatorAddress());
        if (!lot || lot->ownerAddress != transaction.fromAddress()) {
          reason = "Governance voter has no matching registration stake.";
          return false;
        }
      }
      if (context.staking().isBacked() && context.runtime()) {
        const auto frozen = context.runtime()->validatorSetHistory().setAt(
            context.nextBlockHeight());
        const auto *selected = frozen.entryForAddress(vote.validatorAddress());
        if (!selected || !selected->eligibleForConsensus() ||
            selected->ownerAddress() != transaction.fromAddress()) {
          reason = "Governance voter is not in the voting set at this height.";
          return false;
        }
      }
      if (!context.governance().proposalOpenForVoting(
              vote.proposalId(), context.nextBlockHeight())) {
        reason = "Governance proposal is not open for voting at the next block "
                 "height.";
        return false;
      }
      for (const auto *pending : context.mempool().pendingForType(transaction.type())) {
        const auto &queued = pending->transaction();
        if (queued.type() != core::TransactionType::GOVERNANCE_VOTE ||
            queued.toAddress() != transaction.toAddress() ||
            replacement(queued))
          continue;
        const auto queuedVote =
            core::GovernanceVotePayload::decode(queued.data());
        if (queuedVote.validatorAddress() == vote.validatorAddress() ||
            (context.staking().isBacked() &&
             context.staking().currentAddressFor(queuedVote.validatorAddress()) ==
                 context.staking().currentAddressFor(vote.validatorAddress()))) {
          reason = "Validator already has a pending vote for this proposal.";
          return false;
        }
      }
      break;
    }
    case core::TransactionType::GOVERNANCE_EXECUTE: {
      const std::optional<crypto::Hash256> proposalId =
          crypto::Hash256::fromHex(transaction.toAddress());
      if (!proposalId.has_value() ||
          !context.governance().proposalReadyForExplicitExecution(
              *proposalId, context.nextBlockHeight())) {
        reason = "Governance proposal is not an approved treasury spend "
                 "eligible for execution at the next block height.";
        return false;
      }
      for (const auto *pending : context.mempool().pendingForType(transaction.type())) {
        const auto &queued = pending->transaction();
        if (queued.type() == core::TransactionType::GOVERNANCE_EXECUTE &&
            queued.toAddress() == transaction.toAddress() &&
            !replacement(queued)) {
          reason = "This proposal already has a pending execution transaction.";
          return false;
        }
      }
      break;
    }
    default:
      break;
    }
  } catch (const std::exception &error) {
    reason = error.what();
    return false;
  }
  return true;
}

bool TransactionAdmissionPolicy::validateDomain(
    const core::Transaction &transaction,
    const TransactionAdmissionContext &context, std::string &reason) {
  try {
    if (!checkDomainRules(transaction, context, reason) ||
        !simulate(transaction, context, reason)) return false;
  } catch (const std::exception &error) {
    reason = error.what();
    return false;
  }
  reason.clear();
  return true;
}

} // namespace nodo::node
