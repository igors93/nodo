#include "node/GovernanceExecutor.hpp"

#include "core/DomainTree.hpp"
#include "core/ProtocolLimits.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace nodo::node {

GovernanceTallySnapshot::GovernanceTallySnapshot()
    : m_yesWeight(0), m_noWeight(0), m_abstainWeight(0),
      m_participatingWeight(0), m_totalEligibleWeight(0), m_quorumMet(false),
      m_approvalThresholdMet(false) {}

GovernanceTallySnapshot::GovernanceTallySnapshot(
    crypto::Hash256 proposalId, std::uint64_t yesWeight, std::uint64_t noWeight,
    std::uint64_t abstainWeight, std::uint64_t participatingWeight,
    std::uint64_t totalEligibleWeight, bool quorumMet,
    bool approvalThresholdMet)
    : m_proposalId(std::move(proposalId)), m_yesWeight(yesWeight),
      m_noWeight(noWeight), m_abstainWeight(abstainWeight),
      m_participatingWeight(participatingWeight),
      m_totalEligibleWeight(totalEligibleWeight), m_quorumMet(quorumMet),
      m_approvalThresholdMet(approvalThresholdMet) {}

const crypto::Hash256&GovernanceTallySnapshot::proposalId() const {
  return m_proposalId;
}
std::uint64_t GovernanceTallySnapshot::yesWeight() const { return m_yesWeight; }
std::uint64_t GovernanceTallySnapshot::noWeight() const { return m_noWeight; }
std::uint64_t GovernanceTallySnapshot::abstainWeight() const {
  return m_abstainWeight;
}
std::uint64_t GovernanceTallySnapshot::participatingWeight() const {
  return m_participatingWeight;
}
std::uint64_t GovernanceTallySnapshot::totalEligibleWeight() const {
  return m_totalEligibleWeight;
}
bool GovernanceTallySnapshot::quorumMet() const { return m_quorumMet; }
bool GovernanceTallySnapshot::approvalThresholdMet() const {
  return m_approvalThresholdMet;
}
bool GovernanceTallySnapshot::approved() const {
  return m_quorumMet && m_approvalThresholdMet;
}

std::string GovernanceTallySnapshot::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_proposalId);
  writer.writeUInt64(m_yesWeight);
  writer.writeUInt64(m_noWeight);
  writer.writeUInt64(m_abstainWeight);
  writer.writeUInt64(m_participatingWeight);
  writer.writeUInt64(m_totalEligibleWeight);
  writer.writeBool(m_quorumMet);
  writer.writeBool(m_approvalThresholdMet);
  return writer.byteString();
}

// ---------------------------------------------------------------------------
// GovernanceParameterChange
// ---------------------------------------------------------------------------

GovernanceParameterChange::GovernanceParameterChange()
    : m_proposalId(), m_target(GovernanceParameterTarget::UNKNOWN),
      m_previousValue(), m_newValue(0), m_effectiveAtHeight(0),
      m_appliedAt(0) {}

GovernanceParameterChange::GovernanceParameterChange(
    crypto::Hash256 proposalId, GovernanceParameterTarget target,
    std::optional<std::uint64_t> previousValue, std::uint64_t newValue,
    std::uint64_t effectiveAtHeight, std::int64_t appliedAt)
    : m_proposalId(std::move(proposalId)), m_target(target),
      m_previousValue(std::move(previousValue)),
      m_newValue(std::move(newValue)), m_effectiveAtHeight(effectiveAtHeight),
      m_appliedAt(appliedAt) {}

GovernanceParameterChange GovernanceParameterChange::pending(
    crypto::Hash256 proposalId, GovernanceParameterTarget target,
    std::uint64_t newValue, std::uint64_t effectiveAtHeight) {
  return GovernanceParameterChange(std::move(proposalId), target,
                                   std::nullopt,
                                   std::move(newValue), effectiveAtHeight,
                                   0 // 0 = not yet applied
  );
}

const crypto::Hash256&GovernanceParameterChange::proposalId() const {
  return m_proposalId;
}
GovernanceParameterTarget GovernanceParameterChange::target() const {
  return m_target;
}
std::optional<std::uint64_t> GovernanceParameterChange::previousValue() const {
  return m_previousValue;
}
std::uint64_t GovernanceParameterChange::newValue() const {
  return m_newValue;
}
std::uint64_t GovernanceParameterChange::effectiveAtHeight() const {
  return m_effectiveAtHeight;
}
std::int64_t GovernanceParameterChange::appliedAt() const {
  return m_appliedAt;
}

bool GovernanceParameterChange::isApplied() const { return m_appliedAt > 0; }

bool GovernanceParameterChange::isValid() const {
  return !m_proposalId.isZero() &&
         m_target < GovernanceParameterTarget::UNKNOWN &&
         m_effectiveAtHeight > 0 && m_appliedAt >= 0 && (isApplied() || !m_previousValue);
}

std::string GovernanceParameterChange::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_proposalId);
  writer.writeUInt8(static_cast<std::uint8_t>(m_target));
  writer.writeBool(m_previousValue.has_value());
  if (m_previousValue) {
    writer.writeUInt64(*m_previousValue);
  }
  writer.writeUInt64(m_newValue);
  writer.writeUInt64(m_effectiveAtHeight);
  writer.writeInt64(m_appliedAt);
  return writer.byteString();
}

// ---------------------------------------------------------------------------
// Frozen nodo/0.13 fields are reconstructed only by the historical codec.
std::string GovernanceParameterChange::encodeHistorical() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_proposalId);
  writer.writeUInt8(static_cast<std::uint8_t>(m_target));
  writer.writeString(m_previousValue ? std::to_string(*m_previousValue) : "");
  writer.writeString(std::to_string(m_newValue));
  writer.writeUInt64(m_effectiveAtHeight);
  writer.writeInt64(m_appliedAt);
  return writer.byteString();
}

namespace {

bool checkedAddU64(std::uint64_t left, std::uint64_t right,
                   std::uint64_t &out) {
  if (std::numeric_limits<std::uint64_t>::max() - left < right) {
    return false;
  }
  out = left + right;
  return true;
}

bool ratioMet(std::uint64_t value, std::uint64_t denominator,
              std::uint64_t total, std::uint64_t numerator) {
  return static_cast<unsigned __int128>(value) *
             static_cast<unsigned __int128>(denominator) >=
         static_cast<unsigned __int128>(total) *
             static_cast<unsigned __int128>(numerator);
}



} // namespace

bool GovernanceExecutor::validateValue(GovernanceParameterTarget target,
                                       std::uint64_t numericValue) {
  switch (target) {
  case GovernanceParameterTarget::EPOCH_DURATION_SECONDS:
    return numericValue >= 60; // at least 1 minute

  case GovernanceParameterTarget::MINIMUM_VALIDATOR_COUNT:
    return numericValue >= 1;

  case GovernanceParameterTarget::QUORUM_THRESHOLD_NUMERATOR:
    return numericValue >= 1;

  case GovernanceParameterTarget::QUORUM_THRESHOLD_DENOMINATOR:
    return numericValue >= 2;

  case GovernanceParameterTarget::MAX_TRANSACTIONS_PER_BLOCK:
    return numericValue >= 1 &&
           numericValue <= core::ProtocolLimits::MAX_BLOCK_RECORDS;

  case GovernanceParameterTarget::MINIMUM_FEE_RAW:
    return numericValue <=
           static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

  case GovernanceParameterTarget::TREASURY_ALLOCATION_BASIS_POINTS:
    return numericValue <= 10000; // max 100%

  case GovernanceParameterTarget::VALIDATOR_REWARD_BASIS_POINTS:
    return numericValue <= 10000; // max 100%

  case GovernanceParameterTarget::UNKNOWN:
    return false;
  }

  return false;
}

std::optional<std::uint64_t>
GovernanceExecutor::nextTransitionHeight(const ProposalState &proposal) {
  if (proposal.status == GovernanceProposalStatus::PENDING) {
    return proposal.votingStartHeight;
  }
  if (proposal.status == GovernanceProposalStatus::ACTIVE) {
    if (proposal.votingEndHeight == std::numeric_limits<std::uint64_t>::max()) {
      return std::nullopt;
    }
    return proposal.votingEndHeight + 1;
  }
  if (proposal.status != GovernanceProposalStatus::APPROVED &&
      proposal.status != GovernanceProposalStatus::QUEUED_FOR_EXECUTION) {
    return std::nullopt;
  }
  // Treasury spends require an explicit GOVERNANCE_EXECUTE transaction.
  if (proposal.payload.type() == core::GovernanceProposalType::TREASURY_SPEND) {
    return std::nullopt;
  }
  return proposal.payload.type() == core::GovernanceProposalType::PARAMETER_CHANGE
             ? proposal.payload.parameterEffectiveHeight()
             : 0;
}

bool GovernanceExecutor::proposalCanExecuteAt(const ProposalState &proposal,
                                              std::uint64_t currentHeight) {
  if (proposal.status != GovernanceProposalStatus::APPROVED &&
      proposal.status != GovernanceProposalStatus::QUEUED_FOR_EXECUTION) {
    return false;
  }
  const auto height = nextTransitionHeight(proposal);
  return height && *height <= currentHeight;
}

void GovernanceExecutor::storeProposal(const crypto::Hash256 &proposalId,
                                       ProposalState proposal) {
  const auto *old = m_proposals.get(proposalId);
  if (proposal.outcome == GovernanceOutcome::TREASURY_EXECUTED &&
      (!old || old->outcome != GovernanceOutcome::TREASURY_EXECUTED)) {
    const auto epoch = ValidatorLifecycle::epochIndexForBlock(proposal.executedAtHeight);
    const auto *spent = m_treasurySpent.get(epoch);
    const auto amount = utils::Amount::fromRawUnits(proposal.payload.treasuryAmountRaw());
    m_treasurySpent.insert_or_assign(epoch, (spent ? *spent : utils::Amount{}) + amount);
  }
  const auto previousHeight = old ? nextTransitionHeight(*old) : std::nullopt;
  const auto nextHeight = nextTransitionHeight(proposal);
  // A vote normally changes neither the deadline nor the status.
  if (old && old->status == proposal.status && previousHeight == nextHeight) {
    m_proposals.insert_or_assign(proposalId, std::move(proposal));
    return;
  }

  auto transitions = m_transitions;
  auto counts = m_statusCounts;
  if (old) {
    --counts.at(static_cast<std::size_t>(old->status));
    if (previousHeight) {
      transitions.erase({*previousHeight, proposalId});
    }
  }
  ++counts.at(static_cast<std::size_t>(proposal.status));
  if (nextHeight) {
    transitions.insert_or_assign({*nextHeight, proposalId}, proposal.status);
  }
  m_proposals.insert_or_assign(proposalId, std::move(proposal));
  m_transitions = std::move(transitions);
  m_statusCounts = counts;
}

bool GovernanceExecutor::proposalReadyForExplicitExecution(
    const crypto::Hash256&proposalId, std::uint64_t currentHeight) const {
  const auto found = m_proposals.find(proposalId);
  if (found == m_proposals.end()) {
    return false;
  }
  const ProposalState &proposal = found->second;
  return proposal.status == GovernanceProposalStatus::QUEUED_FOR_EXECUTION &&
         proposal.payload.type() ==
             core::GovernanceProposalType::TREASURY_SPEND &&
         currentHeight >= proposal.treasuryExecutableAtHeight;
}

utils::Amount GovernanceExecutor::treasuryEpochSpentSoFar(
    std::uint64_t currentHeight, const crypto::Hash256 &excludingProposalId) const {
  const std::uint64_t currentEpoch =
      ValidatorLifecycle::epochIndexForBlock(currentHeight);
  const auto *spent = m_treasurySpent.get(currentEpoch);
  if (!spent) return {};
  auto total = *spent;
  const auto *excluded = m_proposals.get(excludingProposalId);
  if (excluded && excluded->outcome == GovernanceOutcome::TREASURY_EXECUTED &&
      ValidatorLifecycle::epochIndexForBlock(excluded->executedAtHeight) == currentEpoch)
    total = total - utils::Amount::fromRawUnits(excluded->payload.treasuryAmountRaw());
  return total;
}

GovernanceTallySnapshot
GovernanceExecutor::computeTally(const crypto::Hash256&proposalId,
                                 const ProposalState &proposal) const {
  std::uint64_t yes = 0;
  std::uint64_t no = 0;
  std::uint64_t abstain = 0;
  for (const auto &[_, vote] : proposal.votes) {
    std::uint64_t *target = &no;
    if (vote.choice == core::GovernanceVoteChoice::YES) {
      target = &yes;
    } else if (vote.choice == core::GovernanceVoteChoice::ABSTAIN) {
      target = &abstain;
    }
    if (!checkedAddU64(*target, vote.weight, *target)) {
      throw std::overflow_error("Governance tally overflow.");
    }
  }

  std::uint64_t participating = 0;
  if (!checkedAddU64(yes, no, participating) ||
      !checkedAddU64(participating, abstain, participating)) {
    throw std::overflow_error("Governance participant tally overflow.");
  }

  const bool quorumMet =
      proposal.totalEligibleWeight > 0 &&
      ratioMet(participating, proposal.payload.quorumDenominator(),
               proposal.totalEligibleWeight,
               proposal.payload.quorumNumerator());

  std::uint64_t directional = 0;
  if (!checkedAddU64(yes, no, directional)) {
    throw std::overflow_error("Governance directional tally overflow.");
  }

  const bool approvalMet =
      directional > 0 &&
      ratioMet(yes, proposal.payload.approvalDenominator(), directional,
               proposal.payload.approvalNumerator());

  return GovernanceTallySnapshot(proposalId, yes, no, abstain, participating,
                                 proposal.totalEligibleWeight, quorumMet,
                                 approvalMet);
}

void GovernanceExecutor::executeApprovedProposal(
    const crypto::Hash256 &proposalId, ProposalState &proposal,
    std::uint64_t currentHeight, std::int64_t now,
    [[maybe_unused]] core::AccountStateView *accounts) {
  if (proposal.status == GovernanceProposalStatus::EXECUTED) {
    throw std::logic_error("Proposal has already executed.");
  }
  if (proposal.payload.type() == core::GovernanceProposalType::TEXT) {
    proposal.status = GovernanceProposalStatus::EXECUTED;
    proposal.executedAtHeight = currentHeight;
    proposal.executedAt = now;
    proposal.outcome = GovernanceOutcome::TEXT_RECORDED;
    return;
  }
  const auto target = proposal.payload.target();
  if (!validateValue(target, proposal.payload.value())) {
    proposal.status = GovernanceProposalStatus::FAILED_EXECUTION;
    proposal.outcome = target == GovernanceParameterTarget::UNKNOWN
                           ? GovernanceOutcome::UNKNOWN_TARGET
                           : GovernanceOutcome::INVALID_VALUE;
    return;
  }
  if (currentHeight < proposal.payload.parameterEffectiveHeight()) {
    bool alreadyPending = false;
    for (const auto &pc : m_pendingChanges) {
      if (pc.proposalId() == proposalId) {
        alreadyPending = true;
        break;
      }
    }
    if (!alreadyPending) {
      m_pendingChanges.push_back(GovernanceParameterChange::pending(
          proposalId, target, proposal.payload.value(),
          proposal.payload.parameterEffectiveHeight()));
    }
    proposal.status = GovernanceProposalStatus::QUEUED_FOR_EXECUTION;
    proposal.outcome = GovernanceOutcome::PARAMETER_QUEUED;
    return;
  }

  const auto previousValue = currentNumberForTarget(target);
  GovernanceParameterChange appliedChange(
      proposalId, target, previousValue, proposal.payload.value(),
      proposal.payload.parameterEffectiveHeight(), now);
  m_appliedChanges.push_back(appliedChange);
  m_effectiveParameters.insert_or_assign(ParameterKey{target, currentHeight},
                                         appliedChange.newValue());
  auto pending = m_pendingChanges.toVector();
  if (std::erase_if(pending, [&proposalId](const GovernanceParameterChange &pc) {
        return pc.proposalId() == proposalId;
      })) {
    m_pendingChanges =
        utils::PersistentVector<GovernanceParameterChange>(std::move(pending));
  }
  proposal.status = GovernanceProposalStatus::EXECUTED;
  proposal.executedAtHeight = currentHeight;
  proposal.executedAt = now;
  proposal.outcome = GovernanceOutcome::PARAMETER_APPLIED;
}

void GovernanceExecutor::finalizeProposal(
    const crypto::Hash256&proposalId, ProposalState &proposal,
    std::uint64_t currentHeight, std::int64_t now,
    core::AccountStateView *accounts, std::uint64_t treasuryTimelockBlocks) {
  proposal.finalTally = computeTally(proposalId, proposal);
  proposal.decidedAtHeight = currentHeight;
  proposal.decidedAt = now;

  if (!proposal.finalTally.quorumMet()) {
    proposal.status = GovernanceProposalStatus::EXPIRED;
    proposal.outcome = GovernanceOutcome::NO_QUORUM;
    return;
  }

  if (!proposal.finalTally.approvalThresholdMet()) {
    proposal.status = GovernanceProposalStatus::REJECTED;
    proposal.outcome = GovernanceOutcome::NOT_APPROVED;
    return;
  }

  proposal.status = GovernanceProposalStatus::APPROVED;

  if (proposal.payload.type() == core::GovernanceProposalType::TREASURY_SPEND) {
    // Decision and execution are deliberately separate steps for treasury
    // spends: approval only starts the timelock. Moving funds requires a
    // later, explicit GOVERNANCE_EXECUTE transaction (see
    // executeQueuedTreasuryProposal) so the spend is never silently
    // triggered by a block advance alone.
    if (!checkedAddU64(currentHeight, treasuryTimelockBlocks,
                       proposal.treasuryExecutableAtHeight)) {
      throw std::overflow_error("Treasury timelock height overflow.");
    }
    proposal.status = GovernanceProposalStatus::QUEUED_FOR_EXECUTION;
    proposal.outcome = GovernanceOutcome::TREASURY_QUEUED;
    return;
  }

  executeApprovedProposal(proposalId, proposal, currentHeight, now, accounts);
}

// ---------------------------------------------------------------------------
// GovernanceExecutor — public interface
// ---------------------------------------------------------------------------

GovernanceExecutor::GovernanceExecutor() = default;

bool GovernanceExecutor::validateProposalPayload(
    const std::string &proposalPayload, std::string &reason) {
  return validatePayload(proposalPayload, reason, false);
}

bool GovernanceExecutor::validatePayload(const std::string &proposalPayload,
                                         std::string &reason, bool historical) {
  try {
    const auto payload = historical
        ? core::GovernanceProposalPayload::decodeHistorical(proposalPayload)
        : core::GovernanceProposalPayload::decode(proposalPayload);
    if (payload.type() == core::GovernanceProposalType::PARAMETER_CHANGE) {
      const GovernanceParameterTarget target = payload.target();
      if (target == GovernanceParameterTarget::UNKNOWN ||
          !validateValue(target, payload.value())) {
        reason = "Governance parameter change payload is invalid.";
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

bool GovernanceExecutor::submitProposal(
    const crypto::Hash256&proposalId, const std::string &proposerAddress,
    const std::string &proposalPayload, std::uint64_t currentHeight,
    std::int64_t now, std::uint64_t totalEligibleWeight, std::string &reason) {
  if (proposalId.isZero() || proposerAddress.empty() || currentHeight == 0 ||
      (!m_historical && proposerAddress.size() > core::DomainTree::kMaxKeyBytes) ||
      now <= 0 || totalEligibleWeight == 0) {
    reason = "Governance proposal identity, block context, or voting snapshot "
             "is invalid.";
    return false;
  }
  if (hasProposal(proposalId)) {
    reason = "Governance proposal already exists.";
    return false;
  }
  if (!validatePayload(proposalPayload, reason, m_historical)) {
    return false;
  }

  const auto payload = m_historical
      ? core::GovernanceProposalPayload::decodeHistorical(proposalPayload)
      : core::GovernanceProposalPayload::decode(proposalPayload);
  std::uint64_t votingStart = 0;
  if (!checkedAddU64(currentHeight, payload.votingStartDelayBlocks(),
                     votingStart)) {
    reason = "Governance voting start height overflow.";
    return false;
  }
  std::uint64_t votingEnd = 0;
  if (!checkedAddU64(votingStart, payload.votingPeriodBlocks() - 1,
                     votingEnd)) {
    reason = "Governance voting end height overflow.";
    return false;
  }

  ProposalState state;
  state.proposerAddress = proposerAddress;
  state.payload = payload;
  state.createdHeight = currentHeight;
  state.createdAt = now;
  state.votingStartHeight = votingStart;
  state.votingEndHeight = votingEnd;
  state.totalEligibleWeight = totalEligibleWeight;
  state.status = currentHeight >= votingStart
                     ? GovernanceProposalStatus::ACTIVE
                     : GovernanceProposalStatus::PENDING;
  storeProposal(proposalId, std::move(state));
  refreshCommitment();
  reason.clear();
  return true;
}

bool GovernanceExecutor::castVote(const crypto::Hash256&proposalId,
                                  const std::string &validatorAddress,
                                  core::GovernanceVoteChoice choice,
                                  std::uint64_t votingWeight,
                                  std::uint64_t currentHeight, std::int64_t now,
                                  const crypto::Hash256 &transactionId,
                                  std::string &reason) {
  const auto found = m_proposals.find(proposalId);
  if (found == m_proposals.end()) {
    reason = "Governance proposal does not exist.";
    return false;
  }
  const ProposalState &proposal = found->second;
  if (proposal.status == GovernanceProposalStatus::APPROVED ||
      proposal.status == GovernanceProposalStatus::REJECTED ||
      proposal.status == GovernanceProposalStatus::EXPIRED ||
      proposal.status == GovernanceProposalStatus::QUEUED_FOR_EXECUTION ||
      proposal.status == GovernanceProposalStatus::EXECUTED ||
      proposal.status == GovernanceProposalStatus::FAILED_EXECUTION) {
    reason = "Governance proposal is already decided.";
    return false;
  }
  // A ballot key includes the tag and 32-byte proposal ID. Refuse an
  // unencodable vote before changing either persistent map.
  if (validatorAddress.empty() || transactionId.isZero() || votingWeight == 0 ||
      (!m_historical && validatorAddress.size() > core::DomainTree::kMaxKeyBytes - 33) ||
      choice < core::GovernanceVoteChoice::YES || choice > core::GovernanceVoteChoice::ABSTAIN ||
      votingWeight > proposal.totalEligibleWeight ||
      currentHeight < proposal.createdHeight || now <= 0) {
    reason = "Governance vote context or weight is invalid.";
    return false;
  }
  if (currentHeight < proposal.votingStartHeight) {
    reason = "Governance voting period has not started.";
    return false;
  }
  if (currentHeight > proposal.votingEndHeight) {
    reason = "Governance voting period has ended.";
    return false;
  }
  if (proposal.votes.find(validatorAddress) != proposal.votes.end()) {
    reason = "Validator has already voted on this proposal.";
    return false;
  }

  ProposalState changed = proposal;
  changed.status = GovernanceProposalStatus::ACTIVE;
  changed.votes.emplace(
      validatorAddress,
      VoteState{choice, votingWeight, currentHeight, now, transactionId});
  storeProposal(proposalId, std::move(changed));
  refreshCommitment();
  reason.clear();
  return true;
}

bool GovernanceExecutor::hasProposal(const crypto::Hash256&proposalId) const {
  return m_proposals.find(proposalId) != m_proposals.end();
}

bool GovernanceExecutor::hasVote(const crypto::Hash256&proposalId,
                                 const std::string &validatorAddress) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal != m_proposals.end() &&
         proposal->second.votes.find(validatorAddress) !=
             proposal->second.votes.end();
}

bool GovernanceExecutor::proposalApproved(const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal != m_proposals.end() &&
         (proposal->second.status == GovernanceProposalStatus::APPROVED ||
          proposal->second.status ==
              GovernanceProposalStatus::QUEUED_FOR_EXECUTION ||
          proposal->second.status == GovernanceProposalStatus::EXECUTED);
}

bool GovernanceExecutor::proposalOpenForVoting(const crypto::Hash256&proposalId,
                                               std::uint64_t height) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal != m_proposals.end() &&
         height >= proposal->second.votingStartHeight &&
         height <= proposal->second.votingEndHeight &&
         (proposal->second.status == GovernanceProposalStatus::PENDING ||
          proposal->second.status == GovernanceProposalStatus::ACTIVE);
}

std::uint64_t GovernanceExecutor::proposalVotingStartHeight(
    const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal == m_proposals.end() ? 0 : proposal->second.votingStartHeight;
}

std::uint64_t GovernanceExecutor::proposalVotingEndHeight(
    const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal == m_proposals.end() ? 0 : proposal->second.votingEndHeight;
}

GovernanceProposalStatus
GovernanceExecutor::proposalStatus(const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal == m_proposals.end()
             ? GovernanceProposalStatus::FAILED_EXECUTION
             : proposal->second.status;
}

GovernanceTallySnapshot
GovernanceExecutor::tallyForProposal(const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  if (proposal == m_proposals.end()) {
    return GovernanceTallySnapshot();
  }
  if (proposal->second.decidedAtHeight > 0) {
    return proposal->second.finalTally;
  }
  return computeTally(proposalId, proposal->second);
}

std::size_t GovernanceExecutor::advanceToHeight(
    std::uint64_t currentHeight, std::int64_t now,
    core::AccountStateView *accounts, std::uint64_t treasuryTimelockBlocks) {
  if (currentHeight == 0 || now <= 0) {
    throw std::invalid_argument("Governance activation boundary is invalid.");
  }

  std::vector<crypto::Hash256> due;
  for (const auto &[key, status] : m_transitions) {
    if (key.first > currentHeight) break;
    due.push_back(key.second);
  }
  // When replay jumps over multiple deadlines, parameter changes must still
  // see their predecessors in the same ID order as a full proposal scan.
  std::sort(due.begin(), due.end());
  std::size_t executed = 0;
  for (const auto &proposalId : due) {
    const auto &stored = m_proposals.at(proposalId);
    const bool open = stored.status == GovernanceProposalStatus::PENDING
                          ? currentHeight >= stored.votingStartHeight
                          : stored.status == GovernanceProposalStatus::ACTIVE &&
                                currentHeight > stored.votingEndHeight;
    if (!open && (stored.status != GovernanceProposalStatus::QUEUED_FOR_EXECUTION ||
                  !proposalCanExecuteAt(stored, currentHeight))) {
      continue; // This height changes nothing in the proposal.
    }
    ProposalState proposal = stored;
    if (proposal.status == GovernanceProposalStatus::PENDING &&
        currentHeight >= proposal.votingStartHeight) {
      proposal.status = GovernanceProposalStatus::ACTIVE;
    }
    if (proposal.status == GovernanceProposalStatus::ACTIVE &&
        currentHeight > proposal.votingEndHeight) {
      finalizeProposal(proposalId, proposal, currentHeight, now, accounts,
                       treasuryTimelockBlocks);
    } else if (proposal.status ==
                   GovernanceProposalStatus::QUEUED_FOR_EXECUTION &&
               proposalCanExecuteAt(proposal, currentHeight)) {
      executeApprovedProposal(proposalId, proposal, currentHeight, now, accounts);
    }
    if (proposal.status == GovernanceProposalStatus::EXECUTED) {
      ++executed;
    }
    storeProposal(proposalId, std::move(proposal));
    refreshCommitment();
  }

  return executed;
}

GovernanceExecutor::TreasuryExecutionOutcome
GovernanceExecutor::executeQueuedTreasuryProposal(
    const crypto::Hash256&proposalId, std::uint64_t currentHeight,
    std::int64_t now, const economics::TreasuryPolicy &treasuryPolicy,
    const economics::TreasuryApproval &approval,
    core::AccountStateView &accounts) {
  TreasuryExecutionOutcome outcome;

  if (!proposalReadyForExplicitExecution(proposalId, currentHeight)) {
    outcome.reason = "Treasury proposal " + proposalId.toHex() +
                     " is not eligible for execution at height " +
                     std::to_string(currentHeight) + ".";
    return outcome;
  }

  ProposalState proposal = m_proposals.at(proposalId);
  const utils::Amount amount =
      utils::Amount::fromRawUnits(proposal.payload.treasuryAmountRaw());
  const core::AccountState treasuryAccount =
      accounts.accountOrDefault(ProtectionTreasury::TREASURY_ADDRESS);
  const std::uint64_t currentEpoch =
      ValidatorLifecycle::epochIndexForBlock(currentHeight);

  const economics::TreasuryProposal treasuryProposal(
      proposalId, proposal.payload.treasuryRecipient(), amount,
      proposal.payload.treasuryPurpose(), proposal.decidedAtHeight, currentEpoch,
      proposal.proposerAddress);

  const economics::TreasuryAccount treasury(
      "treasury-main", ProtectionTreasury::TREASURY_ADDRESS,
      treasuryAccount.balance(), currentEpoch, false, "unlocked");

  const economics::TreasurySpendValidationResult spendResult =
      economics::TreasurySpendValidator::validateSpend(
          economics::DefenseModeState::INACTIVE,
          economics::DefenseModePolicy::defaultPolicy(), treasury,
          treasuryPolicy, treasuryProposal, approval, currentHeight,
          treasuryEpochSpentSoFar(currentHeight, proposalId));

  if (!spendResult.accepted()) {
    outcome.reason =
        economics::treasurySpendStatusToString(spendResult.status()) + ": " +
        spendResult.reason();
    return outcome;
  }

  const auto &destination = proposal.payload.treasuryRecipient();
  if (destination == ProtectionTreasury::TREASURY_ADDRESS) {
    outcome.reason = "Treasury cannot be its own spend recipient.";
    return outcome;
  }
  const auto recipient = accounts.accountOrDefault(destination);
  const auto credited = recipient.balance().tryAdd(amount);
  const auto debited = treasuryAccount.balance().trySubtract(amount);
  // Stage both sides on the persistent account tree. Failed arithmetic or
  // an invalid destination must leave the live balance and proposal unchanged.
  auto updated = accounts;
  if (!credited || !debited ||
      !updated.putAccount(core::AccountState(
          ProtectionTreasury::TREASURY_ADDRESS, *debited, treasuryAccount.nonce())) ||
      !updated.putAccount(core::AccountState(destination, *credited, recipient.nonce()))) {
    outcome.reason = "Treasury spend account write failed.";
    return outcome;
  }

  proposal.status = GovernanceProposalStatus::EXECUTED;
  proposal.executedAtHeight = currentHeight;
  proposal.executedAt = now;
  proposal.treasuryBalanceBeforeExecution = treasuryAccount.balance();
  proposal.outcome = GovernanceOutcome::TREASURY_EXECUTED;
  storeProposal(proposalId, std::move(proposal));
  refreshCommitment();
  accounts = std::move(updated);

  outcome.applied = true;
  outcome.spendRecord = spendResult.spendRecord();
  outcome.treasuryBalanceBefore = treasuryAccount.balance();
  return outcome;
}

GovernanceExecutor::GovernanceProposalSnapshot
GovernanceExecutor::proposalSnapshot(const crypto::Hash256&proposalId) const {
  GovernanceProposalSnapshot snapshot;
  const auto found = m_proposals.find(proposalId);
  if (found == m_proposals.end()) {
    return snapshot;
  }

  const ProposalState &proposal = found->second;
  snapshot.proposalId = proposalId;
  snapshot.proposerAddress = proposal.proposerAddress;
  snapshot.payload = proposal.payload;
  snapshot.createdHeight = proposal.createdHeight;
  snapshot.createdAt = proposal.createdAt;
  snapshot.votingStartHeight = proposal.votingStartHeight;
  snapshot.votingEndHeight = proposal.votingEndHeight;
  snapshot.totalEligibleWeight = proposal.totalEligibleWeight;
  snapshot.status = proposal.status;
  snapshot.outcome = proposal.outcome;
  snapshot.treasuryExecutableAtHeight = proposal.treasuryExecutableAtHeight;
  snapshot.tally = proposal.decidedAtHeight > 0
                       ? proposal.finalTally
                       : computeTally(proposalId, proposal);
  snapshot.decidedAtHeight = proposal.decidedAtHeight;
  snapshot.decidedAt = proposal.decidedAt;
  snapshot.executedAtHeight = proposal.executedAtHeight;
  snapshot.executedAt = proposal.executedAt;
  snapshot.treasuryBalanceBeforeExecution =
      proposal.treasuryBalanceBeforeExecution;
  for (const auto &[validator, vote] : proposal.votes) {
    snapshot.votes.push_back(
        GovernanceVoteInfo{validator, vote.choice, vote.weight, vote.castHeight,
                           vote.castAt, vote.transactionId});
  }
  return snapshot;
}

std::vector<GovernanceExecutor::ProposalRecord>
GovernanceExecutor::allProposalRecords() const {
  std::vector<ProposalRecord> records;
  records.reserve(m_proposals.size());
  for (const auto &[proposalId, proposal] : m_proposals) {
    ProposalRecord record;
    record.proposalId = proposalId;
    record.proposerAddress = proposal.proposerAddress;
    record.payload = proposal.payload;
    record.createdHeight = proposal.createdHeight;
    record.createdAt = proposal.createdAt;
    record.votingStartHeight = proposal.votingStartHeight;
    record.votingEndHeight = proposal.votingEndHeight;
    record.totalEligibleWeight = proposal.totalEligibleWeight;
    record.status = proposal.status;
    record.finalTally = proposal.finalTally;
    record.decidedAtHeight = proposal.decidedAtHeight;
    record.decidedAt = proposal.decidedAt;
    record.executedAtHeight = proposal.executedAtHeight;
    record.executedAt = proposal.executedAt;
    record.outcome = proposal.outcome;
    record.treasuryExecutableAtHeight = proposal.treasuryExecutableAtHeight;
    record.treasuryBalanceBeforeExecution =
        proposal.treasuryBalanceBeforeExecution;
    for (const auto &[validator, vote] : proposal.votes) {
      record.votes.push_back(
          GovernanceVoteInfo{validator, vote.choice, vote.weight,
                             vote.castHeight, vote.castAt, vote.transactionId});
    }
    records.push_back(std::move(record));
  }
  return records;
}

namespace {
GovernanceOutcome outcomeFor(const auto &record);
}

GovernanceExecutor GovernanceExecutor::restore(
    std::vector<GovernanceParameterChange> appliedChanges,
    std::vector<GovernanceParameterChange> pendingChanges,
    std::vector<ProposalRecord> proposals) {
  return restoreProfile(std::move(appliedChanges), std::move(pendingChanges),
                        proposals, false);
}

GovernanceExecutor GovernanceExecutor::restoreProfile(
    std::vector<GovernanceParameterChange> appliedChanges,
    std::vector<GovernanceParameterChange> pendingChanges,
    const std::vector<ProposalRecord> &proposals, bool historical,
    const core::DomainTree *verified) {
  GovernanceExecutor executor;
  executor.m_historical = historical;
  executor.m_appliedChanges =
      utils::PersistentVector<GovernanceParameterChange>(std::move(appliedChanges));
  executor.m_pendingChanges =
      utils::PersistentVector<GovernanceParameterChange>(std::move(pendingChanges));

  for (const ProposalRecord &record : proposals) {
    using Status = GovernanceProposalStatus;
    using Code = GovernanceOutcome;
    const auto &payload = record.payload;
    const bool decided = record.status != Status::PENDING && record.status != Status::ACTIVE;
    const bool executed = record.status == Status::EXECUTED;
    const bool treasury = record.outcome == Code::TREASURY_QUEUED ||
                          record.outcome == Code::TREASURY_EXECUTED;
    std::uint64_t start = 0, end = 0;
    if (record.proposalId.isZero() || record.proposerAddress.empty() ||
        !payload.isValid() || payload.isHistorical() != historical ||
        record.createdHeight == 0 || record.createdAt <= 0 || record.totalEligibleWeight == 0 ||
        !checkedAddU64(record.createdHeight, payload.votingStartDelayBlocks(), start) ||
        !checkedAddU64(start, payload.votingPeriodBlocks() - 1, end) ||
        start != record.votingStartHeight || end != record.votingEndHeight ||
        (payload.type() == core::GovernanceProposalType::PARAMETER_CHANGE &&
         !validateValue(payload.target(), payload.value())) ||
        record.outcome != outcomeFor(record) ||
        (decided ? record.decidedAtHeight <= end || record.decidedAt <= 0
                 : record.decidedAtHeight || record.decidedAt) ||
        (executed ? record.executedAtHeight < record.decidedAtHeight || record.executedAt <= 0
                  : record.executedAtHeight || record.executedAt) ||
        (record.outcome == Code::PARAMETER_APPLIED &&
         record.executedAtHeight < payload.parameterEffectiveHeight()) ||
        (record.outcome == Code::PARAMETER_QUEUED &&
         record.decidedAtHeight >= payload.parameterEffectiveHeight()) ||
        (treasury ? record.treasuryExecutableAtHeight < record.decidedAtHeight
                  : record.treasuryExecutableAtHeight != 0) ||
        (record.outcome == Code::TREASURY_EXECUTED
             ? record.executedAtHeight < record.treasuryExecutableAtHeight ||
                   record.treasuryBalanceBeforeExecution.rawUnits() < payload.treasuryAmountRaw()
             : !record.treasuryBalanceBeforeExecution.isZero())) {
      throw std::invalid_argument("Inconsistent governance proposal fields.");
    }

    ProposalState state;
    state.proposerAddress = record.proposerAddress;
    state.payload = record.payload;
    state.createdHeight = record.createdHeight;
    state.createdAt = record.createdAt;
    state.votingStartHeight = record.votingStartHeight;
    state.votingEndHeight = record.votingEndHeight;
    state.totalEligibleWeight = record.totalEligibleWeight;
    state.status = record.status;
    state.finalTally = record.finalTally;
    state.decidedAtHeight = record.decidedAtHeight;
    state.decidedAt = record.decidedAt;
    state.executedAtHeight = record.executedAtHeight;
    state.executedAt = record.executedAt;
    state.outcome = record.outcome;
    state.treasuryExecutableAtHeight = record.treasuryExecutableAtHeight;
    state.treasuryBalanceBeforeExecution =
        record.treasuryBalanceBeforeExecution;

    for (const GovernanceVoteInfo &vote : record.votes) {
      VoteState voteState;
      voteState.choice = vote.choice;
      voteState.weight = vote.weight;
      voteState.castHeight = vote.castHeight;
      voteState.castAt = vote.castAt;
      voteState.transactionId = vote.transactionId;
      if (record.status == Status::PENDING || vote.validatorAddress.empty() ||
          vote.transactionId.isZero() || vote.weight == 0 || vote.weight > record.totalEligibleWeight ||
          vote.castHeight < start || vote.castHeight > end || vote.castAt <= 0 ||
          vote.choice > core::GovernanceVoteChoice::ABSTAIN ||
          !state.votes.emplace(vote.validatorAddress, std::move(voteState))) {
        throw std::invalid_argument("Inconsistent governance vote.");
      }
    }
    const auto tally = decided ? executor.computeTally(record.proposalId, state)
                               : GovernanceTallySnapshot{};
    if (tally.encode() != record.finalTally.encode() ||
        (decided && (!tally.quorumMet() ? record.status != Status::EXPIRED
                     : !tally.approvalThresholdMet() ? record.status != Status::REJECTED
                     : record.status != Status::EXECUTED && record.status != Status::QUEUED_FOR_EXECUTION))) {
      throw std::invalid_argument("Governance tally disagrees with votes or outcome.");
    }

    if (executor.hasProposal(record.proposalId)) {
      throw std::invalid_argument(
          "Duplicate governance proposal id during restore: " +
          record.proposalId.toHex());
    }
    executor.storeProposal(record.proposalId, std::move(state));
  }

  // The change index repeats fields from the approved action. Reject a
  // second source of authority, including spurious or missing predecessors.
  std::set<crypto::Hash256> seen;
  std::map<GovernanceParameterTarget, std::optional<std::uint64_t>> prior;
  for (const bool applied : {true, false}) {
    const auto &changes = applied ? executor.m_appliedChanges : executor.m_pendingChanges;
    for (const auto &change : changes) {
      const auto it = executor.m_proposals.find(change.proposalId());
      if (!change.isValid() || change.isApplied() != applied ||
          it == executor.m_proposals.end() || !seen.insert(change.proposalId()).second) {
        throw std::invalid_argument("Invalid governance change reference.");
      }
      const auto &proposal = it->second;
      if (proposal.outcome != (applied ? GovernanceOutcome::PARAMETER_APPLIED
                                      : GovernanceOutcome::PARAMETER_QUEUED) ||
          proposal.payload.target() != change.target() ||
          proposal.payload.value() != change.newValue() ||
          proposal.payload.parameterEffectiveHeight() != change.effectiveAtHeight() ||
          proposal.executedAt != change.appliedAt() ||
          (applied && prior[change.target()] != change.previousValue())) {
        throw std::invalid_argument("Governance change disagrees with approved action.");
      }
      if (applied) {
        prior[change.target()] = change.newValue();
        executor.m_effectiveParameters.insert_or_assign(
            ParameterKey{change.target(), proposal.executedAtHeight}, change.newValue());
      }
    }
  }
  for (const auto &[id, proposal] : executor.m_proposals) {
    if ((proposal.outcome == GovernanceOutcome::PARAMETER_APPLIED ||
         proposal.outcome == GovernanceOutcome::PARAMETER_QUEUED) && !seen.contains(id)) {
      throw std::invalid_argument("Missing approved parameter change.");
    }
  }
  executor.refreshCommitment(verified);
  return executor;
}

std::vector<GovernanceParameterChange>
GovernanceExecutor::appliedChanges() const {
  return m_appliedChanges.toVector();
}

std::vector<GovernanceParameterChange>
GovernanceExecutor::pendingChanges() const {
  return m_pendingChanges.toVector();
}

bool GovernanceExecutor::hasBeenExecuted(const crypto::Hash256&proposalId) const {
  const auto proposal = m_proposals.find(proposalId);
  return proposal != m_proposals.end() &&
         proposal->second.status == GovernanceProposalStatus::EXECUTED;
}

std::string GovernanceExecutor::currentValueForTarget(
    GovernanceParameterTarget target) const {
  const auto value = currentNumberForTarget(target);
  return value ? std::to_string(*value) : "";
}

std::optional<std::uint64_t> GovernanceExecutor::currentNumberForTarget(
    GovernanceParameterTarget target) const {
  return numberForTargetAtHeight(target, std::numeric_limits<std::uint64_t>::max());
}

std::optional<std::uint64_t> GovernanceExecutor::numberForTargetAtHeight(
    GovernanceParameterTarget target, std::uint64_t height) const {
  auto it = m_effectiveParameters.upper_bound({target, height});
  if (it == m_effectiveParameters.begin()) return std::nullopt;
  --it;
  if (it->first.first != target) return std::nullopt;
  return it->second;
}

std::size_t GovernanceExecutor::statusCount(GovernanceProposalStatus status) const {
  return m_statusCounts.at(static_cast<std::size_t>(status));
}

std::size_t GovernanceExecutor::activeProposalCount() const {
  return statusCount(GovernanceProposalStatus::PENDING) +
         statusCount(GovernanceProposalStatus::ACTIVE);
}

std::size_t GovernanceExecutor::approvedProposalCount() const {
  return statusCount(GovernanceProposalStatus::APPROVED) +
         statusCount(GovernanceProposalStatus::QUEUED_FOR_EXECUTION) +
         statusCount(GovernanceProposalStatus::EXECUTED);
}

std::size_t
GovernanceExecutor::executableProposalCount(std::uint64_t currentHeight) const {
  std::size_t count = 0;
  for (const auto &[key, status] : m_transitions) {
    if (key.first > currentHeight) break;
    if (status == GovernanceProposalStatus::APPROVED ||
        status == GovernanceProposalStatus::QUEUED_FOR_EXECUTION) {
      ++count;
    }
  }
  return count;
}

std::size_t GovernanceExecutor::executedProposalCount() const {
  return statusCount(GovernanceProposalStatus::EXECUTED);
}

std::vector<crypto::Hash256> GovernanceExecutor::proposalIds() const {
  std::vector<crypto::Hash256> ids;
  ids.reserve(m_proposals.size());
  for (const auto &[id, _] : m_proposals) {
    ids.push_back(id);
  }
  return ids;
}

std::vector<crypto::Hash256> GovernanceExecutor::newlyExecutedTreasuryProposals(
    const GovernanceExecutor &before) const {
  std::vector<crypto::Hash256> ids;
  decltype(m_proposals)::difference(
      before.m_proposals, m_proposals, [&](const auto *old, const auto *now) {
        if (now && now->second.status == GovernanceProposalStatus::EXECUTED &&
            now->second.payload.type() == core::GovernanceProposalType::TREASURY_SPEND &&
            (!old || old->second.status != GovernanceProposalStatus::EXECUTED)) {
          ids.push_back(now->first);
        }
      });
  return ids;
}

namespace {

using Outcome = GovernanceOutcome;
using Status = GovernanceProposalStatus;
using Action = core::GovernanceProposalType;

Outcome outcomeFor(const auto &r) {
  const auto type = r.payload.type();
  switch (r.status) {
  case Status::PENDING:
  case Status::ACTIVE:
    return Outcome::NONE;
  case Status::EXPIRED:
    return Outcome::NO_QUORUM;
  case Status::REJECTED:
    return Outcome::NOT_APPROVED;
  case Status::QUEUED_FOR_EXECUTION:
    if (type == Action::PARAMETER_CHANGE) return Outcome::PARAMETER_QUEUED;
    if (type == Action::TREASURY_SPEND) return Outcome::TREASURY_QUEUED;
    break;
  case Status::EXECUTED:
    if (type == Action::PARAMETER_CHANGE) return Outcome::PARAMETER_APPLIED;
    if (type == Action::TREASURY_SPEND) return Outcome::TREASURY_EXECUTED;
    return Outcome::TEXT_RECORDED;
  case Status::FAILED_EXECUTION:
    if (type == Action::PARAMETER_CHANGE) {
      return r.payload.target() == GovernanceParameterTarget::UNKNOWN
                 ? Outcome::UNKNOWN_TARGET : Outcome::INVALID_VALUE;
    }
    break;
  case Status::APPROVED: // Transient while closing the vote, never persisted.
    break;
  }
  throw std::invalid_argument("Inconsistent governance action and status.");
}

// These literals are immutable historical protocol bytes, never UI strings.
// A historical application must reproduce them even if no snapshot is available.
std::string historicalOutcome(const crypto::Hash256 &proposalId, const auto &r) {
  const auto &p = r.payload;
  switch (r.outcome) {
  case Outcome::NONE: return {};
  case Outcome::NO_QUORUM: return "Voting period ended without quorum.";
  case Outcome::NOT_APPROVED: return "Voting period ended without approval threshold.";
  case Outcome::TEXT_RECORDED: return "Text proposal recorded on-chain.";
  case Outcome::PARAMETER_QUEUED:
    return "Parameter change queued for height " + std::to_string(p.parameterEffectiveHeight());
  case Outcome::PARAMETER_APPLIED:
    return std::string(core::parameterKey(p.target())) + "=" + std::to_string(p.value());
  case Outcome::TREASURY_QUEUED:
    return "Treasury spend approved; executable via governance execute at height " +
           std::to_string(r.treasuryExecutableAtHeight) + " or later.";
  case Outcome::TREASURY_EXECUTED:
    return "Treasury spend executed to " + p.treasuryRecipient() +
           " amountRaw=" + std::to_string(p.treasuryAmountRaw());
  case Outcome::UNKNOWN_TARGET:
    return "Unknown governance parameter target in proposal " + proposalId.toHex();
  case Outcome::INVALID_VALUE:
    return "Invalid value '" + std::to_string(p.value()) + "' for target " +
           std::string(core::parameterKey(p.target()));
  }
  throw std::invalid_argument("Unknown historical outcome.");
}

void writeProposalFields(serialization::CanonicalWriter &writer,
                         const crypto::Hash256 &proposalId, const auto &record,
                         bool historical) {
  if (record.payload.isHistorical() != historical || record.outcome != outcomeFor(record)) {
    throw std::invalid_argument("Governance profile or outcome mismatch.");
  }
  writer.writeHash(proposalId);
  serialization::writeAccount(writer, record.proposerAddress);
  writer.writeString(record.payload.encode());
  writer.writeUInt64(record.createdHeight);
  writer.writeInt64(record.createdAt);
  writer.writeUInt64(record.votingStartHeight);
  writer.writeUInt64(record.votingEndHeight);
  writer.writeUInt64(record.totalEligibleWeight);
  writer.writeUInt8(static_cast<std::uint8_t>(record.status));
  writer.writeString(record.finalTally.encode());
  writer.writeUInt64(record.decidedAtHeight);
  writer.writeInt64(record.decidedAt);
  writer.writeUInt64(record.executedAtHeight);
  writer.writeInt64(record.executedAt);
  if (historical) {
    writer.writeString(historicalOutcome(proposalId, record));
  } else {
    writer.writeUInt8(static_cast<std::uint8_t>(record.outcome));
  }
  writer.writeUInt64(record.treasuryExecutableAtHeight);
  writer.writeAmount(record.treasuryBalanceBeforeExecution);
}

void writeVote(serialization::CanonicalWriter &writer, const std::string &validator,
               const auto &vote) {
  serialization::writeAccount(writer, validator);
  writer.writeUInt8(static_cast<std::uint8_t>(vote.choice));
  writer.writeUInt64(vote.weight);
  writer.writeUInt64(vote.castHeight);
  writer.writeInt64(vote.castAt);
  writer.writeHash(vote.transactionId);
}

void writeProposalRecord(serialization::CanonicalWriter &writer,
                         const crypto::Hash256 &proposalId, const auto &record,
                         bool historical) {
  writeProposalFields(writer, proposalId, record, historical);
  writer.writeUInt32(static_cast<std::uint32_t>(record.votes.size()));
  for (const auto &[validator, vote] : record.votes) writeVote(writer, validator, vote);
}

GovernanceParameterChange readParameterChange(const std::string &bytes, bool historical) {
  serialization::CanonicalReader reader(bytes);
  const crypto::Hash256 proposalId = reader.readHash();
  const GovernanceParameterTarget target =
      serialization::readEnum(reader, GovernanceParameterTarget::UNKNOWN);
  std::optional<std::uint64_t> previousValue;
  std::uint64_t newValue;
  if (historical) {
    const auto previous = reader.readString();
    if (!previous.empty()) previousValue = core::parseParameterNumber(previous);
    newValue = core::parseParameterNumber(reader.readString());
  } else {
    if (reader.readBool()) previousValue = reader.readUInt64();
    newValue = reader.readUInt64();
  }
  const std::uint64_t effectiveAtHeight = reader.readUInt64();
  const std::int64_t appliedAt = reader.readInt64();
  reader.requireFullyConsumed();
  GovernanceParameterChange change(proposalId, target, std::move(previousValue),
                                   std::move(newValue), effectiveAtHeight,
                                   appliedAt);
  if (!change.isValid()) {
    throw std::invalid_argument("Encoded governance change is invalid.");
  }
  return change;
}

GovernanceTallySnapshot readTally(const std::string &bytes) {
  serialization::CanonicalReader reader(bytes);
  const crypto::Hash256 proposalId = reader.readHash();
  const std::uint64_t yes = reader.readUInt64();
  const std::uint64_t no = reader.readUInt64();
  const std::uint64_t abstain = reader.readUInt64();
  const std::uint64_t participating = reader.readUInt64();
  const std::uint64_t eligible = reader.readUInt64();
  const bool quorumMet = reader.readBool();
  const bool approvalMet = reader.readBool();
  reader.requireFullyConsumed();
  return GovernanceTallySnapshot(proposalId, yes, no, abstain, participating,
                                 eligible, quorumMet, approvalMet);
}

GovernanceExecutor::ProposalRecord
readProposalFields(serialization::CanonicalReader &reader, bool historical) {
  GovernanceExecutor::ProposalRecord record;
  record.proposalId = reader.readHash();
  record.proposerAddress = serialization::readAccount(reader);
  const auto payload = reader.readString();
  record.payload = historical ? core::GovernanceProposalPayload::decodeHistorical(payload)
                              : core::GovernanceProposalPayload::decode(payload);
  record.createdHeight = reader.readUInt64();
  record.createdAt = reader.readInt64();
  record.votingStartHeight = reader.readUInt64();
  record.votingEndHeight = reader.readUInt64();
  record.totalEligibleWeight = reader.readUInt64();
  record.status = serialization::readEnum(
      reader, GovernanceProposalStatus::FAILED_EXECUTION);
  record.finalTally = readTally(reader.readString());
  record.decidedAtHeight = reader.readUInt64();
  record.decidedAt = reader.readInt64();
  record.executedAtHeight = reader.readUInt64();
  record.executedAt = reader.readInt64();
  std::string legacy;
  if (historical) {
    legacy = reader.readString();
    record.outcome = outcomeFor(record);
  } else {
    record.outcome = serialization::readEnum(reader, Outcome::INVALID_VALUE);
  }
  record.treasuryExecutableAtHeight = reader.readUInt64();
  record.treasuryBalanceBeforeExecution =
      reader.readAmount();
  if (record.outcome != outcomeFor(record) ||
      (historical && legacy != historicalOutcome(record.proposalId, record))) {
    throw std::invalid_argument("Governance outcome disagrees with action and status.");
  }
  return record;
}

GovernanceExecutor::GovernanceVoteInfo readVote(serialization::CanonicalReader &reader) {
  GovernanceExecutor::GovernanceVoteInfo vote;
  vote.validatorAddress = serialization::readAccount(reader);
  vote.choice = serialization::readEnum(reader, core::GovernanceVoteChoice::ABSTAIN);
  vote.weight = reader.readUInt64();
  vote.castHeight = reader.readUInt64();
  vote.castAt = reader.readInt64();
  vote.transactionId = reader.readHash();
  return vote;
}

GovernanceExecutor::ProposalRecord
readProposalRecord(serialization::CanonicalReader &reader, bool historical) {
  auto record = readProposalFields(reader, historical);
  // A vote holds at least its tags, three integers and a transaction ID.
  const std::uint32_t voteCount = reader.readCount(62);
  record.votes.reserve(voteCount);
  for (std::uint32_t index = 0; index < voteCount; ++index)
    record.votes.push_back(readVote(reader));
  return record;
}

} // namespace

struct GovernanceExecutor::Commitment {
  core::DomainTree tree;
  decltype(m_appliedChanges) applied;
  decltype(m_pendingChanges) pending;
  decltype(m_proposals) proposals;
};

void GovernanceExecutor::refreshCommitment(const core::DomainTree *verified) {
  if (m_historical) return;
  const Commitment empty;
  const auto &before = m_commitment ? *m_commitment : empty;
  auto next = std::make_shared<Commitment>(
      Commitment{verified ? *verified : before.tree, m_appliedChanges, m_pendingChanges, m_proposals});
  if (!verified) {
    const auto changes = [&](char tag, const auto &prior, const auto &current) {
      decltype(m_appliedChanges)::difference(prior, current, [&](const auto *old, const auto *now) {
        serialization::CanonicalWriter key;
        key.writeUInt8(tag);
        if (!now && !old) throw std::logic_error("Missing governance change.");
        key.writeUInt64(now ? now->first : old->first);
        if (now) next->tree.set(key.byteString(), now->second.encode());
        else next->tree.erase(key.byteString());
      });
    };
    changes('A', before.applied, m_appliedChanges);
    changes('Q', before.pending, m_pendingChanges);

    // Votes are separate rows. Casting one vote never walks or re-encodes
    // the prior ballots for that proposal.
    const decltype(ProposalState::votes) noVotes;
    decltype(m_proposals)::difference(before.proposals, m_proposals,
        [&](const auto *old, const auto *now) {
          const auto *entry = now ? now : old;
          if (!entry) throw std::logic_error("Missing proposal change.");
          const auto id = entry->first.toBytes();
          if (now) {
            serialization::CanonicalWriter value;
            writeProposalFields(value, now->first, now->second, false);
            next->tree.set("P" + id, value.byteString());
          } else {
            next->tree.erase("P" + id);
          }
          decltype(ProposalState::votes)::difference(
              old ? old->second.votes : noVotes, now ? now->second.votes : noVotes,
              [&](const auto *prior, const auto *vote) {
                if (!vote && !prior) throw std::logic_error("Missing ballot change.");
                if (!vote) return next->tree.erase("V" + id + prior->first);
                serialization::CanonicalWriter value;
                writeVote(value, vote->first, vote->second);
                next->tree.set("V" + id + vote->first, value.byteString());
              });
        });
  }
  m_commitment = std::move(next);
}

void GovernanceExecutor::updateTree(core::DomainTree &tree, const GovernanceExecutor *) const {
  if (m_historical) throw std::invalid_argument("Historical governance uses its legacy codec.");
  if (m_commitment ? (!m_commitment->proposals.sharesWith(m_proposals) ||
                      !m_commitment->pending.sharesWith(m_pendingChanges) ||
                      !m_commitment->applied.sharesWith(m_appliedChanges))
                   : (!m_proposals.empty() || !m_pendingChanges.empty() || !m_appliedChanges.empty()))
    throw std::logic_error("Incomplete governance commitment.");
  // Execution and its governance evidence share the very same immutable root.
  tree = m_commitment ? m_commitment->tree : core::DomainTree{};
}

GovernanceExecutor GovernanceExecutor::fromTree(const core::DomainTree &tree) {
  std::map<std::uint64_t, GovernanceParameterChange> applied, pending;
  std::vector<ProposalRecord> proposals;
  std::map<crypto::Hash256, std::vector<GovernanceVoteInfo>> ballots;
  tree.forEach([&](const std::string &key, const std::string &bytes) {
    serialization::CanonicalReader index(key);
    const auto tag = index.readUInt8();
    if (tag == 'A' || tag == 'Q') {
      const auto sequence = index.readUInt64();
      index.requireFullyConsumed();
      auto change = readParameterChange(bytes, false);
      auto &entries = tag == 'A' ? applied : pending;
      if (sequence >= tree.size() || change.encode() != bytes ||
          !entries.emplace(sequence, std::move(change)).second)
        throw std::invalid_argument("Invalid governance parameter row.");
      return;
    }

    const auto id = index.readHash();
    serialization::CanonicalReader reader(bytes);
    serialization::CanonicalWriter value;
    if (tag == 'P') {
      index.requireFullyConsumed();
      auto record = readProposalFields(reader, false);
      if (record.proposalId != id)
        throw std::invalid_argument("Mismatched governance proposal ID.");
      writeProposalFields(value, id, record, false);
      proposals.push_back(std::move(record));
    } else if (tag == 'V') {
      auto vote = readVote(reader);
      if (index.readRaw(index.remaining()) != vote.validatorAddress)
        throw std::invalid_argument("Mismatched governance voter address.");
      writeVote(value, vote.validatorAddress, vote);
      ballots[id].push_back(std::move(vote));
    } else {
      throw std::invalid_argument("Unknown governance row type.");
    }
    reader.requireFullyConsumed();
    if (bytes != value.byteString()) throw std::invalid_argument("Noncanonical governance row.");
  });
  for (auto &record : proposals) {
    auto votes = ballots.extract(record.proposalId);
    if (!votes.empty()) record.votes = std::move(votes.mapped());
  }
  if (!ballots.empty()) throw std::invalid_argument("Vote for missing governance proposal.");
  const auto ordered = [](auto &entries) {
    std::vector<GovernanceParameterChange> changes;
    changes.reserve(entries.size());
    for (auto &[index, value] : entries) {
      if (index != changes.size()) throw std::invalid_argument("Missing governance change.");
      changes.push_back(std::move(value));
    }
    return changes;
  };
  return restoreProfile(ordered(applied), ordered(pending), proposals, false, &tree);
}

std::string GovernanceExecutor::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      m_historical ? serialization::ObjectKind::GOVERNANCE_STATE
                   : serialization::ObjectKind::TYPED_GOVERNANCE_STATE);
  for (const auto *changes : {&m_appliedChanges, &m_pendingChanges}) {
    writer.writeUInt32(static_cast<std::uint32_t>(changes->size()));
    for (const GovernanceParameterChange &change : *changes) {
      writer.writeString(m_historical ? change.encodeHistorical() : change.encode());
    }
  }
  // The persistent maps already iterate proposals and votes in wire order.
  writer.writeUInt32(static_cast<std::uint32_t>(m_proposals.size()));
  for (const auto &[proposalId, proposal] : m_proposals) {
    writeProposalRecord(writer, proposalId, proposal, m_historical);
  }
  if (writer.size() > serialization::kMaxObjectBytes)
    throw std::length_error("GovernanceExecutor exceeds the single-object archive limit.");
  return writer.byteString();
}

crypto::Hash256 GovernanceExecutor::digestLegacy() const {
  return crypto::taggedHash("GOVERNANCE-STATE", encode());
}

crypto::Hash256 GovernanceExecutor::digest() const {
  if (m_historical) return digestLegacy();
  core::DomainTree tree;
  updateTree(tree, nullptr);
  return crypto::taggedHash("GOVERNANCE-STATE", tree.summary("governance"));
}

GovernanceExecutor GovernanceExecutor::decode(std::string_view bytes) {
  return read(bytes, false);
}

GovernanceExecutor GovernanceExecutor::historical() {
  GovernanceExecutor state;
  state.m_historical = true;
  return state;
}

GovernanceExecutor GovernanceExecutor::decodeHistorical(std::string_view bytes) {
  return read(bytes, true);
}

void GovernanceExecutor::activateTypedEncoding() {
  if (!m_historical) throw std::logic_error("Governance profile already activated.");
  const auto proposals = m_proposals;
  for (const auto &[proposalId, stored] : proposals) {
    ProposalState proposal = stored;
    proposal.payload = proposal.payload.typed();
    storeProposal(proposalId, std::move(proposal));
  }
  m_historical = false;
  refreshCommitment();
}

GovernanceExecutor GovernanceExecutor::read(std::string_view bytes, bool historical) {
  auto reader = serialization::openObject(
      historical ? serialization::ObjectKind::GOVERNANCE_STATE
                 : serialization::ObjectKind::TYPED_GOVERNANCE_STATE, bytes);
  std::vector<GovernanceParameterChange> applied;
  std::vector<GovernanceParameterChange> pending;
  for (std::vector<GovernanceParameterChange> *changes : {&applied, &pending}) {
    const std::uint32_t count = reader.readCount(4);
    changes->reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
      auto change = readParameterChange(reader.readString(), historical);
      if (change.isApplied() != (changes == &applied) ||
          !validateValue(change.target(), change.newValue()) ||
          (change.previousValue() && !validateValue(change.target(), *change.previousValue()))) {
        throw std::invalid_argument("Inconsistent governance change.");
      }
      changes->push_back(std::move(change));
    }
  }
  // A proposal holds at least its fixed-width fields.
  const std::uint32_t proposalCount = reader.readCount(128);
  std::vector<ProposalRecord> proposals;
  proposals.reserve(proposalCount);
  for (std::uint32_t index = 0; index < proposalCount; ++index) {
    proposals.push_back(readProposalRecord(reader, historical));
  }
  reader.requireFullyConsumed();
  GovernanceExecutor governance =
      restoreProfile(std::move(applied), std::move(pending), proposals, historical);
  if (governance.encode() != bytes) {
    throw std::invalid_argument("Encoded governance state is not canonical.");
  }
  return governance;
}

} // namespace nodo::node
