#include "node/GovernancePresentation.hpp"

#include <sstream>
#include <stdexcept>

namespace nodo::node {

std::string governanceProposalStatusToString(GovernanceProposalStatus status) {
  switch (status) {
  case GovernanceProposalStatus::PENDING:
    return "PENDING";
  case GovernanceProposalStatus::ACTIVE:
    return "ACTIVE";
  case GovernanceProposalStatus::APPROVED:
    return "APPROVED";
  case GovernanceProposalStatus::REJECTED:
    return "REJECTED";
  case GovernanceProposalStatus::EXPIRED:
    return "EXPIRED";
  case GovernanceProposalStatus::QUEUED_FOR_EXECUTION:
    return "QUEUED_FOR_EXECUTION";
  case GovernanceProposalStatus::EXECUTED:
    return "EXECUTED";
  case GovernanceProposalStatus::FAILED_EXECUTION:
    return "FAILED_EXECUTION";
  }
  return "FAILED_EXECUTION";
}

namespace {

std::string_view title(core::GovernanceProposalType type) {
  switch (type) {
  case core::GovernanceProposalType::PARAMETER_CHANGE:
    return "Parameter change";
  case core::GovernanceProposalType::TREASURY_SPEND:
    return "Treasury payment";
  case core::GovernanceProposalType::TEXT:
    return "Text motion";
  }
  throw std::invalid_argument("Unknown proposal type.");
}

std::string action(const core::GovernanceProposalPayload &payload) {
  switch (payload.type()) {
  case core::GovernanceProposalType::PARAMETER_CHANGE:
    return "Set " + payload.parameterTarget() + " to " + payload.parameterValue() +
           " at height " + std::to_string(payload.parameterEffectiveHeight());
  case core::GovernanceProposalType::TREASURY_SPEND:
    return "Pay " + std::to_string(payload.treasuryAmountRaw()) +
           " raw units to " + payload.treasuryRecipient();
  case core::GovernanceProposalType::TEXT:
    return "Record motion " + payload.motionId().toHex();
  }
  throw std::invalid_argument("Unknown proposal type.");
}

} // namespace

std::string GovernancePresentation::outcome(const Snapshot &snapshot) {
  const auto &payload = snapshot.payload;
  switch (snapshot.outcome) {
  case GovernanceOutcome::NONE:
    return "Awaiting a decision.";
  case GovernanceOutcome::NO_QUORUM:
    return "Voting ended without quorum.";
  case GovernanceOutcome::NOT_APPROVED:
    return "The proposal did not reach the approval threshold.";
  case GovernanceOutcome::TEXT_RECORDED:
    return "Recorded motion " + payload.motionId().toHex() + ".";
  case GovernanceOutcome::PARAMETER_QUEUED:
    return "Parameter change queued for height " +
           std::to_string(payload.parameterEffectiveHeight()) + ".";
  case GovernanceOutcome::PARAMETER_APPLIED:
    return "Set " + payload.parameterTarget() + " to " + payload.parameterValue() +
           " at height " + std::to_string(snapshot.executedAtHeight) + ".";
  case GovernanceOutcome::TREASURY_QUEUED:
    return "Treasury payment may execute from height " +
           std::to_string(snapshot.treasuryExecutableAtHeight) + ".";
  case GovernanceOutcome::TREASURY_EXECUTED:
    return "Paid " + std::to_string(payload.treasuryAmountRaw()) +
           " raw units to " + payload.treasuryRecipient() + ".";
  case GovernanceOutcome::UNKNOWN_TARGET:
    return "Unknown governance parameter.";
  case GovernanceOutcome::INVALID_VALUE:
    return "Invalid parameter value.";
  }
  throw std::invalid_argument("Unknown governance outcome.");
}

std::string GovernancePresentation::proposal(const Snapshot &snapshot,
                                             std::string_view localTitle) {
  const auto &payload = snapshot.payload;
  const auto &tally = snapshot.tally;
  std::ostringstream out;
  out << "GovernanceProposal{"
      << "id=" << snapshot.proposalId.toHex() << ";proposer=" << snapshot.proposerAddress
      << ";type=" << core::governanceProposalTypeToString(payload.type())
      << ";title=" << (localTitle.empty() ? title(payload.type()) : localTitle)
      << ";description=" << action(payload);
  if (payload.type() == core::GovernanceProposalType::TEXT) {
    out << ";motionId=" << payload.motionId().toHex();
  }
  out << ";votingStartDelayBlocks=" << payload.votingStartDelayBlocks()
      << ";votingPeriodBlocks=" << payload.votingPeriodBlocks()
      << ";quorum=" << payload.quorumNumerator() << "/" << payload.quorumDenominator()
      << ";approval=" << payload.approvalNumerator() << "/" << payload.approvalDenominator()
      << ";parameterTarget=" << payload.parameterTarget()
      << ";parameterValue=" << payload.parameterValue()
      << ";parameterEffectiveHeight=" << payload.parameterEffectiveHeight()
      << ";treasuryRecipient=" << payload.treasuryRecipient()
      << ";treasuryAmountRaw=" << payload.treasuryAmountRaw()
      << ";createdHeight=" << snapshot.createdHeight
      << ";createdAt=" << snapshot.createdAt
      << ";votingStartHeight=" << snapshot.votingStartHeight
      << ";votingEndHeight=" << snapshot.votingEndHeight
      << ";totalEligibleWeight=" << snapshot.totalEligibleWeight
      << ";status=" << governanceProposalStatusToString(snapshot.status)
      << ";outcomeCode=" << static_cast<unsigned>(snapshot.outcome)
      << ";decidedAtHeight=" << snapshot.decidedAtHeight
      << ";treasuryExecutableAtHeight=" << snapshot.treasuryExecutableAtHeight
      << ";executedAtHeight=" << snapshot.executedAtHeight
      << ";yesWeight=" << tally.yesWeight()
      << ";noWeight=" << tally.noWeight()
      << ";abstainWeight=" << tally.abstainWeight()
      << ";quorumMet=" << (tally.quorumMet() ? "true" : "false")
      << ";approvalThresholdMet=" << (tally.approvalThresholdMet() ? "true" : "false")
      << ";executionDetail=" << outcome(snapshot) << "}";
  return out.str();
}

std::string GovernancePresentation::votes(const Snapshot &snapshot) {
  std::ostringstream out;
  out << "GovernanceVotes{proposalId=" << snapshot.proposalId.toHex()
      << ";count=" << snapshot.votes.size();
  for (const auto &vote : snapshot.votes) {
    out << ";vote={validator=" << vote.validatorAddress
        << ";choice=" << core::governanceVoteChoiceToString(vote.choice)
        << ";weight=" << vote.weight << ";castHeight=" << vote.castHeight
        << ";castAt=" << vote.castAt << ";transactionId=" << vote.transactionId.toHex()
        << "}";
  }
  out << "}";
  return out.str();
}

std::string GovernancePresentation::execution(const Snapshot &snapshot) {
  std::ostringstream out;
  out << "GovernanceExecution{proposalId=" << snapshot.proposalId.toHex()
      << ";status=" << governanceProposalStatusToString(snapshot.status)
      << ";outcomeCode=" << static_cast<unsigned>(snapshot.outcome)
      << ";decidedAtHeight=" << snapshot.decidedAtHeight
      << ";treasuryExecutableAtHeight=" << snapshot.treasuryExecutableAtHeight
      << ";executed=" << (snapshot.status == GovernanceProposalStatus::EXECUTED ? 1 : 0)
      << ";executedAtHeight=" << snapshot.executedAtHeight
      << ";executedAt=" << snapshot.executedAt
      << ";detail=" << outcome(snapshot) << "}";
  return out.str();
}

} // namespace nodo::node
