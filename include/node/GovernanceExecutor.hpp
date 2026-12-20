#ifndef NODO_NODE_GOVERNANCE_EXECUTOR_HPP
#define NODO_NODE_GOVERNANCE_EXECUTOR_HPP

#include "crypto/Hash256.hpp"
#include "core/AccountStateView.hpp"
#include "core/TransactionPayload.hpp"
#include "economics/TreasurySpendValidator.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"
#include "utils/Amount.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nodo::core { class DomainTree; }

namespace nodo::node {

using GovernanceParameterTarget = core::GovernanceParameterTarget;

// Wire values for kind 320. Parameters, amounts, recipients and heights are
// committed exactly once in the action and the decision/execution fields.
enum class GovernanceOutcome : std::uint8_t {
  NONE = 0, NO_QUORUM = 1, NOT_APPROVED = 2, TEXT_RECORDED = 3,
  PARAMETER_QUEUED = 4, PARAMETER_APPLIED = 5, TREASURY_QUEUED = 6,
  TREASURY_EXECUTED = 7, UNKNOWN_TARGET = 8, INVALID_VALUE = 9
};

/*
 * GovernanceParameterChange is an immutable audit record of one applied or
 * pending parameter change. Every applied change stores both the previous and
 * new values so any node can independently verify the parameter history.
 *
 * Security principle:
 * Parameter changes must be deterministic and auditable. The proposalId ties
 * each change to the governance vote that authorized it.
 */
class GovernanceParameterChange {
public:
  GovernanceParameterChange();

  GovernanceParameterChange(crypto::Hash256 proposalId,
                            GovernanceParameterTarget target,
                            std::optional<std::uint64_t> previousValue, std::uint64_t newValue,
                            std::uint64_t effectiveAtHeight,
                            std::int64_t appliedAt);

  static GovernanceParameterChange pending(crypto::Hash256 proposalId,
                                           GovernanceParameterTarget target,
                                           std::uint64_t newValue,
                                           std::uint64_t effectiveAtHeight);

  const crypto::Hash256&proposalId() const;
  GovernanceParameterTarget target() const;
  std::optional<std::uint64_t> previousValue() const;
  std::uint64_t newValue() const;
  std::uint64_t effectiveAtHeight() const;
  std::int64_t appliedAt() const;

  bool isApplied() const;
  bool isValid() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;
  std::string encodeHistorical() const;

private:
  crypto::Hash256 m_proposalId;
  GovernanceParameterTarget m_target;
  std::optional<std::uint64_t> m_previousValue;
  std::uint64_t m_newValue;
  std::uint64_t m_effectiveAtHeight;
  std::int64_t m_appliedAt; // 0 = pending (not yet applied)
};

enum class GovernanceProposalStatus : std::uint8_t {
  PENDING = 0,
  ACTIVE = 1,
  APPROVED = 2,
  REJECTED = 3,
  EXPIRED = 4,
  QUEUED_FOR_EXECUTION = 5,
  EXECUTED = 6,
  FAILED_EXECUTION = 7
};

std::string governanceProposalStatusToString(GovernanceProposalStatus status);

class GovernanceTallySnapshot {
public:
  GovernanceTallySnapshot();

  GovernanceTallySnapshot(crypto::Hash256 proposalId, std::uint64_t yesWeight,
                          std::uint64_t noWeight, std::uint64_t abstainWeight,
                          std::uint64_t participatingWeight,
                          std::uint64_t totalEligibleWeight, bool quorumMet,
                          bool approvalThresholdMet);

  const crypto::Hash256&proposalId() const;
  std::uint64_t yesWeight() const;
  std::uint64_t noWeight() const;
  std::uint64_t abstainWeight() const;
  std::uint64_t participatingWeight() const;
  std::uint64_t totalEligibleWeight() const;
  bool quorumMet() const;
  bool approvalThresholdMet() const;
  bool approved() const;
  // Canonical bytes of every field, in declaration order.
  std::string encode() const;

private:
  crypto::Hash256 m_proposalId;
  std::uint64_t m_yesWeight;
  std::uint64_t m_noWeight;
  std::uint64_t m_abstainWeight;
  std::uint64_t m_participatingWeight;
  std::uint64_t m_totalEligibleWeight;
  bool m_quorumMet;
  bool m_approvalThresholdMet;
};

/*
 * GovernanceExecutor applies approved governance decisions to live protocol
 * parameters. It is the single authority that transforms a DECIDED_APPROVED
 * governance lifecycle state into a concrete parameter change.
 *
 * Proposal payloads are canonical core::GovernanceProposalPayload values.
 *
 * Security principle:
 * Double-execution is prevented by tracking every executed proposalId.
 * Parameter changes are validated before application; unknown targets or
 * out-of-range values are rejected with an audit record.
 */
class GovernanceExecutor {
public:
  GovernanceExecutor();

  bool submitProposal(const crypto::Hash256&proposalId,
                      const std::string &proposerAddress,
                      const std::string &proposalPayload,
                      std::uint64_t currentHeight, std::int64_t now,
                      std::uint64_t totalEligibleWeight, std::string &reason);

  bool castVote(const crypto::Hash256&proposalId,
                const std::string &validatorAddress,
                core::GovernanceVoteChoice choice, std::uint64_t votingWeight,
                std::uint64_t currentHeight, std::int64_t now,
                const crypto::Hash256 &transactionId, std::string &reason);

  bool hasProposal(const crypto::Hash256&proposalId) const;
  bool hasVote(const crypto::Hash256&proposalId,
               const std::string &validatorAddress) const;
  bool proposalApproved(const crypto::Hash256&proposalId) const;
  bool proposalOpenForVoting(const crypto::Hash256&proposalId,
                             std::uint64_t height) const;
  std::uint64_t proposalVotingStartHeight(const crypto::Hash256&proposalId) const;
  std::uint64_t proposalVotingEndHeight(const crypto::Hash256&proposalId) const;
  GovernanceProposalStatus proposalStatus(const crypto::Hash256&proposalId) const;
  GovernanceTallySnapshot tallyForProposal(const crypto::Hash256&proposalId) const;
  // Structured snapshots serve evidence builders, treasury execution, CLI and RPC.
  struct GovernanceVoteInfo {
    std::string validatorAddress;
    core::GovernanceVoteChoice choice = core::GovernanceVoteChoice::NO;
    std::uint64_t weight = 0;
    std::uint64_t castHeight = 0;
    std::int64_t castAt = 0;
    crypto::Hash256 transactionId;
  };

  struct GovernanceProposalSnapshot {
    crypto::Hash256 proposalId;
    std::string proposerAddress;
    core::GovernanceProposalPayload payload;
    std::uint64_t createdHeight = 0;
    std::int64_t createdAt = 0;
    std::uint64_t votingStartHeight = 0;
    std::uint64_t votingEndHeight = 0;
    std::uint64_t totalEligibleWeight = 0;
    GovernanceProposalStatus status = GovernanceProposalStatus::PENDING;
    GovernanceTallySnapshot tally;
    GovernanceOutcome outcome = GovernanceOutcome::NONE;
    std::uint64_t treasuryExecutableAtHeight = 0;
    std::uint64_t decidedAtHeight = 0;
    std::int64_t decidedAt = 0;
    std::uint64_t executedAtHeight = 0;
    std::int64_t executedAt = 0;
    utils::Amount treasuryBalanceBeforeExecution;
    std::vector<GovernanceVoteInfo> votes;
  };

  // Returns a snapshot with an all-zero proposalId if the proposal is unknown.
  GovernanceProposalSnapshot
  proposalSnapshot(const crypto::Hash256&proposalId) const;

  /*
   * ProposalRecord is the byte-faithful counterpart to
   * GovernanceProposalSnapshot: it carries every field of the private
   * ProposalState, including the frozen tally. It exists solely so
   * GovernanceDomainCodec can save and exactly restore governance state
   * across encode/decode (e.g. fast-sync snapshot import), which
   * proposalSnapshot()'s display-oriented, dynamically-recomputed tally is
   * not suited for.
   */
  struct ProposalRecord {
    crypto::Hash256 proposalId;
    std::string proposerAddress;
    core::GovernanceProposalPayload payload;
    std::uint64_t createdHeight = 0;
    std::int64_t createdAt = 0;
    std::uint64_t votingStartHeight = 0;
    std::uint64_t votingEndHeight = 0;
    std::uint64_t totalEligibleWeight = 0;
    GovernanceProposalStatus status = GovernanceProposalStatus::PENDING;
    GovernanceTallySnapshot finalTally;
    std::uint64_t decidedAtHeight = 0;
    std::int64_t decidedAt = 0;
    std::uint64_t executedAtHeight = 0;
    std::int64_t executedAt = 0;
    GovernanceOutcome outcome = GovernanceOutcome::NONE;
    std::uint64_t treasuryExecutableAtHeight = 0;
    utils::Amount treasuryBalanceBeforeExecution;
    std::vector<GovernanceVoteInfo> votes;
  };

  // Returns every proposal's full internal state, in deterministic
  // (proposalId-sorted) order.
  std::vector<ProposalRecord> allProposalRecords() const;

  /*
   * Rebuilds a GovernanceExecutor directly from previously-captured field
   * data (see ProposalRecord/appliedChanges/pendingChanges), bypassing the
   * normal submitProposal/castVote/advanceToHeight transaction-driven
   * lifecycle. Used exclusively by GovernanceDomainCodec to reconstruct
   * governance state from a decoded canonical payload. Throws
   * std::invalid_argument on a malformed or duplicate proposal id.
   */
  static GovernanceExecutor
  restore(std::vector<GovernanceParameterChange> appliedChanges,
         std::vector<GovernanceParameterChange> pendingChanges,
         std::vector<ProposalRecord> proposals);

  static bool validateProposalPayload(const std::string &proposalPayload,
                                      std::string &reason);

  // Activates every pending change whose effective height has been reached,
  // and closes voting on any proposal past its votingEndHeight. Treasury
  // spend proposals that are approved here are queued for execution (see
  // proposalReadyForExplicitExecution/executeQueuedTreasuryProposal) rather
  // than executed immediately: they require an explicit GOVERNANCE_EXECUTE
  // transaction once treasuryTimelockBlocks has elapsed, so anyone can
  // observe an approved spend before it moves funds.
  // Activations run in proposal ID order. Returns the number executed.
  std::size_t advanceToHeight(std::uint64_t currentHeight, std::int64_t now,
                              core::AccountStateView *accounts = nullptr,
                              std::uint64_t treasuryTimelockBlocks = 0);

  // Light eligibility check for admitting a GOVERNANCE_EXECUTE transaction:
  // is this a treasury-spend proposal, queued for execution, whose timelock
  // has elapsed? Full policy/limit/balance validation happens only inside
  // executeQueuedTreasuryProposal, which is the sole authority that mutates
  // account state.
  bool proposalReadyForExplicitExecution(const crypto::Hash256&proposalId,
                                         std::uint64_t currentHeight) const;

  struct TreasuryExecutionOutcome {
    bool applied = false;
    std::string reason;
    economics::TreasurySpendRecord spendRecord;
    utils::Amount treasuryBalanceBefore;
  };

  // Authoritative treasury-spend execution, triggered by a GOVERNANCE_EXECUTE
  // transaction. `approval` must already have been produced by
  // economics::GovernanceApprovalBridge from a verified lifecycle record —
  // GovernanceExecutor does not build lifecycle/evidence records itself,
  // that is an audit-trail concern layered on top of this deterministic
  // state machine, not part of it.
  TreasuryExecutionOutcome
  executeQueuedTreasuryProposal(const crypto::Hash256&proposalId,
                                std::uint64_t currentHeight, std::int64_t now,
                                const economics::TreasuryPolicy &treasuryPolicy,
                                const economics::TreasuryApproval &approval,
                                core::AccountStateView &accounts);

  // Sum of treasury amounts already EXECUTED within the same epoch as
  // currentHeight, excluding excludingProposalId (the proposal currently
  // being validated, if it happens to be counted among executed proposals).
  // Exposed publicly (in addition to internal use by
  // executeQueuedTreasuryProposal) so audit-trail evidence builders can
  // deterministically reproduce the epoch-spend figure a past execution saw,
  // without duplicating this scan.
  utils::Amount
  treasuryEpochSpentSoFar(std::uint64_t currentHeight,
                          const crypto::Hash256 &excludingProposalId) const;

  // Returns all applied changes in chronological order.
  std::vector<GovernanceParameterChange> appliedChanges() const;

  // Returns pending changes not yet effective.
  std::vector<GovernanceParameterChange> pendingChanges() const;

  // Check if a proposal has already been executed (prevents double-execution).
  bool hasBeenExecuted(const crypto::Hash256&proposalId) const;

  // Use the actual execution height. A requested effective height can
  // precede the close of voting.
  std::optional<std::uint64_t> numberForTargetAtHeight(
      GovernanceParameterTarget target, std::uint64_t height) const;
  std::optional<std::uint64_t> currentNumberForTarget(GovernanceParameterTarget target) const;
  std::string currentValueForTarget(GovernanceParameterTarget target) const;

  std::size_t activeProposalCount() const;
  std::size_t approvedProposalCount() const;
  std::size_t executableProposalCount(std::uint64_t currentHeight) const;
  std::size_t executedProposalCount() const;

  std::vector<crypto::Hash256> proposalIds() const;
  // Only treasury spends that became executed between these two versions,
  // in proposal ID order, including when the versions share no storage.
  std::vector<crypto::Hash256>
  newlyExecutedTreasuryProposals(const GovernanceExecutor &before) const;

  // True only if both are the same immutable version, hence equal bytes.
  bool sharesWith(const GovernanceExecutor &other) const {
    return m_historical == other.m_historical &&
           m_appliedChanges.sharesWith(other.m_appliedChanges) &&
           m_pendingChanges.sharesWith(other.m_pendingChanges) &&
           m_proposals.sharesWith(other.m_proposals);
  }

  // Each proposal and each ballot has a separate row. The evidence digest
  // and persisted state use the same immutable tree.
  void updateTree(core::DomainTree &tree, const GovernanceExecutor *previous) const;
  static GovernanceExecutor fromTree(const core::DomainTree &tree);

  std::string encode() const;
  // Only archived profiles use the original whole-domain digest.
  crypto::Hash256 digestLegacy() const;
  crypto::Hash256 digest() const;
  // Throws for anything but the canonical bytes of one governance state.
  static GovernanceExecutor decode(std::string_view bytes);
  static GovernanceExecutor decodeHistorical(std::string_view bytes);
  static GovernanceExecutor historical();
  bool isHistorical() const { return m_historical; }
  void activateTypedEncoding();

private:
  struct VoteState {
    core::GovernanceVoteChoice choice = core::GovernanceVoteChoice::NO;
    std::uint64_t weight = 0;
    std::uint64_t castHeight = 0;
    std::int64_t castAt = 0;
    crypto::Hash256 transactionId;
  };
  struct ProposalState {
    std::string proposerAddress;
    core::GovernanceProposalPayload payload;
    std::uint64_t createdHeight = 0;
    std::int64_t createdAt = 0;
    std::uint64_t votingStartHeight = 0;
    std::uint64_t votingEndHeight = 0;
    std::uint64_t totalEligibleWeight = 0;
    GovernanceProposalStatus status = GovernanceProposalStatus::PENDING;
    GovernanceTallySnapshot finalTally;
    std::uint64_t decidedAtHeight = 0;
    std::int64_t decidedAt = 0;
    std::uint64_t executedAtHeight = 0;
    std::int64_t executedAt = 0;
    GovernanceOutcome outcome = GovernanceOutcome::NONE;
    utils::PersistentMap<std::string, VoteState> votes;

    // Treasury-spend-only: the height at which a QUEUED_FOR_EXECUTION
    // spend becomes eligible for an explicit GOVERNANCE_EXECUTE
    // transaction (decidedAtHeight + treasuryTimelockBlocks), and the
    // treasury balance recorded at the moment execution succeeded.
    std::uint64_t treasuryExecutableAtHeight = 0;
    utils::Amount treasuryBalanceBeforeExecution;
  };
  utils::PersistentVector<GovernanceParameterChange> m_appliedChanges;
  utils::PersistentVector<GovernanceParameterChange> m_pendingChanges;
  utils::PersistentMap<crypto::Hash256, ProposalState> m_proposals;

  // Derived from m_proposals on both live writes and restore. These indexes
  // never contribute extra fields to a governance commitment.
  using ParameterKey = std::pair<GovernanceParameterTarget, std::uint64_t>;
  utils::PersistentMap<ParameterKey, std::uint64_t> m_effectiveParameters;
  utils::PersistentMap<std::uint64_t, utils::Amount> m_treasurySpent;
  using TransitionKey = std::pair<std::uint64_t, crypto::Hash256>;
  utils::PersistentMap<TransitionKey, GovernanceProposalStatus> m_transitions;
  std::array<std::size_t,
             static_cast<std::size_t>(GovernanceProposalStatus::FAILED_EXECUTION) + 1>
      m_statusCounts{};
  std::size_t statusCount(GovernanceProposalStatus status) const;
  static std::optional<std::uint64_t>
  nextTransitionHeight(const ProposalState &proposal);
  void storeProposal(const crypto::Hash256 &proposalId, ProposalState proposal);

  void executeApprovedProposal(const crypto::Hash256&proposalId,
                          ProposalState &proposal, std::uint64_t currentHeight,
                          std::int64_t now, core::AccountStateView *accounts);

  GovernanceTallySnapshot computeTally(const crypto::Hash256&proposalId,
                                       const ProposalState &proposal) const;

  void finalizeProposal(const crypto::Hash256&proposalId, ProposalState &proposal,
                        std::uint64_t currentHeight, std::int64_t now,
                        core::AccountStateView *accounts,
                        std::uint64_t treasuryTimelockBlocks);

  // Published together with each new proposal version. Readers share
  // this immutable tree and never mutate a lazy cache.
  struct Commitment;
  std::shared_ptr<const Commitment> m_commitment;
  void refreshCommitment(const core::DomainTree *verified = nullptr);
  bool m_historical = false;
  static GovernanceExecutor read(std::string_view bytes, bool historical);
  static GovernanceExecutor restoreProfile(
      std::vector<GovernanceParameterChange> applied,
      std::vector<GovernanceParameterChange> pending,
      const std::vector<ProposalRecord> &records, bool historical,
      const core::DomainTree *verified = nullptr);
  static bool validatePayload(const std::string &bytes, std::string &reason, bool historical);
  static bool validateValue(GovernanceParameterTarget target, std::uint64_t value);
  static bool proposalCanExecuteAt(const ProposalState &proposal,
                                   std::uint64_t currentHeight);
};

} // namespace nodo::node

#endif
