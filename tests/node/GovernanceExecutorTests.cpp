#include "../common/TestFramework.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/TransactionPayload.hpp"
#include "economics/GovernanceApprovalBridge.hpp"
#include "economics/GovernanceLifecycleVerifier.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/ProtectionTreasury.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

using namespace nodo::node;
using nodo::test::require;

void testProposalRequiresWeightedApprovalBeforeExecution() {
  GovernanceExecutor executor;
  std::string reason;
  const std::string payload =
      nodo::core::GovernanceProposalPayload::parameterChange(
          nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 500, 10, 1, 2)
          .encode();
  require(executor.submitProposal(nodo::test::testHash("proposal-1"), "owner-1", payload, 5, 1000,
                                  100, reason),
          reason);
  require(
      executor.currentValueForTarget(GovernanceParameterTarget::MINIMUM_FEE_RAW)
          .empty(),
      "Submitting a proposal must not execute it.");

  require(executor.castVote(nodo::test::testHash("proposal-1"), "validator-a",
                            nodo::core::GovernanceVoteChoice::YES, 60, 6, 1001,
                            nodo::test::testHash("tx-vote-a"), reason),
          reason);
  require(!executor.proposalApproved(nodo::test::testHash("proposal-1")),
          "A vote below two-thirds must not approve the proposal.");
  require(executor.castVote(nodo::test::testHash("proposal-1"), "validator-b",
                            nodo::core::GovernanceVoteChoice::YES, 10, 7, 1001,
                            nodo::test::testHash("tx-vote-b"), reason),
          reason);
  require(
      !executor.proposalApproved(nodo::test::testHash("proposal-1")),
      "Votes must not decide the proposal before the voting period closes.");
  require(executor.advanceToHeight(8, 1002) == 0,
          "Decision at voting close should queue the not-yet-effective "
          "parameter change.");
  require(executor.proposalApproved(nodo::test::testHash("proposal-1")),
          "At least two-thirds of eligible weight must approve the proposal.");
  require(
      executor.currentValueForTarget(GovernanceParameterTarget::MINIMUM_FEE_RAW)
          .empty(),
      "Approved change must remain pending until its effective height.");

  require(executor.advanceToHeight(10, 1003) == 1,
          "Pending approved change must activate at its effective height.");
  require(executor.currentValueForTarget(
              GovernanceParameterTarget::MINIMUM_FEE_RAW) == "500",
          "Approved change must become effective deterministically.");
}

void testTransitionIndexSurvivesRestoreAndHeightJumps() {
  using Payload = nodo::core::GovernanceProposalPayload;
  constexpr auto target = GovernanceParameterTarget::MINIMUM_FEE_RAW;
  GovernanceExecutor executor;
  std::string reason;
  auto first = nodo::test::testHash("first");
  auto second = nodo::test::testHash("second");
  if (second < first) std::swap(first, second);
  const auto pending = nodo::test::testHash("no-votes");
  const auto submit = [&](const auto &id, std::uint64_t value,
                          std::uint64_t effective, std::uint64_t delay) {
    const auto payload = Payload::parameterChange(target, value, effective, delay, 2);
    require(executor.submitProposal(id, "owner", payload.encode(), 5, 1000,
                                    100, reason), reason);
  };
  // ID order is deliberately the reverse of the two activation heights.
  submit(second, 600, 10, 1);
  submit(first, 500, 20, 1);
  submit(pending, 700, 30, 8);
  const auto submitted = executor;
  require(executor.advanceToHeight(5, 1001) == 0 && executor.sharesWith(submitted),
          "a height with no transitions must retain the proposal version");
  require(executor.advanceToHeight(6, 1002) == 0 &&
              executor.proposalStatus(first) == GovernanceProposalStatus::ACTIVE &&
              executor.activeProposalCount() == 3,
          "opening a vote must keep both pending and active proposals counted");
  for (const auto &id : {first, second}) {
    require(executor.castVote(id, "validator", nodo::core::GovernanceVoteChoice::YES,
                              100, 6, 1003, id, reason), reason);
  }
  require(executor.advanceToHeight(8, 1004) == 0 &&
              executor.activeProposalCount() == 1 &&
              executor.approvedProposalCount() == 2,
          "two decisions must queue exactly two changes");
  auto restored = GovernanceExecutor::decode(executor.encode());
  require(restored.executableProposalCount(9) == 0 &&
              restored.executableProposalCount(10) == 1 &&
              restored.executableProposalCount(20) == 2 &&
              restored.executedProposalCount() == 0,
          "restore must rebuild executable heights without treating votes as executions");
  require(restored.advanceToHeight(25, 1005) == 2 &&
              restored.activeProposalCount() == 0 &&
              restored.approvedProposalCount() == 2 &&
              restored.executedProposalCount() == 2 &&
              restored.executableProposalCount(25) == 0 &&
              restored.proposalStatus(pending) == GovernanceProposalStatus::EXPIRED,
          "jumping across vote windows must expire unvoted proposals and execute due changes");
  const auto applied = restored.appliedChanges();
  require(applied.size() == 2 && applied[0].proposalId() == first &&
              applied[1].proposalId() == second && applied[1].previousValue() == 500 &&
              restored.currentNumberForTarget(target) == 600,
          "a height jump must preserve the canonical proposal ID order");
  const auto finished = restored;
  require(restored.advanceToHeight(30, 1006) == 0 && restored.sharesWith(finished) &&
              executor.executedProposalCount() == 0 && executor.activeProposalCount() == 1,
          "an unchanged version must not execute again or alter its predecessor");
}

void testMaximumVotingEndHasNoSuccessor() {
  GovernanceExecutor executor;
  std::string reason;
  constexpr auto last = std::numeric_limits<std::uint64_t>::max();
  const auto payload = nodo::core::GovernanceProposalPayload::parameterChange(
      GovernanceParameterTarget::MINIMUM_FEE_RAW, 50, last, 0, 1);
  require(executor.submitProposal(nodo::test::testHash("final-height"), "owner",
                                  payload.encode(), last, 1000, 100, reason), reason);
  const auto previous = executor;
  require(executor.advanceToHeight(last, 1001) == 0 && executor.sharesWith(previous) &&
              executor.activeProposalCount() == 1,
          "the close of a vote ending at the final height must not wrap to zero");
}

void testDuplicateVoteAndInvalidPayloadAreRejected() {
  GovernanceExecutor executor;
  std::string reason;
  bool rejected = false;
  try {
    (void)nodo::core::GovernanceProposalPayload::parameterChange(
        nodo::core::GovernanceParameterTarget::UNKNOWN, 1, 1, 0, 1).encode();
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected, "Unknown target must fail before signing.");
  require(executor.submitProposal(
              nodo::test::testHash("proposal-2"), "owner",
              nodo::core::GovernanceProposalPayload::parameterChange(
                  nodo::core::GovernanceParameterTarget::MINIMUM_VALIDATOR_COUNT, 4, 2, 0, 2)
                  .encode(),
              1, 1000, 2, reason),
          reason);
  require(executor.castVote(nodo::test::testHash("proposal-2"), "validator-a",
                            nodo::core::GovernanceVoteChoice::YES, 1, 1, 1001,
                            nodo::test::testHash("tx-1"), reason),
          reason);
  require(!executor.castVote(nodo::test::testHash("proposal-2"), "validator-a",
                             nodo::core::GovernanceVoteChoice::YES, 1, 1, 1001,
                             nodo::test::testHash("tx-2"), reason),
          "Duplicate validator vote must be rejected.");
}

void testSerializationCommitsProposalAndVoteContents() {
  GovernanceExecutor left;
  GovernanceExecutor right;
  std::string reason;
  require(left.submitProposal(
              nodo::test::testHash("proposal-a"), "owner",
              nodo::core::GovernanceProposalPayload::parameterChange(
                  nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 5, 5, 0, 1)
                  .encode(),
              1, 1000, 1, reason),
          reason);
  require(right.submitProposal(
              nodo::test::testHash("proposal-b"), "owner",
              nodo::core::GovernanceProposalPayload::parameterChange(
                  nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 5, 5, 0, 1)
                  .encode(),
              1, 1000, 1, reason),
          reason);
  require(left.encode() != right.encode(),
          "Governance commitment must include proposal identity and payload, "
          "not only counts.");
}

void testTreasurySpendIsQueuedTimelockedAndVerifiable() {
  GovernanceExecutor executor;
  nodo::core::AccountStateView accounts;
  require(accounts.putAccount(nodo::core::AccountState(
              ProtectionTreasury::TREASURY_ADDRESS,
              nodo::utils::Amount::fromRawUnits(1000000), 0)),
          "Failed to seed treasury account.");

  std::string reason;
  const std::string payload =
      nodo::core::GovernanceProposalPayload::treasurySpend(
          "recipient-1", 10000,
          /*votingStartDelayBlocks=*/1, /*votingPeriodBlocks=*/5)
          .encode();

  require(executor.submitProposal(nodo::test::testHash("treasury-1"), "proposer-1", payload, 1, 1000,
                                  3000, reason),
          reason);

  require(executor.castVote(nodo::test::testHash("treasury-1"), "validator-a",
                            nodo::core::GovernanceVoteChoice::YES, 1000, 2,
                            1001, nodo::test::testHash("tx-a"), reason),
          reason);
  require(executor.castVote(nodo::test::testHash("treasury-1"), "validator-b",
                            nodo::core::GovernanceVoteChoice::YES, 1000, 2,
                            1001, nodo::test::testHash("tx-b"), reason),
          reason);
  require(executor.castVote(nodo::test::testHash("treasury-1"), "validator-c",
                            nodo::core::GovernanceVoteChoice::NO, 1000, 2, 1001,
                            nodo::test::testHash("tx-c"), reason),
          reason);

  // Voting starts at height 2 (createdHeight 1 + delay 1), period 5 blocks
  // -> ends at height 6. advanceToHeight(7, ...) is the first height that
  // closes voting.
  constexpr std::uint64_t treasuryTimelockBlocks = 10;
  require(
      executor.advanceToHeight(7, 1002, &accounts, treasuryTimelockBlocks) == 0,
      "Approving a treasury spend must queue it for execution, not execute it "
      "immediately.");
  require(executor.proposalStatus(nodo::test::testHash("treasury-1")) ==
              GovernanceProposalStatus::QUEUED_FOR_EXECUTION,
          "A 2/3-approved treasury spend must be queued for execution behind a "
          "timelock.");
  require(!executor.proposalReadyForExplicitExecution(nodo::test::testHash("treasury-1"), 7),
          "Treasury spend must not be executable before its timelock elapses.");

  const nodo::economics::TreasuryPolicy policy(
      "test-treasury-policy", nodo::utils::Amount::fromRawUnits(1000000),
      nodo::utils::Amount::fromRawUnits(1000000), treasuryTimelockBlocks, true,
      false);

  const GovernanceExecutor::GovernanceProposalSnapshot decidedSnapshot =
      executor.proposalSnapshot(nodo::test::testHash("treasury-1"));
  const std::optional<nodo::economics::GovernanceLifecycleRecord> decided =
      GovernanceLifecycleRecordBuilder::buildDecided(decidedSnapshot);
  require(decided.has_value(),
          "Decided treasury proposal must produce a lifecycle record.");
  require(
      nodo::economics::GovernanceLifecycleVerifier::verify(*decided).verified(),
      "Decided lifecycle record must independently verify.");

  const nodo::economics::GovernanceApprovalBridgeResult bridgeResult =
      nodo::economics::GovernanceApprovalBridge::
          produceTreasuryApprovalFromVerifiedLifecycle(*decided);
  require(bridgeResult.isAccepted(),
          "Governance approval bridge rejected a verified lifecycle: " +
              bridgeResult.reason());

  const GovernanceExecutor::TreasuryExecutionOutcome earlyAttempt =
      executor.executeQueuedTreasuryProposal(nodo::test::testHash("treasury-1"), 7, 1002, policy,
                                             bridgeResult.treasuryApproval(),
                                             accounts);
  require(!earlyAttempt.applied,
          "Execution before the timelock elapses must be rejected.");

  const std::uint64_t executableHeight = 7 + treasuryTimelockBlocks;
  const auto queued = executor;
  require(executor.advanceToHeight(executableHeight, 1400) == 0 &&
              executor.sharesWith(queued) && executor.executableProposalCount(executableHeight) == 0,
          "treasury spends must never be scheduled for automatic execution");
  const GovernanceExecutor::TreasuryExecutionOutcome outcome =
      executor.executeQueuedTreasuryProposal(
          nodo::test::testHash("treasury-1"), executableHeight, 1500, policy,
          bridgeResult.treasuryApproval(), accounts);
  require(outcome.applied,
          "Treasury execution after the timelock must succeed: " +
              outcome.reason);
  require(executor.approvedProposalCount() == 1 && executor.executedProposalCount() == 1 &&
              executor.newlyExecutedTreasuryProposals(queued).size() == 1,
          "explicit execution must update the counts and treasury evidence once");
  require(executor.proposalStatus(nodo::test::testHash("treasury-1")) ==
              GovernanceProposalStatus::EXECUTED,
          "Executed treasury spend must reach EXECUTED status.");
  require(accounts.accountOrDefault(ProtectionTreasury::TREASURY_ADDRESS)
                  .balance()
                  .rawUnits() == 990000,
          "Treasury balance must be decremented by the spend amount.");
  require(accounts.accountOrDefault("recipient-1").balance().rawUnits() ==
              10000,
          "Recipient balance must be credited by the spend amount.");

  const GovernanceExecutor::GovernanceProposalSnapshot executedSnapshot =
      executor.proposalSnapshot(nodo::test::testHash("treasury-1"));
  const nodo::economics::GovernanceLifecycleRecord executedLifecycle =
      GovernanceLifecycleRecordBuilder::buildExecuted(
          *decided, executedSnapshot.executedAtHeight);
  require(
      nodo::economics::GovernanceLifecycleVerifier::verify(executedLifecycle)
          .verified(),
      "Executed lifecycle record must independently verify.");
}

} // namespace

int main() {
  try {
    testProposalRequiresWeightedApprovalBeforeExecution();
    testTransitionIndexSurvivesRestoreAndHeightJumps();
    testMaximumVotingEndHasNoSuccessor();
    testDuplicateVoteAndInvalidPayloadAreRejected();
    testSerializationCommitsProposalAndVoteContents();
    testTreasurySpendIsQueuedTimelockedAndVerifiable();
    std::cout << "Governance executor tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Governance executor tests failed: " << error.what() << '\n';
    return 1;
  }
}
