#include "economics/GovernanceApprovalBridge.hpp"
#include "economics/GovernancePolicy.hpp"
#include "economics/GovernanceProposalEnvelope.hpp"
#include "economics/GovernanceDecisionRecord.hpp"
#include "economics/TreasuryApprovalProof.hpp"
#include "economics/TreasuryProposal.hpp"
#include "../common/GovernanceLifecycleFixtures.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <string>

namespace {

using nodo::economics::GovernanceApprovalBridge;
using nodo::economics::GovernanceApprovalBridgeStatus;
using nodo::economics::GovernanceDecisionRecord;
using nodo::economics::GovernanceDecisionStatus;
using nodo::economics::GovernancePolicy;
using nodo::economics::GovernanceProposalEnvelope;
using nodo::economics::TreasuryApprovalProof;
using nodo::economics::TreasuryProposal;
using nodo::tests::fixtures::validLifecycle;
using nodo::utils::Amount;

GovernancePolicy validPolicy() {
    return GovernancePolicy("governance-v1", 10, 5, true, false);
}

TreasuryProposal validTreasuryProposal() {
    return TreasuryProposal(
        nodo::test::testHash("prop-001"), "recipient-addr",
        Amount::fromRawUnits(50000),
        "fund validator", 1, 0, "proposer-node"
    );
}

GovernanceProposalEnvelope validEnvelope(
    std::uint64_t submittedAtBlock = 5
) {
    return GovernanceProposalEnvelope(
        nodo::test::testHash("gov-prop-001"),
        "TREASURY_SPEND",
        validTreasuryProposal(),
        submittedAtBlock,
        "submitter-node",
        "governance-v1",
        nodo::test::testHash("hash-abc123")
    );
}

GovernanceDecisionRecord validApprovedDecision(
    std::uint64_t decidedAtBlock = 20
) {
    // decidedAtBlock=20 >= submittedAtBlock=5 + reviewPeriod=10 = 15 → satisfied
    return GovernanceDecisionRecord(
        nodo::test::testHash("decision-001"),
        nodo::test::testHash("gov-prop-001"),
        "TREASURY_SPEND",
        GovernanceDecisionStatus::APPROVED,
        decidedAtBlock,
        "governance-node",
        nodo::test::testHash("decision-proof-xyz"),
        "governance-v1"
    );
}

// ---- Positive tests ----

void testValidBridgeProducesTreasuryApproval() {
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision()
    );
    assert(result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::ACCEPTED);
    assert(result.reason().empty());

    const auto& approval = result.treasuryApproval();
    assert(approval.isValid());
    assert(approval.proposalId() == nodo::test::testHash("prop-001"));
    assert(approval.approvedAtBlock() == 20);
    assert(approval.approver() == "governance-node");
    assert(!approval.approvalProof().isZero());
    assert(approval.approvalId() ==
           nodo::crypto::taggedHash("TREASURY/APPROVAL-ID",
                                    nodo::test::testHash("decision-001").span()));
}

void testApprovalProofIsDeterministic() {
    const auto r1 = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision()
    );
    const auto r2 = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision()
    );
    assert(r1.isAccepted());
    assert(r2.isAccepted());
    assert(r1.treasuryApproval().approvalProof() == r2.treasuryApproval().approvalProof());
    assert(r1.treasuryApproval().approvalId() == r2.treasuryApproval().approvalId());
}

void testApprovalProofMatchesTreasuryApprovalProof() {
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision()
    );
    assert(result.isAccepted());

    const nodo::crypto::Hash256 expected = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(result.treasuryApproval().approvalProof() == expected);
}

void testVerifiedLifecycleProducesTreasuryApproval() {
    const auto lifecycle = validLifecycle();
    const auto result =
        GovernanceApprovalBridge::produceTreasuryApprovalFromVerifiedLifecycle(lifecycle);
    assert(result.isAccepted());
    assert(result.treasuryApproval().proposalId() == nodo::test::testHash("prop-001"));
    // The approval is identified by the decision it derives from.
    const auto again =
        GovernanceApprovalBridge::produceTreasuryApprovalFromVerifiedLifecycle(lifecycle);
    assert(!result.treasuryApproval().approvalId().isZero());
    assert(result.treasuryApproval().approvalId() !=
           lifecycle.decisionRecord().decisionId());
    assert(result.treasuryApproval().approvalId() ==
           again.treasuryApproval().approvalId());
}

// ---- Rejection tests ----

void testRejectedDecisionCannotProduceApproval() {
    const GovernanceDecisionRecord rejected(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND",
        GovernanceDecisionStatus::REJECTED,
        20, "governance-node", nodo::test::testHash("decision-proof-xyz"), "governance-v1"
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), rejected
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::DECISION_NOT_APPROVED);
}

void testExpiredDecisionCannotProduceApproval() {
    const GovernanceDecisionRecord expired(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND",
        GovernanceDecisionStatus::EXPIRED,
        20, "governance-node", nodo::crypto::Hash256(), "governance-v1"
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), expired
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::DECISION_NOT_APPROVED);
}

void testPolicyVersionMismatchEnvelopeRejected() {
    const GovernanceProposalEnvelope wrongVersionEnvelope(
        nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND", validTreasuryProposal(),
        5, "submitter-node", "governance-v2", nodo::test::testHash("hash-abc123")
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), wrongVersionEnvelope, validApprovedDecision()
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::POLICY_VERSION_MISMATCH);
}

void testPolicyVersionMismatchDecisionRejected() {
    const GovernanceDecisionRecord wrongVersionDecision(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND",
        GovernanceDecisionStatus::APPROVED,
        20, "governance-node", nodo::test::testHash("decision-proof-xyz"), "governance-v2"
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), wrongVersionDecision
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::POLICY_VERSION_MISMATCH);
}

void testProposalIdMismatchRejected() {
    const GovernanceDecisionRecord wrongProposalDecision(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-999"), "TREASURY_SPEND",
        GovernanceDecisionStatus::APPROVED,
        20, "governance-node", nodo::test::testHash("decision-proof-xyz"), "governance-v1"
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), wrongProposalDecision
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::PROPOSAL_MISMATCH);
}

void testReviewPeriodNotSatisfiedRejected() {
    // submittedAtBlock=5, reviewPeriod=10, so decidedAtBlock must be >= 15.
    // decidedAtBlock=14 should be rejected.
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision(14)
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::REVIEW_PERIOD_NOT_SATISFIED);
}

void testExactlyAtReviewPeriodBoundaryAccepted() {
    // submittedAtBlock=5 + reviewPeriod=10 = 15, decidedAtBlock=15 → exactly satisfied
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), validApprovedDecision(15)
    );
    assert(result.isAccepted());
}

void testDecisionProofRequiredWhenPolicyRequires() {
    const GovernanceDecisionRecord noProofDecision(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND",
        GovernanceDecisionStatus::APPROVED,
        20, "governance-node", nodo::crypto::Hash256(),  // empty decisionProof
        "governance-v1"
    );
    // policy.requireDecisionProof = true (validPolicy())
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), noProofDecision
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::DECISION_PROOF_REQUIRED);
}

void testDecisionProofNotRequiredWhenPolicyDoesNot() {
    const GovernancePolicy noProofPolicy("governance-v1", 10, 5, false, false);
    const GovernanceDecisionRecord noProofDecision(
        nodo::test::testHash("decision-001"), nodo::test::testHash("gov-prop-001"), "TREASURY_SPEND",
        GovernanceDecisionStatus::APPROVED,
        20, "governance-node", nodo::crypto::Hash256(), "governance-v1"
    );
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        noProofPolicy, validEnvelope(), noProofDecision
    );
    assert(result.isAccepted());
}

void testInvalidPolicyRejected() {
    const GovernancePolicy invalid;  // default-constructed = invalid
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        invalid, validEnvelope(), validApprovedDecision()
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::INVALID_POLICY);
}

void testInvalidEnvelopeRejected() {
    const GovernanceProposalEnvelope invalid;  // default-constructed = invalid
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), invalid, validApprovedDecision()
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::INVALID_ENVELOPE);
}

void testInvalidDecisionRejected() {
    const GovernanceDecisionRecord invalid;  // default-constructed = invalid
    const auto result = GovernanceApprovalBridge::produceTreasuryApprovalFromStructurallyValidDecisionForTestsOnly(
        validPolicy(), validEnvelope(), invalid
    );
    assert(!result.isAccepted());
    assert(result.status() == GovernanceApprovalBridgeStatus::INVALID_DECISION);
}

void testStatusToString() {
    using nodo::economics::governanceApprovalBridgeStatusToString;
    assert(governanceApprovalBridgeStatusToString(
               GovernanceApprovalBridgeStatus::ACCEPTED) == "ACCEPTED");
    assert(governanceApprovalBridgeStatusToString(
               GovernanceApprovalBridgeStatus::POLICY_VERSION_MISMATCH) ==
           "POLICY_VERSION_MISMATCH");
    assert(governanceApprovalBridgeStatusToString(
               GovernanceApprovalBridgeStatus::REVIEW_PERIOD_NOT_SATISFIED) ==
           "REVIEW_PERIOD_NOT_SATISFIED");
}

} // namespace

int main() {
    testValidBridgeProducesTreasuryApproval();
    testApprovalProofIsDeterministic();
    testApprovalProofMatchesTreasuryApprovalProof();
    testVerifiedLifecycleProducesTreasuryApproval();
    testRejectedDecisionCannotProduceApproval();
    testExpiredDecisionCannotProduceApproval();
    testPolicyVersionMismatchEnvelopeRejected();
    testPolicyVersionMismatchDecisionRejected();
    testProposalIdMismatchRejected();
    testReviewPeriodNotSatisfiedRejected();
    testExactlyAtReviewPeriodBoundaryAccepted();
    testDecisionProofRequiredWhenPolicyRequires();
    testDecisionProofNotRequiredWhenPolicyDoesNot();
    testInvalidPolicyRejected();
    testInvalidEnvelopeRejected();
    testInvalidDecisionRejected();
    testStatusToString();
    return 0;
}
