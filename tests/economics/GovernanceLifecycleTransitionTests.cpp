#include "economics/GovernanceLifecycleTransition.hpp"

#include "economics/GovernanceLifecycleState.hpp"
#include "economics/GovernanceTransitionProof.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>

namespace {

using nodo::economics::GovernanceLifecycleState;
using nodo::economics::GovernanceLifecycleTransition;
using nodo::economics::GovernanceTransitionProof;

GovernanceLifecycleTransition makeValid(
    const std::string& transitionId = "trans-001",
    GovernanceLifecycleState from = GovernanceLifecycleState::DRAFT,
    GovernanceLifecycleState to = GovernanceLifecycleState::SUBMITTED,
    std::uint64_t block = 5,
    const std::string& actor = "actor-node",
    const std::string& reason = "",
    const std::string& proposalId = "gov-prop-001",
    const std::string& policyVersion = "governance-v1"
) {
    const nodo::crypto::Hash256 proof = GovernanceTransitionProof::build(
        nodo::test::testHash(proposalId), nodo::test::testHash(transitionId), from, to, block, actor, policyVersion
    );
    return GovernanceLifecycleTransition(
        nodo::test::testHash(transitionId), nodo::test::testHash(proposalId), from, to, block, actor, reason, proof, policyVersion
    );
}

void testValidTransitionAccepted() {
    const auto t = makeValid();
    assert(t.isValid());
    assert(t.transitionId() == nodo::test::testHash("trans-001"));
    assert(t.fromState() == GovernanceLifecycleState::DRAFT);
    assert(t.toState() == GovernanceLifecycleState::SUBMITTED);
}

void testEmptyTransitionIdRejected() {
    const nodo::crypto::Hash256 proof = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::crypto::Hash256(), GovernanceLifecycleState::DRAFT,
        GovernanceLifecycleState::SUBMITTED, 5, "actor", "v1"
    );
    const GovernanceLifecycleTransition t(
        nodo::crypto::Hash256(), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "", proof, "v1"
    );
    assert(!t.isValid());
}

void testEmptyProposalIdRejected() {
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::crypto::Hash256(),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "", nodo::test::testHash("some-proof"), "v1"
    );
    assert(!t.isValid());
}

void testEmptyActorRejected() {
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "", "", nodo::test::testHash("some-proof"), "v1"
    );
    assert(!t.isValid());
}

void testEmptyProofRejected() {
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "", nodo::crypto::Hash256(), "v1"
    );
    assert(!t.isValid());
}

void testEmptyPolicyVersionRejected() {
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "", nodo::test::testHash("some-proof"), ""
    );
    assert(!t.isValid());
}

void testCancelledWithoutReasonRejected() {
    const nodo::crypto::Hash256 proof = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::SUBMITTED, GovernanceLifecycleState::CANCELLED,
        10, "actor", "v1"
    );
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::SUBMITTED, GovernanceLifecycleState::CANCELLED,
        10, "actor", "", proof, "v1"
    );
    assert(!t.isValid());
}

void testExpiredWithoutReasonRejected() {
    const nodo::crypto::Hash256 proof = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::REVIEW, GovernanceLifecycleState::EXPIRED,
        15, "actor", "v1"
    );
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::REVIEW, GovernanceLifecycleState::EXPIRED,
        15, "actor", "", proof, "v1"
    );
    assert(!t.isValid());
}

void testCancelledWithReasonAccepted() {
    const auto t = makeValid(
        "trans-001",
        GovernanceLifecycleState::SUBMITTED, GovernanceLifecycleState::CANCELLED,
        10, "actor", "duplicate proposal"
    );
    assert(t.isValid());
}

void testForgedProofRejected() {
    const GovernanceLifecycleTransition t(
        nodo::test::testHash("trans-001"), nodo::test::testHash("gov-prop-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "", nodo::test::testHash("forged-proof"), "v1"
    );
    assert(!t.isValid());
}

void testDefaultConstructedIsInvalid() {
    const GovernanceLifecycleTransition t;
    assert(!t.isValid());
}

} // namespace

int main() {
    testValidTransitionAccepted();
    testEmptyTransitionIdRejected();
    testEmptyProposalIdRejected();
    testEmptyActorRejected();
    testEmptyProofRejected();
    testEmptyPolicyVersionRejected();
    testCancelledWithoutReasonRejected();
    testExpiredWithoutReasonRejected();
    testCancelledWithReasonAccepted();
    testForgedProofRejected();
    testDefaultConstructedIsInvalid();
    return 0;
}
