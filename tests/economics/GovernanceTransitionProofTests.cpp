#include "economics/GovernanceTransitionProof.hpp"

#include "economics/GovernanceLifecycleState.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <string>

namespace {

using nodo::economics::GovernanceLifecycleState;
using nodo::economics::GovernanceTransitionProof;

void testSameInputsProduceSameProof() {
    const auto p1 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "submitter-node", "governance-v1"
    );
    const auto p2 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "submitter-node", "governance-v1"
    );
    assert(p1 == p2);
    assert(!p1.isZero());
}

void testChangingProposalChangesProof() {
    const auto p1 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    const auto p2 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-002"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    assert(p1 != p2);
}

void testChangingStateChangesProof() {
    const auto p1 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    const auto p2 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::SUBMITTED, GovernanceLifecycleState::REVIEW,
        5, "actor", "v1"
    );
    assert(p1 != p2);
}

void testChangingBlockChangesProof() {
    const auto p1 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    const auto p2 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        6, "actor", "v1"
    );
    assert(p1 != p2);
}

void testChangingActorChangesProof() {
    const auto p1 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor-a", "v1"
    );
    const auto p2 = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor-b", "v1"
    );
    assert(p1 != p2);
}

void testVerifyRejectsForgedProof() {
    const auto correct = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    assert(GovernanceTransitionProof::verify(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1",
        correct
    ));
    assert(!GovernanceTransitionProof::verify(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1",
        nodo::test::testHash("forged-proof")
    ));
    assert(!GovernanceTransitionProof::verify(
        nodo::test::testHash("gov-prop-002"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1",
        correct
    ));
}

void testProofIsHexDigest() {
    const auto p = GovernanceTransitionProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("trans-001"),
        GovernanceLifecycleState::DRAFT, GovernanceLifecycleState::SUBMITTED,
        5, "actor", "v1"
    );
    assert(!p.isZero() && "A proof is a 32-byte tagged hash");
}

} // namespace

int main() {
    testSameInputsProduceSameProof();
    testChangingProposalChangesProof();
    testChangingStateChangesProof();
    testChangingBlockChangesProof();
    testChangingActorChangesProof();
    testVerifyRejectsForgedProof();
    testProofIsHexDigest();
    return 0;
}
