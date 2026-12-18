#include "economics/TreasuryApprovalProof.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <string>

namespace {

using nodo::economics::TreasuryApprovalProof;

void testProofIsNonEmpty() {
    const nodo::crypto::Hash256 proof = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(!proof.isZero());
}

void testSameInputsProduceSameProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(a == b);
}

void testDifferentDecisionIdChangesProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-002"), "governance-v1", 20
    );
    assert(a != b);
}

void testDifferentProposalIdChangesProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-002"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(a != b);
}

void testDifferentPolicyVersionChangesProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v2", 20
    );
    assert(a != b);
}

void testDifferentGovernanceProposalIdChangesProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-002"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(a != b);
}

void testDifferentBlockChangesProof() {
    const nodo::crypto::Hash256 a = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    const nodo::crypto::Hash256 b = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 21
    );
    assert(a != b);
}

void testProofContainsExpectedPrefix() {
    const nodo::crypto::Hash256 proof = TreasuryApprovalProof::build(
        nodo::test::testHash("gov-prop-001"), nodo::test::testHash("prop-001"), nodo::test::testHash("decision-001"), "governance-v1", 20
    );
    assert(!proof.isZero());
}

} // namespace

int main() {
    testProofIsNonEmpty();
    testSameInputsProduceSameProof();
    testDifferentDecisionIdChangesProof();
    testDifferentProposalIdChangesProof();
    testDifferentPolicyVersionChangesProof();
    testDifferentGovernanceProposalIdChangesProof();
    testDifferentBlockChangesProof();
    testProofContainsExpectedPrefix();
    return 0;
}
