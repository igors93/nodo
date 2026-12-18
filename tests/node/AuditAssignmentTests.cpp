#include "node/AuditAssignment.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <string>
#include <vector>

namespace {

using nodo::node::AuditAssignment;
using nodo::node::AuditAssignmentCalculator;
using nodo::node::AuditAssignmentTargetType;
using nodo::node::auditAssignmentTargetTypeToString;

void testValidAssignment() {
    const std::string seedDigest = "prev-block-hash-abc";
    const std::string targetId   = "artifact-001";
    const std::string validator  = "validator-addr-A";
    const std::uint64_t height   = 100;
    const std::uint64_t epoch    = 1;

    const nodo::crypto::Hash256 proof = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash(seedDigest), height, epoch,
        AuditAssignmentTargetType::BLOCK_ARTIFACT,
        nodo::test::testHash(targetId), validator
    );

    const AuditAssignment assignment(
        height, epoch,
        AuditAssignmentTargetType::BLOCK_ARTIFACT,
        nodo::test::testHash(targetId), validator,
        nodo::test::testHash(seedDigest), proof
    );

    assert(assignment.isValid());
    assert(assignment.assignmentProof() == proof);
    assert(assignment.blockHeight() == 100);
    assert(assignment.validatorAddress() == validator);
}

void testEmptyFieldsRejected() {
    const std::string seedDigest = "seed";
    const std::string targetId   = "target";
    const std::string validator  = "validator";
    const nodo::crypto::Hash256 proof = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash(seedDigest), 1, 0, AuditAssignmentTargetType::BLOCK_ARTIFACT, nodo::test::testHash(targetId), validator
    );

    const nodo::crypto::Hash256 seed = nodo::test::testHash(seedDigest);
    const nodo::crypto::Hash256 target = nodo::test::testHash(targetId);
    const auto build = [&](const nodo::crypto::Hash256& targetValue,
                           const std::string& validatorValue,
                           const nodo::crypto::Hash256& seedValue,
                           const nodo::crypto::Hash256& proofValue) {
        return AuditAssignment(1, 0, AuditAssignmentTargetType::BLOCK_ARTIFACT,
                               targetValue, validatorValue, seedValue, proofValue);
    };
    assert(build(target, validator, seed, proof).isValid());
    assert(!build({}, validator, seed, proof).isValid());
    assert(!build(target, "", seed, proof).isValid());
    assert(!build(target, validator, {}, proof).isValid());
    assert(!build(target, validator, seed, {}).isValid());
}

void testForgedProofRejected() {
    const AuditAssignment bad(
        100, 1,
        AuditAssignmentTargetType::BLOCK_ARTIFACT,
        nodo::test::testHash("target"), "validator",
        nodo::test::testHash("seed"), nodo::test::testHash("forged-proof")
    );
    assert(!bad.isValid());
}

void testProofIsDeterministic() {
    const nodo::crypto::Hash256 p1 = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash("seed"), 100, 1, AuditAssignmentTargetType::BLOCK_ARTIFACT, nodo::test::testHash("target"), "validator"
    );
    const nodo::crypto::Hash256 p2 = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash("seed"), 100, 1, AuditAssignmentTargetType::BLOCK_ARTIFACT, nodo::test::testHash("target"), "validator"
    );
    assert(p1 == p2);
    assert(!p1.isZero());
}

void testProofChangesWithInputs() {
    const nodo::crypto::Hash256 p1 = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash("seed-a"), 100, 1, AuditAssignmentTargetType::BLOCK_ARTIFACT, nodo::test::testHash("target"), "validator"
    );
    const nodo::crypto::Hash256 p2 = AuditAssignmentCalculator::buildAssignmentProof(
        nodo::test::testHash("seed-b"), 100, 1, AuditAssignmentTargetType::BLOCK_ARTIFACT, nodo::test::testHash("target"), "validator"
    );
    assert(p1 != p2);
}

void testSelectValidatorDeterministic() {
    const std::vector<std::string> validators = {"addr-A", "addr-B", "addr-C"};
    const std::string v1 = AuditAssignmentCalculator::selectValidator(nodo::test::testHash("seed"), nodo::test::testHash("target"), validators);
    const std::string v2 = AuditAssignmentCalculator::selectValidator(nodo::test::testHash("seed"), nodo::test::testHash("target"), validators);
    assert(v1 == v2);
    assert(!v1.empty());
    // Must be one of the validators.
    assert(v1 == "addr-A" || v1 == "addr-B" || v1 == "addr-C");
}

void testSelectValidatorEmptyList() {
    const std::string v = AuditAssignmentCalculator::selectValidator(nodo::test::testHash("seed"), nodo::test::testHash("target"), {});
    assert(v.empty());
}

void testBuildAssignmentNoValidatorsReturnsInvalid() {
    // Empty validator set produces an invalid assignment (no throw).
    const AuditAssignment a = AuditAssignmentCalculator::buildAssignment(
        1, 0,
        AuditAssignmentTargetType::TREASURY_SECTION,
        nodo::test::testHash("target"), nodo::test::testHash("seed"), {}
    );
    assert(!a.isValid());
}

void testBuildAssignmentValid() {
    const std::vector<std::string> validators = {"addr-A", "addr-B"};
    const AuditAssignment assignment = AuditAssignmentCalculator::buildAssignment(
        50, 1,
        AuditAssignmentTargetType::GOVERNANCE_LIFECYCLE,
        nodo::test::testHash("lifecycle-001"),
        nodo::test::testHash("prev-block-hash"), validators
    );
    assert(assignment.isValid());
    assert(assignment.targetType() == AuditAssignmentTargetType::GOVERNANCE_LIFECYCLE);
}

void testTargetTypeToString() {
    assert(auditAssignmentTargetTypeToString(AuditAssignmentTargetType::BLOCK_ARTIFACT) == "BLOCK_ARTIFACT");
    assert(auditAssignmentTargetTypeToString(AuditAssignmentTargetType::TREASURY_SECTION) == "TREASURY_SECTION");
    assert(auditAssignmentTargetTypeToString(AuditAssignmentTargetType::GOVERNANCE_LIFECYCLE) == "GOVERNANCE_LIFECYCLE");
    assert(auditAssignmentTargetTypeToString(AuditAssignmentTargetType::VALIDATOR_STATE) == "VALIDATOR_STATE");
}

} // namespace

int main() {
    testValidAssignment();
    testEmptyFieldsRejected();
    testForgedProofRejected();
    testProofIsDeterministic();
    testProofChangesWithInputs();
    testSelectValidatorDeterministic();
    testSelectValidatorEmptyList();
    testBuildAssignmentNoValidatorsReturnsInvalid();
    testBuildAssignmentValid();
    testTargetTypeToString();
    return 0;
}
