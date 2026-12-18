#include "economics/GovernanceVoteProof.hpp"

#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <cstdint>
#include <string>

namespace {

using nodo::economics::GovernanceVoteChoice;
using nodo::economics::GovernanceVoteProof;
using nodo::economics::GovernanceVoteRecord;
using nodo::utils::Amount;

GovernanceVoteRecord makeRecord(
    GovernanceVoteChoice choice = GovernanceVoteChoice::YES,
    const std::string& voterId = "validator-a",
    std::int64_t power = 100,
    const std::string& policyVersion = "governance-v1",
    const std::string& proofOverride = ""
) {
    const nodo::crypto::Hash256 proof = proofOverride.empty()
        ? GovernanceVoteProof::build(
              nodo::test::testHash("gov-prop-001"),
              voterId,
              choice,
              Amount::fromRawUnits(power),
              12,
              policyVersion)
        : nodo::test::testHash(proofOverride);
    return GovernanceVoteRecord(
        nodo::test::testHash("vote-001"),
        nodo::test::testHash("gov-prop-001"),
        voterId,
        choice,
        Amount::fromRawUnits(power),
        12,
        "validator-stake",
        proof,
        policyVersion
    );
}

void testSameInputsProduceSameProof() {
    const nodo::crypto::Hash256 first = GovernanceVoteProof::buildFromRecord(makeRecord());
    const nodo::crypto::Hash256 second = GovernanceVoteProof::buildFromRecord(makeRecord());
    assert(first == second);
    assert(!first.isZero());
}

void testDifferentFieldsChangeProof() {
    const nodo::crypto::Hash256 base = GovernanceVoteProof::buildFromRecord(makeRecord());
    assert(base != GovernanceVoteProof::buildFromRecord(
                       makeRecord(GovernanceVoteChoice::NO)));
    assert(base != GovernanceVoteProof::buildFromRecord(
                       makeRecord(GovernanceVoteChoice::YES, "validator-b")));
    assert(base != GovernanceVoteProof::buildFromRecord(
                       makeRecord(GovernanceVoteChoice::YES, "validator-a", 101)));
    assert(base != GovernanceVoteProof::buildFromRecord(
                       makeRecord(
                           GovernanceVoteChoice::YES,
                           "validator-a",
                           100,
                           "governance-v2")));
}

void testVerifyAcceptsCorrectProof() {
    assert(GovernanceVoteProof::verify(makeRecord()));
}

void testVerifyRejectsForgedProof() {
    assert(!GovernanceVoteProof::verify(
        makeRecord(
            GovernanceVoteChoice::YES,
            "validator-a",
            100,
            "governance-v1",
            "forged-proof"
        )
    ));
}

} // namespace

int main() {
    testSameInputsProduceSameProof();
    testDifferentFieldsChangeProof();
    testVerifyAcceptsCorrectProof();
    testVerifyRejectsForgedProof();
    return 0;
}
