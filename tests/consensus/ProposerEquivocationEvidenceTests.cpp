#include "../common/ProposerEquivocationFixtures.hpp"
#include "consensus/EvidencePool.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "crypto/Hash256.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>

namespace {

class TestPersistence final : public nodo::consensus::EvidencePoolPersistence {
public:
    std::size_t persisted = 0;
    std::size_t erased = 0;

    void persist(const nodo::consensus::DoubleVoteEvidence&) override {
        ++persisted;
    }

    void persist(const nodo::consensus::ProposerEquivocationEvidence&) override {
        ++persisted;
    }

    bool erase(const nodo::crypto::Hash256&) override {
        ++erased;
        return true;
    }
};

} // namespace

int main() {
    const auto evidence = nodo::test::makeProposerEquivocation("block-hash-a", "block-hash-b", 200);
    assert(evidence.isConflictPair());
    assert(evidence.encode().size() == decltype(evidence)::kEncodedBytes);
    assert(evidence.blockIndex() == 7);
    assert(evidence.round() == 2);
    assert(evidence.toRecord().type() == nodo::consensus::SlashingEvidenceType::EQUIVOCATION);
    assert(evidence.toRecord().severity() == nodo::consensus::SlashingEvidenceSeverity::SLASHABLE);

    const auto reversed = nodo::test::makeProposerEquivocation("block-hash-b", "block-hash-a", 200);
    assert(reversed.evidenceId() == evidence.evidenceId());
    assert(reversed.encode() == evidence.encode());

    const auto structural =
        nodo::consensus::SlashingEvidenceVerifier::validateProposerEquivocationStructure(evidence);
    assert(structural.accepted());

    const auto restored = nodo::consensus::ProposerEquivocationEvidence::decode(
        evidence.encode()
    );
    assert(restored.encode() == evidence.encode());

    nodo::consensus::EvidencePool pool;
    TestPersistence persistence;
    pool.setPersistence(&persistence);
    const auto accepted = pool.submitProposerEquivocationEvidence(evidence);
    assert(accepted.accepted());
    assert(pool.size() == 1);
    assert(persistence.persisted == 1);
    assert(pool.contains(evidence.evidenceId()));
    assert(pool.proposerEquivocationEvidenceById(evidence.evidenceId()) != nullptr);
    assert(pool.allProposerEquivocationEvidence().size() == 1);
    assert(pool.allEvidence().size() == 1);

    const auto duplicate = pool.submitProposerEquivocationEvidence(evidence);
    assert(duplicate.duplicate());
    assert(pool.removeEvidence(evidence.evidenceId()));
    assert(persistence.erased == 1);
    assert(pool.size() == 0);
    assert(pool.isValid());

    std::cout << "proposer equivocation evidence tests passed\n";
    return 0;
}
