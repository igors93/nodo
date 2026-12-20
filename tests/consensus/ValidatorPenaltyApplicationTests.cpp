#include "consensus/ValidatorPenaltyApplication.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <iostream>
#include <limits>
#include <stdexcept>

using namespace nodo::consensus;

namespace {

std::string hash64(char value) {
    return std::string(64, value);
}

SlashingEvidenceRecord evidence(
    char id,
    const std::string& validatorAddress,
    SlashingEvidenceType type,
    SlashingEvidenceSeverity severity
) {
    return SlashingEvidenceRecord(
        nodo::test::testHash(hash64(id)),
        type,
        validatorAddress,
        nodo::test::testHash(hash64('f')),
        severity,
        1700000000 + id
    );
}

} // namespace

int main() {
    ValidatorPenaltyLedger ledger;
    assert(ledger.isConsistent() && ledger.isValid());
    const ValidatorPenaltyPolicy policy =
        ValidatorPenaltyPolicy::conservativeTestnetPolicy();

    const auto firstEvidence = evidence(
        'a',
        "validator-alpha",
        SlashingEvidenceType::DOUBLE_VOTE,
        SlashingEvidenceSeverity::SLASHABLE
    );

    const auto first = ledger.applyEvidence(firstEvidence, policy, 1800000000);
    assert(first.applied());
    assert(first.decision().has_value());
    assert(first.decision()->isValid());
    assert(first.decision()->action() == ValidatorPenaltyAction::SLASH);
    assert(first.decision()->slashAmountRawUnits() == 100000000);
    assert(ledger.containsEvidence(firstEvidence.evidenceId()));
    assert(ledger.size() == 1);
    assert(ledger.validatorIsJailed("validator-alpha"));
    assert(!ledger.validatorIsTombstoned("validator-alpha"));

    const auto roundTripped =
        ValidatorPenaltyDecision::decode(first.decision()->encode());
    assert(roundTripped.penaltyId() == first.decision()->penaltyId());

    std::string tamperedDecision = first.decision()->encode();
    // Mutating the evidence ID changes the derived penalty ID; trailing bytes fail decode.
    const std::string rawEvidenceId = first.decision()->evidenceId().toBytes();
    const std::size_t idStart = tamperedDecision.find(rawEvidenceId);
    assert(idStart != std::string::npos);
    tamperedDecision[idStart] ^= static_cast<char>(0xff);
    assert(ValidatorPenaltyDecision::decode(tamperedDecision).penaltyId() !=
           first.decision()->penaltyId());

    bool rejectedTamperedPenaltyId = false;
    try {
        (void)ValidatorPenaltyDecision::decode(first.decision()->encode() + std::string(1, '\0'));
    } catch (const std::exception&) {
        rejectedTamperedPenaltyId = true;
    }
    assert(rejectedTamperedPenaltyId);

    const auto snapshot = ledger;
    const auto duplicate = ledger.applyEvidence(firstEvidence, policy, 1800000001);
    assert(duplicate.duplicate());
    assert(ledger.size() == 1);

    const auto duplicateDecision = ledger.applyDecision(*first.decision());
    assert(duplicateDecision.duplicate());
    assert(!ledger.applyDecision(ValidatorPenaltyDecision{}).applied());
    assert(snapshot.sharesWith(ledger));
    assert(ledger.size() == 1);

    const auto secondEvidence = evidence(
        'b',
        "validator-alpha",
        SlashingEvidenceType::EQUIVOCATION,
        SlashingEvidenceSeverity::SLASHABLE
    );

    const auto second = ledger.applyEvidence(secondEvidence, policy, 1800000002);
    assert(second.applied());
    assert(second.decision()->action() == ValidatorPenaltyAction::TOMBSTONE);
    assert(ledger.size() == 2);
    assert(ledger.validatorIsTombstoned("validator-alpha"));
    assert(ledger.totalSlashAmountForValidator("validator-alpha") == 600000000);
    assert(ledger.decisionsForValidator("validator-alpha").size() == 2);
    assert(ledger.validatorIsJailed("validator-alpha"));
    assert(snapshot.totalSlashAmountForValidator("validator-alpha") == 100000000);
    assert(!snapshot.validatorIsTombstoned("validator-alpha"));
    assert(ledger.isConsistent() && ledger.isValid());

    const auto warning = evidence(
        'c', "validator-beta", SlashingEvidenceType::INVALID_SIGNATURE,
        SlashingEvidenceSeverity::WARNING);
    assert(ledger.applyEvidence(warning, policy, 1800000003).applied());
    constexpr auto limit = std::numeric_limits<std::int64_t>::max();
    const ValidatorPenaltyPolicy highPenalty(limit, limit, 64, true);
    const auto third = evidence(
        'd', "validator-alpha", SlashingEvidenceType::DOUBLE_VOTE,
        SlashingEvidenceSeverity::SLASHABLE);
    const auto unchanged = ledger.encode();
    assert(ledger.applyEvidence(third, highPenalty, 1800000004).rejected());
    assert(!ledger.containsEvidence(third.evidenceId()) && ledger.encode() == unchanged);
    const ValidatorPenaltyPolicy exact(limit - 600000000, limit, 64, true);
    assert(ledger.applyEvidence(third, exact, 1800000004).applied());
    const auto different = evidence(
        'e', "validator-other", SlashingEvidenceType::DOUBLE_VOTE,
        SlashingEvidenceSeverity::SLASHABLE);
    const ValidatorPenaltyPolicy unit(1, 1, 64, true);
    assert(ledger.applyEvidence(different, unit, 1800000005).rejected());
    assert(!ledger.containsEvidence(different.evidenceId()) && ledger.isValid());
    auto negative = first.decision()->encode();
    negative.replace(negative.size() - 24, 8, 8, static_cast<char>(0xff));
    bool refused = false;
    try { (void)ValidatorPenaltyDecision::decode(negative); }
    catch (const std::invalid_argument &) { refused = true; }
    assert(refused);
    const auto bytes = ledger.encode();
    const auto restored = ValidatorPenaltyLedger::decode(bytes);
    assert(restored.encode() == bytes);
    for (const auto& state : {restored, ledger}) {
        assert(state.isConsistent() && state.isValid());
        assert(state.totalSlashAmountForValidator("validator-alpha") == limit);
        assert(state.validatorIsJailed("validator-alpha"));
        assert(state.validatorIsTombstoned("validator-alpha"));
        assert(state.decisionsForValidator("validator-alpha").size() == 3);
        assert(state.totalSlashAmountForValidator("validator-beta") == 0);
        assert(!state.validatorIsJailed("validator-beta"));
        assert(!state.validatorIsTombstoned("validator-beta"));
        assert(state.decisionsForValidator("validator-beta").size() == 1);
    }

    std::cout << "Validator penalty application tests passed.\n";
    return 0;
}
