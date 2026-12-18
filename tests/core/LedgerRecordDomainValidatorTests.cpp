#include "../common/RawLedgerRecord.hpp"
#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "core/LedgerRecord.hpp"
#include "core/LedgerRecordDomainValidator.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorPenaltyRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <iostream>
#include <string>

using namespace nodo;
using namespace nodo::core;
using namespace nodo::economics;

namespace {

constexpr std::int64_t kTs = 1700000200;
using nodo::test::require;

// Builds a LedgerRecord by injecting a raw payload under an arbitrary type.
// Used to test failure cases where the payload is syntactically wrong.
LedgerRecord buildRawRecord(
    LedgerRecordType type,
    const std::string& sourceLabel,
    const std::string& payload
) {
    return nodo::test::rawLedgerRecord(
        type, nodo::test::testHash(sourceLabel), payload, kTs
    );
}

void test_valid_mint_passes() {
    MintRecord mint(
        nodo::test::testHash("mint-id-1"),
        nodo::test::testHash("auth-id-1"),
        "recipient-addr",
        utils::Amount::fromRawUnits(1000),
        MintReason::GENESIS_ALLOCATION,
        1,
        0,
        nodo::test::testHash("genesis-block-hash"),
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromMintRecord(mint, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid MintRecord should pass domain validation.");
}

void test_garbage_mint_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::MINT,
        "mint-src",
        "this is not a valid mint record"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage MINT payload should fail domain validation.");
}

void test_valid_validation_work_passes() {
    ValidationWorkRecord work(
        "validator-addr",
        1,
        ValidationWorkType::VALIDATE_BLOCK,
        ValidationWorkResult::ACCEPTED,
        nodo::test::testHash("target-hash-abc"),
        nodo::test::testHash("evidence-hash-xyz"),
        1,
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromValidationWorkRecord(work, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid ValidationWorkRecord should pass domain validation.");
}

void test_garbage_validation_work_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::VALIDATION_WORK,
        "vw-src",
        "not_a_validation_work_record"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage VALIDATION_WORK payload should fail domain validation.");
}

void test_valid_validator_score_passes() {
    ValidatorScoreRecord score(
        "validator-addr",
        1,
        50,
        75,
        ValidatorScoreReason::CONSISTENT_VALIDATION,
        nodo::test::testHash("evidence-hash"),
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromValidatorScoreRecord(score, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid ValidatorScoreRecord should pass domain validation.");
}

void test_garbage_validator_score_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::VALIDATOR_SCORE,
        "vs-src",
        "bad-score-data"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage VALIDATOR_SCORE payload should fail domain validation.");
}

void test_valid_protection_epoch_passes() {
    ProtectionEpoch epoch(
        1,
        0,
        99,
        utils::Amount::fromRawUnits(500),
        utils::Amount::fromRawUnits(1000),
        5000
    );
    const LedgerRecord record = LedgerRecord::fromProtectionEpoch(epoch, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid ProtectionEpoch should pass domain validation.");
}

void test_garbage_protection_epoch_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::PROTECTION_EPOCH,
        "pe-src",
        "garbage epoch data"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage PROTECTION_EPOCH payload should fail domain validation.");
}

void test_valid_genesis_reward_passes() {
    GenesisRewardRecord reward(
        1,
        "validator-addr",
        utils::Amount::fromRawUnits(2000),
        GenesisRewardReason::NETWORK_PROTECTION,
        nodo::test::testHash("work-summary-hash"),
        "policy-v1",
        nodo::test::testHash("accepted-block-hash"),
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromGenesisRewardRecord(reward, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid GenesisRewardRecord should pass domain validation.");
}

void test_garbage_genesis_reward_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::GENESIS_REWARD,
        "gr-src",
        "not a genesis reward"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage GENESIS_REWARD payload should fail domain validation.");
}

void test_valid_validator_penalty_passes() {
    ValidatorPenaltyRecord penalty(
        "validator-addr",
        1,
        10,
        75,
        25,
        ValidatorPenaltyReason::DOUBLE_SIGN,
        ValidatorPenaltyAction::SCORE_REDUCTION,
        nodo::test::testHash("evidence-hash"),
        nodo::test::testHash("first-block-hash"),
        nodo::test::testHash("conflicting-block-hash"),
        nodo::test::testHash("first-sig-digest"),
        nodo::test::testHash("conflicting-sig-digest"),
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromValidatorPenaltyRecord(penalty, kTs);
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid ValidatorPenaltyRecord should pass domain validation.");
}

void test_garbage_validator_penalty_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::VALIDATOR_PENALTY,
        "vp-src",
        "bad penalty data"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Garbage VALIDATOR_PENALTY payload should fail domain validation.");
}

void test_valid_proposer_equivocation_slashing_evidence_passes() {
    const consensus::ProposerEquivocationEvidence evidence(
        "SignedBlockProposalMessage{schema=NODO_BLOCK_PROPOSAL_V1;blockHash=block-a}\nBlockA",
        "SignedBlockProposalMessage{schema=NODO_BLOCK_PROPOSAL_V1;blockHash=block-b}\nBlockB",
        "validator-proposer-alpha",
        7,
        2,
        nodo::test::testHash("block-a"),
        nodo::test::testHash("block-b"),
        kTs
    );
    const LedgerRecord record = LedgerRecord::fromSlashingEvidencePayload(
        evidence.evidenceId(), evidence.encode(), kTs
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(result.valid, "Valid proposer-equivocation SLASHING_EVIDENCE should pass domain validation.");
}

void test_unknown_slashing_payload_fails() {
    const LedgerRecord record = buildRawRecord(
        LedgerRecordType::SLASHING_EVIDENCE,
        "slash-src",
        "UnknownEvidence{}"
    );
    const auto result = LedgerRecordDomainValidator::validate(record);
    require(!result.valid, "Unknown SLASHING_EVIDENCE payload should fail domain validation.");
}

} // namespace

int main() {
    try {
        test_valid_mint_passes();
        test_garbage_mint_payload_fails();
        test_valid_validation_work_passes();
        test_garbage_validation_work_payload_fails();
        test_valid_validator_score_passes();
        test_garbage_validator_score_payload_fails();
        test_valid_protection_epoch_passes();
        test_garbage_protection_epoch_payload_fails();
        test_valid_genesis_reward_passes();
        test_garbage_genesis_reward_payload_fails();
        test_valid_validator_penalty_passes();
        test_garbage_validator_penalty_payload_fails();
        test_valid_proposer_equivocation_slashing_evidence_passes();
        test_unknown_slashing_payload_fails();

        std::cout << "ledger record domain validator tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAILED: " << e.what() << "\n";
        return 1;
    }
}
