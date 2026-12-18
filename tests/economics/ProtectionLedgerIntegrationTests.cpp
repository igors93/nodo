#include "core/Block.hpp"
#include "../common/RawLedgerRecord.hpp"
#include "core/LedgerRecord.hpp"
#include "serialization/ObjectCodec.hpp"
#include "core/LedgerRecordDomainValidator.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using nodo::core::Block;
using nodo::core::LedgerRecord;
using nodo::core::LedgerRecordType;
using nodo::economics::GenesisRewardReason;
using nodo::economics::GenesisRewardRecord;
using nodo::economics::ProtectionEpoch;
using nodo::economics::ValidationWorkRecord;
using nodo::economics::ValidationWorkResult;
using nodo::economics::ValidationWorkType;
using nodo::economics::ValidatorScoreReason;
using nodo::economics::ValidatorScoreRecord;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& failureMessage
) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

ValidationWorkRecord sampleWorkRecord() {
    return ValidationWorkRecord(
        "nodo1validator",
        1,
        ValidationWorkType::VERIFY_COIN_EXISTENCE,
        ValidationWorkResult::ACCEPTED,
        nodo::test::testHash("coin-lot-target-hash"),
        nodo::test::testHash("coin-lot-evidence-hash"),
        25,
        kTimestamp
    );
}

ValidatorScoreRecord sampleScoreRecord() {
    return ValidatorScoreRecord(
        "nodo1validator",
        1,
        50,
        55,
        ValidatorScoreReason::CONSISTENT_VALIDATION,
        nodo::test::testHash("validator-score-evidence"),
        kTimestamp
    );
}

ProtectionEpoch sampleProtectionEpoch() {
    return ProtectionEpoch(
        1,
        0,
        10,
        Amount::fromNodo(5),
        Amount::fromNodo(100),
        7500
    );
}

GenesisRewardRecord sampleGenesisRewardRecord() {
    return GenesisRewardRecord(
        1,
        "nodo1validator",
        Amount::fromNodo(30),
        GenesisRewardReason::NETWORK_PROTECTION,
        nodo::test::testHash("work-summary-hash"),
        "NODO_EPOCH_EMISSION_POLICY_V1",
        nodo::test::testHash("accepted-block-hash"),
        kTimestamp
    );
}

void assertRoundTrip(
    const LedgerRecord& record
) {
    const LedgerRecord loaded =
        LedgerRecord::decode(
            record.encode()
        );

    requireCondition(
        loaded.encode() == record.encode(),
        "LedgerRecord round-trip serialization changed the record."
    );

}

void testValidationWorkLedgerRecord() {
    const LedgerRecord record =
        LedgerRecord::fromValidationWorkRecord(
            sampleWorkRecord(),
            kTimestamp
        );

    requireCondition(
        record.type() == LedgerRecordType::VALIDATION_WORK,
        "ValidationWorkRecord ledger type is wrong."
    );

    requireCondition(
        nodo::serialization::isObject(
            nodo::serialization::ObjectKind::VALIDATION_WORK,
            record.payload()),
        "ValidationWorkRecord payload prefix is wrong."
    );

    assertRoundTrip(record);
}

void testValidatorScoreLedgerRecord() {
    const LedgerRecord record =
        LedgerRecord::fromValidatorScoreRecord(
            sampleScoreRecord(),
            kTimestamp
        );

    requireCondition(
        record.type() == LedgerRecordType::VALIDATOR_SCORE,
        "ValidatorScoreRecord ledger type is wrong."
    );

    requireCondition(
        nodo::serialization::isObject(
            nodo::serialization::ObjectKind::VALIDATOR_SCORE,
            record.payload()),
        "ValidatorScoreRecord payload prefix is wrong."
    );

    assertRoundTrip(record);
}

void testProtectionEpochLedgerRecord() {
    const LedgerRecord record =
        LedgerRecord::fromProtectionEpoch(
            sampleProtectionEpoch(),
            kTimestamp
        );

    requireCondition(
        record.type() == LedgerRecordType::PROTECTION_EPOCH,
        "ProtectionEpoch ledger type is wrong."
    );

    requireCondition(
        nodo::serialization::isObject(
            nodo::serialization::ObjectKind::PROTECTION_EPOCH,
            record.payload()),
        "ProtectionEpoch payload prefix is wrong."
    );

    assertRoundTrip(record);
}

void testGenesisRewardLedgerRecord() {
    const GenesisRewardRecord reward =
        sampleGenesisRewardRecord();

    const LedgerRecord record =
        LedgerRecord::fromGenesisRewardRecord(
            reward,
            kTimestamp
        );

    requireCondition(
        record.type() == LedgerRecordType::GENESIS_REWARD,
        "GenesisRewardRecord ledger type is wrong."
    );

    requireCondition(
        record.sourceId() == reward.deterministicId(),
        "GenesisRewardRecord ledger source id should be the reward id."
    );

    requireCondition(
        nodo::serialization::isObject(
            nodo::serialization::ObjectKind::GENESIS_REWARD,
            record.payload()),
        "GenesisRewardRecord payload prefix is wrong."
    );

    assertRoundTrip(record);
}

void testProtectionLedgerRecordsCanEnterBlock() {
    const std::vector<LedgerRecord> records = {
        LedgerRecord::fromValidationWorkRecord(
            sampleWorkRecord(),
            kTimestamp
        ),
        LedgerRecord::fromValidatorScoreRecord(
            sampleScoreRecord(),
            kTimestamp + 1
        ),
        LedgerRecord::fromProtectionEpoch(
            sampleProtectionEpoch(),
            kTimestamp + 2
        ),
        LedgerRecord::fromGenesisRewardRecord(
            sampleGenesisRewardRecord(),
            kTimestamp + 3
        )
    };

    const Block block(
        1,
        nodo::crypto::sha256(std::string_view("previous-block-hash")),
        records,
        kTimestamp + 4
    );

    requireCondition(
        block.isValid(false),
        "Block containing protection ledger records should be valid."
    );

    requireCondition(
        block.records().size() == 4U,
        "Block should contain four protection ledger records."
    );
}

void testCodecRejectsMismatchedProtectionPayload() {
    const LedgerRecord record =
        LedgerRecord::fromGenesisRewardRecord(
            sampleGenesisRewardRecord(),
            kTimestamp
        );

    // Same payload under another record type.
    const LedgerRecord tampered = nodo::test::rawLedgerRecord(
        LedgerRecordType::VALIDATION_WORK, record.sourceId(), record.payload(),
        record.timestamp());

    requireCondition(
        !nodo::core::LedgerRecordDomainValidator::validate(tampered).valid,
        "A protection payload must not pass under another record type."
    );
}

} // namespace

int main() {
    try {
        testValidationWorkLedgerRecord();
        testValidatorScoreLedgerRecord();
        testProtectionEpochLedgerRecord();
        testGenesisRewardLedgerRecord();
        testProtectionLedgerRecordsCanEnterBlock();
        testCodecRejectsMismatchedProtectionPayload();

        std::cout << "Nodo protection ledger integration tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo protection ledger integration tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
