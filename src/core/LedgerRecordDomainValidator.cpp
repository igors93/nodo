#include "core/LedgerRecordDomainValidator.hpp"

#include "consensus/SlashingEvidence.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorPenaltyRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "serialization/ObjectCodec.hpp"

#include <exception>
#include <string>

namespace nodo::core {

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateMint(
    const LedgerRecord& record
) {
    try {
        const economics::MintRecord mint =
            economics::MintRecord::decode(record.payload());
        if (!mint.isValid()) {
            return Result::fail(
                "MINT ledger record payload decodes to an invalid MintRecord: " +
                mint.rejectionReason()
            );
        }
    } catch (const std::exception& e) {
        return Result::fail(
            std::string("MINT ledger record payload could not be decoded: ") + e.what()
        );
    }
    return Result::ok();
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateValidationWork(
    const LedgerRecord& record
) {
    try {
        (void)economics::ValidationWorkRecord::decode(record.payload());
        return Result::ok();
    } catch (const std::exception& error) {
        return Result::fail(
            std::string("VALIDATION_WORK payload could not be decoded: ") + error.what()
        );
    }
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateValidatorScore(
    const LedgerRecord& record
) {
    try {
        (void)economics::ValidatorScoreRecord::decode(record.payload());
        return Result::ok();
    } catch (const std::exception& error) {
        return Result::fail(
            std::string("VALIDATOR_SCORE payload could not be decoded: ") + error.what()
        );
    }
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateProtectionEpoch(
    const LedgerRecord& record
) {
    try {
        (void)economics::ProtectionEpoch::decode(record.payload());
        return Result::ok();
    } catch (const std::exception& error) {
        return Result::fail(
            std::string("PROTECTION_EPOCH payload could not be decoded: ") + error.what()
        );
    }
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateGenesisReward(
    const LedgerRecord& record
) {
    try {
        const economics::GenesisRewardRecord reward =
            economics::GenesisRewardRecord::decode(record.payload());
        if (!reward.isValid()) {
            return Result::fail(
                "GENESIS_REWARD ledger record payload decodes to an invalid GenesisRewardRecord."
            );
        }
    } catch (const std::exception& e) {
        return Result::fail(
            std::string("GENESIS_REWARD ledger record payload could not be decoded: ") + e.what()
        );
    }
    return Result::ok();
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateValidatorPenalty(
    const LedgerRecord& record
) {
    try {
        const economics::ValidatorPenaltyRecord penalty =
            economics::ValidatorPenaltyRecord::decode(record.payload());
        if (!penalty.isValid()) {
            return Result::fail(
                "VALIDATOR_PENALTY ledger record payload decodes to an invalid ValidatorPenaltyRecord."
            );
        }
    } catch (const std::exception& e) {
        return Result::fail(
            std::string("VALIDATOR_PENALTY ledger record payload could not be decoded: ") + e.what()
        );
    }
    return Result::ok();
}

LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validateSlashingEvidence(
    const LedgerRecord& record
) {
    try {
        if (serialization::isObject(
                serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE,
                record.payload())) {
            const consensus::DoubleVoteEvidence evidence =
                consensus::DoubleVoteEvidence::decode(record.payload());
            // This format is shared by both versions. Only the state transition
            // has the authenticated profile and can enforce its signing slots.
            const consensus::SlashingEvidenceValidationResult validation =
                consensus::SlashingEvidenceVerifier::validateDoubleVoteStructure(
                    evidence, consensus::VoteProfile::HISTORICAL
                );
            if (!validation.accepted() ||
                record.sourceId() != evidence.evidenceId()) {
                return Result::fail(
                    "SLASHING_EVIDENCE record does not contain canonical double-vote evidence."
                );
            }
            return Result::ok();
        }

        if (serialization::isObject(
                serialization::ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE,
                record.payload())) {
            const consensus::ProposerEquivocationEvidence evidence =
                consensus::ProposerEquivocationEvidence::decode(record.payload());
            const consensus::SlashingEvidenceValidationResult validation =
                consensus::SlashingEvidenceVerifier::validateProposerEquivocationStructure(
                    evidence
                );
            if (!validation.accepted() ||
                record.sourceId() != evidence.evidenceId()) {
                return Result::fail(
                    "SLASHING_EVIDENCE record does not contain canonical proposer-equivocation evidence."
                );
            }
            return Result::ok();
        }

        return Result::fail(
            "SLASHING_EVIDENCE record has an unknown evidence payload type."
        );
    } catch (const std::exception& error) {
        return Result::fail(
            std::string("SLASHING_EVIDENCE payload failed validation: ") +
            error.what()
        );
    }
}

// static
LedgerRecordDomainValidator::Result LedgerRecordDomainValidator::validate(
    const LedgerRecord& record
) {
    switch (record.type()) {
        case LedgerRecordType::MINT:
            return validateMint(record);
        case LedgerRecordType::VALIDATION_WORK:
            return validateValidationWork(record);
        case LedgerRecordType::VALIDATOR_SCORE:
            return validateValidatorScore(record);
        case LedgerRecordType::PROTECTION_EPOCH:
            return validateProtectionEpoch(record);
        case LedgerRecordType::GENESIS_REWARD:
            return validateGenesisReward(record);
        case LedgerRecordType::VALIDATOR_PENALTY:
            return validateValidatorPenalty(record);
        case LedgerRecordType::SLASHING_EVIDENCE:
            return validateSlashingEvidence(record);
        case LedgerRecordType::TRANSACTION:
            return Result::fail("TRANSACTION records must not be validated via domain validator.");
        default:
            return Result::fail("Unknown ledger record type encountered during domain validation.");
    }
}

} // namespace nodo::core
