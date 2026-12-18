#include "core/LedgerRecord.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"

#include "crypto/Hash256.hpp"

#include <optional>
#include <stdexcept>
#include <utility>

namespace nodo::core {

std::string ledgerRecordTypeToString(LedgerRecordType type) {
    switch (type) {
        case LedgerRecordType::MINT:
            return "MINT";
        case LedgerRecordType::TRANSACTION:
            return "TRANSACTION";
        case LedgerRecordType::VALIDATION_WORK:
            return "VALIDATION_WORK";
        case LedgerRecordType::VALIDATOR_SCORE:
            return "VALIDATOR_SCORE";
        case LedgerRecordType::PROTECTION_EPOCH:
            return "PROTECTION_EPOCH";
        case LedgerRecordType::GENESIS_REWARD:
            return "GENESIS_REWARD";
        case LedgerRecordType::VALIDATOR_PENALTY:
            return "VALIDATOR_PENALTY";
        case LedgerRecordType::SLASHING_EVIDENCE:
            return "SLASHING_EVIDENCE";
        default:
            return "UNKNOWN";
    }
}

LedgerRecordType ledgerRecordTypeFromString(
    const std::string& value
) {
    if (value == "MINT") {
        return LedgerRecordType::MINT;
    }

    if (value == "TRANSACTION") {
        return LedgerRecordType::TRANSACTION;
    }

    if (value == "VALIDATION_WORK") {
        return LedgerRecordType::VALIDATION_WORK;
    }

    if (value == "VALIDATOR_SCORE") {
        return LedgerRecordType::VALIDATOR_SCORE;
    }

    if (value == "PROTECTION_EPOCH") {
        return LedgerRecordType::PROTECTION_EPOCH;
    }

    if (value == "GENESIS_REWARD") {
        return LedgerRecordType::GENESIS_REWARD;
    }

    if (value == "VALIDATOR_PENALTY") {
        return LedgerRecordType::VALIDATOR_PENALTY;
    }

    if (value == "SLASHING_EVIDENCE") {
        return LedgerRecordType::SLASHING_EVIDENCE;
    }

    throw std::invalid_argument("Unknown LedgerRecordType: " + value);
}

namespace {

// Wire tags follow the declaration order and never change.
std::uint8_t typeTag(LedgerRecordType type) {
    return static_cast<std::uint8_t>(static_cast<unsigned>(type) + 1U);
}

LedgerRecordType typeFromTag(std::uint8_t tag) {
    if (tag < 1U || tag > typeTag(LedgerRecordType::SLASHING_EVIDENCE)) {
        throw std::invalid_argument("Unknown ledger record type tag.");
    }
    return static_cast<LedgerRecordType>(tag - 1U);
}

} // namespace

LedgerRecord::LedgerRecord(
    LedgerRecordType type,
    crypto::Hash256 sourceId,
    std::string payload,
    std::int64_t timestamp
)
    : m_id(),
      m_type(type),
      m_sourceId(sourceId),
      m_payload(std::move(payload)),
      m_payloadHash(crypto::taggedHash("RECORD-PAYLOAD", m_payload)),
      m_timestamp(timestamp) {
    if (m_sourceId.isZero() || m_payload.empty() || m_timestamp <= 0) {
        throw std::invalid_argument("Invalid LedgerRecord fields.");
    }
    m_id = crypto::taggedHash("RECORD", encode());
}

LedgerRecord LedgerRecord::fromMintRecord(
    const economics::MintRecord& mintRecord,
    std::int64_t timestamp
) {
    if (!mintRecord.isValid()) {
        throw std::invalid_argument("Invalid MintRecord rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::MINT, mintRecord.id(),
                        mintRecord.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromTransaction(
    const Transaction& transaction,
    const crypto::CryptoPolicy& policy,
    crypto::SecurityContext context,
    std::int64_t timestamp
) {
    if (!transaction.isStructurallyValid(policy, context)) {
        throw std::invalid_argument("Invalid Transaction rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::TRANSACTION, transaction.id(),
                        transaction.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromValidationWorkRecord(
    const economics::ValidationWorkRecord& validationWorkRecord,
    std::int64_t timestamp
) {
    if (!validationWorkRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidationWorkRecord rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::VALIDATION_WORK,
                        validationWorkRecord.deterministicId(),
                        validationWorkRecord.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromValidatorScoreRecord(
    const economics::ValidatorScoreRecord& validatorScoreRecord,
    std::int64_t timestamp
) {
    if (!validatorScoreRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidatorScoreRecord rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::VALIDATOR_SCORE,
                        validatorScoreRecord.deterministicId(),
                        validatorScoreRecord.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromProtectionEpoch(
    const economics::ProtectionEpoch& protectionEpoch,
    std::int64_t timestamp
) {
    if (!protectionEpoch.isValid()) {
        throw std::invalid_argument("Invalid ProtectionEpoch rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::PROTECTION_EPOCH,
                        protectionEpoch.deterministicId(),
                        protectionEpoch.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromGenesisRewardRecord(
    const economics::GenesisRewardRecord& genesisRewardRecord,
    std::int64_t timestamp
) {
    if (!genesisRewardRecord.isValid()) {
        throw std::invalid_argument("Invalid GenesisRewardRecord rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::GENESIS_REWARD,
                        genesisRewardRecord.deterministicId(),
                        genesisRewardRecord.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromValidatorPenaltyRecord(
    const economics::ValidatorPenaltyRecord& validatorPenaltyRecord,
    std::int64_t timestamp
) {
    if (!validatorPenaltyRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidatorPenaltyRecord rejected by LedgerRecord.");
    }
    return LedgerRecord(LedgerRecordType::VALIDATOR_PENALTY,
                        validatorPenaltyRecord.deterministicId(),
                        validatorPenaltyRecord.encode(), timestamp);
}

LedgerRecord LedgerRecord::fromSlashingEvidencePayload(
    const crypto::Hash256& evidenceId,
    std::string payload,
    std::int64_t timestamp
) {
    using serialization::ObjectKind;
    if (!serialization::isObject(ObjectKind::DOUBLE_VOTE_EVIDENCE, payload) &&
        !serialization::isObject(ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE,
                                 payload)) {
        throw std::invalid_argument(
            "Invalid slashing evidence payload rejected by LedgerRecord."
        );
    }
    return LedgerRecord(LedgerRecordType::SLASHING_EVIDENCE, evidenceId,
                        std::move(payload), timestamp);
}

const crypto::Hash256& LedgerRecord::id() const {
    return m_id;
}

LedgerRecordType LedgerRecord::type() const {
    return m_type;
}

const crypto::Hash256& LedgerRecord::sourceId() const {
    return m_sourceId;
}

std::optional<crypto::Hash256> LedgerRecord::sourceTransactionId() const {
    if (m_type != LedgerRecordType::TRANSACTION) {
        return std::nullopt;
    }
    return m_sourceId;
}

const std::string& LedgerRecord::payload() const {
    return m_payload;
}

const crypto::Hash256& LedgerRecord::payloadHash() const {
    return m_payloadHash;
}

std::int64_t LedgerRecord::timestamp() const {
    return m_timestamp;
}

std::string LedgerRecord::encode() const {
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::LEDGER_RECORD);
    writer.writeUInt8(typeTag(m_type));
    writer.writeHash(m_sourceId);
    writer.writeInt64(m_timestamp);
    writer.writeString(m_payload);
    return writer.byteString();
}

LedgerRecord LedgerRecord::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::LEDGER_RECORD, bytes,
        ProtocolLimits::MAX_SERIALIZED_BLOCK_BYTES);
    const LedgerRecordType type = typeFromTag(reader.readUInt8());
    const crypto::Hash256 sourceId = reader.readHash();
    const std::int64_t timestamp = reader.readInt64();
    std::string payload = reader.readString();
    reader.requireFullyConsumed();
    return LedgerRecord(type, sourceId, std::move(payload), timestamp);
}

} // namespace nodo::core
