#include "core/LedgerRecord.hpp"

#include "crypto/Hash256.hpp"

#include <optional>
#include <sstream>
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

LedgerRecord::LedgerRecord(
    crypto::Hash256 id,
    LedgerRecordType type,
    std::string sourceId,
    std::string payload,
    crypto::Hash256 payloadHash,
    std::int64_t timestamp
)
    : m_id(id),
      m_type(type),
      m_sourceId(std::move(sourceId)),
      m_payload(std::move(payload)),
      m_payloadHash(payloadHash),
      m_timestamp(timestamp) {}

LedgerRecord LedgerRecord::fromPersistedFields(
    crypto::Hash256 id,
    LedgerRecordType type,
    std::string sourceId,
    std::string payload,
    crypto::Hash256 payloadHash,
    std::int64_t timestamp
) {
    LedgerRecord record(
        id,
        type,
        std::move(sourceId),
        std::move(payload),
        payloadHash,
        timestamp
    );

    if (!record.isValid()) {
        throw std::invalid_argument("Invalid persisted LedgerRecord rejected.");
    }

    return record;
}

LedgerRecord LedgerRecord::fromMintRecord(
    const economics::MintRecord& mintRecord,
    std::int64_t timestamp
) {
    if (!mintRecord.isValid()) {
        throw std::invalid_argument("Invalid MintRecord rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = mintRecord.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::MINT,
        mintRecord.id(),
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::MINT,
        mintRecord.id(),
        payload,
        payloadHash,
        timestamp
    );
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

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = transaction.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::TRANSACTION,
        transaction.id().toHex(),
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::TRANSACTION,
        transaction.id().toHex(),
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromValidationWorkRecord(
    const economics::ValidationWorkRecord& validationWorkRecord,
    std::int64_t timestamp
) {
    if (!validationWorkRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidationWorkRecord rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = validationWorkRecord.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);
    const std::string sourceId =
        computeDerivedSourceId("validation_work", payloadHash);

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::VALIDATION_WORK,
        sourceId,
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::VALIDATION_WORK,
        sourceId,
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromValidatorScoreRecord(
    const economics::ValidatorScoreRecord& validatorScoreRecord,
    std::int64_t timestamp
) {
    if (!validatorScoreRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidatorScoreRecord rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = validatorScoreRecord.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);
    const std::string sourceId =
        computeDerivedSourceId("validator_score", payloadHash);

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::VALIDATOR_SCORE,
        sourceId,
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::VALIDATOR_SCORE,
        sourceId,
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromProtectionEpoch(
    const economics::ProtectionEpoch& protectionEpoch,
    std::int64_t timestamp
) {
    if (!protectionEpoch.isValid()) {
        throw std::invalid_argument("Invalid ProtectionEpoch rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = protectionEpoch.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);
    const std::string sourceId =
        "protection_epoch_" + std::to_string(protectionEpoch.epochId());

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::PROTECTION_EPOCH,
        sourceId,
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::PROTECTION_EPOCH,
        sourceId,
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromGenesisRewardRecord(
    const economics::GenesisRewardRecord& genesisRewardRecord,
    std::int64_t timestamp
) {
    if (!genesisRewardRecord.isValid()) {
        throw std::invalid_argument("Invalid GenesisRewardRecord rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = genesisRewardRecord.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);
    const std::string sourceId = genesisRewardRecord.deterministicId();

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::GENESIS_REWARD,
        sourceId,
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::GENESIS_REWARD,
        sourceId,
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromValidatorPenaltyRecord(
    const economics::ValidatorPenaltyRecord& validatorPenaltyRecord,
    std::int64_t timestamp
) {
    if (!validatorPenaltyRecord.isValid()) {
        throw std::invalid_argument("Invalid ValidatorPenaltyRecord rejected by LedgerRecord.");
    }

    if (timestamp <= 0) {
        throw std::invalid_argument("LedgerRecord timestamp must be positive.");
    }

    const std::string payload = validatorPenaltyRecord.serialize();
    const crypto::Hash256 payloadHash = hashPayload(payload);
    const std::string sourceId = validatorPenaltyRecord.deterministicId();

    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::VALIDATOR_PENALTY,
        sourceId,
        payloadHash,
        timestamp
    );

    return LedgerRecord(
        recordId,
        LedgerRecordType::VALIDATOR_PENALTY,
        sourceId,
        payload,
        payloadHash,
        timestamp
    );
}

LedgerRecord LedgerRecord::fromSlashingEvidencePayload(
    std::string evidenceId,
    std::string payload,
    std::int64_t timestamp
) {
    if (evidenceId.empty() ||
        (payload.rfind("DoubleVoteEvidence{", 0) != 0 &&
         payload.rfind("ProposerEquivocationEvidence{", 0) != 0) ||
        timestamp <= 0) {
        throw std::invalid_argument(
            "Invalid slashing evidence payload rejected by LedgerRecord."
        );
    }

    const crypto::Hash256 payloadHash = hashPayload(payload);
    const crypto::Hash256 recordId = computeRecordId(
        LedgerRecordType::SLASHING_EVIDENCE,
        evidenceId,
        payloadHash,
        timestamp
    );
    return LedgerRecord(
        recordId,
        LedgerRecordType::SLASHING_EVIDENCE,
        std::move(evidenceId),
        std::move(payload),
        payloadHash,
        timestamp
    );
}

const crypto::Hash256& LedgerRecord::id() const {
    return m_id;
}

LedgerRecordType LedgerRecord::type() const {
    return m_type;
}

const std::string& LedgerRecord::sourceId() const {
    return m_sourceId;
}

std::optional<crypto::Hash256> LedgerRecord::sourceTransactionId() const {
    if (m_type != LedgerRecordType::TRANSACTION) {
        return std::nullopt;
    }
    return crypto::Hash256::fromHex(m_sourceId);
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

bool LedgerRecord::isValid() const {
    if (m_sourceId.empty() ||
        m_payload.empty()) {
        return false;
    }

    if (m_timestamp <= 0) {
        return false;
    }

    if (m_payloadHash != hashPayload(m_payload)) {
        return false;
    }

    if (m_id != computeRecordId(
            m_type,
            m_sourceId,
            m_payloadHash,
            m_timestamp
        )) {
        return false;
    }

    return true;
}

std::string LedgerRecord::serialize() const {
    std::ostringstream oss;

    oss << "LedgerRecord{"
        << "id=" << m_id.toHex()
        << ";type=" << ledgerRecordTypeToString(m_type)
        << ";sourceId=" << m_sourceId
        << ";payloadHash=" << m_payloadHash.toHex()
        << ";timestamp=" << m_timestamp
        << ";payload=" << m_payload
        << "}";

    return oss.str();
}

crypto::Hash256 LedgerRecord::hashPayload(
    const std::string& payload
) {
    // The preimage is the exact payload text, every byte included.
    return crypto::sha256(payload);
}

crypto::Hash256 LedgerRecord::computeRecordId(
    LedgerRecordType type,
    const std::string& sourceId,
    const crypto::Hash256& payloadHash,
    std::int64_t timestamp
) {
    std::ostringstream oss;

    oss << "LedgerRecordId{"
        << "type=" << ledgerRecordTypeToString(type)
        << ";sourceId=" << sourceId
        << ";payloadHash=" << payloadHash.toHex()
        << ";timestamp=" << timestamp
        << "}";

    return hashPayload(oss.str());
}

std::string LedgerRecord::computeDerivedSourceId(
    const std::string& sourcePrefix,
    const crypto::Hash256& payloadHash
) {
    return sourcePrefix + "_" + payloadHash.toHex();
}

} // namespace nodo::core

namespace {

// Extracts the value of 'key=' from text, handling nested {[]} depth.
// Stops at ';' or '}' or ']' at depth 0.
std::string extractLedgerField(const std::string& text, const std::string& key) {
    const std::string needle = key + "=";
    const auto pos = text.find(needle);
    if (pos == std::string::npos) return "";
    const auto start = pos + needle.size();
    int depth = 0;
    std::size_t i = start;
    while (i < text.size()) {
        const char c = text[i];
        if (c == '{' || c == '[') ++depth;
        else if (c == '}' || c == ']') {
            if (depth == 0) break;
            --depth;
        } else if (c == ';' && depth == 0) {
            break;
        }
        ++i;
    }
    return text.substr(start, i - start);
}

} // anonymous namespace

namespace nodo::core {

std::optional<LedgerRecord> LedgerRecord::deserialize(const std::string& text) {
    if (text.rfind("LedgerRecord{", 0) != 0) return std::nullopt;

    const std::string id          = extractLedgerField(text, "id");
    const std::string typeStr     = extractLedgerField(text, "type");
    const std::string sourceId    = extractLedgerField(text, "sourceId");
    const std::string payloadHash = extractLedgerField(text, "payloadHash");
    const std::string tsStr       = extractLedgerField(text, "timestamp");
    const std::string payload     = extractLedgerField(text, "payload");

    if (id.empty() || typeStr.empty() || tsStr.empty()) return std::nullopt;

    std::int64_t timestamp = 0;
    try { timestamp = std::stoll(tsStr); } catch (...) { return std::nullopt; }
    if (timestamp <= 0) return std::nullopt;

    LedgerRecordType type;
    try { type = ledgerRecordTypeFromString(typeStr); } catch (...) { return std::nullopt; }

    const std::optional<crypto::Hash256> parsedId = crypto::Hash256::fromHex(id);
    const std::optional<crypto::Hash256> parsedPayloadHash =
        crypto::Hash256::fromHex(payloadHash);
    if (!parsedId.has_value() || !parsedPayloadHash.has_value()) {
        return std::nullopt;
    }

    try {
        LedgerRecord record = LedgerRecord::fromPersistedFields(
            *parsedId, type, sourceId, payload, *parsedPayloadHash, timestamp
        );
        // The field scan above tolerates extra, repeated or reordered fields
        // and trailing digits or text; only the canonical text is accepted.
        if (record.serialize() != text) return std::nullopt;
        return record;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace nodo::core
