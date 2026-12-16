#ifndef NODO_CORE_LEDGER_RECORD_HPP
#define NODO_CORE_LEDGER_RECORD_HPP

#include "core/Transaction.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorPenaltyRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace nodo::serialization {
class LedgerRecordCodec;
}

namespace nodo::core {

/*
 * LedgerRecordType defines what kind of event was accepted into the ledger.
 *
 * A LedgerRecord is not the same as a Transaction.
 * A Transaction is a request.
 * A LedgerRecord is an accepted and auditable ledger entry.
 */
enum class LedgerRecordType {
    MINT,
    TRANSACTION,
    VALIDATION_WORK,
    VALIDATOR_SCORE,
    PROTECTION_EPOCH,
    GENESIS_REWARD,
    VALIDATOR_PENALTY,
    SLASHING_EVIDENCE
};

std::string ledgerRecordTypeToString(LedgerRecordType type);

LedgerRecordType ledgerRecordTypeFromString(
    const std::string& value
);

/*
 * LedgerRecord represents an immutable record accepted by the Nodo ledger.
 *
 * Security principle:
 * Important events should not be applied silently.
 * They should become deterministic, hashable, auditable records.
 */
class LedgerRecord {
public:
    static LedgerRecord fromMintRecord(
        const economics::MintRecord& mintRecord,
        std::int64_t timestamp
    );

    static LedgerRecord fromTransaction(
        const Transaction& transaction,
        const crypto::CryptoPolicy& policy,
        crypto::SecurityContext context,
        std::int64_t timestamp
    );

    static LedgerRecord fromValidationWorkRecord(
        const economics::ValidationWorkRecord& validationWorkRecord,
        std::int64_t timestamp
    );

    static LedgerRecord fromValidatorScoreRecord(
        const economics::ValidatorScoreRecord& validatorScoreRecord,
        std::int64_t timestamp
    );

    static LedgerRecord fromProtectionEpoch(
        const economics::ProtectionEpoch& protectionEpoch,
        std::int64_t timestamp
    );

    static LedgerRecord fromGenesisRewardRecord(
        const economics::GenesisRewardRecord& genesisRewardRecord,
        std::int64_t timestamp
    );

    static LedgerRecord fromValidatorPenaltyRecord(
        const economics::ValidatorPenaltyRecord& validatorPenaltyRecord,
        std::int64_t timestamp
    );

    static LedgerRecord fromSlashingEvidencePayload(
        std::string evidenceId,
        std::string payload,
        std::int64_t timestamp
    );

    /*
     * Rebuilds an already-accepted ledger record from durable block storage.
     *
     * This does not re-run the original event admission flow. It verifies that
     * the stored id/payloadHash/timestamp still form a valid immutable record.
     */
    static LedgerRecord fromPersistedFields(
        crypto::Hash256 id,
        LedgerRecordType type,
        std::string sourceId,
        std::string payload,
        crypto::Hash256 payloadHash,
        std::int64_t timestamp
    );

    const crypto::Hash256& id() const;
    LedgerRecordType type() const;
    // Namespaced textual reference to the record's source object: the
    // canonical hex transaction ID for TRANSACTION records, the evidence or
    // economic record identifier otherwise.
    const std::string& sourceId() const;
    // The source transaction ID of a TRANSACTION record; nullopt for every
    // other record type.
    std::optional<crypto::Hash256> sourceTransactionId() const;
    const std::string& payload() const;
    const crypto::Hash256& payloadHash() const;
    std::int64_t timestamp() const;

    bool isValid() const;

    std::string serialize() const;
    static std::optional<LedgerRecord> deserialize(const std::string& text);

private:
    friend class nodo::serialization::LedgerRecordCodec;

    LedgerRecord(
        crypto::Hash256 id,
        LedgerRecordType type,
        std::string sourceId,
        std::string payload,
        crypto::Hash256 payloadHash,
        std::int64_t timestamp
    );

    static crypto::Hash256 hashPayload(const std::string& payload);

    static crypto::Hash256 computeRecordId(
        LedgerRecordType type,
        const std::string& sourceId,
        const crypto::Hash256& payloadHash,
        std::int64_t timestamp
    );

    static std::string computeDerivedSourceId(
        const std::string& sourcePrefix,
        const crypto::Hash256& payloadHash
    );

    crypto::Hash256 m_id;
    LedgerRecordType m_type;
    std::string m_sourceId;
    std::string m_payload;
    crypto::Hash256 m_payloadHash;
    std::int64_t m_timestamp;
};

} // namespace nodo::core

#endif
