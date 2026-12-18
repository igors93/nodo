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
#include <string_view>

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
        const crypto::Hash256& evidenceId,
        std::string payload,
        std::int64_t timestamp
    );

    /*
     * Rebuilds an already-accepted ledger record from durable block storage.
     *
     * This does not re-run the original event admission flow. It verifies that
     * the stored id/payloadHash/timestamp still form a valid immutable record.
     */
    const crypto::Hash256& id() const;
    LedgerRecordType type() const;
    // Typed reference to the source object: the transaction ID, the evidence
    // ID, or the identifier of the economic record.
    const crypto::Hash256& sourceId() const;
    // The source transaction ID of a TRANSACTION record; nullopt for every
    // other record type.
    std::optional<crypto::Hash256> sourceTransactionId() const;
    const std::string& payload() const;
    const crypto::Hash256& payloadHash() const;
    std::int64_t timestamp() const;

    /*
     * Canonical bytes: type || source ID || timestamp || payload. The record
     * ID, H("RECORD", encode()), and the payload hash are derived on
     * construction, so a decoded record can never carry a false one. Every
     * LedgerRecord is valid by construction; decode() throws otherwise.
     */
    std::string encode() const;
    static LedgerRecord decode(std::string_view bytes);

private:
    LedgerRecord(
        LedgerRecordType type,
        crypto::Hash256 sourceId,
        std::string payload,
        std::int64_t timestamp
    );

    crypto::Hash256 m_id;
    LedgerRecordType m_type;
    crypto::Hash256 m_sourceId;
    std::string m_payload;
    crypto::Hash256 m_payloadHash;
    std::int64_t m_timestamp;
};

} // namespace nodo::core

#endif
