#ifndef NODO_ECONOMICS_VALIDATOR_PENALTY_RECORD_HPP
#define NODO_ECONOMICS_VALIDATOR_PENALTY_RECORD_HPP

#include "economics/ValidatorScoreRecord.hpp"

#include "crypto/Hash256.hpp"

#include <string_view>
#include <cstdint>
#include <string>

namespace nodo::core {
class ValidatorDoubleSignEvidence;
}

namespace nodo::economics {

/*
 * ValidatorPenaltyReason describes why a validator penalty was produced.
 *
 * Security principle:
 * Penalties must be based on auditable evidence, not on silent local decisions.
 */
enum class ValidatorPenaltyReason {
    UNKNOWN,
    DOUBLE_SIGN
};

std::string validatorPenaltyReasonToString(
    ValidatorPenaltyReason reason
);

ValidatorPenaltyReason validatorPenaltyReasonFromString(
    const std::string& value
);

/*
 * ValidatorPenaltyAction describes the first consequence recommended by the
 * penalty record.
 *
 * This phase applies score penalties. Future phases can connect the same record
 * to locked stake and CoinLot slashing once stake locks are implemented.
 */
enum class ValidatorPenaltyAction {
    UNKNOWN,
    SCORE_REDUCTION
};

std::string validatorPenaltyActionToString(
    ValidatorPenaltyAction action
);

ValidatorPenaltyAction validatorPenaltyActionFromString(
    const std::string& value
);

/*
 * ValidatorPenaltyRecord is the auditable record created from validator
 * misbehavior evidence.
 *
 * For double-signing, the record commits to both conflicting block hashes and
 * both signature digests. That makes the penalty reproducible from evidence.
 */
class ValidatorPenaltyRecord {
public:
    ValidatorPenaltyRecord();

    ValidatorPenaltyRecord(
        std::string validatorAddress,
        std::uint64_t epoch,
        std::uint64_t blockIndex,
        std::int32_t previousScore,
        std::int32_t newScore,
        ValidatorPenaltyReason reason,
        ValidatorPenaltyAction action,
        crypto::Hash256 evidenceHash,
        crypto::Hash256 firstBlockHash,
        crypto::Hash256 conflictingBlockHash,
        crypto::Hash256 firstSignatureDigest,
        crypto::Hash256 conflictingSignatureDigest,
        std::int64_t timestamp
    );

    const std::string& validatorAddress() const;
    std::uint64_t epoch() const;
    std::uint64_t blockIndex() const;
    std::int32_t previousScore() const;
    std::int32_t newScore() const;
    ValidatorPenaltyReason reason() const;
    ValidatorPenaltyAction action() const;
    const crypto::Hash256& evidenceHash() const;
    const crypto::Hash256& firstBlockHash() const;
    const crypto::Hash256& conflictingBlockHash() const;
    const crypto::Hash256& firstSignatureDigest() const;
    const crypto::Hash256& conflictingSignatureDigest() const;
    std::int64_t timestamp() const;

    std::int32_t scorePenalty() const;

    bool isValid() const;


    ValidatorScoreRecord createScoreRecord() const;


    // Canonical bytes of the runtime binary profile (ADR 0016).
    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid object.
    static ValidatorPenaltyRecord decode(std::string_view bytes);
    // H("VALIDATOR-PENALTY", encode()).
    crypto::Hash256 deterministicId() const;


private:
    static bool isScoreInRange(
        std::int32_t score
    );

    std::string m_validatorAddress;
    std::uint64_t m_epoch;
    std::uint64_t m_blockIndex;
    std::int32_t m_previousScore;
    std::int32_t m_newScore;
    ValidatorPenaltyReason m_reason;
    ValidatorPenaltyAction m_action;
    crypto::Hash256 m_evidenceHash;
    crypto::Hash256 m_firstBlockHash;
    crypto::Hash256 m_conflictingBlockHash;
    crypto::Hash256 m_firstSignatureDigest;
    crypto::Hash256 m_conflictingSignatureDigest;
    std::int64_t m_timestamp;
};

/*
 * ValidatorPenaltyPolicy converts detected evidence into deterministic penalty
 * records.
 *
 * The policy is intentionally small and explicit so future governance can audit
 * exactly how a penalty was calculated.
 */
class ValidatorPenaltyPolicy {
public:
    static ValidatorPenaltyPolicy conservativeDefaultPolicy();

    explicit ValidatorPenaltyPolicy(
        std::int32_t doubleSignScorePenalty
    );

    std::int32_t doubleSignScorePenalty() const;

    bool isValid() const;

    std::int32_t applyDoubleSignPenalty(
        std::int32_t previousScore
    ) const;

    ValidatorPenaltyRecord createDoubleSignPenaltyRecord(
        const core::ValidatorDoubleSignEvidence& evidence,
        std::uint64_t epoch,
        std::int32_t previousScore,
        std::int64_t timestamp
    ) const;

    std::string serialize() const;

private:
    std::int32_t m_doubleSignScorePenalty;
};

} // namespace nodo::economics

#endif
