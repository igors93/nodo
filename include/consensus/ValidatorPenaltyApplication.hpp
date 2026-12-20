#ifndef NODO_CONSENSUS_VALIDATOR_PENALTY_APPLICATION_HPP
#define NODO_CONSENSUS_VALIDATOR_PENALTY_APPLICATION_HPP

#include "crypto/Hash256.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "core/ValidatorRegistry.hpp"
#include "utils/Amount.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <string_view>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::core { class DomainTree; }

namespace nodo::consensus {

/*
 * Validator penalty application is the conservative boundary that turns already
 * accepted slashing evidence into deterministic penalty decisions.
 *
 * This layer is intentionally separate from evidence verification. Evidence says
 * "this validator misbehaved". Penalty application says "given that evidence and
 * this policy, this is the deterministic protocol consequence".
 */
enum class ValidatorPenaltyAction {
    NONE,
    WARNING,
    JAIL,
    SLASH,
    TOMBSTONE
};

std::string validatorPenaltyActionToString(ValidatorPenaltyAction action);
ValidatorPenaltyAction validatorPenaltyActionFromString(const std::string& value);

class ValidatorPenaltyPolicy {
public:
    ValidatorPenaltyPolicy();

    ValidatorPenaltyPolicy(
        std::uint64_t doubleVoteSlashRawUnits,
        std::uint64_t equivocationSlashRawUnits,
        std::uint64_t defaultJailEpochs,
        bool tombstoneEquivocation
    );

    static ValidatorPenaltyPolicy conservativeTestnetPolicy();

    std::uint64_t doubleVoteSlashRawUnits() const;
    std::uint64_t equivocationSlashRawUnits() const;
    std::uint64_t defaultJailEpochs() const;
    bool tombstoneEquivocation() const;

    bool isValid() const;

    ValidatorPenaltyAction actionForEvidence(
        const SlashingEvidenceRecord& evidence
    ) const;

    std::uint64_t slashAmountForEvidence(
        const SlashingEvidenceRecord& evidence
    ) const;

    std::uint64_t jailEpochsForEvidence(
        const SlashingEvidenceRecord& evidence
    ) const;

    std::string serialize() const;

private:
    utils::Amount m_doubleVoteSlash;
    utils::Amount m_equivocationSlash;
    std::uint64_t m_defaultJailEpochs;
    bool m_tombstoneEquivocation;
};

class ValidatorPenaltyDecision {
public:
    ValidatorPenaltyDecision();

    ValidatorPenaltyDecision(
        crypto::Hash256 penaltyId,
        crypto::Hash256 evidenceId,
        std::string validatorAddress,
        SlashingEvidenceType evidenceType,
        SlashingEvidenceSeverity evidenceSeverity,
        ValidatorPenaltyAction action,
        std::uint64_t slashAmountRawUnits,
        std::uint64_t jailEpochs,
        std::int64_t createdAt
    );

    const crypto::Hash256& penaltyId() const;
    const crypto::Hash256& evidenceId() const;
    const std::string& validatorAddress() const;
    SlashingEvidenceType evidenceType() const;
    SlashingEvidenceSeverity evidenceSeverity() const;
    ValidatorPenaltyAction action() const;
    std::uint64_t slashAmountRawUnits() const;
    std::uint64_t jailEpochs() const;
    std::int64_t createdAt() const;

    bool isValid() const;
    bool slashable() const;
    bool jailsValidator() const;
    bool tombstonesValidator() const;

    // Canonical bytes of the runtime binary profile (ADR 0016).
    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid object.
    static ValidatorPenaltyDecision decode(std::string_view bytes);

    static ValidatorPenaltyDecision create(
        const SlashingEvidenceRecord& evidence,
        const ValidatorPenaltyPolicy& policy,
        std::int64_t createdAt
    );


private:
    crypto::Hash256 m_penaltyId;
    crypto::Hash256 m_evidenceId;
    std::string m_validatorAddress;
    SlashingEvidenceType m_evidenceType;
    SlashingEvidenceSeverity m_evidenceSeverity;
    ValidatorPenaltyAction m_action;
    utils::Amount m_slashAmount;
    std::uint64_t m_jailEpochs;
    std::int64_t m_createdAt;
};

enum class ValidatorPenaltyApplicationStatus {
    APPLIED,
    DUPLICATE,
    REJECTED
};

std::string validatorPenaltyApplicationStatusToString(
    ValidatorPenaltyApplicationStatus status
);

class ValidatorPenaltyApplicationResult {
public:
    ValidatorPenaltyApplicationResult();

    ValidatorPenaltyApplicationResult(
        ValidatorPenaltyApplicationStatus status,
        std::string reason,
        std::optional<ValidatorPenaltyDecision> decision
    );

    ValidatorPenaltyApplicationStatus status() const;
    const std::string& reason() const;
    const std::optional<ValidatorPenaltyDecision>& decision() const;

    bool applied() const;
    bool duplicate() const;
    bool rejected() const;
    std::string serialize() const;

private:
    ValidatorPenaltyApplicationStatus m_status;
    std::string m_reason;
    std::optional<ValidatorPenaltyDecision> m_decision;
};

class ValidatorPenaltyLedger {
public:
    ValidatorPenaltyLedger();

    ValidatorPenaltyApplicationResult applyEvidence(
        const SlashingEvidenceRecord& evidence,
        const ValidatorPenaltyPolicy& policy,
        std::int64_t now
    );

    // Apply evidence and immediately propagate the resulting penalty action
    // (JAIL, TOMBSTONE) to the validator registry so slashed validators lose
    // consensus eligibility in the same tick where the evidence is processed.
    //
    // currentEpoch is used to compute jailUntilEpoch; pass
    // (blockHeight / epochDurationSeconds) or 0 if unavailable.
    ValidatorPenaltyApplicationResult applyEvidenceWithRegistryEffect(
        const SlashingEvidenceRecord& evidence,
        const ValidatorPenaltyPolicy& policy,
        std::int64_t now,
        std::uint64_t currentEpoch,
        core::ValidatorRegistry& registry
    );

    ValidatorPenaltyApplicationResult applyDecision(
        const ValidatorPenaltyDecision& decision
    );

    bool containsEvidence(const crypto::Hash256& evidenceId) const;
    bool containsPenalty(const crypto::Hash256& penaltyId) const;

    const ValidatorPenaltyDecision* decisionByEvidenceId(
        const crypto::Hash256& evidenceId
    ) const;

    const ValidatorPenaltyDecision* decisionByPenaltyId(
        const crypto::Hash256& penaltyId
    ) const;

    std::vector<ValidatorPenaltyDecision> allDecisions() const;

    std::vector<ValidatorPenaltyDecision> decisionsForValidator(
        const std::string& validatorAddress
    ) const;

    std::uint64_t totalSlashAmountForValidator(
        const std::string& validatorAddress
    ) const;

    bool validatorIsJailed(const std::string& validatorAddress) const;
    bool validatorIsTombstoned(const std::string& validatorAddress) const;

    std::size_t size() const;
    // True only if both hold the same immutable decisions, hence equal bytes.
    bool sharesWith(const ValidatorPenaltyLedger& other) const {
        return m_decisionsByPenaltyId.sharesWith(other.m_decisionsByPenaltyId);
    }

    // The sole writer validates each decision and updates all indexes together.
    // Per-block checks only need their cardinalities. Loading and explicit
    // audits use isValid() to verify every entry and recompute all totals.
    bool isConsistent() const;
    bool isValid() const;
    // The key is the penalty ID. Secondary indexes are derived on recovery.
    void updateTree(core::DomainTree &tree, const ValidatorPenaltyLedger *previous) const;
    static ValidatorPenaltyLedger fromTree(const core::DomainTree &tree);

    std::string encode() const;
    // Throws for anything but the canonical bytes of one valid ledger.
    static ValidatorPenaltyLedger decode(std::string_view bytes);

private:
    struct PenaltyTotals {
        utils::Amount slash;
        bool jailed = false;
        bool tombstoned = false;

        bool include(const ValidatorPenaltyDecision& decision);
        bool operator==(const PenaltyTotals&) const = default;
    };

    struct ValidatorPenalties {
        utils::PersistentVector<crypto::Hash256> ids;
        PenaltyTotals totals;
    };

    utils::Amount m_totalSlash;
    utils::PersistentMap<crypto::Hash256, ValidatorPenaltyDecision> m_decisionsByPenaltyId;
    utils::PersistentMap<crypto::Hash256, crypto::Hash256> m_penaltyIdByEvidenceId;
    utils::PersistentMap<std::string, ValidatorPenalties> m_byValidator;
};

} // namespace nodo::consensus

#endif
