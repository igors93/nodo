#include "node/FinalizedSlashingEvidenceAudit.hpp"

#include "core/ProtocolLimits.hpp"
#include "node/CanonicalSlashingTransition.hpp"

#include <algorithm>
#include <exception>
#include <set>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

FinalizedSlashingEvidenceAuditResult auditEvidenceRecord(
    const consensus::SlashingEvidenceRecord& record,
    std::int64_t blockTimestamp,
    const consensus::ValidatorPenaltyLedger& penaltyLedger,
    const core::ValidatorRegistry& validators,
    const StakingRegistry& staking
) {
    if (!record.isValid()) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized block contains invalid slashing evidence record."
        );
    }

    const consensus::ValidatorPenaltyDecision* decision =
        penaltyLedger.decisionByEvidenceId(record.evidenceId());
    if (decision == nullptr) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized slashing evidence has no deterministic penalty decision: " +
            record.evidenceId().toHex()
        );
    }

    if (!decision->isValid() ||
        decision->evidenceId() != record.evidenceId() ||
        decision->validatorAddress() != record.validatorAddress() ||
        decision->evidenceType() != record.type() ||
        decision->evidenceSeverity() != record.severity() ||
        decision->createdAt() != blockTimestamp) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized slashing penalty decision is not canonically bound to evidence: " +
            record.evidenceId().toHex()
        );
    }

    const std::string stakeAddress =
        staking.currentAddressFor(decision->validatorAddress());
    const core::ValidatorRegistryEntry* entry =
        validators.entryForAddress(stakeAddress);
    if (entry == nullptr) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Penalized validator is missing from the finalized validator registry."
        );
    }

    const economics::StakeAccount* stakeAccount =
        staking.accountFor(stakeAddress);
    if (stakeAccount == nullptr) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Penalized validator is missing from the finalized staking registry."
        );
    }

    const std::uint64_t bonded = static_cast<std::uint64_t>(
        stakeAccount->bondedAmount().rawUnits());
    std::uint64_t expectedSlashedRaw = 0;
    // The ledger indexes penalties by signing key. Only the keys backed by
    // this account contribute to its bounded total, including rotated keys.
    for (const auto& address : staking.addressesForStake(stakeAddress)) {
        const std::uint64_t slash = static_cast<std::uint64_t>(
            penaltyLedger.totalSlashAmountForValidator(address));
        expectedSlashedRaw += std::min(slash, bonded - expectedSlashedRaw);
        if (expectedSlashedRaw == bonded)
            break;
    }
    if (static_cast<std::uint64_t>(stakeAccount->slashedAmount().rawUnits()) !=
        expectedSlashedRaw) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized staking registry does not mirror the bounded slash total."
        );
    }

    if (decision->tombstonesValidator()) {
        if (!entry->exited() || !stakeAccount->tombstoned()) {
            return FinalizedSlashingEvidenceAuditResult::failed(
                "Finalized tombstone penalty is not reflected in registry and staking state."
            );
        }
        return FinalizedSlashingEvidenceAuditResult::passed(1);
    }

    if (decision->jailsValidator()) {
        if (!entry->jailed() || !stakeAccount->jailed()) {
            return FinalizedSlashingEvidenceAuditResult::failed(
                "Finalized jail/slash penalty is not reflected in registry and staking state."
            );
        }
    }

    return FinalizedSlashingEvidenceAuditResult::passed(1);
}

} // namespace

FinalizedSlashingEvidenceAuditResult
FinalizedSlashingEvidenceAuditResult::passed(std::size_t evidenceCount) {
    FinalizedSlashingEvidenceAuditResult result;
    result.m_passed = true;
    result.m_reason = "Finalized slashing evidence effects are canonical.";
    result.m_evidenceCount = evidenceCount;
    return result;
}

FinalizedSlashingEvidenceAuditResult
FinalizedSlashingEvidenceAuditResult::failed(std::string reason) {
    FinalizedSlashingEvidenceAuditResult result;
    result.m_passed = false;
    result.m_reason = std::move(reason);
    result.m_evidenceCount = 0;
    return result;
}

bool FinalizedSlashingEvidenceAuditResult::passed() const {
    return m_passed;
}

const std::string& FinalizedSlashingEvidenceAuditResult::reason() const {
    return m_reason;
}

std::size_t FinalizedSlashingEvidenceAuditResult::evidenceCount() const {
    return m_evidenceCount;
}

FinalizedSlashingEvidenceAuditResult
FinalizedSlashingEvidenceAudit::auditBlockEffects(
    const core::Block& block,
    const consensus::ValidatorPenaltyLedger& penaltyLedger,
    const core::ValidatorRegistry& validators,
    const StakingRegistry& staking
) {
    if (block.index() == 0 || block.timestamp() <= 0) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized slashing audit requires a non-genesis block with a positive timestamp."
        );
    }

    std::vector<consensus::SlashingEvidenceRecord> records;
    std::set<crypto::Hash256> evidenceIds;
    try {
        for (const consensus::DoubleVoteEvidence& evidence :
             CanonicalSlashingTransition::doubleVoteEvidenceFromBlock(block)) {
            const consensus::SlashingEvidenceRecord record = evidence.toRecord();
            if (!evidenceIds.insert(record.evidenceId()).second) {
                return FinalizedSlashingEvidenceAuditResult::failed(
                    "Finalized block contains duplicate slashing evidence."
                );
            }
            records.push_back(record);
        }
        for (const consensus::ProposerEquivocationEvidence& evidence :
             CanonicalSlashingTransition::proposerEquivocationEvidenceFromBlock(block)) {
            const consensus::SlashingEvidenceRecord record = evidence.toRecord();
            if (!evidenceIds.insert(record.evidenceId()).second) {
                return FinalizedSlashingEvidenceAuditResult::failed(
                    "Finalized block contains duplicate slashing evidence."
                );
            }
            records.push_back(record);
        }
    } catch (const std::exception& error) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            std::string("Finalized block contains non-canonical slashing evidence: ") +
            error.what()
        );
    }

    if (records.size() > core::ProtocolLimits::MAX_SLASHING_EVIDENCE_PER_BLOCK) {
        return FinalizedSlashingEvidenceAuditResult::failed(
            "Finalized block exceeds the slashing evidence per-block limit."
        );
    }

    for (const consensus::SlashingEvidenceRecord& record : records) {
        const FinalizedSlashingEvidenceAuditResult recordAudit =
            auditEvidenceRecord(
                record,
                block.timestamp(),
                penaltyLedger,
                validators,
                staking
            );
        if (!recordAudit.passed()) {
            return recordAudit;
        }
    }

    return FinalizedSlashingEvidenceAuditResult::passed(records.size());
}

} // namespace nodo::node
