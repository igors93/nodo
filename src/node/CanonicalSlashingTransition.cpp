#include "node/CanonicalSlashingTransition.hpp"
#include "node/FeeEconomics.hpp"

#include "core/LedgerRecordDomainValidator.hpp"
#include "core/ProtocolLimits.hpp"
#include "node/AccountabilityWindow.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <variant>

namespace nodo::node {

namespace {

using EvidenceVariant = std::variant<
    consensus::DoubleVoteEvidence,
    consensus::ProposerEquivocationEvidence
>;

EvidenceVariant deserializeCanonicalEvidence(const core::LedgerRecord& record) {
    if (record.type() != core::LedgerRecordType::SLASHING_EVIDENCE) {
        throw std::invalid_argument("Ledger record is not slashing evidence.");
    }

    const std::string& payload = record.payload();
    if (serialization::isObject(
            serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE, payload)) {
        consensus::DoubleVoteEvidence evidence =
            consensus::DoubleVoteEvidence::decode(payload);
        if (record.sourceId() != evidence.evidenceId()) {
            throw std::invalid_argument(
                "Slashing ledger record source id does not match double-vote evidence."
            );
        }
        return evidence;
    }

    if (serialization::isObject(
            serialization::ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE, payload)) {
        consensus::ProposerEquivocationEvidence evidence =
            consensus::ProposerEquivocationEvidence::decode(payload);
        if (record.sourceId() != evidence.evidenceId()) {
            throw std::invalid_argument(
                "Slashing ledger record source id does not match proposer-equivocation evidence."
            );
        }
        return evidence;
    }

    throw std::invalid_argument("Unknown slashing evidence payload type.");
}

std::uint64_t offenseHeightOf(const EvidenceVariant& evidence) {
    return std::visit([](const auto& value) -> std::uint64_t {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, consensus::DoubleVoteEvidence>) {
            return value.firstVote().blockIndex();
        } else {
            return value.blockIndex();
        }
    }, evidence);
}

const consensus::SlashingEvidenceRecord recordOf(const EvidenceVariant& evidence) {
    return std::visit([](const auto& value) {
        return value.toRecord();
    }, evidence);
}

std::int64_t detectedAtOf(const EvidenceVariant& evidence) {
    return std::visit([](const auto& value) {
        return value.detectedAt();
    }, evidence);
}

consensus::SlashingEvidenceValidationResult verifyEvidenceForHistory(
    const EvidenceVariant& evidence,
    std::uint64_t maximumOffenseHeight,
    const core::ValidatorSetHistory& validatorSetHistory,
    const std::string& chainId,
    const crypto::Hash256& genesisId,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider,
    consensus::VoteProfile rule
) {
    return std::visit([&](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, consensus::DoubleVoteEvidence>) {
            return consensus::SlashingEvidenceVerifier::verifyDoubleVoteEvidenceForHistory(
                value,
                maximumOffenseHeight,
                validatorSetHistory,
                policy,
                provider,
                rule
            );
        } else {
            return consensus::SlashingEvidenceVerifier::verifyProposerEquivocationForHistory(
                value,
                maximumOffenseHeight,
                validatorSetHistory,
                chainId,
                genesisId,
                policy,
                provider
            );
        }
    }, evidence);
}

void applyPenaltyEffects(
    const consensus::ValidatorPenaltyDecision& decision,
    std::uint64_t blockHeight,
    std::int64_t blockTimestamp,
    const consensus::ValidatorPenaltyLedger& penaltyLedger,
    core::ValidatorRegistry& validators,
    StakingRegistry& staking
) {
    const std::string stakeAddress =
        staking.currentAddressFor(decision.validatorAddress());
    const core::ValidatorRegistryEntry* entry =
        validators.entryForAddress(stakeAddress);
    if (entry == nullptr) {
        throw std::logic_error(
            "Penalized validator is missing from the current registry."
        );
    }

    const economics::StakeAccount* stakeAccount =
        staking.accountFor(stakeAddress);
    if (stakeAccount == nullptr) {
        throw std::logic_error(
            "Penalized validator is missing from the staking registry."
        );
    }

    // Bound the debit by live collateral before adding it to previous slashes.
    // No saturating conversion can turn invalid input into a full confiscation.
    const auto previous = stakeAccount->slashedAmount();
    const auto available = stakeAccount->bondedAmount() - previous;
    const auto requested = utils::Amount::fromRawUnits(decision.slashAmountRawUnits());
    const auto boundedSlash = previous + std::min(requested, available);
    const bool tombstoned =
        penaltyLedger.validatorIsTombstoned(decision.validatorAddress()) ||
        stakeAccount->tombstoned();
    const bool jailed = tombstoned ||
        penaltyLedger.validatorIsJailed(decision.validatorAddress()) ||
        stakeAccount->jailed();

    staking.applyPenaltyState(
        stakeAddress,
        boundedSlash,
        jailed,
        tombstoned,
        blockHeight
    );

    const auto registryStake = staking.activeStakeFor(stakeAddress).rawUnits();
    const core::ValidatorRegistryUpdateResult stakeResult =
        validators.updateStake(
            stakeAddress,
            registryStake,
            blockTimestamp
        );
    if (!stakeResult.success()) {
        throw std::logic_error(
            "Canonical validator stake slash could not update the registry."
        );
    }

    entry = validators.entryForAddress(stakeAddress);
    if (entry == nullptr) {
        throw std::logic_error(
            "Penalized validator disappeared after stake update."
        );
    }

    if (tombstoned) {
        if (!entry->exited()) {
            const core::ValidatorRegistryUpdateResult result =
                validators.deactivateValidator(
                    stakeAddress,
                    blockTimestamp
                );
            if (!result.success()) {
                throw std::logic_error(
                    "Canonical validator tombstone failed."
                );
            }
        }
        return;
    }

    if (jailed && entry->active()) {
        const std::uint64_t currentEpoch =
            ((blockHeight - 1) / NODO_VALIDATOR_EPOCH_BLOCKS) + 1;
        const core::ValidatorRegistryUpdateResult result =
            validators.jailValidator(
                stakeAddress,
                currentEpoch + decision.jailEpochs(),
                blockTimestamp
            );
        if (!result.success()) {
            throw std::logic_error("Canonical validator jail failed.");
        }
    }
}

} // namespace

core::LedgerRecord CanonicalSlashingTransition::buildEvidenceRecord(
    const consensus::DoubleVoteEvidence& evidence,
    std::int64_t blockTimestamp
) {
    const consensus::SlashingEvidenceValidationResult structural =
        consensus::SlashingEvidenceVerifier::validateDoubleVoteStructure(
            evidence
        );
    if (!structural.accepted() || blockTimestamp <= 0) {
        throw std::invalid_argument(
            "Cannot build a ledger record from invalid double-vote evidence."
        );
    }
    return core::LedgerRecord::fromSlashingEvidencePayload(
        evidence.evidenceId(), evidence.encode(), blockTimestamp
    );
}

core::LedgerRecord CanonicalSlashingTransition::buildEvidenceRecord(
    const consensus::ProposerEquivocationEvidence& evidence,
    std::int64_t blockTimestamp
) {
    const consensus::SlashingEvidenceValidationResult structural =
        consensus::SlashingEvidenceVerifier::validateProposerEquivocationStructure(
            evidence
        );
    if (!structural.accepted() || blockTimestamp <= 0) {
        throw std::invalid_argument(
            "Cannot build a ledger record from invalid proposer-equivocation evidence."
        );
    }
    return core::LedgerRecord::fromSlashingEvidencePayload(
        evidence.evidenceId(), evidence.encode(), blockTimestamp
    );
}

std::vector<consensus::DoubleVoteEvidence>
CanonicalSlashingTransition::doubleVoteEvidenceFromBlock(const core::Block& block) {
    std::vector<consensus::DoubleVoteEvidence> evidence;
    for (const core::LedgerRecord& record : block.records()) {
        if (record.type() != core::LedgerRecordType::SLASHING_EVIDENCE) {
            continue;
        }
        const core::LedgerRecordDomainValidator::Result domain =
            core::LedgerRecordDomainValidator::validate(record);
        if (!domain.valid) {
            throw std::invalid_argument(domain.reason);
        }
        const EvidenceVariant parsed = deserializeCanonicalEvidence(record);
        if (const auto* doubleVote = std::get_if<consensus::DoubleVoteEvidence>(&parsed)) {
            evidence.push_back(*doubleVote);
        }
    }
    return evidence;
}

std::vector<consensus::ProposerEquivocationEvidence>
CanonicalSlashingTransition::proposerEquivocationEvidenceFromBlock(const core::Block& block) {
    std::vector<consensus::ProposerEquivocationEvidence> evidence;
    for (const core::LedgerRecord& record : block.records()) {
        if (record.type() != core::LedgerRecordType::SLASHING_EVIDENCE) {
            continue;
        }
        const core::LedgerRecordDomainValidator::Result domain =
            core::LedgerRecordDomainValidator::validate(record);
        if (!domain.valid) {
            throw std::invalid_argument(domain.reason);
        }
        const EvidenceVariant parsed = deserializeCanonicalEvidence(record);
        if (const auto* equivocation = std::get_if<consensus::ProposerEquivocationEvidence>(&parsed)) {
            evidence.push_back(*equivocation);
        }
    }
    return evidence;
}

void CanonicalSlashingTransition::applyBlockEvidence(
    const core::Block& block,
    const core::ValidatorSetHistory& validatorSetHistory,
    const config::NetworkParameters& networkParameters,
    const crypto::Hash256& genesisId,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider,
    consensus::ValidatorPenaltyLedger& penaltyLedger,
    core::ValidatorRegistry& validators,
    StakingRegistry& staking
) {
    std::vector<core::LedgerRecord> records;
    for (const core::LedgerRecord& record : block.records()) {
        if (record.type() == core::LedgerRecordType::SLASHING_EVIDENCE) {
            records.push_back(record);
        }
    }
    applyEvidenceRecords(
        records,
        block.index(),
        block.timestamp(),
        validatorSetHistory,
        networkParameters,
        genesisId,
        policy,
        provider,
        penaltyLedger,
        validators,
        staking
    );
}

std::vector<economics::BurnRecord> CanonicalSlashingTransition::applyEvidenceRecords(
    const std::vector<core::LedgerRecord>& evidenceRecords,
    std::uint64_t blockHeight,
    std::int64_t blockTimestamp,
    const core::ValidatorSetHistory& validatorSetHistory,
    const config::NetworkParameters& networkParameters,
    const crypto::Hash256& genesisId,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider,
    consensus::ValidatorPenaltyLedger& penaltyLedger,
    core::ValidatorRegistry& validators,
    StakingRegistry& staking
) {
    if (blockHeight == 0 || blockTimestamp <= 0 || networkParameters.chainId().empty()) {
        throw std::invalid_argument(
            "Canonical slashing transition requires block height, timestamp and chain id."
        );
    }
    if (evidenceRecords.size() >
        core::ProtocolLimits::MAX_SLASHING_EVIDENCE_PER_BLOCK) {
        throw std::invalid_argument(
            "Block exceeds the canonical slashing evidence limit."
        );
    }

    std::vector<economics::BurnRecord> burns;
    std::set<crypto::Hash256> evidenceIds;
    for (const core::LedgerRecord& ledgerRecord : evidenceRecords) {
        if (ledgerRecord.type() != core::LedgerRecordType::SLASHING_EVIDENCE ||
            ledgerRecord.timestamp() != blockTimestamp) {
            throw std::invalid_argument(
                "Canonical slashing input contains an invalid ledger record."
            );
        }
        const core::LedgerRecordDomainValidator::Result domain =
            core::LedgerRecordDomainValidator::validate(ledgerRecord);
        if (!domain.valid) {
            throw std::invalid_argument(domain.reason);
        }

        const EvidenceVariant evidence = deserializeCanonicalEvidence(ledgerRecord);
        const consensus::SlashingEvidenceRecord record = recordOf(evidence);
        const std::uint64_t offenseHeight = offenseHeightOf(evidence);

        if (ledgerRecord.sourceId() != record.evidenceId() ||
            !evidenceIds.insert(record.evidenceId()).second ||
            penaltyLedger.containsEvidence(record.evidenceId())) {
            throw std::invalid_argument(
                "Slashing evidence is duplicated or already finalized."
            );
        }
        if (!AccountabilityWindow::evidenceHeightIsAdmissible(
                offenseHeight, blockHeight) ||
            detectedAtOf(evidence) > blockTimestamp) {
            throw std::invalid_argument(
                "Slashing evidence is outside the admissible height window."
            );
        }

        const consensus::SlashingEvidenceValidationResult verified =
            verifyEvidenceForHistory(
                evidence,
                blockHeight - 1,
                validatorSetHistory,
                networkParameters.chainId(),
                genesisId,
                policy,
                provider,
                staking.isHistorical() ? consensus::VoteProfile::HISTORICAL
                                       : consensus::VoteProfile::CURRENT
            );
        if (!verified.accepted()) {
            throw std::invalid_argument(
                "Slashing evidence verification failed: " + verified.reason()
            );
        }

        const auto historicalSet = validatorSetHistory.setAt(offenseHeight);
        const auto *offenderAtHeight =
            historicalSet.entryForAddress(record.validatorAddress());
        if (offenderAtHeight == nullptr)
            throw std::invalid_argument("Offender is absent from historical validator set.");
        const auto bondedStake = utils::Amount::fromRawUnits(offenderAtHeight->stakeAmount());
        const auto slashFor = [&](std::uint32_t basisPoints) {
            if (basisPoints > 10000) {
                throw std::invalid_argument("Slash fraction exceeds bonded stake.");
            }
            // Penalties round up, including for a one-unit stake.
            const auto product = static_cast<unsigned __int128>(basisPoints) * bondedStake.rawUnits();
            return utils::Amount::fromRawUnits((product + 9999) / 10000).rawUnits();
        };
        const auto doubleVoteSlash =
            slashFor(networkParameters.doubleVoteSlashFractionBasisPoints());
        const auto equivocationSlash =
            slashFor(networkParameters.proposerEquivocationSlashFractionBasisPoints());

        consensus::ValidatorPenaltyPolicy validatorPolicy(
            doubleVoteSlash,
            equivocationSlash,
            64,
            true
        );

        const consensus::ValidatorPenaltyApplicationResult applied =
            penaltyLedger.applyEvidence(
                record,
                validatorPolicy,
                blockTimestamp
            );
        if (!applied.applied() || !applied.decision().has_value()) {
            throw std::logic_error(
                "Canonical validator penalty could not be applied."
            );
        }

        const auto currentKey = staking.currentAddressFor(record.validatorAddress());
        const auto before = staking.accountOrDefault(currentKey).slashedAmount();
        applyPenaltyEffects(
            applied.decision().value(),
            blockHeight,
            blockTimestamp,
            penaltyLedger,
            validators,
            staking
        );
        // An offense can exhaust the remaining collateral. Burn just the
        // principal taken by this proof, including after key rotation.
        if (staking.isBacked()) {
            const auto actual = staking.accountOrDefault(currentKey).slashedAmount() - before;
            if (actual.isPositive()) {
                burns.emplace_back(record.evidenceId(), blockHeight,
                    FeeEconomics::accountingEpoch(blockHeight), record.validatorAddress(),
                    actual, economics::BurnType::SLASH_BURN);
            }
        }
    }
    return burns;
}

} // namespace nodo::node
