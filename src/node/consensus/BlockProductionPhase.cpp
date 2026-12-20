#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/ConsensusHeight.hpp"

#include "core/BlockStateTransitionValidator.hpp"
#include "core/MempoolBlockProducer.hpp"
#include "core/ProtocolLimits.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/FeeEconomics.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/RuntimeMonetaryValidation.hpp"

#include <algorithm>
#include <cstddef>
#include <limits>
#include <stdexcept>

namespace nodo::consensus {

namespace {

std::int64_t effectiveMinFeeRaw(const node::NodeRuntime& runtime) {
    const std::uint64_t raw = runtime.effectiveMinimumFeeRawUnits();
    if (raw > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        return std::numeric_limits<std::int64_t>::max();
    return static_cast<std::int64_t>(raw);
}

} // namespace

BlockCandidateResult BlockProductionPhase::produce(
    node::NodeRuntime&                      runtime,
    const node::RuntimeBlockPipelineConfig& config,
    PendingSlashingEvidenceBatch slashingEvidence
) {
    if (!config.isValid()) {
        return BlockCandidateResult::failed("Runtime block pipeline config is invalid.");
    }

    if (!runtime.isValid()) {
        return BlockCandidateResult::failed("Node runtime is invalid.");
    }

    const consensus::ConsensusRoundState activeRound =
        runtime.consensusRoundManager().currentState();
    if (!isActiveConsensusHeight(runtime, activeRound.height())) {
        return BlockCandidateResult::failed(
            "Production requires the successor of the authenticated finalized tip."
        );
    }
    const auto candidateHeight = runtime.blockchain().nextHeight();

    if (config.consensusRound() != activeRound.round()) {
        return BlockCandidateResult::failed(
            "Consensus round mismatch: expected " +
            std::to_string(activeRound.round()) +
            ", got " + std::to_string(config.consensusRound()) + "."
        );
    }

    const crypto::ProtocolCryptoContext cryptoContext =
        crypto::ProtocolCryptoContext::fromNetworkName(
            runtime.config().genesisConfig().networkParameters().networkName()
        );

    if (!cryptoContext.isValid()) {
        return BlockCandidateResult::failed(
            "Protocol crypto context is invalid: " + cryptoContext.rejectionReason()
        );
    }

    core::StateTransitionPreviewContext previewContext;
    try {
        previewContext = node::RuntimeAccountStateBuilder::previewContextAtTip(
            runtime, effectiveMinFeeRaw(runtime)
        );
    } catch (const std::exception& e) {
        return BlockCandidateResult::failed(
            std::string("Unable to rebuild account state for mempool selection: ") + e.what()
        );
    }

    const bool settlementHeight =
        node::EpochRewardSettlementService::isSettlementHeight(candidateHeight);

    if (slashingEvidence.size() >
        core::ProtocolLimits::MAX_SLASHING_EVIDENCE_PER_BLOCK) {
        return BlockCandidateResult::failed(
            "Too many slashing evidence records for one block."
        );
    }
    std::vector<core::LedgerRecord> records;
    try {
        records.reserve(slashingEvidence.size());
        for (const DoubleVoteEvidence& evidence : slashingEvidence.doubleVotes) {
            records.push_back(
                node::CanonicalSlashingTransition::buildEvidenceRecord(
                    evidence, config.timestamp()
                )
            );
        }
        for (const ProposerEquivocationEvidence& evidence :
             slashingEvidence.proposerEquivocations) {
            records.push_back(
                node::CanonicalSlashingTransition::buildEvidenceRecord(
                    evidence, config.timestamp()
                )
            );
        }
        std::sort(
            records.begin(),
            records.end(),
            [](const core::LedgerRecord& left, const core::LedgerRecord& right) {
                return left.sourceId() < right.sourceId();
            }
        );
    } catch (const std::exception& error) {
        return BlockCandidateResult::failed(error.what());
    }

    if (settlementHeight) {
        try {
            const node::EpochRewardSettlement settlement =
                node::EpochRewardSettlementService::buildForCandidate(
                    runtime, candidateHeight, config.timestamp()
                );
            records.insert(
                records.end(),
                settlement.canonicalRecords().begin(),
                settlement.canonicalRecords().end()
            );
        } catch (const std::exception& error) {
            return BlockCandidateResult::failed(
                std::string("Unable to build epoch reward settlement: ") + error.what()
            );
        }
    }

    try {
        const auto production = core::MempoolBlockProducer::produceCandidateBlock(
            runtime.blockchain(), runtime.mempool(), previewContext,
            cryptoContext.policy(), crypto::SecurityContext::USER_TRANSACTION,
            core::BlockProductionConfig(config.maxTransactionsPerBlock(),
                                        settlementHeight ? 0U : config.minTransactionsPerBlock()),
            config.timestamp(), records);
        if (!production.produced()) {
            return BlockCandidateResult::failed(production.reason());
        }
        const auto &committedBlock = production.block();
        const core::BlockValidationResult transitionValidation =
            core::BlockStateTransitionValidator::validateCandidateBlock(
                runtime.blockchain(),
                committedBlock,
                previewContext
            );
        if (!transitionValidation.accepted()) {
            return BlockCandidateResult::failed(
                transitionValidation.reason()
            );
        }

        const node::FeeEconomicBalance feeBalance =
            node::FeeEconomics::buildFeeEconomicBalance(
                committedBlock.index(), transitionValidation.totalFee()
            );
        const node::RuntimeMonetaryValidationResult monetaryResult =
            node::RuntimeMonetaryValidation::validateCandidate(
                runtime.config().genesisConfig(),
                committedBlock,
                feeBalance.burnAmount(),
                runtime.supplyState().latestSupply()
            );
        if (!monetaryResult.isAccepted()) {
            return BlockCandidateResult::failed(
                "Monetary gate rejected candidate: " +
                monetaryResult.reason()
            );
        }

        return BlockCandidateResult::ok(committedBlock);
    } catch (const std::exception& error) {
        return BlockCandidateResult::failed(error.what());
    }
}

} // namespace nodo::consensus
