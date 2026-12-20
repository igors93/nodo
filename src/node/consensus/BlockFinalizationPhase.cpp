#include "node/consensus/BlockFinalizationPhase.hpp"
#include "node/consensus/ConsensusHeight.hpp"

#include "node/RuntimeBlockPipeline.hpp"

#include "consensus/NetworkVoteCollector.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "consensus/VotePool.hpp"

#include <map>
#include <set>
#include <string>
#include <vector>

namespace nodo::consensus {

BlockFinalizationPhaseResult BlockFinalizationPhase::tryFinalize(
    node::NodeRuntime&               runtime,
    const core::Block&               block,
    std::uint64_t                    blockIndex,
    const crypto::Hash256&           blockHash,
    const crypto::Hash256&           previousHash,
    std::uint64_t                    round,
    const crypto::CryptoPolicy&      policy,
    const crypto::SignatureProvider& provider,
    std::int64_t                     now,
    const node::NodeDataDirectoryConfig* directoryConfig
) {
    const auto& chain = runtime.blockchain();
    if (blockIndex <= runtime.finalizationRegistry().highestFinalizedHeight()) {
        return BlockFinalizationPhaseResult::failed(
            "Block at height " + std::to_string(blockIndex) + " already finalized."
        );
    }
    if (!isActiveConsensusHeight(runtime, blockIndex) || block.index() != blockIndex ||
        block.hash() != blockHash ||
        previousHash != chain.tipHash() || block.previousHash() != previousHash) {
        return BlockFinalizationPhaseResult::failed(
            "Finalization candidate does not extend the canonical tip."
        );
    }

    const VotePool& pool =
        runtime.consensusRoundManager().voteCollector().votePool();

    std::vector<ValidatorVoteRecord> allVotes =
        pool.votesForBlock(blockIndex, blockHash, round);

    if (!runtime.validatorSetHistory().hasSet(blockIndex)) {
        return BlockFinalizationPhaseResult::failed(
            "Validator set history is missing for block height " +
            std::to_string(blockIndex) + "."
        );
    }

    const core::ValidatorRegistry& finalizingValidatorSet =
        runtime.validatorSetHistory().setAt(blockIndex);

    // Group PRECOMMIT votes by authenticated reason so a minority of
    // Byzantine votes with a conflicting reason cannot stall QC assembly.
    std::map<VoteReason, std::vector<ValidatorVoteRecord>> votesByReason;
    for (const auto& v : allVotes) {
        if (v.decision() == ValidatorVoteDecision::PRECOMMIT) {
            votesByReason[v.reason()].push_back(v);
        }
    }

    std::vector<ValidatorVoteRecord> certificateVotes;
    std::uint64_t bestGroupWeight = 0;
    for (const auto& [reason, groupVotes] : votesByReason) {
        (void)reason;
        std::set<std::string> seenAddresses;
        std::uint64_t groupWeight = 0;
        for (const auto& v : groupVotes) {
            if (!seenAddresses.insert(v.validatorAddress()).second) {
                continue;
            }
            const core::ValidatorRegistryEntry* entry =
                finalizingValidatorSet.entryForAddress(v.validatorAddress());
            if (entry != nullptr && entry->eligibleForConsensus()) {
                groupWeight += entry->consensusWeight();
            }
        }
        if (certificateVotes.empty() || groupWeight > bestGroupWeight) {
            bestGroupWeight = groupWeight;
            certificateVotes = groupVotes;
        }
    }

    const QuorumCertificateBuildResult qcResult =
        QuorumCertificateBuilder::buildFromVotes(
            blockIndex,
            blockHash,
            previousHash,
            round,
            certificateVotes,
            finalizingValidatorSet,
            policy,
            provider,
            runtime.config().genesisConfig().networkParameters()
                .quorumThresholdNumerator(),
            runtime.config().genesisConfig().networkParameters()
                .quorumThresholdDenominator()
        );

    if (!qcResult.certified()) {
        return BlockFinalizationPhaseResult::notEnoughVotes();
    }

    const node::RuntimeBlockPipelineResult commitResult =
        node::RuntimeBlockPipeline::commitCertifiedBlock(
        runtime,
        block,
        qcResult.certificate(),
        now,
        directoryConfig
    );

    if (!commitResult.finalized()) {
        return BlockFinalizationPhaseResult::failed(commitResult.reason());
    }

    return BlockFinalizationPhaseResult::ok(
        commitResult.finalizedRecord(),
        commitResult.maintenancePending() ? commitResult.reason() : std::string{}
    );
}

} // namespace nodo::consensus
