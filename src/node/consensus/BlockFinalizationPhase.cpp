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

std::vector<ValidatorVoteRecord> BlockFinalizationPhase::precommitQuorum(
    const node::NodeRuntime &runtime, const core::Block &block, std::uint64_t round) {
    const auto blockIndex = block.index();
    const auto &blockHash = block.hash();
    const auto &previousHash = block.previousHash();
    const VotePool& pool =
        runtime.consensusRoundManager().voteCollector().votePool();

    std::vector<ValidatorVoteRecord> allVotes =
        pool.votesForBlock(blockIndex, blockHash, round);

    const core::ValidatorRegistry& finalizingValidatorSet =
        runtime.validatorSetHistory().setAt(blockIndex);

    // Group PRECOMMIT votes by authenticated reason so a minority of
    // Byzantine votes with a conflicting reason cannot stall QC assembly.
    std::map<VoteReason, std::vector<ValidatorVoteRecord>> votesByReason;
    for (const auto& v : allVotes) {
        // A minority signature with the wrong parent or a timestamp before
        // the proposed block cannot disqualify an otherwise valid quorum.
        if (v.decision() == ValidatorVoteDecision::PRECOMMIT &&
            v.previousHash() == previousHash && v.createdAt() >= block.timestamp()) {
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

    const auto &network = runtime.config().genesisConfig().networkParameters();
    if (bestGroupWeight < QuorumCertificateBuilder::requiredVotingWeight(
                              finalizingValidatorSet.totalConsensusWeight(),
                              network.quorumThresholdNumerator(),
                              network.quorumThresholdDenominator())) {
        return {};
    }
    return certificateVotes;
}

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
    const node::NodeDataDirectoryConfig* directoryConfig,
    const QuorumCertificate* observed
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

    if (!runtime.validatorSetHistory().hasSet(blockIndex)) {
        return BlockFinalizationPhaseResult::failed(
            "Validator set history is missing for block height " +
            std::to_string(blockIndex) + "."
        );
    }

    // Both the assembled QC and the proof received separately from the
    // proposal must pass the same historical authentication and execution.
    const auto commit = [&](const QuorumCertificate &certificate) {
        const auto commitResult = node::RuntimeBlockPipeline::commitCertifiedBlock(
            runtime, block, certificate, now, directoryConfig);

        if (!commitResult.finalized()) {
            return BlockFinalizationPhaseResult::failed(commitResult.reason());
        }

        return BlockFinalizationPhaseResult::ok(
            commitResult.finalizedRecord(),
            commitResult.maintenancePending() ? commitResult.reason() : std::string{}
        );
    };
    if (observed) return commit(*observed);

    const auto certificateVotes = precommitQuorum(runtime, block, round);
    if (certificateVotes.empty()) return BlockFinalizationPhaseResult::notEnoughVotes();
    const auto &network = runtime.config().genesisConfig().networkParameters();
    const auto &finalizingValidatorSet = runtime.validatorSetHistory().setAt(blockIndex);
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
            network.quorumThresholdNumerator(),
            network.quorumThresholdDenominator()
        );

    if (!qcResult.certified()) {
        return BlockFinalizationPhaseResult::notEnoughVotes();
    }

    return commit(qcResult.certificate());
}

} // namespace nodo::consensus
