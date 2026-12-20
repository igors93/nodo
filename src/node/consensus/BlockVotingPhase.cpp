#include "node/consensus/BlockVotingPhase.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/consensus/BlockSigningValidation.hpp"

#include "consensus/ValidatorVoteBuilder.hpp"
#include "consensus/NetworkVoteCollector.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "p2p/NetworkEnvelope.hpp"

#include <stdexcept>

namespace nodo::consensus {

namespace {

core::ValidatorRegistry validatorSetForBlock(
    const node::NodeRuntime& runtime,
    const core::Block& block
) {
    if (runtime.persistentChainStore()) {
        throw std::runtime_error("Disk-backed votes require a durable vote reservation.");
    }
    if (!isActiveConsensusHeight(runtime, block.index()) ||
        !runtime.blockchain().canAppendBlock(block)) {
        throw std::runtime_error("Vote candidate does not extend the finalized tip.");
    }
    if (!runtime.validatorSetHistory().hasSet(block.index())) {
        throw std::runtime_error(
            "Validator set history is missing for vote height."
        );
    }
    requireSignableBlock(runtime, block);
    return runtime.validatorSetHistory().setAt(block.index());
}

} // namespace

VoteCastResult BlockVotingPhase::submitAndBroadcastSignedVote(
    node::NodeRuntime& runtime,
    const ValidatorVoteRecord& vote,
    std::int64_t now,
    p2p::GossipMesh& gossip
) {
    try {
        if (!isActiveConsensusHeight(runtime, vote.blockIndex())) {
            return VoteCastResult::failed("Vote is outside the active consensus height.");
        }
        const VoteCollectResult collected = runtime.submitConsensusVote(vote);
        if (!collected.accepted() &&
            collected.status() != VoteCollectStatus::REJECTED_REPLAY) {
            return VoteCastResult::failed(
                validatorVoteDecisionToString(vote.decision()) +
                " rejected by VotePool: " + collected.reason()
            );
        }

        const std::string encoded = vote.encode();
        gossip.broadcast(p2p::NetworkMessageType::VOTE_ANNOUNCE,  encoded, now);
        gossip.broadcast(p2p::NetworkMessageType::VALIDATOR_VOTE, encoded, now);

        return VoteCastResult::ok();
    } catch (const std::exception& e) {
        return VoteCastResult::failed(
            std::string("Exception during signed vote broadcast: ") + e.what()
        );
    }
}

VoteCastResult BlockVotingPhase::castPrevote(
    node::NodeRuntime&    runtime,
    const core::Block&    block,
    std::uint64_t         round,
    std::int64_t          now,
    const crypto::Signer& signer,
    p2p::GossipMesh&      gossip
) {
    try {
        ValidatorVoteRecord prevote = ValidatorVoteBuilder::buildPrevote(
            validatorSetForBlock(runtime, block),
            block,
            round,
            now,
            signer
        );

        return submitAndBroadcastSignedVote(runtime, prevote, now, gossip);
    } catch (const std::exception& e) {
        return VoteCastResult::failed(
            std::string("Exception during PREVOTE: ") + e.what()
        );
    }
}

VoteCastResult BlockVotingPhase::castPrecommit(
    node::NodeRuntime&    runtime,
    const core::Block&    block,
    std::uint64_t         round,
    std::int64_t          now,
    const crypto::Signer& signer,
    p2p::GossipMesh&      gossip
) {
    try {
        ValidatorVoteRecord precommit = ValidatorVoteBuilder::buildPrecommit(
            validatorSetForBlock(runtime, block),
            block,
            round,
            now,
            signer
        );

        return submitAndBroadcastSignedVote(runtime, precommit, now, gossip);
    } catch (const std::exception& e) {
        return VoteCastResult::failed(
            std::string("Exception during PRECOMMIT: ") + e.what()
        );
    }
}

} // namespace nodo::consensus
