#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/consensus/BlockSigningValidation.hpp"

#include "node/SignedBlockProposalMessage.hpp"
#include "node/NodeRuntime.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "p2p/NetworkEnvelope.hpp"

namespace nodo::consensus {

BlockProposalResult BlockProposalPhase::propose(
    const node::NodeRuntime &runtime, const core::Block &block,
    const std::string &proposerAddress,
    std::uint64_t round, std::int64_t now, const crypto::Signer &signer,
    p2p::GossipMesh &gossip, const crypto::SignatureProvider &provider,
    const ProposalJustification &justification) {
  try {
    const auto &genesis = runtime.config().genesisConfig();
    const auto &params = genesis.networkParameters();
    const auto &state = runtime.consensusRoundManager().currentState();
    const auto crypto = crypto::ProtocolCryptoContext::fromNetworkName(params.networkName());
    if (!runtime.isRunning() || !crypto.isValid() || params.isHistoricalReplay() ||
        gossip.config().genesisId() != genesis.deterministicId() ||
        gossip.config().chainId() != params.chainId() ||
        gossip.config().networkId() != params.networkName() ||
        round != state.round() || !isActiveConsensusHeight(runtime, block.index()) ||
        !runtime.validatorSetHistory().hasSet(block.index()) ||
        !runtime.blockchain().canAppendBlock(block)) {
      return BlockProposalResult::skipped("Proposal context differs from the active chain.");
    }
    const auto &set = runtime.validatorSetHistory().setAt(block.index());
    if (signer.address() != proposerAddress ||
        ProposerSchedule::selectProposer(set, params.chainId(), block.index(), round) != proposerAddress ||
        !justification.validFor(block.header(), round, set, crypto.policy(), provider)) {
      return BlockProposalResult::skipped("Unauthorized proposer or invalid PREVOTE certificate.");
    }
    requireSignableBlock(runtime, block);
    const auto header =
        node::SignedBlockProposalMessage::makeHeader(
            block, proposerAddress, round, now, gossip.config().genesisId(),
            justification);
    const crypto::SignatureBundle bundle = signer.signValidatorProposal(header);
    const node::SignedBlockProposalMessage proposal =
        node::SignedBlockProposalMessage::fromSignatureBundle(
            block, proposerAddress, signer.keyPair().publicKey(), round, now,
            bundle, gossip.config().genesisId(), justification);

    if (!proposal.isValid()) {
      return BlockProposalResult::skipped("Signed proposal failed validation.");
    }

    gossip.broadcast(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                     proposal.encode(), now);

    return BlockProposalResult::ok(proposal.encode());
  } catch (const std::exception &error) {
    return BlockProposalResult::skipped(error.what());
  } catch (...) {
    return BlockProposalResult::skipped(
        "Exception during proposal signing or broadcast.");
  }
}

} // namespace nodo::consensus
