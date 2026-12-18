#include "node/consensus/BlockProposalPhase.hpp"

#include "node/SignedBlockProposalMessage.hpp"
#include "p2p/NetworkEnvelope.hpp"

namespace nodo::consensus {

BlockProposalResult BlockProposalPhase::propose(
    const core::Block &block, const std::string &proposerAddress,
    std::uint64_t round, std::int64_t now, const crypto::Signer &signer,
    p2p::GossipMesh &gossip, const crypto::SignatureProvider &provider,
    const ProposalJustification &justification) {
  (void)provider;
  if (!block.isValid(false)) {
    return BlockProposalResult::skipped("Block is structurally invalid.");
  }

  try {
    const std::string payload =
        node::SignedBlockProposalMessage::makeHeader(
            block, proposerAddress, round, now, gossip.config().genesisId(),
            justification).signingPayload();
    const crypto::SignatureBundle bundle = signer.signValidatorPayload(
        payload, block.index(), round, block.hash().toHex(),
        crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);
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
  } catch (...) {
    return BlockProposalResult::skipped(
        "Exception during proposal signing or broadcast.");
  }
}

} // namespace nodo::consensus
