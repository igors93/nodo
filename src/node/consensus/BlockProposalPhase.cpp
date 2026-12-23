#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/consensus/BlockSigningValidation.hpp"
#include "node/consensus/DurableVote.hpp"

#include "node/CertifiedBlockAlarm.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/NodeRuntime.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "p2p/NetworkEnvelope.hpp"
#include "storage/HistoryWriteLock.hpp"

#include <optional>

namespace nodo::consensus {

BlockProposalResult BlockProposalPhase::propose(
    const node::NodeRuntime &runtime, const core::Block &block,
    const std::string &proposerAddress,
    std::uint64_t round, std::int64_t now, const crypto::Signer &signer,
    p2p::GossipMesh &gossip, const crypto::SignatureProvider &provider,
    const ProposalJustification &justification,
    const node::NodeDataDirectoryConfig *directory) {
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
    // Both the daemon and embedded proposal callers must hold the same
    // writer lock from the alarm and vote-slot checks through signing.
    std::optional<storage::HistoryWriteLock> writer;
    std::optional<node::NodeDataDirectoryConfig> inferred;
    if (directory || runtime.persistentChainStore()) {
      try {
        if (!directory) {
          inferred = node::CertifiedBlockAlarm::directoryFor(runtime);
          if (!inferred)
            return BlockProposalResult::blocked("Missing persistent signing directory.");
          directory = &*inferred;
        }
        writer.emplace(directory->rootPath());
        requirePublishedTip(runtime, *directory);
        std::optional<ConsensusRecoveryStore::VoteIntent> pending;
        const auto stored = ConsensusRecoveryStore::load(directory->consensusRecoveryPath(), &pending);
        if (!stored || stored->height() != block.index() || stored->round() != round ||
            stored->proposerAddress() != proposerAddress ||
            stored->roundStartedAt() != state.roundStartedAt()) {
          return BlockProposalResult::blocked("Unreconciled consensus round.");
        }
        // A different locked block can be proposed only with the same
        // certificate a locked recipient needs: lockedRound < certificate
        // round < proposal round.
        if (pending ||
            (stored->votedPrevote() && !stored->persistedPrevote()->isNil() &&
             stored->persistedPrevote()->blockHash() != block.hash()) ||
            (stored->lockedBlockHash() && stored->lockedBlockHash() != block.hash() &&
             !ProposalJustification::permitsUnlock(justification, stored->lockedRound(),
                                                   block.header(), round, set,
                                                   crypto.policy(), provider))) {
          return BlockProposalResult::skipped("Proposal conflicts with durable vote slots.");
        }
      } catch (const std::exception &error) {
        return BlockProposalResult::blocked(error.what());
      }
    }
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

BlockProposalResult BlockProposalPhase::proposeRound(
    const node::NodeRuntime &runtime, const std::optional<ValidValue> &validValue,
    const std::function<std::optional<core::Block>()> &produce,
    const std::string &proposerAddress, std::uint64_t round, std::int64_t proposedAt,
    const crypto::Signer &signer, p2p::GossipMesh &gossip,
    const crypto::SignatureProvider &provider,
    const node::NodeDataDirectoryConfig *directory) {
  if (validValue) {
    // Never fall back to a fresh block: refusing the proof here means the
    // proof or the round is stale, and a fresh value could not be safer.
    if (validValue->round >= round) {
      return BlockProposalResult::skipped("Valid value is not from an earlier round.");
    }
    return propose(runtime, validValue->block, proposerAddress, round, proposedAt,
                   signer, gossip, provider, validValue->justification(), directory);
  }
  std::optional<core::Block> fresh;
  try {
    fresh = produce ? produce() : std::nullopt;
  } catch (const std::exception &error) {
    return BlockProposalResult::skipped(error.what());
  }
  if (!fresh) {
    return BlockProposalResult::skipped("No candidate block is available.");
  }
  return propose(runtime, *fresh, proposerAddress, round, proposedAt, signer, gossip,
                 provider, ProposalJustification::none(), directory);
}

} // namespace nodo::consensus
