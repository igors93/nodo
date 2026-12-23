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
#include "crypto/SigningGuard.hpp"
#include "p2p/NetworkEnvelope.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"

#include <charconv>
#include <optional>
#include <system_error>

namespace nodo::consensus {

namespace {

constexpr auto kOwnProposalSchema = "NODO_CONSENSUS_OWN_PROPOSAL_V1";
// A 4 MiB block and a certificate of the largest set, both in hex.
constexpr std::size_t kOwnProposalLimit = 12 * 1024 * 1024;

template <typename Integer>
Integer parseInteger(const std::string &text) {
  Integer value{};
  const auto end = text.data() + text.size();
  const auto result = std::from_chars(text.data(), end, value);
  if (text.empty() || result.ec != std::errc{} || result.ptr != end ||
      std::to_string(value) != text) {
    throw std::invalid_argument("Invalid number in the proposal journal.");
  }
  return value;
}

std::string encodeOwnProposal(const OwnProposal &proposal) {
  auto content = serialization::KeyValueFileCodec::serialize(
      kOwnProposalSchema,
      {{"height", std::to_string(proposal.block.index())},
       {"round", std::to_string(proposal.round)},
       {"proposer", proposal.proposer},
       {"proposedAt", std::to_string(proposal.proposedAt)},
       {"genesisId", proposal.genesisId.toHex()},
       {"justification",
        serialization::KeyValueFileCodec::bytesText(proposal.justification.encode())},
       {"block", serialization::KeyValueFileCodec::bytesText(proposal.block.encode())}});
  if (content.size() > kOwnProposalLimit) {
    throw std::length_error("Own proposal exceeds its journal limit.");
  }
  return content;
}

} // namespace

std::filesystem::path BlockProposalPhase::ownProposalPath(
    const node::NodeDataDirectoryConfig &directory) {
  return directory.consensusRecoveryPath().string() + ".proposal";
}

std::optional<OwnProposal> BlockProposalPhase::loadOwnProposal(
    const node::NodeDataDirectoryConfig &directory) {
  const auto path = ownProposalPath(directory);
  std::error_code error;
  const auto status = std::filesystem::symlink_status(path, error);
  if (error && error != std::errc::no_such_file_or_directory) {
    throw std::runtime_error("Cannot inspect the proposal journal: " + error.message());
  }
  if (!std::filesystem::exists(status)) {
    return std::nullopt;
  }
  if (!std::filesystem::is_regular_file(status) ||
      std::filesystem::file_size(path) > kOwnProposalLimit) {
    throw std::runtime_error("The proposal journal is not a regular file.");
  }
  const auto content = storage::AtomicFile::readTextFile(path);
  const auto doc = serialization::KeyValueFileCodec::parse(content, kOwnProposalSchema);
  doc.requireOnlyFields(
      {"height", "round", "proposer", "proposedAt", "genesisId", "justification", "block"});
  OwnProposal proposal{parseInteger<std::uint64_t>(doc.requireField("round")),
                       doc.requireField("proposer"),
                       parseInteger<std::int64_t>(doc.requireField("proposedAt")),
                       doc.requireHash("genesisId"),
                       ProposalJustification::decode(doc.requireBytes("justification")),
                       core::Block::decode(doc.requireBytes("block"))};
  if (parseInteger<std::uint64_t>(doc.requireField("height")) != proposal.block.index() ||
      encodeOwnProposal(proposal) != content) {
    throw std::runtime_error("The proposal journal is not canonical.");
  }
  return proposal;
}

BlockProposalResult BlockProposalPhase::propose(
    const node::NodeRuntime &runtime, const core::Block &requested,
    const std::string &proposerAddress,
    std::uint64_t round, std::int64_t now, const crypto::Signer &signer,
    p2p::GossipMesh &gossip, const crypto::SignatureProvider &provider,
    const ProposalJustification &requestedJustification,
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
        round != state.round() || !isActiveConsensusHeight(runtime, requested.index()) ||
        !runtime.validatorSetHistory().hasSet(requested.index())) {
      return BlockProposalResult::skipped("Proposal context differs from the active chain.");
    }
    const auto &set = runtime.validatorSetHistory().setAt(requested.index());
    if (signer.address() != proposerAddress ||
        ProposerSchedule::selectProposer(set, params.chainId(), requested.index(), round) !=
            proposerAddress) {
      return BlockProposalResult::skipped("Unauthorized proposer or invalid PREVOTE certificate.");
    }
    // The content to sign. A proposal journaled earlier in this round
    // replaces the request, so a retry signs the same header (roadmap 4.3).
    OwnProposal content{round, proposerAddress, now, genesis.deterministicId(),
                        requestedJustification, requested};
    bool journaled = false;
    // Both the daemon and embedded proposal callers must hold the same
    // writer lock from the alarm and vote-slot checks through signing.
    std::optional<storage::HistoryWriteLock> writer;
    std::optional<node::NodeDataDirectoryConfig> inferred;
    std::optional<ConsensusRoundState> stored;
    std::optional<ConsensusRecoveryStore::VoteIntent> pending;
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
        stored = ConsensusRecoveryStore::load(directory->consensusRecoveryPath(), &pending);
        if (!stored || stored->height() != requested.index() || stored->round() != round ||
            stored->proposerAddress() != proposerAddress ||
            stored->roundStartedAt() != state.roundStartedAt()) {
          return BlockProposalResult::blocked("Unreconciled consensus round.");
        }
        if (const auto earlier = loadOwnProposal(*directory);
            earlier && earlier->block.index() == requested.index() && earlier->round == round &&
            earlier->proposer == proposerAddress && earlier->genesisId == content.genesisId) {
          content = *earlier;
          journaled = true;
        }
      } catch (const std::exception &error) {
        return BlockProposalResult::blocked(error.what());
      }
    }
    const auto &block = content.block;
    const auto &justification = content.justification;
    if (!runtime.blockchain().canAppendBlock(block) ||
        !justification.validFor(block.header(), round, set, crypto.policy(), provider)) {
      return BlockProposalResult::skipped("Unauthorized proposer or invalid PREVOTE certificate.");
    }
    requireSignableBlock(runtime, block);
    // A different locked block can be proposed only with the same
    // certificate a locked recipient needs: lockedRound < certificate
    // round < proposal round.
    if (stored &&
        (pending ||
         (stored->votedPrevote() && !stored->persistedPrevote()->isNil() &&
          stored->persistedPrevote()->blockHash() != block.hash()) ||
         (stored->lockedBlockHash() && stored->lockedBlockHash() != block.hash() &&
          !ProposalJustification::permitsUnlock(justification, stored->lockedRound(),
                                                block.header(), round, set,
                                                crypto.policy(), provider)))) {
      return BlockProposalResult::skipped("Proposal conflicts with durable vote slots.");
    }
    // The unsigned proposal is durable before any signature exists.
    if (directory && !journaled) {
      try {
        storage::AtomicFile::writeTextFile(ownProposalPath(*directory),
                                           encodeOwnProposal(content));
      } catch (const std::exception &error) {
        return BlockProposalResult::blocked(std::string("Cannot journal the proposal: ") +
                                            error.what());
      }
    }
    const auto header =
        node::SignedBlockProposalMessage::makeHeader(
            block, proposerAddress, round, content.proposedAt, content.genesisId,
            justification);
    crypto::SignatureBundle bundle;
    try {
      bundle = signer.signValidatorProposal(header);
    } catch (const crypto::SigningGuardRefusal &refusal) {
      // Another signature already holds this round, or the guard cannot
      // decide. Never sign a substitute.
      return BlockProposalResult::blocked(refusal.what());
    }
    const node::SignedBlockProposalMessage proposal =
        node::SignedBlockProposalMessage::fromSignatureBundle(
            block, proposerAddress, signer.keyPair().publicKey(), round, content.proposedAt,
            bundle, content.genesisId, justification);

    if (!proposal.isValid()) {
      return BlockProposalResult::skipped("Signed proposal failed validation.");
    }

    const auto sent = gossip.broadcast(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                       proposal.encode(), now);

    return BlockProposalResult::ok(proposal.encode(), sent.acceptedCount());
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
  // After a restart the proposal journaled in this round is signed again.
  // It needs neither the valid value nor a transaction to rebuild.
  if (directory) {
    try {
      if (const auto earlier = loadOwnProposal(*directory);
          earlier && earlier->round == round && earlier->proposer == proposerAddress &&
          isActiveConsensusHeight(runtime, earlier->block.index())) {
        return propose(runtime, earlier->block, proposerAddress, round, earlier->proposedAt,
                       signer, gossip, provider, earlier->justification, directory);
      }
    } catch (const std::exception &error) {
      return BlockProposalResult::blocked(error.what());
    }
  }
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
