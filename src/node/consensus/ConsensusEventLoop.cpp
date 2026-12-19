#include "node/consensus/ConsensusEventLoop.hpp"

#include "core/ProtocolLimits.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposalJustification.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/BlockStateTransitionValidator.hpp"
#include "crypto/Hex.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/ChainSyncMessages.hpp"
#include "node/DoubleVoteDetector.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/SlashingEvidenceMessages.hpp"
#include "node/VerifiedSlashingEvidenceAdmission.hpp"
#include "p2p/NetworkEnvelope.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <set>
#include <stdexcept>
#include <thread>

namespace nodo::consensus {

namespace {

std::int64_t effectiveMinimumFee(const node::NodeRuntime &runtime) {
  const std::uint64_t raw = runtime.effectiveMinimumFeeRawUnits();
  if (raw >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    return std::numeric_limits<std::int64_t>::max();
  }
  return static_cast<std::int64_t>(raw);
}

} // namespace

ConsensusEventLoop::ConsensusEventLoop(
    node::NodeRuntime &runtime, p2p::GossipMesh &gossip,
    p2p::GossipInbox &validatedInbox, const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider)
    : m_runtime(runtime), m_gossip(gossip), m_validatedInbox(validatedInbox),
      m_policy(policy), m_provider(provider) {}

ConsensusEventLoop::~ConsensusEventLoop() {}

void ConsensusEventLoop::setFinalizedCallback(FinalizedCallback cb) {
  m_onFinalized = std::move(cb);
}

void ConsensusEventLoop::setBlockProducerCallback(BlockProducerCallback cb) {
  m_blockProducer = std::move(cb);
}

void ConsensusEventLoop::setLocalValidatorAddress(const std::string &address) {
  m_localValidatorAddress = address;
}

void ConsensusEventLoop::setLocalSigner(const crypto::Signer *signer) {
  m_localSigner = signer;
}

void ConsensusEventLoop::setEvidencePool(EvidencePool *pool) {
  m_evidencePool = pool;
}

void ConsensusEventLoop::setRecoveryPath(std::filesystem::path path) {
  m_recoveryPath = std::move(path);
}

void ConsensusEventLoop::setDataDirectoryConfig(
    const node::NodeDataDirectoryConfig *directoryConfig) {
  m_dataDirectoryConfig = directoryConfig;
}

void ConsensusEventLoop::loadFromRecoveryState(
    const ConsensusRoundState &state) {
  m_lockedBlock = state.lockedBlockHash();
  m_lockedRound = state.lockedRound();
  m_votedPrevote = state.votedPrevote();
  m_votedPrecommit = state.votedPrecommit();
  m_persistedPrevote = state.persistedPrevote();
  m_persistedPrecommit = state.persistedPrecommit();
  m_rebroadcastedPrevote = false;
  m_rebroadcastedPrecommit = false;
  m_lastProcessedHeight = state.height();
}

bool ConsensusEventLoop::isRunning() const { return m_runtime.isRunning(); }

ConsensusTickResult ConsensusEventLoop::tick(std::int64_t now) {
  ConsensusTickResult result = drainVotesAndCollect(now);

  if (m_runtime.blockchain().empty())
    return result;

  // BLOCK_PROPOSAL is consensus input. Keeping proposal admission on this
  // thread prevents the daemon from mutating the canonical chain concurrently.
  processBlockProposals(result, now);

  const auto &state = m_runtime.consensusRoundManager().currentState();
  const std::uint64_t height = state.height();
  const std::uint64_t round = state.round();

  if (!m_runtime.validatorSetHistory().hasSet(height)) {
    result.errorMessage =
        "Validator set history is missing for consensus height " +
        std::to_string(height) + ".";
    return result;
  }
  const core::ValidatorRegistry &validators =
      m_runtime.validatorSetHistory().setAt(height);
  sizeVoteRateLimitForRelay(validators.size());

  // After a restart, the recovery store sets m_lastProcessedHeight to the
  // height at which we last voted. If the finalization registry shows that
  // height already finalized, clear lock/vote flags so the next height starts
  // clean.
  if (height > m_lastProcessedHeight &&
      m_runtime.finalizationRegistry().hasFinalizedHeight(
          m_lastProcessedHeight > 0 ? m_lastProcessedHeight : height)) {
    m_lastProcessedHeight = height;
    m_lockedBlock.reset();
    m_lockedRound = 0;
    m_votedPrevote = false;
    m_votedPrecommit = false;
    m_persistedPrevote.reset();
    m_persistedPrecommit.reset();
    m_rebroadcastedPrevote = false;
    m_rebroadcastedPrecommit = false;
    m_producedThisRound = false;
    m_pendingCandidate.reset();
  } else if (m_lastProcessedHeight == 0 && height > 0) {
    m_lastProcessedHeight = height;
  }

  // -------------------------------------------------------------------------
  // PHASE 2 (PROPOSAL) - HANDLED BY NODE DAEMON
  //
  // The node daemon is responsible for checking if this node is the proposer
  // and initiating block production. Proposals (including our own via loopback)
  // are processed via processBlockProposals().
  // -------------------------------------------------------------------------

  const auto &params = m_runtime.config().genesisConfig().networkParameters();
  const std::int64_t elapsedMs = (now - state.roundStartedAt()) * 1000;

  // A missing proposal must not bypass the timeout check; otherwise an
  // offline proposer would permanently stall this height.
  if (!m_pendingCandidate.has_value() ||
      m_pendingCandidate->blockIndex() != height ||
      m_pendingCandidate->round() != round) {

    if (elapsedMs >= static_cast<std::int64_t>(params.proposalTimeoutMs()) &&
        !m_votedPrevote && m_localSigner &&
        validators.isEligibleForConsensus(m_localSigner->address())) {
      const auto nilVote = m_localSigner->signValidatorVote(
          height, std::nullopt, std::nullopt, round, ValidatorVoteDecision::PREVOTE,
          now);
      m_runtime.submitConsensusVote(nilVote);
      m_persistedPrevote = nilVote;
      saveRecoveryState();
      m_votedPrevote = true;
    }

    if (m_votedPrevote && !m_votedPrecommit &&
        elapsedMs >= static_cast<std::int64_t>(params.proposalTimeoutMs() +
                                               params.prevoteTimeoutMs())) {
      if (m_localSigner &&
          validators.isEligibleForConsensus(m_localSigner->address())) {
        const auto nilPrecommit = m_localSigner->signValidatorVote(
            height, std::nullopt, std::nullopt, round, ValidatorVoteDecision::PRECOMMIT,
            now);
        m_runtime.submitConsensusVote(nilPrecommit);
        m_persistedPrecommit = nilPrecommit;
        saveRecoveryState();
        m_votedPrecommit = true;
      }
    }

    advanceRoundIfTimedOut(now, result);
    return result;
  }

  const core::Block &candidate = m_pendingCandidate->block();
  const crypto::Hash256 &blockHash = candidate.hash();
  const crypto::Hash256 &prevHash = candidate.previousHash();

  rebroadcastPersistedVotesForCandidate(candidate, round, now, result);

  // Count accumulated prevotes for the current block.
  const VotePool &pool =
      m_runtime.consensusRoundManager().voteCollector().votePool();
  std::vector<ValidatorVoteRecord> currentVotes =
      pool.votesForBlock(height, blockHash, round);

  std::uint64_t prevoteWeight = 0;
  std::set<std::string> prevoteVoters;
  for (const auto &v : currentVotes) {
    if (v.decision() == ValidatorVoteDecision::PREVOTE &&
        prevoteVoters.insert(v.validatorAddress()).second) {
      const std::uint64_t voterWeight =
          validators.consensusWeightFor(v.validatorAddress());
      if (std::numeric_limits<std::uint64_t>::max() - prevoteWeight <
          voterWeight) {
        throw std::overflow_error("Prevote weight overflow.");
      }
      prevoteWeight += voterWeight;
    }
  }

  const std::uint64_t totalVotingWeight = validators.totalConsensusWeight();
  if (totalVotingWeight == 0) {
    result.errorMessage = "No weighted validators are available for consensus.";
    return result;
  }
  const std::uint64_t requiredWeight =
      QuorumCertificateBuilder::requiredVotingWeight(
          totalVotingWeight,
          m_runtime.config()
              .genesisConfig()
              .networkParameters()
              .quorumThresholdNumerator(),
          m_runtime.config()
              .genesisConfig()
              .networkParameters()
              .quorumThresholdDenominator());

  // -------------------------------------------------------------------------
  // A (PREVOTE)
  //
  // Cast a PREVOTE if:
  //   - We have not already voted at this height/round.
  //   - We are an active validator.
  //   - The block is safe to vote for (no conflicting lock from a prior round).
  // -------------------------------------------------------------------------
  if (!m_votedPrevote && m_localSigner &&
      validators.isEligibleForConsensus(m_localSigner->address())) {

    bool safeToVote = false;
    if (!m_lockedBlock.has_value() || blockHash == *m_lockedBlock) {
      safeToVote = true;
    } else if (round > m_lockedRound) {
      // A locked validator may only switch its vote to a different block if
      // the proposal proves — via a real, cryptographically verified
      // QuorumCertificate for a round strictly after the lock — that
      // 2/3+ voting weight already prevoted for this exact block. See
      // ProposalJustification::permitsUnlock for the full rule and its
      // dedicated tests in tests/consensus/ConsensusLockUnlockTests.cpp.
      safeToVote = ProposalJustification::permitsUnlock(
          m_pendingCandidate->justification(), m_lockedRound,
          candidate.header(), round, validators, m_policy, m_provider);
    }

    if (safeToVote) {
      try {
        m_persistedPrevote = ValidatorVoteBuilder::buildPrevote(
            validators, candidate, round, now, *m_localSigner);
      } catch (const std::exception &e) {
        result.errorMessage =
            std::string("Unable to build PREVOTE: ") + e.what();
        return result;
      }

      if (!saveRecoveryState()) {
        m_persistedPrevote.reset();
        result.errorMessage =
            "Unable to persist signed PREVOTE; vote was not exposed.";
      } else {
        m_votedPrevote = true;
        const VoteCastResult prevoteResult =
            BlockVotingPhase::submitAndBroadcastSignedVote(
                m_runtime, *m_persistedPrevote, now, m_gossip);
        if (prevoteResult.cast()) {
          m_rebroadcastedPrevote = true;
          const std::uint64_t ownWeight =
              validators.consensusWeightFor(m_localSigner->address());
          if (std::numeric_limits<std::uint64_t>::max() - prevoteWeight <
              ownWeight) {
            throw std::overflow_error("Prevote weight overflow.");
          }
          prevoteWeight += ownWeight;
        }
      }
    }
  } else if (!m_votedPrevote && m_localSigner &&
             elapsedMs >=
                 static_cast<std::int64_t>(params.proposalTimeoutMs())) {
    if (validators.isEligibleForConsensus(m_localSigner->address())) {
      const auto nilVote = m_localSigner->signValidatorVote(
          height, std::nullopt, std::nullopt, round, ValidatorVoteDecision::PREVOTE,
          now);
      const VoteCastResult prevoteResult =
          BlockVotingPhase::submitAndBroadcastSignedVote(m_runtime, nilVote,
                                                         now, m_gossip);
      if (prevoteResult.cast()) {
        m_persistedPrevote = nilVote;
        saveRecoveryState();
        m_votedPrevote = true;
      }
    }
  }

  // -------------------------------------------------------------------------
  // B (PRECOMMIT)
  //
  // Cast a PRECOMMIT once the PREVOTE quorum threshold is reached.
  // This locks this validator to the block at (blockHash, round).
  // -------------------------------------------------------------------------
  if (m_votedPrevote && !m_votedPrecommit && m_localSigner &&
      validators.isEligibleForConsensus(m_localSigner->address())) {

    if (prevoteWeight >= requiredWeight) {
      const std::optional<crypto::Hash256> previousLockedBlock = m_lockedBlock;
      const std::uint64_t previousLockedRound = m_lockedRound;
      m_lockedBlock = blockHash;
      m_lockedRound = round;

      try {
        m_persistedPrecommit = ValidatorVoteBuilder::buildPrecommit(
            validators, candidate, round, now, *m_localSigner);
      } catch (const std::exception &e) {
        m_lockedBlock = previousLockedBlock;
        m_lockedRound = previousLockedRound;
        result.errorMessage =
            std::string("Unable to build PRECOMMIT: ") + e.what();
        return result;
      }

      if (!saveRecoveryState()) {
        m_lockedBlock = previousLockedBlock;
        m_lockedRound = previousLockedRound;
        m_persistedPrecommit.reset();
        result.errorMessage =
            "Unable to persist signed PRECOMMIT; vote was not exposed.";
      } else {
        m_votedPrecommit = true;
        const VoteCastResult precommitResult =
            BlockVotingPhase::submitAndBroadcastSignedVote(
                m_runtime, *m_persistedPrecommit, now, m_gossip);
        if (precommitResult.cast()) {
          m_rebroadcastedPrecommit = true;
        } else {
          result.errorMessage = precommitResult.reason();
        }
      }
    }
  } else if (!m_votedPrecommit && m_localSigner &&
             elapsedMs >=
                 static_cast<std::int64_t>(params.proposalTimeoutMs() +
                                           params.prevoteTimeoutMs())) {
    if (validators.isEligibleForConsensus(m_localSigner->address())) {
      const auto nilPrecommit = m_localSigner->signValidatorVote(
          height, std::nullopt, std::nullopt, round, ValidatorVoteDecision::PRECOMMIT,
          now);
      const VoteCastResult precommitResult =
          BlockVotingPhase::submitAndBroadcastSignedVote(
              m_runtime, nilPrecommit, now, m_gossip);
      if (precommitResult.cast()) {
        m_persistedPrecommit = nilPrecommit;
        saveRecoveryState();
        m_votedPrecommit = true;
      }
    }
  }

  // -------------------------------------------------------------------------
  // (FINALIZATION)
  //
  // Attempt to assemble a QuorumCertificate and finalize the block.
  // On success:
  //   - Broadcast the FinalizedBlockRecord to peers.
  //   - Advance the consensus round manager to the next height.
  //   - Reset per-height lock/vote state.
  //   - Invoke the registered notification callback.
  // -------------------------------------------------------------------------
  const BlockFinalizationPhaseResult finResult =
      BlockFinalizationPhase::tryFinalize(
          m_runtime, candidate, height, blockHash, prevHash, round, m_policy,
          m_provider, now, m_dataDirectoryConfig);

  if (finResult.finalized()) {
    result.quorumFormed = true;
    result.blockFinalized = true;
    result.finalizedBlockHash = finResult.record().blockHash();
    result.finalizedHeight = finResult.record().blockIndex();

    // Broadcast the finalized record to lagging peers.
    m_gossip.broadcast(p2p::NetworkMessageType::FINALIZED_BLOCK_ARTIFACT,
                       finResult.record().encode(), now);

    const std::uint64_t nextHeight = height + 1;
    // Reset per-height BFT state.
    m_lastProcessedHeight = nextHeight;
    m_lockedBlock.reset();
    m_lockedRound = 0;
    m_votedPrevote = false;
    m_votedPrecommit = false;
    m_producedThisRound = false;
    m_pendingCandidate.reset();

    // Notify application layer (disk persistence, snapshots, etc.).
    if (m_onFinalized) {
      m_onFinalized(finResult.record());
    }
  }

  advanceRoundIfTimedOut(now, result);

  return result;
}

ConsensusTickResult ConsensusEventLoop::drainVotesAndCollect(std::int64_t now) {
  ConsensusTickResult result;

  drainSlashingEvidence(now, result);

  if (m_evidencePool != nullptr && !m_runtime.blockchain().empty()) {
    const node::SlashingEvidenceSyncResult sync = m_evidenceSync.tick(
        m_gossip, *m_evidencePool,
        m_runtime.consensusRoundManager().currentState().height(),
        m_runtime.validatorSetHistory(), m_policy, m_provider, now);
    result.evidenceAccepted += sync.evidenceAccepted;
    result.evidenceRejected += sync.rejectedMessages;
    result.evidenceRateLimited += sync.rateLimitedMessages;
    result.evidenceSyncRequestsSent += sync.requestsSent;
    result.evidenceSyncResponsesSent += sync.responsesSent;
  }

  const std::array<p2p::NetworkMessageType, 2> voteTypes = {
      p2p::NetworkMessageType::VOTE_ANNOUNCE,
      p2p::NetworkMessageType::VALIDATOR_VOTE};

  for (const auto voteType : voteTypes) {
    const auto voteMessages = m_validatedInbox.drain(voteType);

    for (const auto &envelope : voteMessages) {
      if (envelope.payload().empty())
        continue;

      try {
        ValidatorVoteRecord vote =
            ValidatorVoteRecord::decode(envelope.payload());

        if (!vote.isStructurallyValid(m_policy))
          continue;

        const VoteCollectResult collected = m_runtime.submitConsensusVote(vote);

        if (collected.accepted()) {
          result.votesCollected++;
          // Only a vote the pool newly accepted is relayed: duplicates come
          // back as REJECTED_REPLAY, so each node forwards each vote at most
          // once and relay cycles terminate. Stale, unsigned, ineligible or
          // conflicting votes are never amplified (double votes travel as
          // slashing evidence instead).
          if (relayToPeers(p2p::NetworkMessageType::VALIDATOR_VOTE, envelope,
                           now)) {
            result.votesRelayed++;
          }
        }
      } catch (const std::exception &) {
        continue;
      }
    }
  }

  // Detect double-votes and forward them to the evidence pool for slashing.
  if (m_evidencePool) {
    const VotePool &pool =
        m_runtime.consensusRoundManager().voteCollector().votePool();
    const node::DoubleVoteDetectionResult detected =
        node::DoubleVoteDetector::detect(pool, *m_evidencePool, m_policy, now);
    result.evidenceAccepted += detected.evidenceSubmitted;
    for (const crypto::Hash256 &evidenceId : detected.newEvidenceIds) {
      const DoubleVoteEvidence *evidence =
          m_evidencePool->doubleVoteEvidenceById(evidenceId);
      if (evidence != nullptr) {
        broadcastSlashingEvidence(*evidence, now);
      }
    }
  }

  return result;
}

bool ConsensusEventLoop::relayToPeers(p2p::NetworkMessageType type,
                                      const p2p::NetworkEnvelope &received,
                                      std::int64_t now) {
  if (received.senderNodeId() == m_gossip.config().localNodeId())
    return false;

  return m_gossip
             .broadcastExcept(type, received.payload(), now,
                              received.senderNodeId())
             .acceptedCount() > 0;
}

void ConsensusEventLoop::sizeVoteRateLimitForRelay(
    std::size_t validatorCount) {
  if (validatorCount == m_voteRateLimitValidatorCount)
    return;
  m_voteRateLimitValidatorCount = validatorCount;

  // Without relay a peer sends only its own votes. With relay it forwards at
  // most one copy of every validator's votes, so its legitimate VALIDATOR_VOTE
  // rate is the single-validator budget times the set size.
  const std::uint64_t base = m_gossip.config().maxGossipMessagesPerPeerWindow();
  const std::uint64_t validators =
      std::max<std::uint64_t>(1, static_cast<std::uint64_t>(validatorCount));
  const std::uint64_t cap = std::numeric_limits<std::uint32_t>::max();
  const std::uint64_t scaled =
      base != 0 && validators > cap / base ? cap : base * validators;
  m_gossip.setRateLimitForType(p2p::NetworkMessageType::VALIDATOR_VOTE,
                               static_cast<std::uint32_t>(scaled));
}

void ConsensusEventLoop::drainSlashingEvidence(std::int64_t now,
                                               ConsensusTickResult &result) {
  const auto messages = m_validatedInbox.drain(
      p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE);
  if (messages.empty())
    return;

  if (m_evidencePool == nullptr || m_runtime.blockchain().empty()) {
    result.evidenceRejected += static_cast<std::uint32_t>(messages.size());
    return;
  }

  const std::uint64_t currentHeight =
      m_runtime.consensusRoundManager().currentState().height();
  for (const p2p::NetworkEnvelope &envelope : messages) {
    const node::SlashingEvidenceGossipResult admitted =
        m_evidenceGossipAdmission.admit(
            envelope, m_gossip.config().networkId(),
            m_gossip.config().chainId(), m_gossip.config().genesisId(),
            currentHeight, m_runtime.validatorSetHistory(), m_policy, m_provider,
            *m_evidencePool, now);
    if (admitted.rateLimited()) {
      ++result.evidenceRateLimited;
      continue;
    }
    if (!admitted.accepted()) {
      if (!admitted.duplicate()) {
        ++result.evidenceRejected;
      }
      continue;
    }

    ++result.evidenceAccepted;
    if (const DoubleVoteEvidence *evidence =
            m_evidencePool->doubleVoteEvidenceById(*admitted.evidenceId())) {
      broadcastSlashingEvidence(*evidence, now);
    } else if (const ProposerEquivocationEvidence *evidence =
                   m_evidencePool->proposerEquivocationEvidenceById(
                       *admitted.evidenceId())) {
      broadcastSlashingEvidence(*evidence, now);
    }
  }
}

void ConsensusEventLoop::broadcastSlashingEvidence(
    const DoubleVoteEvidence &evidence, std::int64_t now) {
  const node::SlashingEvidenceAnnouncement announcement(
      m_gossip.config().networkId(), m_gossip.config().chainId(),
      m_gossip.config().localNodeId(), evidence, now);
  if (!announcement.isValid())
    return;

  m_gossip.broadcast(p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE,
                     announcement.encode(), now);
}

void ConsensusEventLoop::broadcastSlashingEvidence(
    const ProposerEquivocationEvidence &evidence, std::int64_t now) {
  const node::SlashingEvidenceAnnouncement announcement(
      m_gossip.config().networkId(), m_gossip.config().chainId(),
      m_gossip.config().localNodeId(), evidence, now);
  if (!announcement.isValid())
    return;

  m_gossip.broadcast(p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE,
                     announcement.encode(), now);
}

void ConsensusEventLoop::admitAndBroadcastProposerEquivocationEvidence(
    const ProposerEquivocationEvidence &evidence, std::int64_t now,
    ConsensusTickResult &result) {
  if (m_evidencePool == nullptr || m_runtime.blockchain().empty()) {
    ++result.evidenceRejected;
    return;
  }

  const SlashingEvidenceValidationResult admitted =
      node::VerifiedSlashingEvidenceAdmission::admit(
          evidence, m_runtime.consensusRoundManager().currentState().height(),
          now, m_runtime.validatorSetHistory(), m_gossip.config().chainId(),
          m_gossip.config().genesisId(),
          m_policy, m_provider, *m_evidencePool);

  if (admitted.accepted()) {
    ++result.evidenceAccepted;
    const ProposerEquivocationEvidence *storedEvidence =
        m_evidencePool->proposerEquivocationEvidenceById(
            admitted.record().evidenceId());
    if (storedEvidence != nullptr) {
      broadcastSlashingEvidence(*storedEvidence, now);
    }
    return;
  }

  if (!admitted.duplicate()) {
    ++result.evidenceRejected;
  }
}

void ConsensusEventLoop::processBlockProposals(ConsensusTickResult &result,
                                               std::int64_t now) {
  auto messages =
      m_validatedInbox.drain(p2p::NetworkMessageType::BLOCK_PROPOSAL);

  if (m_runtime.blockchain().empty())
    return;

  const core::Blockchain &chain = m_runtime.blockchain();
  const ConsensusRoundState &state =
      m_runtime.consensusRoundManager().currentState();

  if (!m_bufferedNextRoundProposals.empty()) {
    if (m_bufferedProposalHeight == state.height() &&
        m_bufferedProposalRound == state.round()) {
      messages.insert(messages.begin(), m_bufferedNextRoundProposals.begin(),
                      m_bufferedNextRoundProposals.end());
      m_bufferedNextRoundProposals.clear();
      m_bufferedProposalHeight = 0;
      m_bufferedProposalRound = 0;
    } else if (m_bufferedProposalHeight < state.height() ||
               (m_bufferedProposalHeight == state.height() &&
                m_bufferedProposalRound < state.round())) {
      m_bufferedNextRoundProposals.clear();
      m_bufferedProposalHeight = 0;
      m_bufferedProposalRound = 0;
    }
  }

  if (m_observedProposalHeight != state.height()) {
    m_observedProposalHeaders.clear();
    m_observedProposalHeight = state.height();
  }
  m_observedProposalHeaders.erase(
      m_observedProposalHeaders.begin(),
      m_observedProposalHeaders.lower_bound(state.round()));

  if (messages.empty())
    return;

  if (!m_runtime.validatorSetHistory().hasSet(state.height()))
    return;
  const core::ValidatorRegistry &validators =
      m_runtime.validatorSetHistory().setAt(state.height());

  if (validators.totalConsensusWeight() == 0)
    return;

  const auto &genesis = m_runtime.config().genesisConfig();
  const auto &chainId = genesis.networkParameters().chainId();
  const auto genesisId = genesis.deterministicId();
  if (m_gossip.config().genesisId() != genesisId ||
      m_gossip.config().chainId() != chainId ||
      m_gossip.config().networkId() != genesis.networkParameters().networkName())
    return;
  for (const auto &envelope : messages) {
    if (envelope.payload().empty() || envelope.chainId() != chainId ||
        envelope.networkId() != genesis.networkParameters().networkName())
      continue;

    try {
      const auto header =
          node::SignedBlockProposalMessage::decodeHeader(envelope.payload());

      if (header.header.height != state.height() ||
          header.genesisId != genesisId || now <= 0 ||
          (header.proposedAt > now && header.proposedAt - now >
              core::ProtocolLimits::MAX_SLASHING_EVIDENCE_CLOCK_SKEW_SECONDS)) {
        continue;
      }

      const bool forCurrentRound = header.round == state.round();
      const bool forNextRound =
          state.round() != std::numeric_limits<std::uint64_t>::max() &&
          header.round == state.round() + 1;
      if (!forCurrentRound && !forNextRound)
        continue;

      const std::string expectedProposer = ProposerSchedule::selectProposer(
          validators, chainId, state.height(), header.round);
      if (expectedProposer.empty())
        continue;

      if (!header.verify(expectedProposer, validators, m_policy, m_provider)) {
        continue;
      }

      const auto [previous, inserted] = m_observedProposalHeaders.try_emplace(
          header.round, header);
      if (!inserted &&
          previous->second.header.blockId() != header.header.blockId()) {
        const ProposerEquivocationEvidence evidence(
            previous->second, header, now);
        admitAndBroadcastProposerEquivocationEvidence(evidence, now, result);
      }

      // Additional proposals at an occupied coordinate are evidence input
      // only. Do not admit their bodies or spend another QC verification.
      if (forCurrentRound && m_pendingCandidate.has_value())
        continue;
      auto proposal =
          node::SignedBlockProposalMessage::decode(envelope.payload());
      const core::Block &block = proposal.block();
      // A bad attachment cannot undo the signed-header observation above.
      // It must prevent buffering, relaying and voting regardless of lock.
      if (block.previousHash() != chain.latestBlock().hash() ||
          !chain.canAppendBlock(block) ||
          !proposal.verifyAttachedPrevote(validators, m_policy, m_provider)) {
        continue;
      }

      const core::StateTransitionPreviewContext validationContext =
          node::RuntimeAccountStateBuilder::previewContextAtTip(
              m_runtime, effectiveMinimumFee(m_runtime));

      if (!validationContext.isAuthoritativeProtocolContext()) {
        continue;
      }

      const core::BlockValidationResult validation =
          core::BlockStateTransitionValidator::validateCandidateBlock(
              chain, block, validationContext);

      if (!validation.accepted()) {
        continue;
      }

      std::string epochRewardRejection;
      if (!node::EpochRewardSettlementService::candidateRecordsMatch(
              m_runtime, block, epochRewardRejection)) {
        continue;
      }

      if (forNextRound) {
        constexpr std::size_t kMaxBufferedNextRoundProposals = 16;
        if (m_bufferedNextRoundProposals.empty() ||
            (m_bufferedProposalHeight == proposal.blockIndex() &&
             m_bufferedProposalRound == proposal.round())) {
          m_bufferedProposalHeight = proposal.blockIndex();
          m_bufferedProposalRound = proposal.round();
          if (m_bufferedNextRoundProposals.size() <
              kMaxBufferedNextRoundProposals) {
            m_bufferedNextRoundProposals.push_back(envelope);
          }
        }
        continue;
      }

      m_pendingCandidate = std::move(proposal);

      // Validators without a session to the proposer can only vote on a
      // block they receive from someone else. Forward it once, when it
      // becomes the candidate; later copies hit the existing-candidate
      // branch above and are not relayed again.
      if (relayToPeers(p2p::NetworkMessageType::BLOCK_PROPOSAL, envelope,
                       now)) {
        result.proposalsRelayed++;
      }
    } catch (const std::exception &) {
      // Malformed or unverifiable peer input is ignored without changing
      // the active candidate or canonical chain.
      continue;
    }
  }
}

bool ConsensusEventLoop::advanceRoundIfTimedOut(std::int64_t now,
                                                ConsensusTickResult &result) {
  if (!m_runtime.advanceConsensusRoundIfTimedOut(now))
    return false;

  result.roundAdvanced = true;
  m_votedPrevote = false;
  m_votedPrecommit = false;
  m_persistedPrevote.reset();
  m_persistedPrecommit.reset();
  m_rebroadcastedPrevote = false;
  m_rebroadcastedPrecommit = false;
  m_producedThisRound = false;
  m_pendingCandidate.reset();
  broadcastRoundAdvancement(now);
  return true;
}

bool ConsensusEventLoop::saveRecoveryState() {
  if (!m_recoveryPath.has_value())
    return true;

  const auto &state = m_runtime.consensusRoundManager().currentState();
  ConsensusRoundState updatedState(
      state.height(), state.round(), state.proposerAddress(),
      state.roundStartedAt(), m_lockedBlock, m_lockedRound,
      m_persistedPrevote.has_value(), m_persistedPrecommit.has_value(),
      m_persistedPrevote, m_persistedPrecommit);
  return ConsensusRecoveryStore::save(*m_recoveryPath, updatedState);
}

bool ConsensusEventLoop::persistedVoteMatchesCandidate(
    const ValidatorVoteRecord &vote, const core::Block &candidate,
    std::uint64_t round, ValidatorVoteDecision decision) const {
  return vote.blockIndex() == candidate.index() &&
         vote.blockHash() == candidate.hash() &&
         vote.previousHash() == candidate.previousHash() &&
         vote.round() == round && vote.decision() == decision &&
         (!m_localSigner ||
          vote.validatorAddress() == m_localSigner->address());
}

void ConsensusEventLoop::rebroadcastPersistedVotesForCandidate(
    const core::Block &candidate, std::uint64_t round, std::int64_t now,
    ConsensusTickResult &result) {
  if (m_persistedPrevote.has_value() && !m_rebroadcastedPrevote &&
      persistedVoteMatchesCandidate(*m_persistedPrevote, candidate, round,
                                    ValidatorVoteDecision::PREVOTE)) {
    const VoteCastResult voteResult =
        BlockVotingPhase::submitAndBroadcastSignedVote(
            m_runtime, *m_persistedPrevote, now, m_gossip);
    if (voteResult.cast()) {
      m_rebroadcastedPrevote = true;
    } else {
      result.errorMessage = voteResult.reason();
    }
  }

  if (m_persistedPrecommit.has_value() && !m_rebroadcastedPrecommit &&
      persistedVoteMatchesCandidate(*m_persistedPrecommit, candidate, round,
                                    ValidatorVoteDecision::PRECOMMIT)) {
    const VoteCastResult voteResult =
        BlockVotingPhase::submitAndBroadcastSignedVote(
            m_runtime, *m_persistedPrecommit, now, m_gossip);
    if (voteResult.cast()) {
      m_rebroadcastedPrecommit = true;
    } else {
      result.errorMessage = voteResult.reason();
    }
  }
}

void ConsensusEventLoop::broadcastRoundAdvancement(std::int64_t now) {
  // Round timeouts are the periodic heartbeat that lets lagging peers
  // discover they are behind: broadcast the local chain status in the same
  // ChainStatusGossipCodec envelope the handshake uses, so
  // NodeOrchestrator::tick on the receiving side can decode it and trigger
  // persistent block sync.
  const core::Blockchain &chain = m_runtime.blockchain();
  const std::uint64_t latestHeight =
      chain.empty() ? 0 : chain.latestBlock().index();
  if (chain.empty())
    return;
  const crypto::Hash256 latestHash = chain.latestBlock().hash();

  const auto &registry = m_runtime.finalizationRegistry();
  const std::uint64_t finalizedHeight = registry.highestFinalizedHeight();
  const FinalizedBlockRecord *finalizedRecord =
      registry.recordForHeight(finalizedHeight);
  const crypto::Hash256 finalizedHash =
      finalizedRecord != nullptr ? finalizedRecord->blockHash() : latestHash;

  const auto &network = m_runtime.config().genesisConfig().networkParameters();
  const node::ChainStatusMessage status(
      network.networkName(), network.chainId(),
      m_runtime.config().localPeer().protocolVersion(), latestHeight,
      latestHash, finalizedHeight, finalizedHash);

  const std::string payload = node::ChainStatusGossipCodec::encode(status);
  if (payload.empty())
    return;

  m_gossip.broadcast(p2p::NetworkMessageType::CHAIN_STATUS, payload, now);
}

} // namespace nodo::consensus
