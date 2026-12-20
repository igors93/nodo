#include "node/consensus/ConsensusEventLoop.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/consensus/BlockSigningValidation.hpp"
#include "node/consensus/DurableVote.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/NodeDataDirectory.hpp"
#include "storage/HistoryWriteLock.hpp"

#include "core/ProtocolLimits.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposalJustification.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "crypto/Hex.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/ChainSyncMessages.hpp"
#include "node/DoubleVoteDetector.hpp"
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

bool ConsensusEventLoop::observeFinality(const FinalizedBlockRecord &record, std::int64_t now) {
  const auto &chain = m_runtime.blockchain();
  const auto &sets = m_runtime.validatorSetHistory();
  if (!m_runtime.isRunning() || now <= 0 || !record.isStructurallyValid() ||
      record.blockIndex() != chain.nextHeight() || record.previousHash() != chain.tipHash() ||
      (record.finalizedAt() > now && record.finalizedAt() - now > 300) ||
      !sets.hasSet(record.blockIndex())) return false;
  const auto &set = sets.setAt(record.blockIndex());
  const auto &network = m_runtime.config().genesisConfig().networkParameters();
  if (record.quorumCertificate().requiredVotingWeight() !=
          QuorumCertificateBuilder::requiredVotingWeight(set.totalConsensusWeight(),
              network.quorumThresholdNumerator(), network.quorumThresholdDenominator()) ||
      !record.verify(set, m_policy, m_provider)) return false;
  m_observedFinality = record;
  return true;
}

ConsensusTickResult ConsensusEventLoop::tick(std::int64_t now) {
  // An alarm can be raised by a different process while this node still
  // holds the old tip. Suppress even rebroadcasts. The check immediately
  // before each signature is repeated under the history writer lock.
  if (m_runtime.isRunning() && m_dataDirectoryConfig &&
      node::CertifiedBlockAlarm::pending(*m_dataDirectoryConfig)) {
    std::optional<storage::HistoryWriteLock> writer;
    try {
      writer.emplace(m_dataDirectoryConfig->rootPath());
      node::CertifiedBlockAlarm::requireClear(*m_dataDirectoryConfig);
    } catch (const std::exception &error) {
      // A concurrent successful execution also has a short-lived PREPARED
      // record. Pause while its writer is busy, then inspect the outcome.
      if (writer) m_runtime.halt();
      ConsensusTickResult stopped;
      stopped.errorMessage = error.what();
      return stopped;
    }
  }
  if (!m_runtime.isRunning()) {
    ConsensusTickResult stopped;
    stopped.errorMessage = "Consensus halted. Recover durable history before signing.";
    return stopped;
  }
  ConsensusTickResult result = drainVotesAndCollect(now);

  if (m_runtime.blockchain().empty())
    return result;

  const auto &state = m_runtime.consensusRoundManager().currentState();
  const std::uint64_t height = state.height();
  const std::uint64_t round = state.round();
  const auto &chain = m_runtime.blockchain();
  if (!isActiveConsensusHeight(m_runtime, height) || height < m_lastProcessedHeight) {
    result.errorMessage = "Consensus height does not follow the canonical tip.";
    return result;
  }

  if (!m_runtime.validatorSetHistory().hasSet(height)) {
    result.errorMessage =
        "Validator set history is missing for consensus height " +
        std::to_string(height) + ".";
    return result;
  }
  const core::ValidatorRegistry &validators =
      m_runtime.validatorSetHistory().setAt(height);
  sizeVoteRateLimitForRelay(validators.size());

  // A sync can advance several heights between ticks. Drop old locks only
  // after finality covers them, before admitting proposals for this height.
  if (height > m_lastProcessedHeight) {
    if (m_lastProcessedHeight != 0 &&
        !(chain.checkpointHeader() && m_lastProcessedHeight < chain.baseHeight()) &&
        !m_runtime.finalizationRegistry().hasFinalizedHeight(m_lastProcessedHeight)) {
      result.errorMessage = "Missing finality for the previous consensus height.";
      return result;
    }
    beginHeight(height);
  }

  processBlockProposals(result, now);

  // A peer can send a complete QC without relaying the individual votes.
  // Use our own finalization time, never an unsigned clock from gossip.
  if (m_observedFinality) {
    for (const auto *slot : {&m_pendingCandidate, &m_unvotedCandidate}) {
      if (*slot && m_observedFinality->matchesBlock((*slot)->block())) {
        const auto &body = (*slot)->block();
        if (body.timestamp() <= now || (now > 0 && body.timestamp() - now <= 300)) {
          tryCandidate(body, m_observedFinality->round(), now, result);
          return result;
        }
      }
    }
  }

  if (m_unvotedCandidate && m_unvotedCandidate->blockIndex() == height &&
      m_unvotedCandidate->round() == round &&
      tryCandidate(m_unvotedCandidate->block(), round, now, result)) {
    return result;
  }

  const auto &params = m_runtime.config().genesisConfig().networkParameters();
  const auto elapsed = now > state.roundStartedAt()
                           ? static_cast<std::uint64_t>(now - state.roundStartedAt())
                           : 0;
  const bool prevoteTimeout = elapsed >= (params.proposalTimeoutMs() + 999ULL) / 1000;
  const bool precommitTimeout = elapsed >=
      (params.proposalTimeoutMs() + 999ULL + params.prevoteTimeoutMs()) / 1000;
  const bool canVote = m_localSigner &&
                      validators.isEligibleForConsensus(m_localSigner->address());
  const auto *target = m_pendingCandidate && m_pendingCandidate->blockIndex() == height &&
                               m_pendingCandidate->round() == round
                           ? &m_pendingCandidate->block() : nullptr;
  rebroadcastPersistedVotesForCandidate(target, round, now, result);

  // Missing proposals, conflicting locks and ordinary votes all use the
  // same reservation and persistence path before pool submission or gossip.
  if (canVote && !m_votedPrevote) {
    const bool safe = target &&
        (!m_lockedBlock || target->hash() == *m_lockedBlock ||
         (round > m_lockedRound && ProposalJustification::permitsUnlock(
             m_pendingCandidate->justification(), m_lockedRound,
             target->header(), round, validators, m_policy, m_provider)));
    if ((safe || prevoteTimeout) &&
        !castVote(safe ? target : nullptr, ValidatorVoteDecision::PREVOTE, now, result)) {
      return result;
    }
  }

  if (!target) {
    if (canVote && m_votedPrevote && !m_votedPrecommit && precommitTimeout &&
        !castVote(nullptr, ValidatorVoteDecision::PRECOMMIT, now, result)) {
      return result;
    }
    advanceRoundIfTimedOut(now, result);
    return result;
  }

  const auto &candidate = *target;
  const auto &blockHash = candidate.hash();
  const auto &prevHash = candidate.previousHash();

  // Count accumulated prevotes for the current block.
  const VotePool &pool =
      m_runtime.consensusRoundManager().voteCollector().votePool();
  std::vector<ValidatorVoteRecord> currentVotes =
      pool.votesForBlock(height, blockHash, round);

  std::uint64_t prevoteWeight = 0;
  std::set<std::string> prevoteVoters;
  for (const auto &v : currentVotes) {
    if (v.decision() == ValidatorVoteDecision::PREVOTE &&
        v.previousHash() == prevHash && prevoteVoters.insert(v.validatorAddress()).second) {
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

  if (canVote && m_votedPrevote && !m_votedPrecommit) {
    const bool certified = prevoteWeight >= requiredWeight &&
        m_persistedPrevote->blockHash() == blockHash &&
        m_persistedPrevote->previousHash() == prevHash;
    if ((certified || precommitTimeout) &&
        !castVote(certified ? target : nullptr, ValidatorVoteDecision::PRECOMMIT,
                  now, result)) {
      return result;
    }
  }

  if (!tryCandidate(candidate, round, now, result))
    advanceRoundIfTimedOut(now, result);
  return result;
}

bool ConsensusEventLoop::tryCandidate(const core::Block &candidate,
                                      std::uint64_t round, std::int64_t now,
                                      ConsensusTickResult &result) {
  const BlockFinalizationPhaseResult finResult =
      BlockFinalizationPhase::tryFinalize(
          m_runtime, candidate, candidate.index(), candidate.hash(),
          candidate.previousHash(), round, m_policy, m_provider, now, m_dataDirectoryConfig,
          m_observedFinality && m_observedFinality->matchesBlock(candidate)
              ? &m_observedFinality->quorumCertificate() : nullptr);

  if (finResult.finalized()) {
    result.quorumFormed = true;
    result.blockFinalized = true;
    result.finalizedBlockHash = finResult.record().blockHash();
    result.finalizedHeight = finResult.record().blockIndex();

    // The committed recovery record belongs to the next height. Clear
    // local slots before any fallible maintenance or notification.
    beginHeight(m_runtime.blockchain().nextHeight());
    result.errorMessage = finResult.reason();
    if (m_recoveryPath && !m_dataDirectoryConfig &&
        !ConsensusRecoveryStore::save(*m_recoveryPath, recoveryState())) {
      m_runtime.halt();
      result.errorMessage = "Block finalized. Next consensus height requires recovery.";
      return true;
    }
    try {
      m_gossip.broadcast(p2p::NetworkMessageType::FINALIZED_BLOCK_ARTIFACT,
                         finResult.record().encode(), now);
      if (m_onFinalized) {
        m_onFinalized(finResult.record());
      }
    } catch (...) {
      result.errorMessage += " Finalized notification failed after commit.";
    }
    return true;
  }
  if (!finResult.insufficient()) {
    result.errorMessage = finResult.reason();
  }
  return !m_runtime.isRunning();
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

      const auto id = header.header.blockId();
      if (forCurrentRound && ((m_pendingCandidate && m_pendingCandidate->blockHash() == id) ||
                              (m_unvotedCandidate && m_unvotedCandidate->blockHash() == id)))
        continue;
      auto proposal =
          node::SignedBlockProposalMessage::decode(envelope.payload());
      const core::Block &block = proposal.block();
      // A bad attachment cannot undo the signed-header observation above.
      // It must prevent buffering, relaying and voting regardless of lock.
      if (block.previousHash() != chain.tipHash() ||
          !proposal.verifyAttachedPrevote(validators, m_policy, m_provider)) {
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

      // Only an authenticated proposal extending this exact parent reaches
      // the preview. Failed execution alone never halts the node. A QC
      // assembled from independently checked votes must go through the
      // canonical commit path, even when preview refused to sign.
      bool signable = false;
      // Even a signed block with a non-increasing timestamp must be
      // investigated if its own PRECOMMIT certificate arrives.
      if (!m_pendingCandidate && chain.canAppendBlock(block)) {
        try {
          requireSignableBlock(m_runtime, block);
          signable = true;
        } catch (const std::exception &) {
          signable = false;
        }
      }
      if (!signable) {
        if (!m_unvotedCandidate ||
            (m_observedFinality && m_observedFinality->matchesBlock(block)) ||
            !BlockFinalizationPhase::precommitQuorum(m_runtime, block, state.round()).empty()) {
          m_unvotedCandidate = std::move(proposal);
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

void ConsensusEventLoop::beginHeight(std::uint64_t height) {
  if (m_observedFinality && m_observedFinality->blockIndex() != height)
    m_observedFinality.reset();
  m_lastProcessedHeight = height;
  m_lockedBlock.reset();
  m_lockedRound = 0;
  resetRoundVotes();
}

void ConsensusEventLoop::resetRoundVotes() {
  m_votedPrevote = false;
  m_votedPrecommit = false;
  m_persistedPrevote.reset();
  m_persistedPrecommit.reset();
  m_rebroadcastedPrevote = false;
  m_rebroadcastedPrecommit = false;
  m_producedThisRound = false;
  m_pendingCandidate.reset();
  m_unvotedCandidate.reset();
}

bool ConsensusEventLoop::advanceRoundIfTimedOut(std::int64_t now,
                                                ConsensusTickResult &result) {
  const auto previous = recoveryState();
  if (!m_runtime.advanceConsensusRoundIfTimedOut(now))
    return false;

  resetRoundVotes();
  if (m_recoveryPath) {
    try {
      std::optional<storage::HistoryWriteLock> writer;
      if (m_dataDirectoryConfig) {
        writer.emplace(m_dataDirectoryConfig->rootPath());
        requirePublishedTip(m_runtime, *m_dataDirectoryConfig);
      }
      if (m_dataDirectoryConfig ||
          std::filesystem::exists(std::filesystem::symlink_status(*m_recoveryPath))) {
        const auto stored = ConsensusRecoveryStore::load(*m_recoveryPath);
        if (!stored || stored->serialize() != previous.serialize()) {
          throw std::runtime_error("Consensus round changed on disk.");
        }
      }
      if (!ConsensusRecoveryStore::save(*m_recoveryPath, recoveryState())) {
        throw std::runtime_error("Unable to persist the new consensus round.");
      }
    } catch (const std::exception &error) {
      m_runtime.halt();
      result.errorMessage = error.what();
      return false;
    }
  }
  result.roundAdvanced = true;
  broadcastRoundAdvancement(now);
  return true;
}

ConsensusRoundState ConsensusEventLoop::recoveryState() const {
  const auto &state = m_runtime.consensusRoundManager().currentState();
  return ConsensusRoundState(
      state.height(), state.round(), state.proposerAddress(),
      state.roundStartedAt(), m_lockedBlock, m_lockedRound,
      m_persistedPrevote.has_value(), m_persistedPrecommit.has_value(),
      m_persistedPrevote, m_persistedPrecommit);
}

bool ConsensusEventLoop::castVote(const core::Block *target,
                                  ValidatorVoteDecision decision,
                                  std::int64_t now, ConsensusTickResult &result) {
  try {
    const auto signedState = signRoundVote(
        m_runtime, m_dataDirectoryConfig, m_recoveryPath, recoveryState(), target,
        decision, now, *m_localSigner);
    if (!signedState) {
      // A reservation for a different digest is still binding. Permit
      // finality or a durable round transition, never a competing vote.
      return true;
    }
    m_lockedBlock = signedState->lockedBlockHash();
    m_lockedRound = signedState->lockedRound();
    m_persistedPrevote = signedState->persistedPrevote();
    m_persistedPrecommit = signedState->persistedPrecommit();
    m_votedPrevote = signedState->votedPrevote();
    m_votedPrecommit = signedState->votedPrecommit();
    const bool prevote = decision == ValidatorVoteDecision::PREVOTE;
    const auto &vote = prevote ? *m_persistedPrevote : *m_persistedPrecommit;
    const auto sent = BlockVotingPhase::submitAndBroadcastSignedVote(
        m_runtime, vote, now, m_gossip);
    if (!sent.cast()) {
      result.errorMessage = sent.reason();
      return false;
    }
    (prevote ? m_rebroadcastedPrevote : m_rebroadcastedPrecommit) = true;
    return true;
  } catch (const std::exception &error) {
    m_runtime.halt();
    result.errorMessage = std::string("Consensus signing halted: ") + error.what();
    return false;
  }
}

bool ConsensusEventLoop::persistedVoteMatchesCandidate(
    const ValidatorVoteRecord &vote, const core::Block *candidate,
    std::uint64_t round, ValidatorVoteDecision decision) const {
  return vote.blockIndex() == m_lastProcessedHeight &&
         (vote.isNil() || (candidate && vote.blockHash() == candidate->hash() &&
                           vote.previousHash() == candidate->previousHash())) &&
         vote.round() == round && vote.decision() == decision &&
         (!m_localSigner ||
          vote.validatorAddress() == m_localSigner->address());
}

void ConsensusEventLoop::rebroadcastPersistedVotesForCandidate(
    const core::Block *candidate, std::uint64_t round, std::int64_t now,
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
  const auto status = node::ChainStatusMessage::fromRuntime(m_runtime);
  if (!status.isValid())
    return;

  const std::string payload = node::ChainStatusGossipCodec::encode(status);
  if (payload.empty())
    return;

  m_gossip.broadcast(p2p::NetworkMessageType::CHAIN_STATUS, payload, now);
}

} // namespace nodo::consensus
