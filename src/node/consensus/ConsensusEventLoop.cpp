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
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>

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
  // The proof file is read before any slot changes. A missing, altered or
  // inapplicable value must stop recovery rather than drop the proof.
  std::optional<ValidValue> valid;
  if (const auto &reference = state.validValue()) {
    const auto &sets = m_runtime.validatorSetHistory();
    if (!m_recoveryPath || m_runtime.blockchain().empty() || !sets.hasSet(state.height())) {
      throw std::runtime_error("Cannot read the persisted consensus valid value.");
    }
    valid = ConsensusRecoveryStore::loadValidValue(*m_recoveryPath, state.height(), *reference);
    if (!valid || valid->block.previousHash() != m_runtime.blockchain().tipHash() ||
        !valid->verify(sets.setAt(state.height()), m_policy, m_provider)) {
      throw std::runtime_error("Cannot verify the persisted consensus valid value.");
    }
  }
  m_validValue = std::move(valid);
  m_validValueReference = state.validValue();
  m_retainedCandidates.clear();
  m_latePrevotes.clear();
  m_certificateAttempts.clear();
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

std::optional<ValidValue> ConsensusEventLoop::validValueForProposal(
    std::uint64_t height, std::uint64_t round) const {
  const auto &chain = m_runtime.blockchain();
  if (!m_validValue || chain.empty() || height != m_lastProcessedHeight ||
      m_validValue->block.index() != height || m_validValue->round >= round ||
      m_validValue->block.previousHash() != chain.tipHash()) {
    return std::nullopt;
  }
  return m_validValue;
}

const std::optional<ValidValue> &ConsensusEventLoop::validValue() const {
  return m_validValue;
}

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
  // A decision may certify a body retained from an earlier round.
  if (m_observedFinality) {
    std::vector<const core::Block *> bodies;
    for (const auto *slot : {&m_pendingCandidate, &m_unvotedCandidate}) {
      if (*slot) bodies.push_back(&(*slot)->block());
    }
    for (const auto &retained : m_retainedCandidates) {
      bodies.push_back(&retained.second.block());
    }
    for (const auto *body : bodies) {
      if (m_observedFinality->matchesBlock(*body) &&
          (body->timestamp() <= now || (now > 0 && body->timestamp() - now <= 300))) {
        tryCandidate(*body, m_observedFinality->round(), now, result);
        return result;
      }
    }
  }

  // ADR 0015: raise the valid value from a delayed PREVOTE quorum for an
  // earlier proposal, or from the certificate attached to the current
  // proposal, which ingress already verified against the frozen set.
  if (isLocalValidator(validators)) {
    if (!learnDelayedCertificates(validators, result)) {
      return result;
    }
    if (m_pendingCandidate && m_pendingCandidate->blockIndex() == height &&
        m_pendingCandidate->round() == round &&
        m_pendingCandidate->justification().hasUnlockCertificate()) {
      const auto &proof = m_pendingCandidate->justification().unlockCertificate();
      if (!learnValidValue(ValidValue{proof.round(), m_pendingCandidate->block(), proof},
                           result)) {
        return result;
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

  const std::uint64_t totalVotingWeight = validators.totalConsensusWeight();
  if (totalVotingWeight == 0) {
    result.errorMessage = "No weighted validators are available for consensus.";
    return result;
  }
  const std::uint64_t requiredWeight = QuorumCertificateBuilder::requiredVotingWeight(
      totalVotingWeight, params.quorumThresholdNumerator(),
      params.quorumThresholdDenominator());

  // Roadmap 4.4: after its own PREVOTE, a validator that sees a quorum of
  // verified nil PREVOTEs signs a nil PRECOMMIT without waiting for the
  // timeout. A nil PRECOMMIT keeps any lock.
  const bool nilQuorum = canVote && m_votedPrevote && !m_votedPrecommit &&
      verifiedRoundWeight(round, ValidatorVoteDecision::PREVOTE, true, validators) >=
          requiredWeight;

  if (!target) {
    if (canVote && m_votedPrevote && !m_votedPrecommit && (precommitTimeout || nilQuorum) &&
        !castVote(nullptr, ValidatorVoteDecision::PRECOMMIT, now, result)) {
      return result;
    }
    advanceRoundIfTimedOut(now, result,
                           precommitQuorumExpired(now, round, validators, requiredWeight));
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

  // ADR 0015 step 3: only a PREVOTE quorum whose signatures were each
  // verified becomes the valid value and permits a lock. With a matching
  // PREVOTE one reservation records the proof, lock and PRECOMMIT intent.
  // A persisted proof for this round also suffices after a restart.
  std::optional<ValidValue> learned;
  if (canVote && prevoteWeight >= requiredWeight &&
      (!m_validValueReference || m_validValueReference->round < round)) {
    if (auto certificate = certifyPrevotes(candidate, round, validators)) {
      learned = ValidValue{round, candidate, std::move(*certificate)};
    }
  }
  if (canVote && m_votedPrevote && !m_votedPrecommit) {
    const bool provenValid = learned ||
        (m_validValueReference && m_validValueReference->round == round &&
         m_validValueReference->blockHash == blockHash);
    const bool certified = provenValid &&
        m_persistedPrevote->blockHash() == blockHash &&
        m_persistedPrevote->previousHash() == prevHash;
    if ((certified || precommitTimeout || nilQuorum) &&
        !castVote(certified ? target : nullptr, ValidatorVoteDecision::PRECOMMIT,
                  now, result, certified && learned ? &*learned : nullptr)) {
      return result;
    }
  }
  // Without a matching PREVOTE the proof is still kept for a reproposal.
  // A value already recorded with the PRECOMMIT makes this a no-op.
  if (learned && !learnValidValue(*learned, result)) {
    return result;
  }

  if (!tryCandidate(candidate, round, now, result))
    advanceRoundIfTimedOut(now, result,
                           precommitQuorumExpired(now, round, validators, requiredWeight));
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

        // The pool refuses earlier rounds. A PREVOTE for a retained proposal
        // can still complete its certificate, but it is never relayed.
        if (collected.status() == VoteCollectStatus::REJECTED_STALE_ROUND) {
          admitLatePrevote(vote);
          continue;
        }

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
  m_validValue.reset();
  m_validValueReference.reset();
  m_retainedCandidates.clear();
  m_latePrevotes.clear();
  m_certificateAttempts.clear();
  m_voteChecks.clear();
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
  m_precommitQuorumAt.reset();
  m_pendingCandidate.reset();
  m_unvotedCandidate.reset();
}

bool ConsensusEventLoop::advanceRoundIfTimedOut(std::int64_t now,
                                                ConsensusTickResult &result, bool force) {
  const auto previous = recoveryState();
  const auto endedRound = m_runtime.consensusRoundManager().currentState().round();
  if (!(force ? m_runtime.advanceConsensusRound(now)
              : m_runtime.advanceConsensusRoundIfTimedOut(now)))
    return false;

  retainCandidate(endedRound);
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
      m_persistedPrevote, m_persistedPrecommit, m_validValueReference);
}

bool ConsensusEventLoop::verifiedVote(const ValidatorVoteRecord &vote) {
  const auto key = crypto::sha256(vote.encode());
  if (const auto known = m_voteChecks.find(key); known != m_voteChecks.end()) {
    return known->second;
  }
  const bool valid = vote.verify(m_policy, m_provider);
  m_voteChecks.emplace(key, valid);
  return valid;
}

std::uint64_t ConsensusEventLoop::verifiedRoundWeight(
    std::uint64_t round, ValidatorVoteDecision step, bool nilOnly,
    const core::ValidatorRegistry &validators) {
  const VotePool &pool = m_runtime.consensusRoundManager().voteCollector().votePool();
  std::uint64_t weight = 0;
  std::set<std::string> counted;
  for (const auto &vote : pool.votesForRound(m_lastProcessedHeight, round, step)) {
    if ((nilOnly && !vote.isNil()) || counted.count(vote.validatorAddress()) != 0) {
      continue;
    }
    const auto *entry = validators.entryForAddress(vote.validatorAddress());
    if (entry == nullptr || !entry->eligibleForConsensus() ||
        entry->consensusWeight() == 0 ||
        !validators.verifyValidatorIdentity(vote.validatorAddress(),
                                            vote.validatorPublicKey()) ||
        !verifiedVote(vote)) {
      continue;
    }
    counted.insert(vote.validatorAddress());
    if (std::numeric_limits<std::uint64_t>::max() - weight < entry->consensusWeight()) {
      throw std::overflow_error("Vote weight overflow.");
    }
    weight += entry->consensusWeight();
  }
  return weight;
}

bool ConsensusEventLoop::precommitQuorumExpired(std::int64_t now, std::uint64_t round,
                                                const core::ValidatorRegistry &validators,
                                                std::uint64_t requiredWeight) {
  if (!m_precommitQuorumAt &&
      verifiedRoundWeight(round, ValidatorVoteDecision::PRECOMMIT, false, validators) >=
          requiredWeight) {
    m_precommitQuorumAt = now;
  }
  const auto &params = m_runtime.config().genesisConfig().networkParameters();
  const auto timeout = static_cast<std::int64_t>((params.precommitTimeoutMs() + 999ULL) / 1000);
  return m_precommitQuorumAt && now - *m_precommitQuorumAt >= timeout;
}

bool ConsensusEventLoop::isLocalValidator(
    const core::ValidatorRegistry &validators) const {
  return m_localSigner && validators.isEligibleForConsensus(m_localSigner->address());
}

std::optional<QuorumCertificate> ConsensusEventLoop::certifyPrevotes(
    const core::Block &block, std::uint64_t round,
    const core::ValidatorRegistry &validators) {
  const VotePool &pool = m_runtime.consensusRoundManager().voteCollector().votePool();
  std::vector<ValidatorVoteRecord> candidates =
      pool.votesForBlock(block.index(), block.hash(), round);
  if (const auto late = m_latePrevotes.find(round); late != m_latePrevotes.end()) {
    for (const auto &entry : late->second) candidates.push_back(entry.second);
  }
  // Only a failed attempt is remembered. A certificate whose use was
  // deferred by a pending reservation is rebuilt on the next tick.
  const auto key = std::make_pair(round, block.hash());
  if (const auto failed = m_certificateAttempts.find(key);
      candidates.empty() ||
      (failed != m_certificateAttempts.end() && failed->second == candidates.size())) {
    return std::nullopt;
  }

  // Group by authenticated reason like the PRECOMMIT path. Unverifiable or
  // unauthorized votes are dropped before their weight is counted.
  std::map<VoteReason, std::vector<ValidatorVoteRecord>> groups;
  std::map<VoteReason, std::uint64_t> weights;
  std::set<std::string> counted;
  for (const auto &vote : candidates) {
    if (vote.decision() != ValidatorVoteDecision::PREVOTE ||
        vote.blockIndex() != block.index() || vote.round() != round ||
        vote.blockHash() != block.hash() || vote.previousHash() != block.previousHash() ||
        counted.count(vote.validatorAddress()) != 0) {
      continue;
    }
    const auto *entry = validators.entryForAddress(vote.validatorAddress());
    if (entry == nullptr || !entry->eligibleForConsensus() ||
        entry->consensusWeight() == 0 ||
        !validators.verifyValidatorIdentity(vote.validatorAddress(),
                                            vote.validatorPublicKey()) ||
        !vote.verify(m_policy, m_provider)) {
      continue;
    }
    counted.insert(vote.validatorAddress());
    auto &weight = weights[vote.reason()];
    if (std::numeric_limits<std::uint64_t>::max() - weight < entry->consensusWeight()) {
      throw std::overflow_error("Prevote weight overflow.");
    }
    weight += entry->consensusWeight();
    groups[vote.reason()].push_back(vote);
  }

  const auto &network = m_runtime.config().genesisConfig().networkParameters();
  const auto required = QuorumCertificateBuilder::requiredVotingWeight(
      validators.totalConsensusWeight(), network.quorumThresholdNumerator(),
      network.quorumThresholdDenominator());
  for (const auto &[reason, votes] : groups) {
    if (weights[reason] < required) continue;
    const auto built = QuorumCertificateBuilder::buildFromVotes(
        block.index(), block.hash(), block.previousHash(), round, votes, validators,
        m_policy, m_provider, network.quorumThresholdNumerator(),
        network.quorumThresholdDenominator(), ValidatorVoteDecision::PREVOTE);
    if (built.certified()) {
      m_certificateAttempts.erase(key);
      return built.certificate();
    }
  }
  m_certificateAttempts[key] = candidates.size();
  return std::nullopt;
}

bool ConsensusEventLoop::learnValidValue(const ValidValue &value,
                                         ConsensusTickResult &result) {
  const auto &state = m_runtime.consensusRoundManager().currentState();
  const auto &chain = m_runtime.blockchain();
  // A certificate can raise the valid round, never lower or replace it. It
  // cannot fall below the lock, and at the lock's round it must name it.
  if ((m_validValueReference && value.round <= m_validValueReference->round) ||
      (m_lockedBlock && (value.round < m_lockedRound ||
                         (value.round == m_lockedRound &&
                          value.block.hash() != *m_lockedBlock))) ||
      value.round > state.round() || value.block.index() != state.height() ||
      state.height() != m_lastProcessedHeight || chain.empty() ||
      value.block.previousHash() != chain.tipHash() || !value.isConsistent()) {
    return true;
  }

  ValidValueReference reference;
  try {
    if (!m_recoveryPath) {
      reference = {value.round, value.block.hash(),
                   ConsensusRecoveryStore::validValueDigest(state.height(), value)};
    } else {
      std::optional<storage::HistoryWriteLock> writer;
      if (m_dataDirectoryConfig) {
        writer.emplace(m_dataDirectoryConfig->rootPath());
        requirePublishedTip(m_runtime, *m_dataDirectoryConfig);
      }
      const auto previous = recoveryState();
      if (m_dataDirectoryConfig ||
          std::filesystem::exists(std::filesystem::symlink_status(*m_recoveryPath))) {
        std::optional<ConsensusRecoveryStore::VoteIntent> intent;
        const auto stored = ConsensusRecoveryStore::load(*m_recoveryPath, &intent);
        if (!stored || stored->serialize() != previous.serialize()) {
          throw std::runtime_error("Consensus round changed on disk.");
        }
        // A reserved vote completes with the state it was reserved under.
        // The certificate is offered again on a later tick.
        if (intent) {
          return true;
        }
      }
      // The proof file is complete before the round state names it.
      reference = ConsensusRecoveryStore::saveValidValue(*m_recoveryPath, state.height(), value);
      const auto next = previous.withValidValue(reference);
      if (!next.isValid() || !ConsensusRecoveryStore::save(*m_recoveryPath, next)) {
        throw std::runtime_error("Unable to persist the consensus valid value.");
      }
      try {
        ConsensusRecoveryStore::pruneValidValues(*m_recoveryPath, reference.proofDigest);
      } catch (const std::exception &) {
        // An unreferenced proof file is removed on a later save or restart.
      }
    }
  } catch (const std::exception &error) {
    m_runtime.halt();
    result.errorMessage = std::string("Consensus valid value halted: ") + error.what();
    return false;
  }
  m_validValue = value;
  m_validValueReference = reference;
  pruneRetainedCandidates();
  return true;
}

bool ConsensusEventLoop::learnDelayedCertificates(
    const core::ValidatorRegistry &validators, ConsensusTickResult &result) {
  for (auto it = m_retainedCandidates.rbegin(); it != m_retainedCandidates.rend(); ++it) {
    const auto round = it->first;
    if (m_validValueReference && round <= m_validValueReference->round) {
      break;
    }
    if (const auto certificate = certifyPrevotes(it->second.block(), round, validators)) {
      // Learning prunes the retained map, so copy the body first.
      const ValidValue value{round, it->second.block(), *certificate};
      return learnValidValue(value, result);
    }
  }
  return true;
}

bool ConsensusEventLoop::admitLatePrevote(const ValidatorVoteRecord &vote) {
  const auto &state = m_runtime.consensusRoundManager().currentState();
  if (vote.decision() != ValidatorVoteDecision::PREVOTE || vote.isNil() ||
      vote.blockIndex() != state.height() || vote.blockIndex() != m_lastProcessedHeight ||
      vote.round() >= state.round() ||
      (m_validValueReference && vote.round() <= m_validValueReference->round)) {
    return false;
  }
  const auto retained = m_retainedCandidates.find(vote.round());
  if (retained == m_retainedCandidates.end() ||
      vote.blockHash() != retained->second.blockHash() ||
      vote.previousHash() != retained->second.block().previousHash() ||
      !m_runtime.validatorSetHistory().hasSet(vote.blockIndex())) {
    return false;
  }
  // One PREVOTE per validator and retained round bounds this buffer. A
  // repeated vote is refused before its signature is verified again.
  auto &received = m_latePrevotes[vote.round()];
  const auto &validators = m_runtime.validatorSetHistory().setAt(vote.blockIndex());
  if (received.count(vote.validatorAddress()) != 0 ||
      !validators.isEligibleForConsensus(vote.validatorAddress()) ||
      !validators.verifyValidatorIdentity(vote.validatorAddress(), vote.validatorPublicKey()) ||
      !vote.verify(m_policy, m_provider)) {
    return false;
  }
  return received.emplace(vote.validatorAddress(), vote).second;
}

void ConsensusEventLoop::retainCandidate(std::uint64_t round) {
  if (m_pendingCandidate && m_pendingCandidate->round() == round &&
      m_pendingCandidate->blockIndex() == m_lastProcessedHeight) {
    m_retainedCandidates.insert_or_assign(round, *m_pendingCandidate);
  }
  pruneRetainedCandidates();
}

void ConsensusEventLoop::pruneRetainedCandidates() {
  // Two rounds of bodies cover a certificate that completes just after a
  // timeout. Older rounds cannot raise the valid value past a newer one.
  constexpr std::size_t kMaxRetainedRounds = 2;
  const auto floor = m_validValueReference ? m_validValueReference->round : 0;
  m_retainedCandidates.erase(m_retainedCandidates.begin(),
                             m_retainedCandidates.upper_bound(floor));
  while (m_retainedCandidates.size() > kMaxRetainedRounds) {
    m_retainedCandidates.erase(m_retainedCandidates.begin());
  }
  for (auto it = m_latePrevotes.begin(); it != m_latePrevotes.end();) {
    it = m_retainedCandidates.count(it->first) != 0 ? std::next(it) : m_latePrevotes.erase(it);
  }
  const auto current = m_runtime.consensusRoundManager().currentState().round();
  for (auto it = m_certificateAttempts.begin(); it != m_certificateAttempts.end();) {
    const auto round = it->first.first;
    it = round == current || m_retainedCandidates.count(round) != 0
             ? std::next(it) : m_certificateAttempts.erase(it);
  }
}

bool ConsensusEventLoop::castVote(const core::Block *target,
                                  ValidatorVoteDecision decision,
                                  std::int64_t now, ConsensusTickResult &result,
                                  const ValidValue *learned) {
  try {
    const auto signedState = signRoundVote(
        m_runtime, m_dataDirectoryConfig, m_recoveryPath, recoveryState(), target,
        decision, now, *m_localSigner, learned);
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
    if (learned && signedState->validValue() &&
        signedState->validValue() != m_validValueReference) {
      m_validValue = *learned;
      m_validValueReference = signedState->validValue();
      pruneRetainedCandidates();
    }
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
