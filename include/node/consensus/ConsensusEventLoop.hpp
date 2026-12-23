#ifndef NODO_CONSENSUS_CONSENSUS_EVENT_LOOP_HPP
#define NODO_CONSENSUS_CONSENSUS_EVENT_LOOP_HPP

#include "node/consensus/BlockFinalizationPhase.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "consensus/ConsensusRoundManager.hpp"
#include "consensus/EvidencePool.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidValue.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "consensus/VotePool.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeRuntime.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/SlashingEvidenceGossipAdmission.hpp"
#include "node/SlashingEvidenceSync.hpp"
#include "p2p/GossipMesh.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace nodo::consensus {

/*
 * ConsensusTickResult reports what happened during one event-loop tick.
 *
 * Fields are intentionally additive: multiple things can happen in the same
 * tick (e.g., votes collected AND quorum formed AND block finalized).
 */
struct ConsensusTickResult {
  std::uint32_t votesCollected = 0;
  std::uint32_t votesRelayed = 0;
  std::uint32_t proposalsRelayed = 0;
  std::uint32_t evidenceAccepted = 0;
  std::uint32_t evidenceRejected = 0;
  std::uint32_t evidenceRateLimited = 0;
  std::uint32_t evidenceSyncRequestsSent = 0;
  std::uint32_t evidenceSyncResponsesSent = 0;
  bool quorumFormed = false;
  bool blockFinalized = false;
  bool roundAdvanced = false;
  std::optional<crypto::Hash256> finalizedBlockHash;
  std::uint64_t finalizedHeight = 0;
  std::string errorMessage;

  bool hasError() const { return !errorMessage.empty(); }
};

/*
 * ConsensusEventLoop drives the four BFT phases — production, proposal,
 * voting, and finalization — on the caller's tick thread.
 *
 * Architecture (clean phase separation):
 *
 *   Phase 1 — Production (BlockProductionPhase):
 *     When this node is the designated proposer, builds a validated candidate
 *     block from the mempool.
 *
 *   Phase 2 — Proposal (BlockProposalPhase):
 *     Signs the candidate and broadcasts it as BLOCK_PROPOSAL so peers can
 *     validate and cast their votes.
 *
 *   Phase 3 — Voting (BlockVotingPhase):
 *     BOTH the proposer and non-proposing validators cast the same two-step
 *     PREVOTE → PRECOMMIT sequence. No APPROVE shortcut.
 *
 *   Phase 4 — Finalization (BlockFinalizationPhase):
 *     Once 2/3+ PRECOMMIT weight is reached, assembles a QuorumCertificate
 *     and commits the block. Advances the consensus round to the next height
 *     and notifies registered application callbacks.
 *
 *   Relay: peers are not assumed to form a full mesh. A vote newly accepted
 *   into the vote pool and a proposal newly adopted as the round's candidate
 *   are forwarded once to every other peer, so a validator reaches quorum
 *   even without a direct session to the proposer or to every voter.
 *
 *   The caller (NodeDaemon via NodeOrchestrator) calls tick() synchronously.
 *   Callers must not call tick() concurrently with another tick().
 */
class ConsensusEventLoop {
public:
  static constexpr std::uint64_t QUORUM_NUMERATOR = 2;
  static constexpr std::uint64_t QUORUM_DENOMINATOR = 3;

  /*
   * Called when a block is successfully finalized. Can be used to notify
   * application layers (persistence, mempool pruning, RPC notification).
   */
  using FinalizedCallback = std::function<void(const FinalizedBlockRecord &)>;

  /*
   * Called when this node is the proposer for (height, round).
   * Should build and validate a candidate block using BlockProductionPhase.
   * Returns the validated Block, or nullopt if production failed.
   * The event loop retains the block as a round-scoped candidate, broadcasts
   * the proposal, collects votes, and appends it only during finalization.
   */
  using BlockProducerCallback = std::function<std::optional<core::Block>(
      std::uint64_t height, std::uint64_t round, std::int64_t now)>;

  ConsensusEventLoop(node::NodeRuntime &runtime, p2p::GossipMesh &gossip,
                     p2p::GossipInbox &validatedInbox,
                     const crypto::CryptoPolicy &policy,
                     const crypto::SignatureProvider &provider);

  ~ConsensusEventLoop();

  /*
   * Register a callback invoked whenever a block is finalized.
   * Must be set before start().
   */
  void setFinalizedCallback(FinalizedCallback cb);

  /*
   * Register a callback invoked when this node is the designated proposer
   * for the current (height, round). The callback should call
   * BlockProductionPhase::produce() and return the result block.
   * Must be set before start() to enable local block production.
   */
  void setBlockProducerCallback(BlockProducerCallback cb);

  /*
   * Identify this node's validator address so that ProposerSchedule can
   * determine whether local block production is required.
   */
  void setLocalValidatorAddress(const std::string &address);

  /*
   * Set the local validator signer for BFT prevoting and precommitting.
   */
  void setLocalSigner(const crypto::Signer *signer);

  /*
   * Wire an EvidencePool so that double-votes are forwarded as
   * SlashingEvidence. Optional. Must be set before start().
   */
  void setEvidencePool(EvidencePool *pool);

  /*
   * Set the filesystem path where lock/vote state is persisted after each
   * vote for BFT safety across restarts.
   */
  void setRecoveryPath(std::filesystem::path path);

  // Enable the same durable canonical commit used by the local CLI path.
  void
  setDataDirectoryConfig(const node::NodeDataDirectoryConfig *directoryConfig);

  bool isRunning() const;

  // A verified QC is a sync hint until a matching body is available.
  bool observeFinality(const FinalizedBlockRecord &record, std::int64_t now);

  /*
   * Execute one consensus tick synchronously.
   *
   * Steps:
   *   1. Admit live and synchronized slashing evidence from gossip.
   *   2. Drain VOTE_ANNOUNCE / VALIDATOR_VOTE messages from gossip inbox and
   *      relay each newly accepted vote.
   *   3. Forward newly detected double-votes to EvidencePool if wired.
   *   4. Phase 1+2: If proposer, produce candidate + broadcast proposal.
   *   5. Phase 3a: Cast PREVOTE if eligible and not yet voted.
   *   6. Phase 3b: Cast PRECOMMIT if PREVOTE quorum is reached.
   *   7. Phase 4: Try to assemble QC and finalize.
   *   8. Check round timeout and advance round if expired.
   */
  ConsensusTickResult tick(std::int64_t now);

  /*
   * Restore BFT lock/vote state from a persisted ConsensusRoundState.
   * Called during startup to avoid double-voting after restart. A named
   * valid value is read from the recovery path and must extend the tip
   * with a PREVOTE quorum of the frozen set. Otherwise this throws.
   */
  void loadFromRecoveryState(const ConsensusRoundState &state);

  /*
   * ADR 0015: the scheduled proposer of (height, round) signs its highest
   * valid value again, with the PREVOTE certificate as justification.
   * Empty means there is none for this height before `round`, so the
   * proposer builds a fresh block.
   */
  std::optional<ValidValue> validValueForProposal(std::uint64_t height,
                                                  std::uint64_t round) const;
  const std::optional<ValidValue> &validValue() const;

private:
  void resetRoundVotes();
  void beginHeight(std::uint64_t height);

  node::NodeRuntime &m_runtime;
  p2p::GossipMesh &m_gossip;
  p2p::GossipInbox &m_validatedInbox;
  const crypto::CryptoPolicy &m_policy;
  const crypto::SignatureProvider &m_provider;

  FinalizedCallback m_onFinalized;
  BlockProducerCallback m_blockProducer;
  std::string m_localValidatorAddress;
  EvidencePool *m_evidencePool = nullptr;
  node::SlashingEvidenceGossipAdmission m_evidenceGossipAdmission;
  node::SlashingEvidenceSync m_evidenceSync;
  const crypto::Signer *m_localSigner = nullptr;

  // BFT lock/vote state — reset when a new height is confirmed.
  // The block this validator is locked on; std::nullopt when unlocked.
  std::optional<crypto::Hash256> m_lockedBlock;
  std::uint64_t m_lockedRound = 0;
  bool m_votedPrevote = false;
  bool m_votedPrecommit = false;
  std::optional<ValidatorVoteRecord> m_persistedPrevote;
  std::optional<ValidatorVoteRecord> m_persistedPrecommit;
  bool m_rebroadcastedPrevote = false;
  bool m_rebroadcastedPrecommit = false;
  bool m_producedThisRound = false;
  std::uint64_t m_lastProcessedHeight = 0;

  // A candidate remains pending until a quorum certificate authorizes commit.
  std::optional<node::SignedBlockProposalMessage> m_pendingCandidate;

  // Keep one other authenticated body until the round ends. A local
  // preview rejection must not hide a later PRECOMMIT quorum. This slot
  // is never considered for a vote, a lock, or proposal relay.
  std::optional<node::SignedBlockProposalMessage> m_unvotedCandidate;

  // Certificates follow the height across round changes, never the peer.
  std::optional<FinalizedBlockRecord> m_observedFinality;

  // One authenticated header per observed round is enough to prove a conflict.
  std::uint64_t m_observedProposalHeight = 0;
  std::map<std::uint64_t, SignedProposalHeader> m_observedProposalHeaders;

  // The highest value this validator saw certified by PREVOTEs at this
  // height, and the durable reference that names its proof file.
  std::optional<ValidValue> m_validValue;
  std::optional<ValidValueReference> m_validValueReference;

  // Proposals adopted in earlier rounds of this height, kept so a PREVOTE
  // quorum that completes after the round ended still yields a valid value.
  std::map<std::uint64_t, node::SignedBlockProposalMessage> m_retainedCandidates;
  // Authenticated PREVOTEs for those proposals that arrived after this node
  // left their round. The pool rejects them as stale.
  std::map<std::uint64_t, std::map<std::string, ValidatorVoteRecord>> m_latePrevotes;
  // Roadmap 4.4: when a PRECOMMIT quorum of any value was first seen in the
  // current round. The round ends one precommit timeout later.
  std::optional<std::int64_t> m_precommitQuorumAt;
  // Signature checks of pooled votes at this height, by vote bytes.
  std::map<crypto::Hash256, bool> m_voteChecks;

  // Vote counts already tried for each round and block, so the same
  // signatures are not verified again on every tick.
  std::map<std::pair<std::uint64_t, crypto::Hash256>, std::size_t> m_certificateAttempts;

  // An authenticated proposal for exactly the next round may arrive before a
  // slightly slower local clock advances. Keep a small, round-scoped buffer so
  // it can be processed once that round becomes current instead of being
  // destroyed by transport timing.
  std::vector<p2p::NetworkEnvelope> m_bufferedNextRoundProposals;
  std::uint64_t m_bufferedProposalHeight = 0;
  std::uint64_t m_bufferedProposalRound = 0;

  std::optional<std::filesystem::path> m_recoveryPath;
  const node::NodeDataDirectoryConfig *m_dataDirectoryConfig = nullptr;

  // Validator-set size the VALIDATOR_VOTE peer window was last sized for.
  std::size_t m_voteRateLimitValidatorCount = 0;

  ConsensusTickResult drainVotesAndCollect(std::int64_t now);

  // Forward a received consensus message to every peer except its sender.
  // Returns false for local loopback input, which its originating phase has
  // already broadcast, and when no other peer could take the message.
  bool relayToPeers(p2p::NetworkMessageType type,
                    const p2p::NetworkEnvelope &received, std::int64_t now);

  // Each peer relays every validator's votes, so the per-peer VALIDATOR_VOTE
  // window must scale with the validator set or honest relays get penalized.
  void sizeVoteRateLimitForRelay(std::size_t validatorCount);

  void drainSlashingEvidence(std::int64_t now, ConsensusTickResult &result);

  void broadcastSlashingEvidence(const DoubleVoteEvidence &evidence,
                                 std::int64_t now);

  void broadcastSlashingEvidence(const ProposerEquivocationEvidence &evidence,
                                 std::int64_t now);

  void admitAndBroadcastProposerEquivocationEvidence(
      const ProposerEquivocationEvidence &evidence, std::int64_t now,
      ConsensusTickResult &result);

  // Validate proposals on the consensus thread and retain at most one
  // candidate for the active height and round, relaying it once adopted.
  void processBlockProposals(ConsensusTickResult &result, std::int64_t now);

  bool tryCandidate(const core::Block &candidate, std::uint64_t round,
                    std::int64_t now, ConsensusTickResult &result);

  // Advance a timed-out round even when no proposal was received. Any
  // candidate from the expired round is discarded before the next proposer.
  // `force` ends the round now, as after a PRECOMMIT quorum's timeout.
  bool advanceRoundIfTimedOut(std::int64_t now, ConsensusTickResult &result,
                              bool force = false);

  // Weight of the individually verified votes of one step in one round,
  // each authorized validator counted once. `nilOnly` counts nil votes.
  std::uint64_t verifiedRoundWeight(std::uint64_t round, ValidatorVoteDecision step,
                                    bool nilOnly, const core::ValidatorRegistry &validators);
  bool verifiedVote(const ValidatorVoteRecord &vote);
  // Record the first PRECOMMIT quorum of the round. True once its
  // precommit timeout has passed.
  bool precommitQuorumExpired(std::int64_t now, std::uint64_t round,
                              const core::ValidatorRegistry &validators,
                              std::uint64_t requiredWeight);

  ConsensusRoundState recoveryState() const;

  // A verified PREVOTE certificate for this block and round from the pool
  // and late votes. Each vote is checked on its own first, so a minority of
  // bad signatures cannot hide a quorum.
  std::optional<QuorumCertificate>
  certifyPrevotes(const core::Block &block, std::uint64_t round,
                  const core::ValidatorRegistry &validators);

  // Raise the valid value under the ADR 0015 rules and persist it before
  // use. Returns false only after a durable failure halted the runtime.
  bool learnValidValue(const ValidValue &value, ConsensusTickResult &result);
  bool learnDelayedCertificates(const core::ValidatorRegistry &validators,
                                ConsensusTickResult &result);
  bool admitLatePrevote(const ValidatorVoteRecord &vote);
  void retainCandidate(std::uint64_t round);
  void pruneRetainedCandidates();
  bool isLocalValidator(const core::ValidatorRegistry &validators) const;
  // `learned` is recorded with a PRECOMMIT for its block (signRoundVote).
  bool castVote(const core::Block *target, ValidatorVoteDecision decision,
                std::int64_t now, ConsensusTickResult &result,
                const ValidValue *learned = nullptr);

  bool persistedVoteMatchesCandidate(const ValidatorVoteRecord &vote,
                                     const core::Block *candidate,
                                     std::uint64_t round,
                                     ValidatorVoteDecision decision) const;

  void rebroadcastPersistedVotesForCandidate(const core::Block *candidate,
                                             std::uint64_t round,
                                             std::int64_t now,
                                             ConsensusTickResult &result);

  // Broadcast a CHAIN_STATUS message after a round advance.
  void broadcastRoundAdvancement(std::int64_t now);
};

} // namespace nodo::consensus

#endif
