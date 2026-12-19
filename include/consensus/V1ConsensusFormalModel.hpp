#ifndef NODO_CONSENSUS_V1_CONSENSUS_FORMAL_MODEL_HPP
#define NODO_CONSENSUS_V1_CONSENSUS_FORMAL_MODEL_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace nodo::consensus {

// Executable reference state machine and finite-state model checker for the
// Phase 1 v1 single-height weighted BFT consensus model (Roadmap 1.15,
// ADR 0015, docs/spec/NodoConsensusV1.tla).
class V1ConsensusFormalModel {
public:
  static constexpr std::size_t kMaxValidators = 8;
  static constexpr std::size_t kMaxRounds = 4;

  enum class BlockId : std::uint8_t {
    NONE = 0,
    NIL = 1,
    VALID_B1 = 2,
    VALID_B2 = 3,
    INVALID_BAD = 4,
    // Each subsequent round adds three distinct header IDs, via fresh().
  };

  enum class Step : std::uint8_t {
    PROPOSE = 0,
    PREVOTE = 1,
    PRECOMMIT = 2,
    DECIDED = 3,
  };

  enum class UnlockRule : std::uint8_t {
    // Normative v1 rule: unlock when validRound > lockedRound and a valid
    // PREVOTE QC certifies the proposed block at validRound.
    V1_HIGHER_PREVOTE_QC = 0,
    // Legacy nodo/0.7 defect (Roadmap 4.1): require a PRECOMMIT QC at
    // validRound to unlock a locked validator.
    LEGACY_PRECOMMIT_QC_ONLY = 1,
    // Unsafe strawman: unlock whenever proposal.round > lockedRound without
    // requiring a higher-round PREVOTE QC.
    UNSAFE_UNCONDITIONAL_HIGHER_ROUND = 2,
  };

  enum class ReproposalRule : std::uint8_t {
    // Normative v1 rule: honest proposer re-proposes validValue with validRound
    // when validValue != NIL.
    V1_REPROPOSE_VALID_VALUE = 0,
    // Legacy nodo/0.7 defect (Roadmap 4.1): proposer ignores validValue and
    // proposes a fresh uncertified block.
    LEGACY_FRESH_BLOCK_ONLY = 1,
  };

  enum class PersistenceRule : std::uint8_t {
    // Normative v1 rule: persist every intended PREVOTE/PRECOMMIT (including
    // NIL) before placing the vote on the wire.
    V1_PERSIST_BEFORE_BROADCAST = 0,
    // Negative control (Roadmap 4.2): broadcast NIL votes before durable
    // persistence completes, allowing crash recovery to double-sign.
    LEGACY_NIL_PERSIST_AFTER_BROADCAST = 1,
  };

  enum class InvariantViolation : std::uint8_t {
    NONE = 0,
    TYPE_DOMAIN = 1,
    AGREEMENT = 2,
    VALIDITY = 3,
    LOCK_MONOTONICITY = 4,
    HONEST_VOTE_EXCLUSIVITY = 5,
    PERSISTED_BEFORE_EXPOSED = 6,
    ACCOUNTABLE_CONFLICT = 7,
  };

  struct ValidatorSpec {
    std::uint64_t weight{0};
    bool byzantine{false};
    __int128 priority{0};
  };

  struct ModelConfig {
    // Model indices stand for raw validator IDs in increasing byte order.
    std::vector<ValidatorSpec> validators{};
    std::uint8_t roundCount{0};
    UnlockRule unlockRule{UnlockRule::V1_HIGHER_PREVOTE_QC};
    ReproposalRule reproposalRule{ReproposalRule::V1_REPROPOSE_VALID_VALUE};
    PersistenceRule persistenceRule{
        PersistenceRule::V1_PERSIST_BEFORE_BROADCAST};
    bool enableInvalidBlockProposals{true};
    bool enableCrashRecovery{true};
    std::size_t maxExploredStates{50'000};
    std::size_t maxDepth{4}; // Exact event prefix, independent of round count.
  };

  struct Proposal {
    std::uint8_t round{0};
    std::uint8_t proposer{0};
    BlockId block{BlockId::NONE};
    std::int8_t validRound{-1};

    bool operator==(const Proposal &) const = default;
  };

  using Mask = std::uint16_t;
  using Ballots = std::array<Mask, kMaxRounds>;
  struct Inbox {
    std::vector<Proposal> proposals;
    std::array<Ballots, kMaxValidators> prevotes{}, precommits{};
    Ballots prevoteProofs{}, precommitProofs{};
    bool operator==(const Inbox &) const = default;
  };

  struct ValidatorState {
    bool online{true};
    Inbox inbox{}; // Lost on crash. Durable lock and valid proof include data.
    std::uint8_t round{0};
    Step step{Step::PROPOSE};
    BlockId lockedValue{BlockId::NIL};
    std::int8_t lockedRound{-1};
    BlockId validValue{BlockId::NIL};
    std::int8_t validRound{-1};
    std::array<BlockId, kMaxRounds> persistedPrevote{}, persistedPrecommit{};
    Ballots wirePrevotes{}, wirePrecommits{}; // Already sent, survives crash.
    BlockId decided{BlockId::NIL};
    std::int8_t decidedRound{-1};

    bool operator==(const ValidatorState &) const = default;
  };

  struct State {
    std::vector<ValidatorState> validators{};
    std::vector<Proposal> signedProposals{}; // Durable, before exposure.
    std::vector<Proposal> proposals{};

    std::optional<std::size_t> proposer(std::uint64_t round) const noexcept {
      if (validators.empty() || validators.size() > kMaxValidators) {
        return std::nullopt;
      }
      return ranking[round % validators.size()];
    }

    bool operator==(const State &) const = default;

  private:
    // Frozen on entry to this height, also across timeouts and restarts.
    friend class V1ConsensusFormalModel;
    std::array<std::size_t, kMaxValidators> ranking{};
  };

  enum class Kind : std::uint8_t {
    SignProposal, SendProposal, ReceiveProposal,
    ByzantineProposal, ByzantinePrevote, ByzantinePrecommit,
    Prevote, PrevoteTimeout, SendPrevote, ReceivePrevote, ReceivePrevoteQc,
    Observe, LockAndPrecommit, PrecommitTimeout,
    SendPrecommit, ReceivePrecommit, ReceivePrecommitQc, Decide,
    Advance, Crash, Restart
  };

  // actor is the recipient for deliveries. source identifies a vote signer.
  struct Event {
    Kind kind;
    std::size_t actor;
    std::uint8_t round{0};
    BlockId block{BlockId::NONE};
    std::size_t source{0};
    std::int8_t validRound{-1};
    bool operator==(const Event &) const = default;
  };

  struct Witness {
    std::vector<Event> path;
    State finalState;
  };

  struct ExplorationReport {
    bool configValid{false};
    std::uint64_t totalWeight{0};
    std::uint64_t byzantineWeight{0};
    std::uint64_t quorumWeight{0};
    std::uint64_t minQuorumIntersection{0};
    bool faultBoundHolds{false};
    std::size_t exploredStates{0};
    std::size_t transitionCount{0};
    std::size_t finalizedStates{0};
    std::size_t depthFrontier{0};
    bool stateLimitHit{false};
    std::size_t maxDepthReached{0};
    std::vector<Event> counterexample{};
    InvariantViolation firstViolation{InvariantViolation::NONE};
    std::optional<State> violatingState{};
  };

  // The creation round determines the scheduled creator. Each payload
  // class stands for a complete immutable header/body/parent certificate.
  static constexpr BlockId fresh(std::uint8_t round, BlockId base) {
    return static_cast<BlockId>(3U * round + static_cast<unsigned>(base));
  }
  static constexpr unsigned creationRound(BlockId b) {
    return (static_cast<unsigned>(b) - 2U) / 3U;
  }
  static constexpr bool isCandidateBlock(BlockId b) {
    return b >= BlockId::VALID_B1 && creationRound(b) < kMaxRounds;
  }
  static constexpr bool isValidBlock(BlockId b) {
    return isCandidateBlock(b) && (static_cast<unsigned>(b) - 2U) % 3U != 2U;
  }
  static constexpr bool isVoteTarget(BlockId b) {
    return b == BlockId::NIL || isCandidateBlock(b);
  }
  static constexpr Mask targetMask(BlockId b) {
    static_assert(3 * kMaxRounds + 2 <= 16);
    return isVoteTarget(b) ? static_cast<Mask>(1U << static_cast<unsigned>(b)) : 0;
  }

  static bool isConfigValid(const ModelConfig &config) noexcept;
  static std::optional<std::uint64_t>
  checkedTotalWeight(std::span<const ValidatorSpec> validators) noexcept;
  static std::uint64_t
  byzantineWeight(std::span<const ValidatorSpec> validators) noexcept;
  static std::optional<std::uint64_t>
  quorumThreshold(std::uint64_t totalWeight) noexcept;
  static bool faultBoundHolds(std::uint64_t totalWeight,
                              std::uint64_t byzantineWeight) noexcept;
  static std::uint64_t
  minimumQuorumIntersection(std::uint64_t totalWeight,
                            std::uint64_t quorumWeight) noexcept;

  static std::optional<State> initialState(const ModelConfig &config);

  static std::uint64_t prevoteSignerWeight(const State &state,
                                           const ModelConfig &config,
                                           std::uint8_t round,
                                           BlockId target) noexcept;
  static std::uint64_t precommitSignerWeight(const State &state,
                                             const ModelConfig &config,
                                             std::uint8_t round,
                                             BlockId target) noexcept;
  static bool hasPrevoteQc(const State &state, const ModelConfig &config,
                           std::uint8_t round, BlockId target) noexcept;
  static bool hasPrecommitQc(const State &state, const ModelConfig &config,
                             std::uint8_t round, BlockId target) noexcept;
  static std::uint64_t conflictingPrecommitIntersectionWeight(
      const State &state, const ModelConfig &config, std::uint8_t roundA,
      BlockId blockA, std::uint8_t roundB, BlockId blockB) noexcept;

  static bool isProposalAdmissible(const State &state,
                                   const ModelConfig &config,
                                   const Proposal &proposal) noexcept;
  static bool canHonestPrevoteBlock(const State &state,
                                    const ModelConfig &config,
                                    std::size_t validatorIndex,
                                    const Proposal &proposal) noexcept;

  // One event only. A disabled event leaves the entire state unchanged.
  static bool apply(State &state, const ModelConfig &config, const Event &event);
  static bool knowsQc(const State &state, const ModelConfig &config,
                      std::size_t recipient, std::uint8_t round,
                      BlockId block, bool precommit) noexcept;

  static InvariantViolation checkInvariants(const State &state,
                                            const ModelConfig &config) noexcept;

  // Construct a legal suffix at a synchronized, open, honest-led round.
  // A missing witness says nothing about alternative timing or later rounds.
  static std::optional<Witness> postGstPath(const State &state,
                                            const ModelConfig &config);
  static bool canReachPostGstFinality(const State &state,
                                      const ModelConfig &config) {
    return postGstPath(state, config).has_value();
  }

  static ExplorationReport exploreModel(const ModelConfig &config);
  static std::string serializeStateKey(const State &state);
};

} // namespace nodo::consensus

#endif
