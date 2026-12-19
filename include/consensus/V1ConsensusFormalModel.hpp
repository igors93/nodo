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
    // Legacy nodo/0.7 defect (Roadmap 4.2): broadcast NIL votes before durable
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
  };

  struct Proposal {
    std::uint8_t round{0};
    std::uint8_t proposer{0};
    BlockId block{BlockId::NONE};
    std::int8_t validRound{-1};

    bool operator==(const Proposal &) const = default;
  };

  struct ValidatorState {
    std::uint8_t round{0};
    Step step{Step::PROPOSE};
    BlockId lockedValue{BlockId::NIL};
    std::int8_t lockedRound{-1};
    BlockId validValue{BlockId::NIL};
    std::int8_t validRound{-1};
    std::array<BlockId, kMaxRounds> persistedPrevote{
        BlockId::NONE, BlockId::NONE, BlockId::NONE, BlockId::NONE};
    std::array<BlockId, kMaxRounds> persistedPrecommit{
        BlockId::NONE, BlockId::NONE, BlockId::NONE, BlockId::NONE};
    std::array<std::uint8_t, kMaxRounds> wirePrevotes{0, 0, 0, 0};
    std::array<std::uint8_t, kMaxRounds> wirePrecommits{0, 0, 0, 0};
    BlockId decided{BlockId::NIL};

    bool operator==(const ValidatorState &) const = default;
  };

  struct State {
    std::vector<ValidatorState> validators{};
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
    std::size_t postGstDeadlockStates{0};
    InvariantViolation firstViolation{InvariantViolation::NONE};
    std::optional<State> violatingState{};
    std::optional<State> deadlockWitness{};
  };

  static constexpr bool isValidBlock(BlockId block) noexcept {
    return block == BlockId::VALID_B1 || block == BlockId::VALID_B2;
  }

  static constexpr bool isCandidateBlock(BlockId block) noexcept {
    return isValidBlock(block) || block == BlockId::INVALID_BAD;
  }

  static constexpr bool isVoteTarget(BlockId block) noexcept {
    return block == BlockId::NIL || isCandidateBlock(block);
  }

  static constexpr std::uint8_t targetMask(BlockId target) noexcept {
    return static_cast<std::uint8_t>(1U << static_cast<unsigned>(target));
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

  // Atomic step transitions matching docs/spec/NodoConsensusV1.tla.
  static bool honestPropose(State &state, const ModelConfig &config,
                            std::size_t validatorIndex,
                            BlockId freshBlock) noexcept;
  static bool byzantinePropose(State &state, const ModelConfig &config,
                               std::size_t validatorIndex, std::uint8_t round,
                               BlockId block, std::int8_t validRound);
  static bool byzantineVote(State &state, const ModelConfig &config,
                            std::size_t validatorIndex, std::uint8_t round,
                            bool isPrecommit, BlockId target) noexcept;
  static bool honestPrevoteProposal(State &state, const ModelConfig &config,
                                    std::size_t validatorIndex,
                                    const Proposal &proposal) noexcept;
  static bool honestPrevoteTimeout(State &state, const ModelConfig &config,
                                   std::size_t validatorIndex,
                                   bool crashBeforePersist = false) noexcept;
  static bool honestObserveValidPrevoteQc(State &state,
                                          const ModelConfig &config,
                                          std::size_t validatorIndex,
                                          std::uint8_t qcRound,
                                          BlockId block) noexcept;
  static bool honestLockAndPrecommit(State &state, const ModelConfig &config,
                                     std::size_t validatorIndex,
                                     BlockId block) noexcept;
  static bool honestPrecommitNil(State &state, const ModelConfig &config,
                                 std::size_t validatorIndex,
                                 bool crashBeforePersist = false) noexcept;
  static bool honestAdvanceRound(State &state, const ModelConfig &config,
                                 std::size_t validatorIndex,
                                 std::uint8_t nextRound) noexcept;
  static bool honestCrashRestart(State &state, const ModelConfig &config,
                                 std::size_t validatorIndex) noexcept;
  static bool honestFinalize(State &state, const ModelConfig &config,
                             std::size_t validatorIndex, std::uint8_t qcRound,
                             BlockId block) noexcept;

  static InvariantViolation checkInvariants(const State &state,
                                            const ModelConfig &config) noexcept;

  // Checks whether a synchronized post-GST round with an honest proposer can
  // reach a valid PRECOMMIT QC and finalize from the given state using only
  // honest validator participation.
  static bool canReachPostGstFinality(const State &state,
                                      const ModelConfig &config) noexcept;

  static ExplorationReport exploreModel(const ModelConfig &config);
  static std::string serializeStateKey(const State &state);
};

} // namespace nodo::consensus

#endif
