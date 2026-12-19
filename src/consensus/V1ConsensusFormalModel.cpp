#include "consensus/V1ConsensusFormalModel.hpp"

#include <algorithm>
#include <bit>
#include <deque>
#include <limits>
#include <unordered_set>

namespace nodo::consensus {

namespace {

constexpr std::array<V1ConsensusFormalModel::BlockId, 2> kValidBlocks{
    V1ConsensusFormalModel::BlockId::VALID_B1,
    V1ConsensusFormalModel::BlockId::VALID_B2,
};

constexpr std::array<V1ConsensusFormalModel::BlockId, 3> kCandidateBlocks{
    V1ConsensusFormalModel::BlockId::VALID_B1,
    V1ConsensusFormalModel::BlockId::VALID_B2,
    V1ConsensusFormalModel::BlockId::INVALID_BAD,
};

constexpr std::array<V1ConsensusFormalModel::BlockId, 4> kVoteTargets{
    V1ConsensusFormalModel::BlockId::NIL,
    V1ConsensusFormalModel::BlockId::VALID_B1,
    V1ConsensusFormalModel::BlockId::VALID_B2,
    V1ConsensusFormalModel::BlockId::INVALID_BAD,
};

bool proposalLess(const V1ConsensusFormalModel::Proposal &lhs,
                  const V1ConsensusFormalModel::Proposal &rhs) noexcept {
  if (lhs.round != rhs.round) {
    return lhs.round < rhs.round;
  }
  if (lhs.proposer != rhs.proposer) {
    return lhs.proposer < rhs.proposer;
  }
  if (lhs.block != rhs.block) {
    return static_cast<std::uint8_t>(lhs.block) <
           static_cast<std::uint8_t>(rhs.block);
  }
  return lhs.validRound < rhs.validRound;
}

void insertProposalSorted(
    std::vector<V1ConsensusFormalModel::Proposal> &proposals,
    const V1ConsensusFormalModel::Proposal &proposal) {
  const auto it =
      std::lower_bound(proposals.begin(), proposals.end(), proposal,
                       proposalLess);
  if (it == proposals.end() || !(*it == proposal)) {
    proposals.insert(it, proposal);
  }
}

} // namespace

std::optional<std::uint64_t> V1ConsensusFormalModel::checkedTotalWeight(
    std::span<const ValidatorSpec> validators) noexcept {
  if (validators.empty() || validators.size() > kMaxValidators) {
    return std::nullopt;
  }
  std::uint64_t sum = 0;
  for (const auto &validator : validators) {
    if (validator.weight == 0 ||
        validator.weight > std::numeric_limits<std::uint64_t>::max() - sum) {
      return std::nullopt;
    }
    sum += validator.weight;
  }
  return sum;
}

std::uint64_t V1ConsensusFormalModel::byzantineWeight(
    std::span<const ValidatorSpec> validators) noexcept {
  std::uint64_t sum = 0;
  for (const auto &validator : validators) {
    if (validator.byzantine) {
      sum += validator.weight;
    }
  }
  return sum;
}

std::optional<std::uint64_t>
V1ConsensusFormalModel::quorumThreshold(std::uint64_t totalWeight) noexcept {
  if (totalWeight == 0) {
    return std::nullopt;
  }
  return totalWeight - ((totalWeight - 1U) / 3U);
}

bool V1ConsensusFormalModel::faultBoundHolds(
    std::uint64_t totalWeight, std::uint64_t byzantineWeightValue) noexcept {
  if (totalWeight == 0) {
    return false;
  }
  using Wide = unsigned __int128;
  return static_cast<Wide>(byzantineWeightValue) * 3U <
         static_cast<Wide>(totalWeight);
}

std::uint64_t V1ConsensusFormalModel::minimumQuorumIntersection(
    std::uint64_t totalWeight, std::uint64_t quorumWeight) noexcept {
  using Wide = unsigned __int128;
  const Wide twiceQuorum = static_cast<Wide>(quorumWeight) * 2U;
  if (twiceQuorum <= static_cast<Wide>(totalWeight)) {
    return 0;
  }
  return static_cast<std::uint64_t>(twiceQuorum -
                                    static_cast<Wide>(totalWeight));
}

bool V1ConsensusFormalModel::isConfigValid(const ModelConfig &config) noexcept {
  const auto total = checkedTotalWeight(config.validators);
  if (!total || config.roundCount == 0 || config.roundCount > kMaxRounds ||
      config.maxExploredStates == 0) {
    return false;
  }
  // A zero-sum vector of range D has every entry in [-D,D]. Check this
  // first, so even hostile i128 inputs cannot overflow the sum or scores.
  const __int128 limit = 2 * static_cast<__int128>(*total) + 1;
  __int128 sum = 0, low = 0, high = 0;
  for (const auto &v : config.validators) {
    if (v.priority < -limit || v.priority > limit) {
      return false;
    }
    sum += v.priority;
    low = std::min(low, v.priority);
    high = std::max(high, v.priority);
  }
  return sum == 0 && high - low <= limit;
}

std::optional<V1ConsensusFormalModel::State>
V1ConsensusFormalModel::initialState(const ModelConfig &config) {
  if (!isConfigValid(config)) {
    return std::nullopt;
  }
  State state{};
  state.validators.resize(config.validators.size());
  // Independently derive ADR 0012's strict rank by counting predecessors.
  // The caller cannot select a favorable sequence of round proposers.
  const auto &set = config.validators;
  for (std::size_t i = 0; i < set.size(); ++i) {
    const auto score = set[i].priority + set[i].weight;
    std::size_t rank = 0;
    for (std::size_t j = 0; j < set.size(); ++j) {
      const auto other = set[j].priority + set[j].weight;
      if (other > score || (other == score && j < i)) {
        ++rank;
      }
    }
    state.ranking[rank] = i;
  }
  return state;
}

std::uint64_t V1ConsensusFormalModel::prevoteSignerWeight(
    const State &state, const ModelConfig &config, std::uint8_t round,
    BlockId target) noexcept {
  if (round >= config.roundCount || !isVoteTarget(target) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const std::uint8_t mask = targetMask(target);
  std::uint64_t sum = 0;
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    if ((state.validators[i].wirePrevotes[round] & mask) != 0U) {
      sum += config.validators[i].weight;
    }
  }
  return sum;
}

std::uint64_t V1ConsensusFormalModel::precommitSignerWeight(
    const State &state, const ModelConfig &config, std::uint8_t round,
    BlockId target) noexcept {
  if (round >= config.roundCount || !isVoteTarget(target) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const std::uint8_t mask = targetMask(target);
  std::uint64_t sum = 0;
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    if ((state.validators[i].wirePrecommits[round] & mask) != 0U) {
      sum += config.validators[i].weight;
    }
  }
  return sum;
}

bool V1ConsensusFormalModel::hasPrevoteQc(const State &state,
                                          const ModelConfig &config,
                                          std::uint8_t round,
                                          BlockId target) noexcept {
  const auto total = checkedTotalWeight(config.validators);
  if (!total.has_value()) {
    return false;
  }
  const auto quorum = quorumThreshold(*total);
  return quorum.has_value() &&
         prevoteSignerWeight(state, config, round, target) >= *quorum;
}

bool V1ConsensusFormalModel::hasPrecommitQc(const State &state,
                                            const ModelConfig &config,
                                            std::uint8_t round,
                                            BlockId target) noexcept {
  const auto total = checkedTotalWeight(config.validators);
  if (!total.has_value()) {
    return false;
  }
  const auto quorum = quorumThreshold(*total);
  return quorum.has_value() &&
         precommitSignerWeight(state, config, round, target) >= *quorum;
}

std::uint64_t V1ConsensusFormalModel::conflictingPrecommitIntersectionWeight(
    const State &state, const ModelConfig &config, std::uint8_t roundA,
    BlockId blockA, std::uint8_t roundB, BlockId blockB) noexcept {
  if (roundA >= config.roundCount ||
      roundB >= config.roundCount || !isCandidateBlock(blockA) ||
      !isCandidateBlock(blockB) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const std::uint8_t maskA = targetMask(blockA);
  const std::uint8_t maskB = targetMask(blockB);
  std::uint64_t intersection = 0;
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    const bool signedA =
        (state.validators[i].wirePrecommits[roundA] & maskA) != 0U;
    const bool signedB =
        (state.validators[i].wirePrecommits[roundB] & maskB) != 0U;
    if (signedA && signedB) {
      intersection += config.validators[i].weight;
    }
  }
  return intersection;
}

bool V1ConsensusFormalModel::isProposalAdmissible(
    const State &state, const ModelConfig &config,
    const Proposal &proposal) noexcept {
  if (proposal.round >= config.roundCount ||
      proposal.proposer != state.proposer(proposal.round) ||
      !isCandidateBlock(proposal.block)) {
    return false;
  }
  if (proposal.validRound == -1) {
    return true;
  }
  if (proposal.validRound < 0 ||
      static_cast<std::uint8_t>(proposal.validRound) >= proposal.round) {
    return false;
  }
  return hasPrevoteQc(state, config,
                      static_cast<std::uint8_t>(proposal.validRound),
                      proposal.block);
}

bool V1ConsensusFormalModel::canHonestPrevoteBlock(
    const State &state, const ModelConfig &config, std::size_t validatorIndex,
    const Proposal &proposal) noexcept {
  if (validatorIndex >= state.validators.size() ||
      !isValidBlock(proposal.block) ||
      !isProposalAdmissible(state, config, proposal)) {
    return false;
  }
  const auto &validator = state.validators[validatorIndex];
  if (validator.lockedValue == BlockId::NIL ||
      validator.lockedValue == proposal.block) {
    return true;
  }
  switch (config.unlockRule) {
  case UnlockRule::V1_HIGHER_PREVOTE_QC:
    return proposal.validRound > validator.lockedRound &&
           proposal.validRound >= 0 &&
           hasPrevoteQc(state, config,
                        static_cast<std::uint8_t>(proposal.validRound),
                        proposal.block);
  case UnlockRule::LEGACY_PRECOMMIT_QC_ONLY:
    return proposal.validRound > validator.lockedRound &&
           proposal.validRound >= 0 &&
           hasPrecommitQc(state, config,
                          static_cast<std::uint8_t>(proposal.validRound),
                          proposal.block);
  case UnlockRule::UNSAFE_UNCONDITIONAL_HIGHER_ROUND:
    return static_cast<std::int8_t>(proposal.round) > validator.lockedRound;
  }
  return false;
}

bool V1ConsensusFormalModel::honestPropose(State &state,
                                           const ModelConfig &config,
                                           std::size_t validatorIndex,
                                           BlockId freshBlock) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine ||
      !isValidBlock(freshBlock)) {
    return false;
  }
  const auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (r >= config.roundCount || validator.step != Step::PROPOSE ||
      state.proposer(r) != validatorIndex) {
    return false;
  }
  for (const auto &existing : state.proposals) {
    if (existing.round == r && existing.proposer == validatorIndex) {
      return false;
    }
  }
  BlockId chosenBlock = freshBlock;
  std::int8_t chosenValidRound = -1;
  if (config.reproposalRule == ReproposalRule::V1_REPROPOSE_VALID_VALUE &&
      validator.validValue != BlockId::NIL) {
    chosenBlock = validator.validValue;
    chosenValidRound = validator.validRound;
  }
  const Proposal proposal{
      r,
      static_cast<std::uint8_t>(validatorIndex),
      chosenBlock,
      chosenValidRound,
  };
  if (!isProposalAdmissible(state, config, proposal)) {
    return false;
  }
  insertProposalSorted(state.proposals, proposal);
  return true;
}

bool V1ConsensusFormalModel::byzantinePropose(State &state,
                                              const ModelConfig &config,
                                              std::size_t validatorIndex,
                                              std::uint8_t round,
                                              BlockId block,
                                              std::int8_t validRound) {
  if (validatorIndex >= state.validators.size() ||
      !config.validators[validatorIndex].byzantine ||
      round >= config.roundCount ||
      state.proposer(round) != validatorIndex ||
      !isCandidateBlock(block)) {
    return false;
  }
  if (block == BlockId::INVALID_BAD && !config.enableInvalidBlockProposals) {
    return false;
  }
  const Proposal proposal{
      round,
      static_cast<std::uint8_t>(validatorIndex),
      block,
      validRound,
  };
  if (!isProposalAdmissible(state, config, proposal)) {
    return false;
  }
  const std::size_t before = state.proposals.size();
  insertProposalSorted(state.proposals, proposal);
  return state.proposals.size() > before;
}

bool V1ConsensusFormalModel::byzantineVote(State &state,
                                           const ModelConfig &config,
                                           std::size_t validatorIndex,
                                           std::uint8_t round,
                                           bool isPrecommit,
                                           BlockId target) noexcept {
  if (validatorIndex >= state.validators.size() ||
      !config.validators[validatorIndex].byzantine ||
      round >= config.roundCount || !isVoteTarget(target)) {
    return false;
  }
  if (target == BlockId::INVALID_BAD && !config.enableInvalidBlockProposals) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t mask = targetMask(target);
  auto &slot =
      isPrecommit ? validator.wirePrecommits[round] : validator.wirePrevotes[round];
  if ((slot & mask) != 0U) {
    return false;
  }
  slot = static_cast<std::uint8_t>(slot | mask);
  return true;
}

bool V1ConsensusFormalModel::honestPrevoteProposal(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    const Proposal &proposal) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine) {
    return false;
  }
  const auto it = std::lower_bound(state.proposals.begin(),
                                   state.proposals.end(), proposal,
                                   proposalLess);
  if (it == state.proposals.end() || !(*it == proposal)) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (r != proposal.round || r >= config.roundCount ||
      (validator.step != Step::PROPOSE && validator.step != Step::PREVOTE) ||
      validator.persistedPrevote[r] != BlockId::NONE) {
    return false;
  }
  const BlockId voteTarget =
      canHonestPrevoteBlock(state, config, validatorIndex, proposal)
          ? proposal.block
          : BlockId::NIL;
  validator.persistedPrevote[r] = voteTarget;
  validator.wirePrevotes[r] =
      static_cast<std::uint8_t>(validator.wirePrevotes[r] | targetMask(voteTarget));
  validator.step = Step::PREVOTE;
  return true;
}

bool V1ConsensusFormalModel::honestPrevoteTimeout(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    bool crashBeforePersist) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine) {
    return false;
  }
  if (crashBeforePersist &&
      config.persistenceRule !=
          PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (r >= config.roundCount ||
      (validator.step != Step::PROPOSE && validator.step != Step::PREVOTE) ||
      validator.persistedPrevote[r] != BlockId::NONE) {
    return false;
  }
  if (!crashBeforePersist) {
    validator.persistedPrevote[r] = BlockId::NIL;
  }
  validator.wirePrevotes[r] =
      static_cast<std::uint8_t>(validator.wirePrevotes[r] | targetMask(BlockId::NIL));
  validator.step = Step::PREVOTE;
  return true;
}

bool V1ConsensusFormalModel::honestObserveValidPrevoteQc(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    std::uint8_t qcRound, BlockId block) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine ||
      qcRound >= config.roundCount || !isValidBlock(block)) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  if (static_cast<std::int8_t>(qcRound) <= validator.validRound ||
      !hasPrevoteQc(state, config, qcRound, block)) {
    return false;
  }
  validator.validValue = block;
  validator.validRound = static_cast<std::int8_t>(qcRound);
  return true;
}

bool V1ConsensusFormalModel::honestLockAndPrecommit(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    BlockId block) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine || !isValidBlock(block)) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (r >= config.roundCount ||
      (validator.step != Step::PROPOSE && validator.step != Step::PREVOTE) ||
      validator.persistedPrevote[r] == BlockId::NONE ||
      validator.persistedPrecommit[r] != BlockId::NONE ||
      !hasPrevoteQc(state, config, r, block)) {
    return false;
  }
  validator.lockedValue = block;
  validator.lockedRound = static_cast<std::int8_t>(r);
  validator.validValue = block;
  validator.validRound = static_cast<std::int8_t>(r);
  validator.persistedPrecommit[r] = block;
  validator.wirePrecommits[r] =
      static_cast<std::uint8_t>(validator.wirePrecommits[r] | targetMask(block));
  validator.step = Step::PRECOMMIT;
  return true;
}

bool V1ConsensusFormalModel::honestPrecommitNil(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    bool crashBeforePersist) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine) {
    return false;
  }
  if (crashBeforePersist &&
      config.persistenceRule !=
          PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (r >= config.roundCount ||
      (validator.step != Step::PROPOSE && validator.step != Step::PREVOTE) ||
      validator.persistedPrevote[r] == BlockId::NONE ||
      validator.persistedPrecommit[r] != BlockId::NONE) {
    return false;
  }
  if (!crashBeforePersist) {
    validator.persistedPrecommit[r] = BlockId::NIL;
  }
  validator.wirePrecommits[r] =
      static_cast<std::uint8_t>(validator.wirePrecommits[r] | targetMask(BlockId::NIL));
  validator.step = Step::PRECOMMIT;
  return true;
}

bool V1ConsensusFormalModel::honestAdvanceRound(
    State &state, const ModelConfig &config, std::size_t validatorIndex,
    std::uint8_t nextRound) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine ||
      nextRound >= config.roundCount) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  const std::uint8_t r = validator.round;
  if (nextRound <= r || validator.step != Step::PRECOMMIT ||
      validator.persistedPrecommit[r] == BlockId::NONE) {
    return false;
  }
  validator.round = nextRound;
  validator.step = Step::PROPOSE;
  return true;
}

bool V1ConsensusFormalModel::honestCrashRestart(
    State &state, const ModelConfig &config,
    std::size_t validatorIndex) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  if (validator.decided != BlockId::NIL) {
    return false;
  }
  const std::uint8_t r = validator.round;
  if (r >= config.roundCount) {
    return false;
  }
  const BlockId pv = validator.persistedPrevote[r];
  const BlockId pc = validator.persistedPrecommit[r];
  if (pc != BlockId::NONE) {
    validator.step = Step::PRECOMMIT;
    validator.wirePrecommits[r] =
        static_cast<std::uint8_t>(validator.wirePrecommits[r] | targetMask(pc));
  } else if (pv != BlockId::NONE) {
    validator.step = Step::PREVOTE;
    validator.wirePrevotes[r] =
        static_cast<std::uint8_t>(validator.wirePrevotes[r] | targetMask(pv));
  } else {
    validator.step = Step::PROPOSE;
  }
  return true;
}

bool V1ConsensusFormalModel::honestFinalize(State &state,
                                            const ModelConfig &config,
                                            std::size_t validatorIndex,
                                            std::uint8_t qcRound,
                                            BlockId block) noexcept {
  if (validatorIndex >= state.validators.size() ||
      config.validators[validatorIndex].byzantine ||
      qcRound >= config.roundCount || !isValidBlock(block)) {
    return false;
  }
  auto &validator = state.validators[validatorIndex];
  if (validator.decided != BlockId::NIL ||
      !hasPrecommitQc(state, config, qcRound, block)) {
    return false;
  }
  validator.decided = block;
  validator.step = Step::DECIDED;
  return true;
}

V1ConsensusFormalModel::InvariantViolation
V1ConsensusFormalModel::checkInvariants(const State &state,
                                        const ModelConfig &config) noexcept {
  if (!isConfigValid(config) ||
      state.validators.size() != config.validators.size()) {
    return InvariantViolation::TYPE_DOMAIN;
  }
  const auto total = checkedTotalWeight(config.validators);
  const auto quorum = quorumThreshold(total.value_or(0));
  if (!total.has_value() || !quorum.has_value()) {
    return InvariantViolation::TYPE_DOMAIN;
  }
  const std::uint64_t byzWeight = byzantineWeight(config.validators);
  const bool underFaultBound = faultBoundHolds(*total, byzWeight);
  const std::uint64_t minIntersection =
      minimumQuorumIntersection(*total, *quorum);
  const std::uint8_t numRounds = config.roundCount;

  // 1. TypeOK, HonestVoteExclusivity, and PersistedBeforeExposed
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    const auto &v = state.validators[i];
    if (v.round >= numRounds) {
      return InvariantViolation::TYPE_DOMAIN;
    }
    if (v.lockedValue != BlockId::NIL && !isValidBlock(v.lockedValue)) {
      return InvariantViolation::TYPE_DOMAIN;
    }
    if (v.validValue != BlockId::NIL && !isValidBlock(v.validValue)) {
      return InvariantViolation::TYPE_DOMAIN;
    }
    if (v.lockedRound < -1 || v.lockedRound >= static_cast<std::int8_t>(numRounds) ||
        v.validRound < -1 || v.validRound >= static_cast<std::int8_t>(numRounds)) {
      return InvariantViolation::TYPE_DOMAIN;
    }
    if (!config.validators[i].byzantine) {
      for (std::uint8_t r = 0; r < numRounds; ++r) {
        if (std::popcount(v.wirePrevotes[r]) > 1 ||
            std::popcount(v.wirePrecommits[r]) > 1) {
          return InvariantViolation::HONEST_VOTE_EXCLUSIVITY;
        }
        if (v.wirePrevotes[r] != 0U) {
          if (v.persistedPrevote[r] == BlockId::NONE ||
              v.wirePrevotes[r] != targetMask(v.persistedPrevote[r])) {
            return InvariantViolation::PERSISTED_BEFORE_EXPOSED;
          }
        }
        if (v.wirePrecommits[r] != 0U) {
          if (v.persistedPrecommit[r] == BlockId::NONE ||
              v.wirePrecommits[r] != targetMask(v.persistedPrecommit[r])) {
            return InvariantViolation::PERSISTED_BEFORE_EXPOSED;
          }
        }
      }
    }
  }

  // 2. AccountableConflict (holds regardless of whether 3B < W)
  for (std::uint8_t r1 = 0; r1 < numRounds; ++r1) {
    for (const BlockId b1 : kCandidateBlocks) {
      if (!hasPrecommitQc(state, config, r1, b1)) {
        continue;
      }
      for (std::uint8_t r2 = 0; r2 < numRounds; ++r2) {
        for (const BlockId b2 : kCandidateBlocks) {
          if (b1 == b2 || !hasPrecommitQc(state, config, r2, b2)) {
            continue;
          }
          if (conflictingPrecommitIntersectionWeight(state, config, r1, b1, r2,
                                                     b2) < minIntersection) {
            return InvariantViolation::ACCOUNTABLE_CONFLICT;
          }
        }
      }
    }
  }

  if (!underFaultBound) {
    return InvariantViolation::NONE;
  }

  // 3. Validity under 3B < W
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    if (!config.validators[i].byzantine &&
        state.validators[i].decided != BlockId::NIL &&
        !isValidBlock(state.validators[i].decided)) {
      return InvariantViolation::VALIDITY;
    }
  }
  for (std::uint8_t r = 0; r < numRounds; ++r) {
    if (hasPrecommitQc(state, config, r, BlockId::INVALID_BAD) ||
        hasPrevoteQc(state, config, r, BlockId::INVALID_BAD)) {
      return InvariantViolation::VALIDITY;
    }
  }

  // 4. Agreement under 3B < W
  BlockId firstDecision = BlockId::NIL;
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    if (config.validators[i].byzantine ||
        state.validators[i].decided == BlockId::NIL) {
      continue;
    }
    if (firstDecision == BlockId::NIL) {
      firstDecision = state.validators[i].decided;
    } else if (state.validators[i].decided != firstDecision) {
      return InvariantViolation::AGREEMENT;
    }
  }
  for (std::uint8_t r1 = 0; r1 < numRounds; ++r1) {
    for (const BlockId b1 : kCandidateBlocks) {
      if (!hasPrecommitQc(state, config, r1, b1)) {
        continue;
      }
      for (std::uint8_t r2 = 0; r2 < numRounds; ++r2) {
        for (const BlockId b2 : kCandidateBlocks) {
          if (b1 != b2 && hasPrecommitQc(state, config, r2, b2)) {
            return InvariantViolation::AGREEMENT;
          }
        }
      }
    }
  }

  // 5. LockMonotonicity under 3B < W
  for (std::uint8_t r1 = 0; r1 < numRounds; ++r1) {
    for (const BlockId b1 : kCandidateBlocks) {
      if (!hasPrecommitQc(state, config, r1, b1)) {
        continue;
      }
      for (std::uint8_t r2 = static_cast<std::uint8_t>(r1 + 1U); r2 < numRounds;
           ++r2) {
        for (const BlockId b2 : kCandidateBlocks) {
          if (b1 != b2 && hasPrevoteQc(state, config, r2, b2)) {
            return InvariantViolation::LOCK_MONOTONICITY;
          }
        }
      }
    }
  }

  return InvariantViolation::NONE;
}

bool V1ConsensusFormalModel::canReachPostGstFinality(
    const State &state, const ModelConfig &config) noexcept {
  if (!isConfigValid(config) ||
      state.validators.size() != config.validators.size()) {
    return false;
  }
  const auto total = checkedTotalWeight(config.validators);
  const auto quorum = quorumThreshold(total.value_or(0));
  if (!total.has_value() || !quorum.has_value()) {
    return false;
  }
  const std::uint8_t numRounds = config.roundCount;

  // If a valid PRECOMMIT QC already exists on the wire, finality is reached.
  for (std::uint8_t r = 0; r < numRounds; ++r) {
    for (const BlockId b : kValidBlocks) {
      if (hasPrecommitQc(state, config, r, b)) {
        return true;
      }
    }
  }

  // Find the highest-round valid PREVOTE QC currently on the wire (if any).
  std::int8_t highestQcRound = -1;
  BlockId highestQcBlock = BlockId::NIL;
  for (std::uint8_t r = 0; r < numRounds; ++r) {
    for (const BlockId b : kValidBlocks) {
      if (hasPrevoteQc(state, config, r, b) &&
          static_cast<std::int8_t>(r) >= highestQcRound) {
        highestQcRound = static_cast<std::int8_t>(r);
        highestQcBlock = b;
      }
    }
  }

  // Determine the block and validRound an honest post-GST proposer will propose.
  BlockId proposedBlock = BlockId::VALID_B1;
  std::int8_t proposedValidRound = -1;
  if (config.reproposalRule == ReproposalRule::V1_REPROPOSE_VALID_VALUE &&
      highestQcBlock != BlockId::NIL) {
    proposedBlock = highestQcBlock;
    proposedValidRound = highestQcRound;
  } else if (config.reproposalRule == ReproposalRule::LEGACY_FRESH_BLOCK_ONLY) {
    // Under LEGACY_FRESH_BLOCK_ONLY, proposers ignore prior PREVOTE QCs and may
    // propose a fresh block different from an existing lock.
    bool anyLockedOnB1 = false;
    for (std::size_t i = 0; i < state.validators.size(); ++i) {
      if (!config.validators[i].byzantine &&
          state.validators[i].lockedValue == BlockId::VALID_B1) {
        anyLockedOnB1 = true;
        break;
      }
    }
    proposedBlock = anyLockedOnB1 ? BlockId::VALID_B2 : BlockId::VALID_B1;
    proposedValidRound = -1;
  }

  // Evaluate honest prevote weight in a synchronized post-GST round strictly
  // above all rounds in the bounded history.
  std::uint64_t honestPrevoteWeight = 0;
  for (std::size_t i = 0; i < state.validators.size(); ++i) {
    if (config.validators[i].byzantine) {
      continue;
    }
    const auto &v = state.validators[i];
    bool canPrevote = false;
    if (v.lockedValue == BlockId::NIL || v.lockedValue == proposedBlock) {
      canPrevote = true;
    } else {
      switch (config.unlockRule) {
      case UnlockRule::V1_HIGHER_PREVOTE_QC:
        canPrevote =
            proposedValidRound > v.lockedRound && proposedValidRound >= 0 &&
            hasPrevoteQc(state, config,
                         static_cast<std::uint8_t>(proposedValidRound),
                         proposedBlock);
        break;
      case UnlockRule::LEGACY_PRECOMMIT_QC_ONLY:
        canPrevote =
            proposedValidRound > v.lockedRound && proposedValidRound >= 0 &&
            hasPrecommitQc(state, config,
                           static_cast<std::uint8_t>(proposedValidRound),
                           proposedBlock);
        break;
      case UnlockRule::UNSAFE_UNCONDITIONAL_HIGHER_ROUND:
        canPrevote = true;
        break;
      }
    }
    if (canPrevote) {
      honestPrevoteWeight += config.validators[i].weight;
    }
  }

  return honestPrevoteWeight >= *quorum;
}

std::string V1ConsensusFormalModel::serializeStateKey(const State &state) {
  std::string key;
  key.reserve(state.validators.size() * (6U + 4U * kMaxRounds) +
              state.proposals.size() * 4U + 4U);
  for (const auto &v : state.validators) {
    key.push_back(static_cast<char>(v.round));
    key.push_back(static_cast<char>(v.step));
    key.push_back(static_cast<char>(v.lockedValue));
    key.push_back(static_cast<char>(v.lockedRound));
    key.push_back(static_cast<char>(v.validValue));
    key.push_back(static_cast<char>(v.validRound));
    key.push_back(static_cast<char>(v.decided));
    for (std::size_t r = 0; r < kMaxRounds; ++r) {
      key.push_back(static_cast<char>(v.persistedPrevote[r]));
      key.push_back(static_cast<char>(v.persistedPrecommit[r]));
      key.push_back(static_cast<char>(v.wirePrevotes[r]));
      key.push_back(static_cast<char>(v.wirePrecommits[r]));
    }
  }
  key.push_back('|');
  for (const auto &p : state.proposals) {
    key.push_back(static_cast<char>(p.round));
    key.push_back(static_cast<char>(p.proposer));
    key.push_back(static_cast<char>(p.block));
    key.push_back(static_cast<char>(p.validRound));
  }
  return key;
}

V1ConsensusFormalModel::ExplorationReport
V1ConsensusFormalModel::exploreModel(const ModelConfig &config) {
  ExplorationReport report{};
  if (!isConfigValid(config)) {
    return report;
  }
  const auto total = checkedTotalWeight(config.validators);
  const auto quorum = quorumThreshold(total.value_or(0));
  if (!total.has_value() || !quorum.has_value()) {
    return report;
  }
  report.configValid = true;
  report.totalWeight = *total;
  report.byzantineWeight = byzantineWeight(config.validators);
  report.quorumWeight = *quorum;
  report.minQuorumIntersection =
      minimumQuorumIntersection(report.totalWeight, report.quorumWeight);
  report.faultBoundHolds =
      faultBoundHolds(report.totalWeight, report.byzantineWeight);

  const auto init = initialState(config);
  if (!init.has_value()) {
    return report;
  }

  std::deque<State> queue;
  std::unordered_set<std::string> visited;
  queue.push_back(*init);
  visited.insert(serializeStateKey(*init));

  const auto enqueue = [&](const State &next) {
    ++report.transitionCount;
    if (visited.size() >= config.maxExploredStates) {
      return;
    }
    std::string key = serializeStateKey(next);
    if (visited.insert(std::move(key)).second) {
      queue.push_back(next);
    }
  };

  const std::uint8_t numRounds = config.roundCount;

  while (!queue.empty()) {
    const State current = queue.front();
    queue.pop_front();
    ++report.exploredStates;

    const InvariantViolation violation = checkInvariants(current, config);
    if (violation != InvariantViolation::NONE &&
        report.firstViolation == InvariantViolation::NONE) {
      report.firstViolation = violation;
      report.violatingState = current;
    }

    bool anyPrecommitQc = false;
    for (std::uint8_t r = 0; r < numRounds; ++r) {
      for (const BlockId b : kValidBlocks) {
        if (hasPrecommitQc(current, config, r, b)) {
          anyPrecommitQc = true;
        }
      }
    }
    if (anyPrecommitQc) {
      ++report.finalizedStates;
    }

    if (report.faultBoundHolds && !canReachPostGstFinality(current, config)) {
      ++report.postGstDeadlockStates;
      if (!report.deadlockWitness.has_value()) {
        report.deadlockWitness = current;
      }
    }

    // Find current active round across honest validators.
    std::optional<std::uint8_t> activeRound;
    for (std::size_t i = 0; i < current.validators.size(); ++i) {
      if (!config.validators[i].byzantine) {
        activeRound = current.validators[i].round;
        break;
      }
    }
    if (!activeRound.has_value()) {
      continue;
    }
    const std::uint8_t r = *activeRound;

    // 1. Ensure proposals exist for round r.
    const std::size_t proposerIdx = *current.proposer(r);
    bool hasProposalInRound = false;
    for (const auto &p : current.proposals) {
      if (p.round == r) {
        hasProposalInRound = true;
        break;
      }
    }

    if (!hasProposalInRound) {
      if (!config.validators[proposerIdx].byzantine) {
        // Honest proposer: may first observe any higher-round PREVOTE QC on the
        // wire, then propose.
        State synced = current;
        for (std::uint8_t qr = 0; qr < r; ++qr) {
          for (const BlockId b : kValidBlocks) {
            if (hasPrevoteQc(synced, config, qr, b)) {
              honestObserveValidPrevoteQc(synced, config, proposerIdx, qr, b);
            }
          }
        }
        State nextB1 = synced;
        if (honestPropose(nextB1, config, proposerIdx, BlockId::VALID_B1)) {
          enqueue(nextB1);
        }
        if (synced.validators[proposerIdx].validValue == BlockId::NIL) {
          State nextB2 = synced;
          if (honestPropose(nextB2, config, proposerIdx, BlockId::VALID_B2)) {
            enqueue(nextB2);
          }
        }
      } else {
        // Byzantine proposer: can propose single valid/invalid blocks or
        // equivocate with conflicting proposals and validRound justifications.
        for (const BlockId b : kCandidateBlocks) {
          if (b == BlockId::INVALID_BAD && !config.enableInvalidBlockProposals) {
            continue;
          }
          State single = current;
          if (byzantinePropose(single, config, proposerIdx, r, b, -1)) {
            enqueue(single);
          }
          for (std::uint8_t qr = 0; qr < r; ++qr) {
            if (hasPrevoteQc(current, config, qr, b)) {
              State justified = current;
              if (byzantinePropose(justified, config, proposerIdx, r, b,
                                   static_cast<std::int8_t>(qr))) {
                enqueue(justified);
              }
            }
          }
        }
        // Equivocating Byzantine proposer: proposes both VALID_B1 and VALID_B2
        // in the same round.
        State equiv = current;
        if (byzantinePropose(equiv, config, proposerIdx, r, BlockId::VALID_B1,
                             -1) &&
            byzantinePropose(equiv, config, proposerIdx, r, BlockId::VALID_B2,
                             -1)) {
          enqueue(equiv);
        }
      }
      continue;
    }

    // 2. Honest PREVOTE phase (lowest-indexed honest validator without a
    // persisted prevote in round r).
    std::optional<std::size_t> nextPrevoteValidator;
    for (std::size_t i = 0; i < current.validators.size(); ++i) {
      if (!config.validators[i].byzantine &&
          current.validators[i].persistedPrevote[r] == BlockId::NONE) {
        nextPrevoteValidator = i;
        break;
      }
    }

    if (nextPrevoteValidator.has_value()) {
      const std::size_t u = *nextPrevoteValidator;
      for (const auto &p : current.proposals) {
        if (p.round != r) {
          continue;
        }
        State voted = current;
        if (honestPrevoteProposal(voted, config, u, p)) {
          enqueue(voted);
          if (config.enableCrashRecovery) {
            State crashed = voted;
            if (honestCrashRestart(crashed, config, u)) {
              enqueue(crashed);
            }
          }
        }
      }
      State timedOut = current;
      if (honestPrevoteTimeout(timedOut, config, u, false)) {
        enqueue(timedOut);
      }
      if (config.enableCrashRecovery &&
          config.persistenceRule ==
              PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST) {
        State unpersistedNil = current;
        if (honestPrevoteTimeout(unpersistedNil, config, u, true)) {
          enqueue(unpersistedNil);
          State restarted = unpersistedNil;
          if (honestCrashRestart(restarted, config, u)) {
            for (const auto &p : restarted.proposals) {
              if (p.round == r) {
                State doubleVoted = restarted;
                if (honestPrevoteProposal(doubleVoted, config, u, p)) {
                  enqueue(doubleVoted);
                }
              }
            }
          }
        }
      }
      continue;
    }

    // 3. Inject Byzantine prevotes for round r if not yet present so QCs that
    // depend on Byzantine participation are explored alongside Byzantine silence.
    bool byzantinePrevoteInjected = false;
    for (std::size_t i = 0; i < current.validators.size(); ++i) {
      if (config.validators[i].byzantine &&
          current.validators[i].wirePrevotes[r] == 0U) {
        byzantinePrevoteInjected = true;
        for (const BlockId target : kVoteTargets) {
          if (target == BlockId::INVALID_BAD &&
              !config.enableInvalidBlockProposals) {
            continue;
          }
          State withByzVote = current;
          if (byzantineVote(withByzVote, config, i, r, false, target)) {
            enqueue(withByzVote);
          }
        }
        State withByzEquiv = current;
        if (byzantineVote(withByzEquiv, config, i, r, false,
                          BlockId::VALID_B1) &&
            byzantineVote(withByzEquiv, config, i, r, false,
                          BlockId::VALID_B2)) {
          enqueue(withByzEquiv);
        }
        break;
      }
    }
    (void)byzantinePrevoteInjected;

    // 4. Honest PRECOMMIT phase (lowest-indexed honest validator without a
    // persisted precommit in round r).
    std::optional<std::size_t> nextPrecommitValidator;
    for (std::size_t i = 0; i < current.validators.size(); ++i) {
      if (!config.validators[i].byzantine &&
          current.validators[i].persistedPrecommit[r] == BlockId::NONE) {
        nextPrecommitValidator = i;
        break;
      }
    }

    if (nextPrecommitValidator.has_value()) {
      const std::size_t u = *nextPrecommitValidator;
      for (const BlockId b : kValidBlocks) {
        if (hasPrevoteQc(current, config, r, b)) {
          State locked = current;
          if (honestLockAndPrecommit(locked, config, u, b)) {
            enqueue(locked);
            if (config.enableCrashRecovery) {
              State crashed = locked;
              if (honestCrashRestart(crashed, config, u)) {
                enqueue(crashed);
              }
            }
          }
        }
      }
      State precommitNil = current;
      if (honestPrecommitNil(precommitNil, config, u, false)) {
        enqueue(precommitNil);
      }
      continue;
    }

    // 5. All honest validators have precommitted in round r: explore Byzantine
    // precommits, finalization, and advancement to round r + 1.
    for (std::size_t i = 0; i < current.validators.size(); ++i) {
      if (config.validators[i].byzantine &&
          current.validators[i].wirePrecommits[r] == 0U) {
        for (const BlockId b : kValidBlocks) {
          State withByzPrecommit = current;
          if (byzantineVote(withByzPrecommit, config, i, r, true, b)) {
            enqueue(withByzPrecommit);
          }
        }
        State withByzEquiv = current;
        if (byzantineVote(withByzEquiv, config, i, r, true,
                          BlockId::VALID_B1) &&
            byzantineVote(withByzEquiv, config, i, r, true,
                          BlockId::VALID_B2)) {
          enqueue(withByzEquiv);
        }
      }
    }

    for (const BlockId b : kValidBlocks) {
      if (hasPrecommitQc(current, config, r, b)) {
        State finalized = current;
        bool anyChanged = false;
        for (std::size_t i = 0; i < finalized.validators.size(); ++i) {
          if (!config.validators[i].byzantine &&
              finalized.validators[i].decided == BlockId::NIL) {
            anyChanged =
                honestFinalize(finalized, config, i, r, b) || anyChanged;
          }
        }
        if (anyChanged) {
          enqueue(finalized);
        }
      }
    }

    if (r + 1U < config.roundCount) {
      State advanced = current;
      bool allAdvanced = true;
      for (std::size_t i = 0; i < advanced.validators.size(); ++i) {
        if (!config.validators[i].byzantine) {
          if (advanced.validators[i].decided != BlockId::NIL) {
            allAdvanced = false;
            break;
          }
          if (!honestAdvanceRound(advanced, config, i,
                                  static_cast<std::uint8_t>(r + 1U))) {
            allAdvanced = false;
            break;
          }
        }
      }
      if (allAdvanced) {
        enqueue(advanced);
      }
    }
  }

  return report;
}

} // namespace nodo::consensus
