#include "consensus/V1ConsensusFormalModel.hpp"

#include <algorithm>
#include <bit>
#include <deque>
#include <limits>
#include <unordered_set>

namespace nodo::consensus {

namespace {

// Keep the empty parameter list: cppcheck 2.13 cannot parse this without it.
constexpr auto kCandidateBlocks = []() {
  using Model = V1ConsensusFormalModel;
  std::array<Model::BlockId, 3 * Model::kMaxRounds> ids{};
  for (std::size_t i = 0; i < ids.size(); ++i) {
    ids[i] = static_cast<Model::BlockId>(2 + i);
  }
  return ids;
}();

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
  if (round >= config.roundCount || round >= kMaxRounds || !isVoteTarget(target) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const auto mask = targetMask(target);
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
  if (round >= config.roundCount || round >= kMaxRounds || !isVoteTarget(target) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const auto mask = targetMask(target);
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
  if (roundA >= kMaxRounds || roundB >= kMaxRounds || roundA >= config.roundCount ||
      roundB >= config.roundCount || !isCandidateBlock(blockA) ||
      !isCandidateBlock(blockB) ||
      state.validators.size() != config.validators.size()) {
    return 0;
  }
  const auto maskA = targetMask(blockA);
  const auto maskB = targetMask(blockB);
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
    return creationRound(proposal.block) == proposal.round;
  }
  if (proposal.validRound < 0 ||
      creationRound(proposal.block) > static_cast<unsigned>(proposal.validRound) ||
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
  if (!validator.online || validator.round != proposal.round ||
      !std::binary_search(validator.inbox.proposals.begin(),
                          validator.inbox.proposals.end(), proposal, proposalLess)) {
    return false;
  }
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
           knowsQc(state, config, validatorIndex,
                   static_cast<std::uint8_t>(proposal.validRound), proposal.block, true);
  case UnlockRule::UNSAFE_UNCONDITIONAL_HIGHER_ROUND:
    return static_cast<std::int8_t>(proposal.round) > validator.lockedRound;
  }
  return false;
}

namespace {
using Model = V1ConsensusFormalModel;
using Id = Model::BlockId;
using Kind = Model::Kind;
using Event = Model::Event;
using State = Model::State;
using Config = Model::ModelConfig;

bool contains(const std::vector<Model::Proposal> &list,
              const Model::Proposal &proposal) {
  return std::binary_search(list.begin(), list.end(), proposal, proposalLess);
}

bool hasValue(const Model::ValidatorState &v, Id block) {
  return v.lockedValue == block || v.validValue == block || v.decided == block ||
         std::any_of(v.inbox.proposals.begin(), v.inbox.proposals.end(),
                     [block](const auto &p) { return p.block == block; });
}

bool addBallot(Model::Mask &slot, Id block) {
  const auto bit = Model::targetMask(block);
  if (!bit || (slot & bit)) {
    return false;
  }
  slot |= bit;
  return true;
}
} // namespace

bool V1ConsensusFormalModel::knowsQc(
    const State &state, const ModelConfig &config, std::size_t recipient,
    std::uint8_t round, BlockId block, bool precommit) noexcept {
  if (recipient >= state.validators.size() || round >= config.roundCount ||
      round >= kMaxRounds || !isVoteTarget(block) ||
      state.validators.size() != config.validators.size()) {
    return false;
  }
  const auto total = checkedTotalWeight(config.validators);
  if (!total) {
    return false;
  }
  const auto &v = state.validators[recipient];
  const auto &inbox = v.inbox;
  const auto mask = targetMask(block);
  if (precommit) {
    if ((v.decidedRound == round && v.decided == block) ||
        (inbox.precommitProofs[round] & mask)) {
      return true;
    }
  } else if ((v.validRound == round && v.validValue == block) ||
             (v.lockedRound == round && v.lockedValue == block) ||
             (inbox.prevoteProofs[round] & mask)) {
    return true;
  }
  const auto &votes = precommit ? inbox.precommits : inbox.prevotes;
  std::uint64_t weight = 0;
  for (std::size_t i = 0; i < config.validators.size(); ++i) {
    if (votes[i][round] & mask) {
      weight += config.validators[i].weight;
    }
  }
  return weight >= *quorumThreshold(*total);
}

bool V1ConsensusFormalModel::apply(State &state, const ModelConfig &config,
                                    const Event &e) {
  const auto i = e.actor;
  const auto r = e.round;
  const auto b = e.block;
  if (i >= state.validators.size() || r >= config.roundCount ||
      state.validators.size() != config.validators.size() ||
      !isConfigValid(config)) {
    return false;
  }
  auto &v = state.validators[i];
  const bool faulty = config.validators[i].byzantine;
  const bool current = v.round == r && v.decided == Id::NIL;
  const bool target = b == Id::NIL || (isCandidateBlock(b) && creationRound(b) <= r);
  const auto leader = *state.proposer(r);
  const Proposal p{r, static_cast<std::uint8_t>(leader), b, e.validRound};
  if (e.kind == Kind::Crash || e.kind == Kind::Restart) {
    if (faulty || !config.enableCrashRecovery ||
        v.online != (e.kind == Kind::Crash)) {
      return false;
    }
    v.online = !v.online;
    if (!v.online) {
      v.inbox = {};
      v.step = Step::PROPOSE;
    } else if (v.decided != Id::NIL) {
      v.step = Step::DECIDED;
    } else if (v.persistedPrecommit[v.round] != Id::NONE) {
      v.step = Step::PRECOMMIT;
    } else if (v.persistedPrevote[v.round] != Id::NONE) {
      v.step = Step::PREVOTE;
    }
    return true;
  }
  if (!v.online) {
    return false;
  }
  if (faulty) {
    if (e.kind == Kind::ByzantineProposal && i == leader &&
        (config.enableInvalidBlockProposals || isValidBlock(b)) &&
        isProposalAdmissible(state, config, p) && !contains(state.proposals, p)) {
      insertProposalSorted(state.proposals, p);
      return true;
    }
    if (!target) {
      return false;
    }
    if (e.kind == Kind::ByzantinePrevote) {
      return addBallot(v.wirePrevotes[r], b);
    }
    if (e.kind == Kind::ByzantinePrecommit) {
      return addBallot(v.wirePrecommits[r], b);
    }
    return false;
  }

  switch (e.kind) {
  case Kind::SignProposal: {
    if (!current || i != leader || v.step != Step::PROPOSE ||
        !isValidBlock(b) || !isProposalAdmissible(state, config, p) ||
        std::any_of(state.signedProposals.begin(), state.signedProposals.end(),
                    [r](const auto &entry) { return entry.round == r; })) {
      return false;
    }
    const bool reuse = config.reproposalRule == ReproposalRule::V1_REPROPOSE_VALID_VALUE &&
                       v.validRound >= 0;
    if (reuse ? (b != v.validValue || e.validRound != v.validRound)
              : e.validRound != -1) {
      return false;
    }
    insertProposalSorted(state.signedProposals, p);
    return true;
  }
  case Kind::SendProposal:
    if (leader != i || !contains(state.signedProposals, p) ||
        contains(state.proposals, p)) {
      return false;
    }
    insertProposalSorted(state.proposals, p);
    return true;
  case Kind::ReceiveProposal:
    if (!contains(state.proposals, p) || contains(v.inbox.proposals, p) ||
        !isProposalAdmissible(state, config, p)) {
      return false;
    }
    insertProposalSorted(v.inbox.proposals, p);
    if (p.validRound >= 0) {
      // The PREVOTE proof travels with the immutable value (kinds 7/15).
      addBallot(v.inbox.prevoteProofs[static_cast<std::size_t>(p.validRound)], b);
    }
    return true;
  case Kind::Prevote:
  case Kind::PrevoteTimeout: {
    if (!current || v.step != Step::PROPOSE || v.persistedPrevote[r] != Id::NONE ||
        (e.kind == Kind::Prevote && !contains(v.inbox.proposals, p))) {
      return false;
    }
    const auto vote = e.kind == Kind::Prevote && canHonestPrevoteBlock(state, config, i, p)
                          ? b : Id::NIL;
    if (vote == Id::NIL && config.persistenceRule ==
                               PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST) {
      addBallot(v.wirePrevotes[r], Id::NIL);
    } else {
      v.persistedPrevote[r] = vote;
    }
    v.step = Step::PREVOTE;
    return true;
  }
  case Kind::SendPrevote:
    return target && v.persistedPrevote[r] == b && addBallot(v.wirePrevotes[r], b);
  case Kind::SendPrecommit:
    return target && v.persistedPrecommit[r] == b && addBallot(v.wirePrecommits[r], b);
  case Kind::ReceivePrevote:
  case Kind::ReceivePrecommit: {
    if (!target || e.source >= state.validators.size()) {
      return false;
    }
    const bool pc = e.kind == Kind::ReceivePrecommit;
    const auto &sender = state.validators[e.source];
    const auto &wire = pc ? sender.wirePrecommits : sender.wirePrevotes;
    auto &inbox = pc ? v.inbox.precommits : v.inbox.prevotes;
    return (wire[r] & targetMask(b)) && addBallot(inbox[e.source][r], b);
  }
  case Kind::ReceivePrevoteQc:
    return hasPrevoteQc(state, config, r, b) && addBallot(v.inbox.prevoteProofs[r], b);
  case Kind::ReceivePrecommitQc:
    return hasPrecommitQc(state, config, r, b) && addBallot(v.inbox.precommitProofs[r], b);
  case Kind::Observe:
    if (v.decided != Id::NIL || r > v.round || v.validRound >= r ||
        (r == v.round && v.persistedPrecommit[r] == Id::NONE) ||
        !isValidBlock(b) || !hasValue(v, b) || !knowsQc(state, config, i, r, b, false)) {
      return false;
    }
    v.validRound = static_cast<std::int8_t>(r);
    v.validValue = b;
    return true;
  case Kind::LockAndPrecommit:
  case Kind::PrecommitTimeout: {
    if (!current || v.step != Step::PREVOTE || v.persistedPrevote[r] == Id::NONE ||
        v.wirePrevotes[r] == 0 ||
        v.persistedPrecommit[r] != Id::NONE) {
      return false;
    }
    if (e.kind == Kind::LockAndPrecommit) {
      if (!isValidBlock(b) || !hasValue(v, b) || !knowsQc(state, config, i, r, b, false)) {
        return false;
      }
      v.lockedValue = v.validValue = v.persistedPrecommit[r] = b;
      v.lockedRound = v.validRound = static_cast<std::int8_t>(r);
    } else if (config.persistenceRule == PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST) {
      addBallot(v.wirePrecommits[r], Id::NIL);
    } else {
      v.persistedPrecommit[r] = Id::NIL;
    }
    v.step = Step::PRECOMMIT;
    return true;
  }
  case Kind::Advance:
    if (!current || r + 1 >= config.roundCount || v.step != Step::PRECOMMIT ||
        v.persistedPrecommit[r] == Id::NONE || v.wirePrecommits[r] == 0) {
      return false;
    }
    ++v.round;
    v.step = Step::PROPOSE;
    return true;
  case Kind::Decide:
    if (v.decided != Id::NIL || !isValidBlock(b) || !hasValue(v, b) ||
        !knowsQc(state, config, i, r, b, true)) {
      return false;
    }
    v.decided = b;
    v.decidedRound = static_cast<std::int8_t>(r);
    v.step = Step::DECIDED;
    return true;
  default:
    return false;
  }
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

  for (const auto &p : state.signedProposals) {
    if (!isProposalAdmissible(state, config, p) ||
        config.validators[p.proposer].byzantine || !isValidBlock(p.block)) {
      return InvariantViolation::TYPE_DOMAIN;
    }
  }
  for (const auto &p : state.proposals) {
    if (!isProposalAdmissible(state, config, p)) {
      return InvariantViolation::TYPE_DOMAIN;
    }
    if (!config.validators[p.proposer].byzantine &&
        !contains(state.signedProposals, p)) {
      return InvariantViolation::PERSISTED_BEFORE_EXPOSED;
    }
  }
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
      if ((v.lockedRound == -1) != (v.lockedValue == Id::NIL) ||
          (v.validRound == -1) != (v.validValue == Id::NIL) ||
          (v.decidedRound == -1) != (v.decided == Id::NIL) ||
          v.validRound < v.lockedRound || v.validRound > v.round ||
          (v.validRound >= 0 && !hasPrevoteQc(state, config, v.validRound, v.validValue)) ||
          (v.lockedRound >= 0 &&
           (!hasPrevoteQc(state, config, v.lockedRound, v.lockedValue) ||
            v.persistedPrecommit[v.lockedRound] != v.lockedValue)) ||
          (v.decided != Id::NIL &&
           !hasPrecommitQc(state, config, v.decidedRound, v.decided))) {
        return InvariantViolation::TYPE_DOMAIN;
      }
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
        const auto pc = v.persistedPrecommit[r];
        if (pc != Id::NONE &&
            (!v.wirePrevotes[r] ||
             (pc != Id::NIL &&
              (!isValidBlock(pc) || !hasPrevoteQc(state, config, r, pc))))) {
          return InvariantViolation::TYPE_DOMAIN;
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
    for (const auto b : kCandidateBlocks) {
      if (!isValidBlock(b) && (hasPrecommitQc(state, config, r, b) ||
                               hasPrevoteQc(state, config, r, b))) {
        return InvariantViolation::VALIDITY;
      }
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

std::optional<V1ConsensusFormalModel::Witness>
V1ConsensusFormalModel::postGstPath(const State &state,
                                     const ModelConfig &config) {
  const auto total = checkedTotalWeight(config.validators);
  if (!total || !faultBoundHolds(*total, byzantineWeight(config.validators)) ||
      checkInvariants(state, config) != InvariantViolation::NONE) {
    return std::nullopt;
  }
  Witness witness{{}, state};
  auto &s = witness.finalState;
  auto record = [&](Event event) {
    if (!apply(s, config, event) ||
        checkInvariants(s, config) != InvariantViolation::NONE) {
      return false;
    }
    witness.path.push_back(event);
    return true;
  };

  std::vector<std::size_t> honest;
  std::int8_t highest = -1;
  Id value = Id::NIL;
  std::optional<std::size_t> decided;
  for (std::size_t i = 0; i < s.validators.size(); ++i) {
    if (config.validators[i].byzantine) {
      continue;
    }
    const auto &v = s.validators[i];
    if (!v.online && !record({Kind::Restart, i})) {
      return std::nullopt;
    }
    honest.push_back(i);
    if (v.validRound > highest) {
      highest = v.validRound;
      value = v.validValue;
    }
    if (v.decided != Id::NIL) {
      decided = i;
    }
  }
  // An honest holder can relay the authenticated value and proof. A global
  // quorum that depends on unseen Byzantine messages is not a relay source.
  auto relayValue = [&](std::size_t to, Id block) {
    if (hasValue(s.validators[to], block)) {
      return true;
    }
    for (const auto &p : s.proposals) {
      if (p.block == block) {
        return record({Kind::ReceiveProposal, to, p.round, block, 0, p.validRound});
      }
    }
    return false;
  };
  if (decided) {
    const auto &holder = s.validators[*decided];
    const auto r = static_cast<std::uint8_t>(holder.decidedRound);
    for (auto i : honest) {
      if (s.validators[i].decided != Id::NIL) {
        continue;
      }
      if (!relayValue(i, holder.decided) ||
          (!knowsQc(s, config, i, r, holder.decided, true) &&
           !record({Kind::ReceivePrecommitQc, i, r, holder.decided})) ||
          !record({Kind::Decide, i, r, holder.decided})) {
        return std::nullopt;
      }
    }
    return witness;
  }

  // Check the cut. Do not advance anybody, erase earlier votes, create a
  // hypothetical extra round, or ask a Byzantine voter for help.
  const auto r = s.validators[honest.front()].round;
  const auto leader = *s.proposer(r);
  if (config.validators[leader].byzantine || highest >= r) {
    return std::nullopt;
  }
  for (auto i : honest) {
    const auto &v = s.validators[i];
    if (v.round != r || v.step != Step::PROPOSE ||
        v.persistedPrevote[r] != Id::NONE || v.persistedPrecommit[r] != Id::NONE) {
      return std::nullopt;
    }
  }
  if (highest >= 0 && s.validators[leader].validRound < highest) {
    const auto proofRound = static_cast<std::uint8_t>(highest);
    if (!relayValue(leader, value) ||
        (!knowsQc(s, config, leader, proofRound, value, false) &&
         !record({Kind::ReceivePrevoteQc, leader, proofRound, value})) ||
        !record({Kind::Observe, leader, proofRound, value})) {
      return std::nullopt;
    }
  }
  if (highest < 0 || config.reproposalRule == ReproposalRule::LEGACY_FRESH_BLOCK_ONLY) {
    value = fresh(r, Id::VALID_B1);
    highest = -1;
  }
  if (!record({Kind::SignProposal, leader, r, value, 0, highest}) ||
      !record({Kind::SendProposal, leader, r, value, 0, highest})) {
    return std::nullopt;
  }
  for (auto i : honest) {
    if (!record({Kind::ReceiveProposal, i, r, value, 0, highest}) ||
        !record({Kind::Prevote, i, r, value, 0, highest}) ||
        !record({Kind::SendPrevote, i, r, s.validators[i].persistedPrevote[r]})) {
      return std::nullopt;
    }
  }
  for (auto i : honest) {
    for (auto signer : honest) {
      if (!record({Kind::ReceivePrevote, i, r,
                   s.validators[signer].persistedPrevote[r], signer})) {
        return std::nullopt;
      }
    }
    if (!record({Kind::LockAndPrecommit, i, r, value}) ||
        !record({Kind::SendPrecommit, i, r, value})) {
      return std::nullopt;
    }
  }
  for (auto i : honest) {
    for (auto signer : honest) {
      if (!record({Kind::ReceivePrecommit, i, r, value, signer})) {
        return std::nullopt;
      }
    }
    if (!record({Kind::Decide, i, r, value})) {
      return std::nullopt;
    }
  }
  return witness;
}

// Fixed-width fields and sorted, length-delimited lists. The frozen ranking
// is a pure function of the fixed configuration for this exploration.
std::string V1ConsensusFormalModel::serializeStateKey(const State &s) {
  std::string key;
  auto byte = [&](auto x) { key.push_back(static_cast<char>(x)); };
  auto word = [&](std::size_t x) { byte(x >> 8U); byte(x & 255U); };
  auto proposals = [&](const auto &list) {
    word(list.size());
    for (const auto &p : list) {
      byte(p.round);
      byte(p.proposer);
      byte(p.block);
      byte(p.validRound);
    }
  };
  proposals(s.signedProposals);
  proposals(s.proposals);
  for (const auto &v : s.validators) {
    byte(v.online);
    byte(v.round);
    byte(v.step);
    byte(v.lockedValue);
    byte(v.lockedRound);
    byte(v.validValue);
    byte(v.validRound);
    byte(v.decided);
    byte(v.decidedRound);
    proposals(v.inbox.proposals);
    for (std::size_t r = 0; r < kMaxRounds; ++r) {
      byte(v.persistedPrevote[r]);
      byte(v.persistedPrecommit[r]);
      word(v.wirePrevotes[r]);
      word(v.wirePrecommits[r]);
      word(v.inbox.prevoteProofs[r]);
      word(v.inbox.precommitProofs[r]);
      for (std::size_t i = 0; i < s.validators.size(); ++i) {
        word(v.inbox.prevotes[i][r]);
        word(v.inbox.precommits[i][r]);
      }
    }
  }
  return key;
}

namespace {
// Generate the entire event alphabet for this state. Only apply() enables
// a transition. No active-round selection, signer ordering or forced lockstep.
template <class Emit>
void enumerate(const State &s, const Config &config, Emit emit) {
  for (std::size_t i = 0; i < s.validators.size(); ++i) {
    const auto &v = s.validators[i];
    const bool faulty = config.validators[i].byzantine;
    if (!faulty) {
      emit(Event{v.online ? Kind::Crash : Kind::Restart, i});
      if (!v.online) {
        continue;
      }
      emit(Event{Kind::PrevoteTimeout, i, v.round});
      emit(Event{Kind::PrecommitTimeout, i, v.round});
      emit(Event{Kind::Advance, i, v.round});
      for (const auto &p : s.signedProposals) {
        if (p.proposer == i) {
          emit(Event{Kind::SendProposal, i, p.round, p.block, 0, p.validRound});
        }
      }
      for (const auto &p : s.proposals) {
        emit(Event{Kind::ReceiveProposal, i, p.round, p.block, 0, p.validRound});
      }
      for (const auto &p : v.inbox.proposals) {
        emit(Event{Kind::Prevote, i, p.round, p.block, 0, p.validRound});
      }
    }
    for (std::uint8_t r = 0; r < config.roundCount; ++r) {
      if (!faulty) {
        if (v.persistedPrevote[r] != Id::NONE) {
          emit(Event{Kind::SendPrevote, i, r, v.persistedPrevote[r]});
        }
        if (v.persistedPrecommit[r] != Id::NONE) {
          emit(Event{Kind::SendPrecommit, i, r, v.persistedPrecommit[r]});
        }
      }
      for (unsigned code = 1; code <= 4U + 3U * r; ++code) {
        const auto b = static_cast<Id>(code);
        if (b != Id::NIL && s.proposer(r) == i && (faulty || v.round == r)) {
          const auto kind = faulty ? Kind::ByzantineProposal : Kind::SignProposal;
          if (Model::creationRound(b) == r) {
            emit(Event{kind, i, r, b});
          }
          for (unsigned proof = Model::creationRound(b); proof < r; ++proof) {
            emit(Event{kind, i, r, b, 0, static_cast<std::int8_t>(proof)});
          }
        }
        if (faulty) {
          emit(Event{Kind::ByzantinePrevote, i, r, b});
          emit(Event{Kind::ByzantinePrecommit, i, r, b});
          continue;
        }
        for (std::size_t j = 0; j < s.validators.size(); ++j) {
          const auto &sender = s.validators[j];
          if (sender.wirePrevotes[r] & Model::targetMask(b)) {
            emit(Event{Kind::ReceivePrevote, i, r, b, j});
          }
          if (sender.wirePrecommits[r] & Model::targetMask(b)) {
            emit(Event{Kind::ReceivePrecommit, i, r, b, j});
          }
        }
        if (Model::hasPrevoteQc(s, config, r, b)) {
          emit(Event{Kind::ReceivePrevoteQc, i, r, b});
          emit(Event{Kind::Observe, i, r, b});
          emit(Event{Kind::LockAndPrecommit, i, r, b});
        }
        if (Model::hasPrecommitQc(s, config, r, b)) {
          emit(Event{Kind::ReceivePrecommitQc, i, r, b});
          emit(Event{Kind::Decide, i, r, b});
        }
      }
    }
  }
}
} // namespace

V1ConsensusFormalModel::ExplorationReport
V1ConsensusFormalModel::exploreModel(const ModelConfig &config) {
  ExplorationReport report;
  auto initial = initialState(config);
  if (!initial) {
    return report;
  }
  report.configValid = true;
  report.totalWeight = *checkedTotalWeight(config.validators);
  report.byzantineWeight = byzantineWeight(config.validators);
  report.quorumWeight = *quorumThreshold(report.totalWeight);
  report.minQuorumIntersection =
      minimumQuorumIntersection(report.totalWeight, report.quorumWeight);
  report.faultBoundHolds = faultBoundHolds(report.totalWeight, report.byzantineWeight);

  struct Node {
    State state;
    std::size_t index;
    std::size_t depth;
  };
  std::deque<Node> pending;
  std::vector<std::pair<std::size_t, Event>> parents;
  std::unordered_set<std::string> seen;
  seen.insert(serializeStateKey(*initial));
  pending.push_back({std::move(*initial), 0, 0});
  while (!pending.empty()) {
    Node node = std::move(pending.front());
    pending.pop_front();
    ++report.exploredStates;
    report.maxDepthReached = node.depth;
    report.firstViolation = checkInvariants(node.state, config);
    if (report.firstViolation != InvariantViolation::NONE) {
      report.violatingState = node.state;
      for (auto at = node.index; at; at = parents[at - 1].first) {
        report.counterexample.push_back(parents[at - 1].second);
      }
      std::reverse(report.counterexample.begin(), report.counterexample.end());
      break;
    }
    if (std::any_of(node.state.validators.begin(), node.state.validators.end(),
                    [](const auto &v) { return v.decided != Id::NIL; })) {
      ++report.finalizedStates;
    }
    if (node.depth == config.maxDepth) {
      ++report.depthFrontier;
      continue;
    }
    enumerate(node.state, config, [&](const Event &event) {
      if (report.stateLimitHit) {
        return;
      }
      State next = node.state;
      if (!apply(next, config, event)) {
        return;
      }
      ++report.transitionCount;
      if (!seen.insert(serializeStateKey(next)).second) {
        return;
      }
      if (seen.size() > config.maxExploredStates) {
        report.stateLimitHit = true;
        return;
      }
      parents.emplace_back(node.index, event);
      pending.push_back({std::move(next), parents.size(), node.depth + 1});
    });
    if (report.stateLimitHit) {
      break;
    }
  }
  return report;
}

} // namespace nodo::consensus
