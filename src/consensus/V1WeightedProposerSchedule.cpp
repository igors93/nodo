#include "consensus/V1WeightedProposerSchedule.hpp"

#include <algorithm>
#include <limits>
#include <numeric>
#include <utility>

namespace nodo::consensus {

namespace {

using Schedule = V1WeightedProposerSchedule;
using Priority = Schedule::Priority;

bool add(Priority left, Priority right, Priority &result) {
  return !__builtin_add_overflow(left, right, &result);
}

bool subtract(Priority left, Priority right, Priority &result) {
  return !__builtin_sub_overflow(left, right, &result);
}

void appendU64(std::vector<unsigned char> &bytes, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    bytes.push_back(static_cast<unsigned char>(value >> shift));
  }
}

void appendU32(std::vector<unsigned char> &bytes, std::uint32_t value) {
  for (int shift = 24; shift >= 0; shift -= 8) {
    bytes.push_back(static_cast<unsigned char>(value >> shift));
  }
}

void appendI128(std::vector<unsigned char> &bytes, Priority value) {
  const unsigned __int128 raw = static_cast<unsigned __int128>(value);
  for (int shift = 120; shift >= 0; shift -= 8) {
    bytes.push_back(static_cast<unsigned char>(raw >> shift));
  }
}

} // namespace

bool V1WeightedProposerSchedule::validSet(
    const std::vector<Validator> &validators,
    std::uint64_t &totalWeight) {
  if (validators.empty() || validators.size() > kMaxValidators) {
    return false;
  }
  totalWeight = 0;
  for (std::size_t i = 0; i < validators.size(); ++i) {
    const Validator &validator = validators[i];
    if (validator.weight == 0 ||
        (i > 0 && !(validators[i - 1].id < validator.id)) ||
        validator.weight >
            std::numeric_limits<std::uint64_t>::max() - totalWeight) {
      return false;
    }
    totalWeight += validator.weight;
  }
  return totalWeight != 0;
}

std::optional<V1WeightedProposerSchedule>
V1WeightedProposerSchedule::create(
    std::uint64_t epochLengthBlocks, const Digest &genesisSetRoot,
    const std::vector<Validator> &genesisValidators) {
  if (genesisValidators.size() > kMaxValidators) {
    return std::nullopt;
  }
  return restore(epochLengthBlocks, 0, genesisSetRoot, genesisValidators,
                 std::vector<Priority>(genesisValidators.size(), 0));
}

std::optional<V1WeightedProposerSchedule>
V1WeightedProposerSchedule::restore(
    std::uint64_t epochLengthBlocks, std::uint64_t lastFinalizedHeight,
    const Digest &setRoot, const std::vector<Validator> &validators,
    const std::vector<Priority> &priorities) {
  V1WeightedProposerSchedule state;
  if (epochLengthBlocks == 0 ||
      lastFinalizedHeight == std::numeric_limits<std::uint64_t>::max() ||
      !validSet(validators, state.m_totalWeight) ||
      validators.size() != priorities.size() ||
      (lastFinalizedHeight == 0 &&
       (validators.size() < 4 ||
        std::any_of(priorities.begin(), priorities.end(),
                    [](Priority value) { return value != 0; })))) {
    return std::nullopt;
  }
  auto ranked = rank(validators, priorities, state.m_totalWeight);
  if (!ranked) {
    return std::nullopt;
  }
  state.m_epochLengthBlocks = epochLengthBlocks;
  state.m_nextHeight = lastFinalizedHeight + 1;
  state.m_setRoot = setRoot;
  state.m_validators = validators;
  state.m_priorities = priorities;
  state.m_ranking = std::move(*ranked);
  return state;
}

std::optional<V1WeightedProposerSchedule::Ranking>
V1WeightedProposerSchedule::rank(const std::vector<Validator> &validators,
                                 const std::vector<Priority> &priorities,
                                 std::uint64_t totalWeight) {
  if (validators.size() != priorities.size()) {
    return std::nullopt;
  }
  const auto [low, high] =
      std::minmax_element(priorities.begin(), priorities.end());
  Priority range = 0;
  if (!subtract(*high, *low, range) ||
      range > 2 * static_cast<Priority>(totalWeight) + 1) {
    return std::nullopt;
  }
  Priority sum = 0;
  Ranking result;
  result.scores.reserve(validators.size());
  for (std::size_t i = 0; i < validators.size(); ++i) {
    Priority score = 0;
    if (!add(sum, priorities[i], sum) ||
        !add(priorities[i], static_cast<Priority>(validators[i].weight),
             score)) {
      return std::nullopt;
    }
    result.scores.push_back(score);
  }
  if (sum != 0) {
    return std::nullopt;
  }
  result.order.resize(validators.size());
  std::iota(result.order.begin(), result.order.end(), 0);
  std::sort(result.order.begin(), result.order.end(),
            [&](std::size_t left, std::size_t right) {
              if (result.scores[left] != result.scores[right]) {
                return result.scores[left] > result.scores[right];
              }
              return validators[left].id < validators[right].id;
            });
  return result;
}

std::optional<V1WeightedProposerSchedule::Digest>
V1WeightedProposerSchedule::select(const std::vector<Validator> &validators,
                                   const std::vector<Priority> &priorities,
                                   std::uint64_t round) {
  std::uint64_t totalWeight = 0;
  if (!validSet(validators, totalWeight)) {
    return std::nullopt;
  }
  const auto ranked = rank(validators, priorities, totalWeight);
  if (!ranked) {
    return std::nullopt;
  }
  return validators[ranked->order[round % ranked->order.size()]].id;
}

std::optional<V1WeightedProposerSchedule::Digest>
V1WeightedProposerSchedule::proposer(std::uint64_t height,
                                    std::uint64_t round) const {
  if (height != m_nextHeight) {
    return std::nullopt;
  }
  return m_validators[m_ranking.order[round % m_ranking.order.size()]].id;
}

bool V1WeightedProposerSchedule::rebase(
    const std::vector<Validator> &oldValidators,
    const std::vector<Priority> &oldPriorities,
    const std::vector<Validator> &newValidators, std::uint64_t newWeight,
    std::vector<Priority> &result) {
  result.resize(newValidators.size());
  std::vector<bool> carries(newValidators.size(), false);
  std::optional<Priority> lowest;
  for (std::size_t i = 0; i < newValidators.size(); ++i) {
    const auto it = std::lower_bound(
        oldValidators.begin(), oldValidators.end(), newValidators[i].id,
        [](const Validator &entry, const Digest &id) { return entry.id < id; });
    if (it == oldValidators.end() || it->id != newValidators[i].id) {
      continue;
    }
    const std::size_t oldIndex = static_cast<std::size_t>(
        std::distance(oldValidators.begin(), it));
    result[i] = oldPriorities[oldIndex];
    carries[i] = true;
    if (!lowest || result[i] < *lowest) {
      lowest = result[i];
    }
  }
  for (std::size_t i = 0; i < newValidators.size(); ++i) {
    if (!carries[i]) {
      if (lowest && !subtract(*lowest, static_cast<Priority>(newWeight),
                              result[i])) {
        return false;
      }
      if (!lowest) {
        result[i] = 0;
      }
    }
  }

  return true;
}

bool V1WeightedProposerSchedule::normalize(
    std::vector<Priority> &priorities, std::uint64_t totalWeight) {
  const auto [minimum, maximum] =
      std::minmax_element(priorities.begin(), priorities.end());
  Priority range = 0;
  if (!subtract(*maximum, *minimum, range)) {
    return false;
  }
  const Priority threshold = static_cast<Priority>(totalWeight) * 2;
  if (range > threshold) {
    const Priority divisor = range / threshold + (range % threshold != 0);
    for (Priority &priority : priorities) {
      priority /= divisor; // Signed integer division truncates toward zero.
    }
  }

  Priority sum = 0;
  for (const Priority priority : priorities) {
    if (!add(sum, priority, sum)) {
      return false;
    }
  }
  const Priority average = sum / static_cast<Priority>(priorities.size());
  for (Priority &priority : priorities) {
    if (!subtract(priority, average, priority)) {
      return false;
    }
  }
  sum = 0;
  for (const Priority priority : priorities) {
    if (!add(sum, priority, sum)) {
      return false;
    }
  }
  const Priority direction = sum > 0 ? -1 : 1;
  const std::size_t remainder = static_cast<std::size_t>(sum > 0 ? sum : -sum);
  if (remainder >= priorities.size()) {
    return false;
  }
  for (std::size_t i = 0; i < remainder; ++i) {
    if (!add(priorities[i], direction, priorities[i])) {
      return false;
    }
  }
  sum = 0;
  for (const Priority priority : priorities) {
    if (!add(sum, priority, sum)) {
      return false;
    }
  }
  const auto [finalMinimum, finalMaximum] =
      std::minmax_element(priorities.begin(), priorities.end());
  return sum == 0 &&
         subtract(*finalMaximum, *finalMinimum, range) &&
         range <= threshold + 1;
}

bool V1WeightedProposerSchedule::finalize(
    std::uint64_t height, std::uint64_t round, const Digest &signedProposer,
    const std::optional<NextSet> &nextSet) {
  if (height != m_nextHeight ||
      height == std::numeric_limits<std::uint64_t>::max() ||
      (nextSet && height % m_epochLengthBlocks != 0)) {
    return false;
  }
  std::uint64_t nextWeight = m_totalWeight;
  if (nextSet && !validSet(nextSet->validators, nextWeight)) {
    return false;
  }
  if (proposer(height, round) != signedProposer) {
    return false;
  }
  std::vector<Priority> nextPriorities = m_ranking.scores;
  const std::size_t primary = m_ranking.order.front();
  if (!subtract(nextPriorities[primary],
                static_cast<Priority>(m_totalWeight),
                nextPriorities[primary])) {
    return false;
  }
  const auto &members = nextSet ? nextSet->validators : m_validators;
  if (nextSet && members != m_validators) {
    std::vector<Priority> rebased;
    if (!rebase(m_validators, nextPriorities, members, nextWeight, rebased)) {
      return false;
    }
    nextPriorities = std::move(rebased);
  }
  if (!normalize(nextPriorities, nextWeight)) {
    return false;
  }
  auto ranked = rank(members, nextPriorities, nextWeight);
  if (!ranked) {
    return false;
  }
  if (nextSet) {
    m_validators = members;
    m_setRoot = nextSet->root;
    m_totalWeight = nextWeight;
  }
  m_priorities = std::move(nextPriorities);
  m_ranking = std::move(*ranked);
  ++m_nextHeight;
  return true;
}

std::vector<unsigned char>
V1WeightedProposerSchedule::stateValueBytes() const {
  std::vector<unsigned char> bytes;
  bytes.reserve(32 + 8 + 8 + 4 + m_validators.size() * (4 + 32 + 16));
  bytes.insert(bytes.end(), m_setRoot.begin(), m_setRoot.end());
  appendU64(bytes, m_nextHeight - 1);
  appendU64(bytes, m_totalWeight);
  appendU32(bytes, static_cast<std::uint32_t>(m_validators.size()));
  for (std::size_t i = 0; i < m_validators.size(); ++i) {
    appendU32(bytes, 48);
    bytes.insert(bytes.end(), m_validators[i].id.begin(),
                 m_validators[i].id.end());
    appendI128(bytes, m_priorities[i]);
  }
  return bytes;
}

} // namespace nodo::consensus
