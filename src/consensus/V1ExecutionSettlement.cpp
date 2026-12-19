#include "consensus/V1Execution.hpp"

#include "consensus/V1WeightedProposerSchedule.hpp"

#include <algorithm>
#include <functional>
#include <optional>

namespace nodo::consensus {
namespace {

using Codec = V1Execution::Codec;
using Digest = V1Execution::Digest;
using Schedule = V1WeightedProposerSchedule;
using Wide = unsigned __int128;

constexpr std::uint8_t kStaked = 2, kUnbonding = 3, kTreasury = 4, kSpent = 5,
                       kBurned = 6;
constexpr std::uint8_t kPending = 1, kActive = 2, kExiting = 3, kJailed = 4,
                       kExited = 5;

void jail(Codec::ValidatorStateValue &validator, std::int64_t until) {
  validator.status = kJailed;
  validator.jailedUntil = std::max(validator.jailedUntil, until);
  validator.pendingKey = {};
  validator.rotationEpoch = 0;
  validator.exitEpoch = 0;
}

void insertLot(std::vector<Digest> &ids, const Digest &id) {
  ids.insert(std::lower_bound(ids.begin(), ids.end(), id), id);
}

std::vector<Schedule::Validator> members(const Codec::ValidatorSet &set) {
  std::vector<Schedule::Validator> result;
  result.reserve(set.entries.size());
  for (const auto &entry : set.entries) {
    result.push_back({entry.validatorId, entry.weight});
  }
  return result;
}

} // namespace

void V1Execution::slash() {
  // Admission has verified the signed pair and its age. Use the weight at
  // the offense, even after rotation, exit or a prior partial penalty.
  std::optional<Digest> last;
  for (const auto &proof : offenses) {
    require(!last || *last <= proof.id, "ENCODING");
    require(!state.evidence.contains(proof.id), "DUPLICATE");
    last = proof.id;
    require(proof.kind == 1 || proof.kind == 2, "TYPE");
    require(proof.height > 0 && proof.height < height, "HEIGHT");
    const auto old = history.find((proof.height - 1) / params.epochLengthBlocks);
    require(old != history.end() && state.validators.contains(proof.validator),
            "HEIGHT");
    const auto &entries = old->second.entries;
    const auto signer = std::ranges::lower_bound(
        entries, proof.validator, {}, &Codec::ValidatorEntry::validatorId);
    require(signer != entries.end() && signer->validatorId == proof.validator,
            "HEIGHT");
    const auto rate = proof.kind == 1 ? params.doubleVoteSlashBps
                                      : params.doubleProposalSlashBps;
    const auto target = static_cast<std::uint64_t>(
        (static_cast<Wide>(signer->weight) * rate + 9999) / 10000);
    auto validator = state.validators.at(proof.validator);
    auto stake = state.stakes.at(validator.positionId);
    auto collateral = stake.lockedLots;
    collateral.insert(collateral.end(), stake.unbondingLots.begin(),
                      stake.unbondingLots.end());
    std::sort(collateral.begin(), collateral.end());
    std::uint64_t burned = 0;
    for (const auto &id : collateral) {
      if (burned == target) {
        break;
      }
      auto lot = state.lots.at(id);
      auto &ids = lot.status == kStaked ? stake.lockedLots : stake.unbondingLots;
      const auto index = std::lower_bound(ids.begin(), ids.end(), id);
      require(index != ids.end() && *index == id, "SUPPLY");
      ids.erase(index);
      const auto amount = std::min(target - burned, lot.amount);
      if (amount == lot.amount) {
        lot.status = kBurned;
      } else {
        const auto rest = digest("SLASH", proof.id, id);
        output(rest, lot.originId, lot.owner, lot.amount - amount, lot.status,
               lot.unlockTime);
        insertLot(ids, rest);
        lot.status = kSpent;
      }
      state.lots.insert_or_assign(id, lot);
      burned += amount; // Capped by both the target and remaining collateral.
    }
    stake.unlockAmount = 0;
    stake.unlockEpoch = 0;
    jail(validator, deadline(params.jailSeconds));
    state.stakes.insert_or_assign(validator.positionId, std::move(stake));
    state.validators.insert_or_assign(proof.validator, validator);
    state.supply.slashedBurned = add(state.supply.slashedBurned, burned);
    state.evidence.insert_or_assign(proof.id, {height, proof.validator, burned});
    record(1, proof.id, 10, bytes(proof.id));
  }
}

void V1Execution::issue() {
  for (const auto &range : genesis.issuanceRanges) {
    if (epoch < range.firstEpoch || epoch > range.lastEpoch) {
      continue;
    }
    auto seed = bytes(header.genesisHash);
    const auto number = u64(epoch);
    seed.insert(seed.end(), number.begin(), number.end());
    const auto id = digest("ISSUANCE", seed);
    output(id, id, digest("TREASURY"), range.unitsPerEpoch, kTreasury);
    state.supply.minted = add(state.supply.minted, range.unitsPerEpoch);
    add(state.supply.genesis, state.supply.minted);
    record(6, id, 8, bytes({}));
    break; // Genesis ranges are disjoint.
  }
}

void V1Execution::release(const Digest &id, std::uint64_t amount) {
  auto position = state.stakes.at(id);
  const auto unlock = deadline(params.unbondingSeconds);
  if (position.unlockAmount != 0) {
    require(position.unlockAmount >= amount, "SUPPLY");
    position.unlockAmount -= amount;
    if (position.unlockAmount == 0) {
      position.unlockEpoch = 0;
    }
  }
  while (amount != 0) {
    require(!position.lockedLots.empty(), "SUPPLY");
    const Digest key = position.lockedLots.front();
    position.lockedLots.erase(position.lockedLots.begin());
    auto lot = state.lots.at(key);
    if (lot.amount <= amount) {
      amount -= lot.amount;
      lot.status = kUnbonding;
      lot.unlockTime = unlock;
      insertLot(position.unbondingLots, key);
    } else {
      auto seed = bytes(id);
      const auto number = u64(height);
      seed.insert(seed.end(), number.begin(), number.end());
      seed.insert(seed.end(), key.begin(), key.end());
      seed.push_back(0);
      const auto part = digest("UNLOCK", seed);
      seed.back() = 1;
      const auto rest = digest("UNLOCK", seed);
      output(part, lot.originId, lot.owner, amount, kUnbonding, unlock);
      output(rest, lot.originId, lot.owner, lot.amount - amount, kStaked);
      lot.status = kSpent;
      insertLot(position.unbondingLots, part);
      insertLot(position.lockedLots, rest);
      amount = 0;
    }
    state.lots.insert_or_assign(key, lot);
  }
  state.stakes.insert_or_assign(id, std::move(position));
  record(2, id, 3, bytes(id));
}

void V1Execution::select(const std::map<Digest, std::uint64_t> &counts) {
  const auto next = add(epoch, 1);
  auto registry = state.validators;
  std::map<Digest, std::uint64_t> weights;
  auto budget = static_cast<std::uint64_t>(
      static_cast<Wide>(state.live.totalWeight) * params.maxWeightChurnBps /
      10000);
  // Evidence removals are mandatory. Voluntary changes and inactivity
  // consume the shared budget and cannot reduce membership below four.
  for (const auto &member : state.active.entries) {
    if (registry.at(member.validatorId).status != kJailed) {
      weights.emplace(member.validatorId, member.weight);
    }
  }
  for (auto it = weights.begin(); it != weights.end();) {
    if (weights.size() > 4 && it->second <= budget &&
        4 * counts.at(it->first) < 3 * (params.epochLengthBlocks - 1)) {
      budget -= it->second;
      registry.update(it->first, [&](auto &validator) { jail(validator, deadline(86400)); });
      it = weights.erase(it);
    } else {
      ++it;
    }
  }

  // Scan due non-saturated positions in ascending (validator ID, position ID)
  // order, planning up to 128 positive releases so stalled zero-release exits
  // cannot head-of-line block later eligible releases, then commit in
  // ascending position ID order.
  std::vector<std::pair<Digest, Digest>> candidates;
  for (const auto &[id, position] : state.stakes) {
    if (position.lockedLots.size() + position.unbondingLots.size() >= 256) {
      continue;
    }
    const auto validator = registry.find(position.validatorId);
    const bool exit = validator != registry.end() &&
                      validator->second.positionId == id &&
                      validator->second.status == kExiting &&
                      validator->second.exitEpoch <= next;
    if (exit || (position.unlockAmount && position.unlockEpoch <= next)) {
      candidates.emplace_back(position.validatorId, id);
    }
  }
  std::sort(candidates.begin(), candidates.end());

  std::map<Digest, std::uint64_t> releases;
  for (const auto &[vid, id] : candidates) {
    if (releases.size() == 128) {
      break;
    }
    const auto &position = state.stakes.at(id);
    const auto validatorIt = registry.find(vid);
    const auto entry = weights.find(vid);
    std::uint64_t amount = position.unlockAmount;
    if (validatorIt != registry.end() && validatorIt->second.positionId == id &&
        entry != weights.end()) {
      const auto &validator = validatorIt->second;
      const auto locked = state.locked(position);
      const auto weight = entry->second;
      require(locked >= weight && weight >= params.minValidatorStake, "SUPPLY");
      const auto extra = locked - weight;
      auto cut = std::min(budget, weight - params.minValidatorStake);
      if (validator.status == kExiting && validator.exitEpoch <= next) {
        if (weights.size() > 4 && weight <= budget) {
          cut = weight;
        }
        amount = extra + cut;
      } else {
        cut = std::min(cut, amount > extra ? amount - extra : 0);
        amount = std::min(amount, extra + cut);
      }
      if (!amount) {
        continue;
      }
      budget -= cut;
      if (cut == weight) {
        weights.erase(entry);
        registry.update(vid, [](auto &entry) { entry.status = kExited; });
      } else {
        entry->second -= cut;
      }
    } else if (!amount) {
      continue;
    }
    releases.emplace(id, amount);
  }
  for (const auto &[id, amount] : releases) {
    release(id, amount);
  }

  const auto beforeActivations = registry;
  for (const auto &[id, previousValidator] : beforeActivations) {
    auto validator = previousValidator;
    const auto &position = state.stakes.at(validator.positionId);
    if ((validator.status == kPending || validator.status == kActive) &&
        validator.activationEpoch <= next && position.eligibleEpoch <= next &&
        !position.unlockAmount) {
      const auto current = weights.contains(id) ? weights.at(id) : 0;
      const auto locked = state.locked(position);
      require(locked >= current, "SUPPLY");
      const auto extra = std::min(budget, locked - current);
      if (current + extra >= params.minValidatorStake) {
        weights[id] = current + extra;
        budget -= extra;
        validator.status = kActive;
      }
    }
    if (validator.status == kActive && validator.rotationEpoch == next) {
      validator.consensusKey = validator.pendingKey;
      validator.pendingKey = {};
      validator.rotationEpoch = 0;
    }
    if (validator != previousValidator) {
      registry.insert_or_assign(id, validator);
    }
  }
  require(!weights.empty(), "VALIDATOR_STATE");
  require(weights.size() <= Schedule::kMaxValidators, "SIZE");
  Codec::ValidatorSet selected;
  selected.entries.reserve(weights.size());
  for (const auto &[id, weight] : weights) {
    const auto &v = registry.at(id);
    selected.entries.push_back({id, v.owner, v.consensusKey, weight, kActive});
  }
  if (state.active != selected || state.validators != registry) {
    auto old = std::move(state.active);
    state.active = std::move(selected);
    state.validators = std::move(registry);
    setRecord(old);
  }
}

void V1Execution::advance() {
  const auto &active = state.active.entries;
  const auto count = active.size();
  const auto &current = state.schedule;
  auto &live = state.live;
  require(current.lastFinalizedHeight == height - 1 &&
              current.setRoot == Codec::hashValidatorSet(state.active) &&
              current.entries.size() == count && live.entries.size() == count &&
              live.lastFinalizedHeight == height - 1 &&
              live.setRoot == current.setRoot && live.epoch == epoch &&
              live.totalWeight == current.totalWeight &&
              live.observedHeights == (offset ? offset - 1 : 0),
          "SUPPLY");
  std::map<Digest, std::uint64_t> counts;
  std::vector<Schedule::Priority> priorities;
  priorities.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    const auto &entry = live.entries[i];
    require(entry.validatorId == active[i].validatorId &&
                entry.validatorId == current.entries[i].validatorId &&
                entry.weight == active[i].weight &&
                entry.signedHeights <= live.observedHeights,
            "SUPPLY");
    counts.emplace(entry.validatorId, entry.signedHeights);
    priorities.push_back(current.entries[i].priority);
  }
  auto ranking = Schedule::restore(params.epochLengthBlocks, height - 1,
                                   current.setRoot, members(state.active),
                                   priorities);
  require(ranking && ranking->totalWeight() == current.totalWeight, "SUPPLY");
  require(std::adjacent_find(signers.begin(), signers.end(),
                             std::greater_equal<>()) == signers.end() &&
              (height > 1 || signers.empty()),
          "AUTH");
  // The boundary QC belongs to the old set and counts in neither window.
  if (offset) {
    std::uint64_t weight = 0;
    for (const auto &id : signers) {
      const auto member = std::ranges::lower_bound(
          active, id, {}, &Codec::ValidatorEntry::validatorId);
      require(member != active.end() && member->validatorId == id, "AUTH");
      weight = add(weight, member->weight);
      ++counts.at(id);
    }
    require(static_cast<Wide>(weight) * 3 > static_cast<Wide>(current.totalWeight) * 2,
            "AUTH");
  }
  std::optional<Schedule::NextSet> next;
  if (boundary) {
    issue();
    select(counts);
    next = Schedule::NextSet{Codec::hashValidatorSet(state.active),
                             members(state.active)};
  }
  // Reproposals retain the creator's round. Only the primary is debited
  // once for this finalized height, regardless of the number of retries.
  require(ranking->finalize(height, header.round, header.proposer, next),
          "B_PROPOSER");
  live = {next ? next->root : current.setRoot, height, boundary ? epoch + 1 : epoch,
          boundary ? 0 : offset, ranking->totalWeight(), {}};
  live.entries.reserve(state.active.entries.size());
  for (const auto &member : state.active.entries) {
    live.entries.push_back({member.validatorId, member.weight,
                            boundary ? 0 : counts.at(member.validatorId)});
  }
  const auto surcharge = 128 * std::max(count, live.entries.size());
  const auto key = bytes({});
  record(10, digest("LIVENESS-WINDOW"), 13, key, surcharge);
  state.schedule = std::get<Codec::ProposerScheduleStateValue>(
      Codec::decodeStateValue(12, key, ranking->stateValueBytes()));
  record(9, digest("PROPOSER-SCHEDULE"), 12, key);
}

} // namespace nodo::consensus
