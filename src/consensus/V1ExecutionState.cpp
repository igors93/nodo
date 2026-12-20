#include "consensus/V1Execution.hpp"
#include "V1ExecutionIndex.hpp"
#include "V1ExecutionTree.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <stdexcept>
#include <type_traits>

namespace nodo::consensus {

namespace {
using E = V1Execution;
using Codec = E::Codec;
using Bytes = E::Bytes;
using Digest = E::Digest;

Digest readId(const Bytes &key, std::size_t offset = 0) {
  Digest id{};
  E::require(key.size() >= offset + id.size(), "STATE_KEY");
  std::copy_n(key.begin() + offset, id.size(), id.begin());
  return id;
}

std::uint64_t readNumber(const Bytes &key) {
  E::require(key.size() == 8, "STATE_KEY");
  std::uint64_t n = 0;
  for (auto b : key) {
    n = (n << 8) | b;
  }
  return n;
}

Bytes leafKey(const Digest &id) { return E::bytes(id); }
Bytes leafKey(std::uint64_t number) { return E::u64(number); }
Bytes leafKey(const E::VoteKey &vote) {
  auto key = E::bytes(vote.first);
  key.insert(key.end(), vote.second.begin(), vote.second.end());
  return key;
}
} // namespace

void V1Execution::require(bool ok, std::string_view code) {
  if (!ok) {
    throw std::invalid_argument(std::string(code));
  }
}

std::uint64_t V1Execution::add(std::uint64_t a, std::uint64_t b) {
  require(b <= std::numeric_limits<std::uint64_t>::max() - a, "OVERFLOW");
  return a + b;
}

Bytes V1Execution::bytes(const Digest &key) {
  return {key.begin(), key.end()};
}

Bytes V1Execution::u64(std::uint64_t value) {
  Bytes result(8);
  for (auto it = result.rbegin(); it != result.rend(); ++it) {
    *it = static_cast<unsigned char>(value);
    value >>= 8;
  }
  return result;
}

Digest V1Execution::digest(std::string_view domain, const Bytes &data) {
  return serialization::V1EncodingPrimitives::hash(domain, data);
}

Digest V1Execution::digest(std::string_view domain, const Digest &a, const Digest &b) {
  auto data = bytes(a);
  data.insert(data.end(), b.begin(), b.end());
  return digest(domain, data);
}

Digest V1Execution::root(const std::vector<Codec::StateLeaf> &leaves) {
  std::vector<Bytes> encoded;
  encoded.reserve(leaves.size());
  for (const auto &leaf : leaves) {
    encoded.push_back(Codec::encodeStateLeaf(leaf));
  }
  return serialization::V1EncodingPrimitives::merkleRoot("state", encoded);
}

// Keep the exact versions that produced the tree. Public state fields may
// change even outside execution, so a cached root alone is never sufficient.
// The cache has no link to previous commitments or to a caller-owned root.
struct V1Execution::State::Commitment {
  Tables tables;
  detail::V1ExecutionIndex index;
  std::optional<Codec::SupplyStateValue> supply;
  std::shared_ptr<const Codec::ProposerScheduleStateValue> schedule;
  std::shared_ptr<const Codec::LivenessWindowStateValue> live;
  detail::V1ExecutionTree tree;

  void refresh(const State &state, std::vector<Digest> *effects, bool executing = false) {
    detail::V1ExecutionTree::Changes changes;
    const auto put = [&](std::uint8_t domain, const Bytes &key,
                         Codec::StateValueVariant value) {
      auto encoded = Codec::encodeStateLeaf({domain, key, {}, std::move(value)});
      if (tree.put(changes, domain, key, std::move(encoded)) && effects) {
        Bytes id{domain, 0, 0, 0, static_cast<unsigned char>(key.size())};
        id.insert(id.end(), key.begin(), key.end());
        effects->push_back(digest("EFFECT", id));
      }
    };
    const auto rows = [&]<class Map>(std::uint8_t domain, const Map &before,
                                     const Map &after) {
      if (before.sharesWith(after)) {
        return;
      }
      Map::difference(before, after, [&](const auto *prior, const auto *next) {
        if (!next) {
          if (prior) {
            tree.erase(changes, domain, leafKey(prior->first));
          }
        } else if constexpr (std::is_same_v<typename Map::mapped_type, Codec::ParameterSet>) {
          put(domain, leafKey(next->first), Codec::ParameterScheduleStateValue{next->second});
        } else {
          put(domain, leafKey(next->first), next->second);
        }
      });
    };
    rows(1, tables.accounts, state.accounts);
    rows(2, tables.lots, state.lots);
    rows(3, tables.stakes, state.stakes);
    rows(4, tables.validators, state.validators);
    rows(5, tables.proposals, state.proposals);
    rows(6, tables.votes, state.votes);
    rows(7, tables.spends, state.spends);
    if (supply != state.supply) {
      supply = state.supply;
      put(8, bytes({}), *supply);
    }
    rows(9, tables.parameters, state.parameters);
    rows(10, tables.evidence, state.evidence);
    rows(11, tables.upgrades, state.upgrades);
    // During execution a schedule changes once, at its own height advance.
    // Comparing two vectors on every user receipt would multiply validator
    // work by transaction count. Public root() still checks every field.
    if (!schedule || schedule->lastFinalizedHeight != state.schedule.lastFinalizedHeight ||
        (!executing && *schedule != state.schedule)) {
      schedule = std::make_shared<const Codec::ProposerScheduleStateValue>(state.schedule);
      put(12, bytes({}), *schedule);
    }
    if (!live || live->lastFinalizedHeight != state.live.lastFinalizedHeight ||
        (!executing && *live != state.live)) {
      live = std::make_shared<const Codec::LivenessWindowStateValue>(state.live);
      put(13, bytes({}), *live);
    }
    tree.finish(changes);
    tables = state;
  }
};

Digest V1Execution::State::checkpoint(std::vector<Digest> *effects) {
  auto next = committed ? std::make_shared<Commitment>(*committed)
                        : std::make_shared<Commitment>();
  next->index.update(next->tables, *this);
  next->refresh(*this, effects, true);
  committed = std::move(next);
  return committed->tree.root();
}

bool V1Execution::State::matchesCommitment() const {
  if (!committed) return false;
  const auto &t = committed->tables;
  return accounts.sharesWith(t.accounts) && lots.sharesWith(t.lots) &&
         stakes.sharesWith(t.stakes) && validators.sharesWith(t.validators) &&
         proposals.sharesWith(t.proposals) && votes.sharesWith(t.votes) &&
         spends.sharesWith(t.spends) && parameters.sharesWith(t.parameters) &&
         evidence.sharesWith(t.evidence) && upgrades.sharesWith(t.upgrades) &&
         supply == committed->supply && schedule == *committed->schedule &&
         live == *committed->live && schedule.setRoot == Codec::hashValidatorSet(active);
}

const detail::V1ExecutionIndex &V1Execution::State::index() const {
  require(committed != nullptr, "STATE_INDEX");
  return committed->index;
}

std::uint64_t V1Execution::State::pendingUpgradeHeight() const {
  return index().pendingUpgrade;
}

void V1Execution::State::auditMembership() const {
  index().checkMembership(*this);
}

Digest V1Execution::State::root() const {
  auto next = committed ? *committed : Commitment{};
  next.refresh(*this, nullptr);
  return next.tree.root();
}

Bytes V1Execution::State::committedValue(std::uint8_t domain, const Bytes &key) const {
  const auto *encoded = committed->tree.get(domain, key);
  return encoded ? Codec::decodeStateLeaf(*encoded).valueBytes : Bytes{};
}

V1Execution::State V1Execution::State::restore(
    const std::vector<Codec::StateLeaf> &leaves) {
  State s;
  for (const auto &leaf : leaves) {
    const auto &key = leaf.key;
    const auto value = Codec::decodeStateValue(leaf.domain, key, leaf.valueBytes);
    switch (leaf.domain) {
    case 1: s.accounts.emplace(readId(key), std::get<0>(value)); break;
    case 2: s.lots.emplace(readId(key), std::get<1>(value)); break;
    case 3: s.stakes.emplace(readId(key), std::get<2>(value)); break;
    case 4: s.validators.emplace(readId(key), std::get<3>(value)); break;
    case 5: s.proposals.emplace(readId(key), std::get<4>(value)); break;
    case 6: s.votes.emplace(VoteKey{readId(key), readId(key, 32)}, std::get<5>(value)); break;
    case 7: s.spends.emplace(readId(key), std::get<6>(value)); break;
    case 8: s.supply = std::get<7>(value); break;
    case 9: s.parameters.emplace(readNumber(key), std::get<8>(value).parameters); break;
    case 10: s.evidence.emplace(readId(key), std::get<9>(value)); break;
    case 11: s.upgrades.emplace(readNumber(key), std::get<10>(value)); break;
    case 12: s.schedule = std::get<11>(value); break;
    case 13: s.live = std::get<12>(value); break;
    default: require(false, "STATE_DOMAIN");
    }
  }
  for (const auto &entry : s.live.entries) {
    require(s.validators.contains(entry.validatorId), "BACKING");
    const auto &v = s.validators.at(entry.validatorId);
    s.active.entries.push_back({entry.validatorId, v.owner, v.consensusKey,
                                entry.weight, 2});
  }
  require(s.leaves() == leaves, "STATE_ORDER");
  s.audit();
  s.checkpoint();
  return s;
}

std::vector<Codec::StateLeaf> V1Execution::State::leaves() const {
  std::vector<Codec::StateLeaf> result;
  const auto put = [&](std::uint8_t domain, Bytes key, Codec::StateValueVariant v) {
    result.push_back({domain, std::move(key), Codec::encodeStateValue(domain, v),
                      std::move(v)});
  };
  const auto table = [&](std::uint8_t domain, const auto &rows) {
    for (const auto &[key, value] : rows) {
      put(domain, bytes(key), value);
    }
  };
  table(1, accounts);
  table(2, lots);
  table(3, stakes);
  table(4, validators);
  table(5, proposals);
  for (const auto &[key, vote] : votes) {
    Bytes id = bytes(key.first);
    id.insert(id.end(), key.second.begin(), key.second.end());
    put(6, std::move(id), vote);
  }
  table(7, spends);
  put(8, bytes({}), supply);
  for (const auto &[key, value] : parameters) {
    put(9, u64(key), Codec::ParameterScheduleStateValue{value});
  }
  table(10, evidence);
  for (const auto &[key, value] : upgrades) {
    put(11, u64(key), value);
  }
  put(12, bytes({}), schedule);
  put(13, bytes({}), live);
  return result;
}

const Codec::ParameterSet &
V1Execution::State::parametersAt(std::uint64_t epoch) const {
  auto it = parameters.upper_bound(epoch);
  require(it != parameters.begin(), "PARAMETERS");
  return std::prev(it)->second;
}

std::uint64_t V1Execution::State::locked(const Codec::StakeStateValue &position) const {
  std::uint64_t sum = 0;
  for (const auto &id : position.lockedLots) {
    const auto *lot = lots.get(id);
    require(lot && lot->owner == position.owner && lot->status == 2, "STAKE_LOT");
    sum = add(sum, lot->amount);
  }
  return sum;
}

void V1Execution::State::audit() const {
  const auto treasury = digest("TREASURY");
  const auto &initial = parameters.at(0);
  std::map<Digest, std::uint64_t> balances;
  std::set<Digest> assigned, deposits, members, keys;
  std::map<Digest, detail::StakeBurnWindow> burns;
  const auto height = live.lastFinalizedHeight;
  std::uint64_t total = 0, slashed = 0, allocation = 0;
  std::uint64_t reserve = 0, initialReserve = 0, issued = 0, disbursed = 0;
  std::map<std::uint64_t, std::uint64_t> spendByEpoch;
  for (const auto &[id, proof] : evidence) {
    require(proof.inclusionHeight <= height && validators.contains(proof.offender), "BACKING");
    slashed = add(slashed, proof.slash);
    burns[proof.offender].include(proof, initial.epochLengthBlocks);
  }
  for (const auto &[id, p] : stakes) {
    require(accounts.contains(p.owner) &&
                p.lockedLots.size() + p.unbondingLots.size() <= 256 &&
                p.unlockAmount <= locked(p) && (!p.unlockAmount == !p.unlockEpoch),
            "STAKE");
    for (const auto *ids : {&p.lockedLots, &p.unbondingLots}) {
      for (const auto &key : *ids) {
        require(lots.contains(key), "STAKE_LOT");
        const auto &lot = lots.at(key);
        require(assigned.insert(key).second && lot.owner == p.owner &&
                    lot.status == (ids == &p.lockedLots ? 2 : 3), "STAKE_LOT");
      }
    }
  }
  for (const auto &[id, p] : proposals) {
    detail::checkDeposit(*this, id, p);
    if (p.decision == 1) {
      require(deposits.insert(p.depositLotId).second, "DEPOSIT");
    }
    require(spends.contains(id) == (p.kind == 2 && p.decision == 4), "SPEND");
  }
  for (const auto &[id, spend] : spends) {
    require(proposals.contains(id), "SPEND");
    const auto &p = proposals.at(id);
    detail::checkPayment(*this, id, spend);
    auto &used = spendByEpoch[spend.executionEpoch];
    used = add(used, spend.amount);
    require(used <= parametersAt(spend.executionEpoch).maxTreasurySpendPerEpoch, "SPEND");
    disbursed = add(disbursed, spend.amount);
    auto key = bytes(spend.recipient);
    const auto amount = u64(spend.amount);
    key.insert(key.end(), amount.begin(), amount.end());
    require(p.actionBytes == key &&
                add(p.closeEpoch, initial.treasuryTimelockEpochs) <= spend.executionEpoch &&
                spend.executionEpoch < p.expiryEpoch, "SPEND");
  }
  for (const auto &[id, lot] : lots) {
    require(lot.amount && lot.createdHeight <= height && lot.status >= 1 && lot.status <= 7 &&
                assigned.contains(id) == (lot.status == 2 || lot.status == 3) &&
                deposits.contains(id) == (lot.status == 7), "LOT");
    // Spent and burned inputs retain the original identity and amount.
    // Include them in the immutable allocation, never in circulating supply.
    if (!lot.createdHeight) allocation = add(allocation, lot.amount);
    if (lot.owner == treasury) {
      detail::checkReserveLot(*this, id, lot);
      if (!lot.createdHeight) initialReserve = add(initialReserve, lot.amount);
      else if (lot.originId == id) issued = add(issued, lot.amount);
      if (lot.status == 4) reserve = add(reserve, lot.amount);
    } else {
      require(accounts.contains(lot.owner), "OWNER");
    }
    if (lot.status == 5 || lot.status == 6) {
      continue;
    }
    require((lot.status == 4 ? lot.owner == treasury : accounts.contains(lot.owner)) &&
                (lot.status == 3 ? lot.unlockTime > 0 : lot.unlockTime == 0) &&
                (lot.status != 7 || lot.amount >= initial.minProposalDeposit), "OWNER");
    total = add(total, lot.amount);
    if (lot.status == 1) {
      balances[lot.owner] = add(balances[lot.owner], lot.amount);
    }
  }
  require(supply.genesis && supply.genesis == allocation && issued == supply.minted &&
              slashed == supply.slashedBurned &&
              add(add(total, slashed), supply.burned) == add(supply.genesis, supply.minted),
          "SUPPLY");
  require(add(reserve, disbursed) == add(initialReserve, supply.minted), "TREASURY");
  for (const auto &[owner, account] : accounts) {
    require(owner != treasury && balances[owner] == account.available &&
                (account.key == Digest{} ? !account.nonce :
                 Codec::deriveAccountId(account.key) == owner), "BALANCE");
  }
  const auto setRoot = Codec::hashValidatorSet(active);
  require(schedule.setRoot == setRoot && live.setRoot == setRoot &&
              schedule.lastFinalizedHeight == live.lastFinalizedHeight &&
              schedule.totalWeight == live.totalWeight &&
              schedule.entries.size() == active.entries.size() &&
              live.entries.size() == active.entries.size(), "SET_ROOT");
  if (!height) {
    require(stakes.size() == active.entries.size() && validators.size() == stakes.size() &&
                !supply.minted && !supply.burned && !supply.slashedBurned, "BACKING");
  }
  std::uint64_t voting = 0;
  for (std::size_t i = 0; i < active.entries.size(); ++i) {
    const auto &entry = active.entries[i];
    const auto &id = entry.validatorId;
    require(validators.contains(id), "BACKING");
    const auto &v = validators.at(id);
    require(members.insert(id).second && schedule.entries[i].validatorId == id &&
                live.entries[i].validatorId == id && live.entries[i].weight == entry.weight &&
                stakes.contains(v.positionId), "BACKING");
    const auto &position = stakes.at(v.positionId);
    if (!height) {
      require(position.unbondingLots.empty() && position.lockedLots.size() <= 128 &&
                  !position.unlockAmount && !position.eligibleEpoch &&
                  !v.activationEpoch && !v.rotationEpoch && !v.exitEpoch && !v.jailedUntil &&
                  Codec::deriveValidatorId(v.consensusKey) == id, "BACKING");
    }
    const auto burn = burns.find(id);
    detail::StakeBurnWindow::requireBacking(
        *this, entry, locked(position), burn == burns.end() ? nullptr : &burn->second);
    voting = add(voting, entry.weight);
  }
  require(voting == live.totalWeight, "BACKING");
  for (const auto &[id, v] : validators) {
    require(stakes.contains(v.positionId), "BACKING");
    const auto &p = stakes.at(v.positionId);
    const auto original = Codec::deriveValidatorId(v.consensusKey);
    require(p.owner == v.owner && p.validatorId == id &&
                (v.status != 1 || locked(p) >= initial.minValidatorStake) &&
                ((v.status != 2 && v.status != 3) || members.contains(id)) &&
                (original == id || !validators.contains(original)) &&
                keys.insert(v.consensusKey).second &&
                (v.pendingKey == Digest{}) == (v.rotationEpoch == 0) &&
                (!v.rotationEpoch || (v.status == 2 && keys.insert(v.pendingKey).second &&
                 !validators.contains(Codec::deriveValidatorId(v.pendingKey)))), "REGISTRY");
  }
}

} // namespace nodo::consensus
