#include "V1ExecutionIndex.hpp"

#include <algorithm>
#include <bit>
#include <set>
#include <stdexcept>

namespace nodo::consensus::detail {
namespace {
using E = V1Execution;
using Codec = E::Codec;
using Digest = E::Digest;
using Key = MaturityIndex::Key;
constexpr std::size_t kBits = 2 * Digest{}.size() * 8;

unsigned char octet(const Key &key, std::size_t index) {
  const auto n = key.first.size();
  return index < n ? key.first[index] : key.second[index - n];
}

std::size_t commonBits(const Key &a, const Key &b) {
  for (std::size_t i = 0; i < kBits / 8; ++i) {
    const auto diff = static_cast<unsigned char>(octet(a, i) ^ octet(b, i));
    if (diff) return i * 8 + std::countl_zero(diff);
  }
  return kBits;
}

bool rightBranch(const Key &id, std::size_t bit) {
  return (octet(id, bit / 8) & (0x80U >> (bit % 8))) != 0;
}

std::uint64_t subtract(std::uint64_t value, std::uint64_t amount) {
  E::require(amount <= value, "SUPPLY");
  return value - amount;
}

template <class Map, class Visit>
void changes(const Map &before, const Map &after, Visit visit) {
  if (before.sharesWith(after)) return;
  Map::difference(before, after, [&](const auto *prior, const auto *next) {
    // All V1 primary tables are append-or-update. A spent lot remains a
    // tombstone and resolved events still count towards their epoch slots.
    if (!next) throw std::invalid_argument("STATE_KEY");
    visit(next->first, prior ? &prior->second : nullptr, next->second);
  });
}

template <class Map>
std::uint64_t amountAt(const Map &table, const typename Map::key_type &id) {
  const auto *amount = table.get(id);
  return amount ? *amount : 0;
}

const Digest &treasuryOwner() {
  static const auto owner = E::digest("TREASURY");
  return owner;
}

bool liveLot(const Codec::CoinLotStateValue &v) {
  return v.status != 5 && v.status != 6;
}
} // namespace

void checkReserveLot(const E::State &state, const Digest &id, const Codec::CoinLotStateValue &lot) {
  E::require((lot.status == 4 || lot.status == 5) && !lot.unlockTime, "TREASURY");
  if (!lot.createdHeight) return;
  if (id == lot.originId) {
    // The pinned genesis and schedule authenticate the issuance ID and
    // amount when the state is first attached to a history.
    const auto length = state.parameters.at(0).epochLengthBlocks;
    E::require(length && lot.createdHeight % length == 0, "SUPPLY");
    return;
  }
  auto seed = E::bytes(lot.originId);
  seed.resize(36);
  const auto *payment = state.lots.get(E::digest("TREASURY-LOT", seed));
  seed.back() = 1;
  E::require(payment && payment->createdHeight == lot.createdHeight &&
             id == E::digest("TREASURY-LOT", seed) && state.spends.contains(lot.originId),
             "SPEND");
}

void checkDeposit(const E::State &state, const Digest &id, const Codec::ProposalStateValue &p) {
  auto seed = E::bytes(id);
  seed.resize(36);
  const auto *lot = state.lots.get(p.depositLotId);
  const auto &params = state.parameters.at(0);
  E::require(lot && E::digest("LOT", seed) == p.depositLotId && lot->originId == id &&
             lot->amount >= params.minProposalDeposit && state.accounts.contains(lot->owner) &&
             !lot->unlockTime && lot->createdHeight && params.epochLengthBlocks &&
             (lot->createdHeight - 1) / params.epochLengthBlocks + 1 == p.openEpoch,
             "DEPOSIT");
  // Only an approved deposit can become spendable. A subsequent spend
  // leaves the same identifier and original amount as a tombstone.
  if (p.decision == 1) E::require(lot->status == 7, "DEPOSIT");
  else if (p.decision == 3) E::require(lot->status == 6, "DEPOSIT");
  else E::require(lot->status == 1 || lot->status == 5, "DEPOSIT");
}

void checkPayment(const E::State &state, const Digest &id,
                  const Codec::TreasuryExecutionStateValue &s) {
  auto seed = E::bytes(id);
  seed.resize(36);
  const auto *lot = state.lots.get(E::digest("TREASURY-LOT", seed));
  const auto length = state.parameters.at(0).epochLengthBlocks;
  E::require(lot && lot->originId == id && lot->owner == s.recipient &&
             lot->owner != treasuryOwner() && state.accounts.contains(lot->owner) &&
             s.amount && lot->amount == s.amount && (lot->status == 1 || lot->status == 5) &&
             !lot->unlockTime && lot->createdHeight && length &&
             (lot->createdHeight - 1) / length == s.executionEpoch, "SPEND");
}

void StakeBurnWindow::include(const Codec::EvidenceStateValue &proof,
                              std::uint64_t epochLength) {
  E::require(proof.inclusionHeight && epochLength, "BACKING");
  const auto included = (proof.inclusionHeight - 1) / epochLength;
  // Snapshot evidence is ordered by evidence ID, not by inclusion height.
  if (included > epoch) {
    epoch = included;
    burned = 0;
  }
  if (included == epoch) burned = E::add(burned, proof.slash);
}

void StakeBurnWindow::requireBacking(const E::State &state, const Codec::ValidatorEntry &member,
                                     std::uint64_t locked, const StakeBurnWindow *last) {
  const auto &params = state.parameters.at(0);
  const auto &v = state.validators.at(member.validatorId);
  const auto height = state.live.lastFinalizedHeight;
  E::require(params.epochLengthBlocks && state.live.epoch == height / params.epochLengthBlocks &&
             member.status == 2 && member.weight >= params.minValidatorStake &&
             v.owner == member.owner && v.consensusKey == member.consensusKey,
             "BACKING");
  if (!height) {
    E::require(v.status == 2 && locked == member.weight, "BACKING");
    return;
  }
  // At an epoch boundary the next set is already installed, so evidence
  // included in the boundary block cannot back any weight in that set.
  const bool penalized = last && last->epoch == state.live.epoch;
  if (v.status == 4) {
    E::require(penalized && last->burned && v.jailedUntil > 0 &&
               (locked >= member.weight || member.weight - locked <= last->burned),
               "BACKING");
  } else {
    E::require(!penalized && (v.status == 2 || v.status == 3) &&
               locked >= member.weight, "BACKING");
  }
}

struct MaturityIndex::Node {
  Key key;
  std::uint64_t minimum;
  std::size_t split;
  Ptr left, right;
};

MaturityIndex::Ptr MaturityIndex::replace(const Ptr &root, const Key &key,
                                          std::uint64_t epoch) {
  const auto leaf = [&]() -> Ptr {
    if (!epoch) return {};
    return std::make_shared<const Node>(Node{key, epoch, kBits, {}, {}});
  };
  const auto branch = [](std::size_t split, Ptr l, Ptr r) -> Ptr {
    if (!l || !r) return l ? l : r;
    return std::make_shared<const Node>(
        Node{l->key, std::min(l->minimum, r->minimum), split, std::move(l), std::move(r)});
  };
  if (!root) return leaf();
  const auto split = commonBits(root->key, key);
  if (split < root->split) {
    if (!epoch) return root;
    return rightBranch(key, split) ? branch(split, root, leaf())
                                   : branch(split, leaf(), root);
  }
  if (root->split == kBits) return leaf();
  const auto bit = root->split;
  if (rightBranch(key, bit)) {
    return branch(bit, root->left, replace(root->right, key, epoch));
  }
  return branch(bit, replace(root->left, key, epoch), root->right);
}

void MaturityIndex::set(const Key &key, std::uint64_t epoch) {
  root = replace(root, key, epoch);
}

std::vector<Key> MaturityIndex::firstDue(std::uint64_t epoch, std::size_t limit) const {
  std::vector<Key> found;
  const auto visit = [&](const auto &self, const Ptr &node) -> void {
    if (!node || node->minimum > epoch || found.size() == limit) return;
    if (node->split == kBits) {
      found.push_back(node->key);
    } else {
      self(self, node->left);
      self(self, node->right);
    }
  };
  visit(visit, root);
  return found;
}

void V1ExecutionIndex::update(const E::Tables &before, const E::State &after) {
  const auto &initial = after.parameters.at(0);
  std::set<Digest> owners, linked, positions;
  // Subtract *all* replaced live amounts first. Otherwise a split or a
  // transfer at maximum supply could overflow solely because its output ID
  // sorts before the consumed input.
  changes(before.lots, after.lots, [&](const auto &id, const auto *prior, const auto &lot) {
    if (!prior) return;
    E::require(liveLot(*prior) && prior->amount == lot.amount &&
               prior->owner == lot.owner && prior->originId == lot.originId &&
               prior->createdHeight == lot.createdHeight, "LOT");
    // Whole-lot transitions leave provenance intact. Only release sets
    // a new deadline. Splits consume the original and use fresh IDs.
    const bool release = prior->status == 2 && lot.status == 3;
    const bool debit = prior->status != 7 && lot.status == 5;
    const bool slash = (prior->status == 2 || prior->status == 3) && lot.status == 6;
    const bool decision = prior->status == 7 && (lot.status == 1 || lot.status == 6);
    E::require(release || ((debit || slash || decision) && prior->unlockTime == lot.unlockTime),
               "LOT");
    live = subtract(live, prior->amount);
    if (prior->status == 4) {
      E::require(treasury.erase(id), "TREASURY");
      treasuryBalance = subtract(treasuryBalance, prior->amount);
    } else if (prior->status == 1) {
      const auto &owner = prior->owner;
      available.insert_or_assign(owner, subtract(available.at(owner), prior->amount));
      owners.insert(owner);
    }
  });
  changes(before.lots, after.lots, [&](const auto &id, const auto *prior, const auto &lot) {
    E::require(lot.amount && lot.status >= 1 && lot.status <= 7, "LOT");
    if (!prior) {
      // Only an initial rebuild may encounter tombstones or height zero.
      E::require(before.lots.empty() || (lot.createdHeight && liveLot(lot)), "LOT");
      if (lot.owner == treasuryOwner()) {
        checkReserveLot(after, id, lot);
        if (!lot.createdHeight) initialReserve = E::add(initialReserve, lot.amount);
        else if (lot.originId == id) issued = E::add(issued, lot.amount);
      }
    }
    linked.insert(id);
    if (!liveLot(lot)) return;
    E::require((lot.status == 4 ? lot.owner == treasuryOwner() : after.accounts.contains(lot.owner)) &&
               (lot.status == 3 ? lot.unlockTime > 0 : lot.unlockTime == 0) &&
               (lot.status != 7 || lot.amount >= initial.minProposalDeposit), "OWNER");
    live = E::add(live, lot.amount);
    if (lot.status == 4) {
      E::require(treasury.emplace(id, lot.amount), "TREASURY");
      treasuryBalance = E::add(treasuryBalance, lot.amount);
    } else if (lot.status == 1) {
      available.insert_or_assign(lot.owner, E::add(amountAt(available, lot.owner), lot.amount));
      owners.insert(lot.owner);
    }
  });
  changes(before.accounts, after.accounts, [&](const auto &id, const auto *prior, const auto &a) {
    if (prior) {
      E::require((prior->key == Digest{} || prior->key == a.key) &&
                 prior->nonce <= a.nonce && a.nonce - prior->nonce <= 1, "BALANCE");
    }
    E::require(id != treasuryOwner() && (a.key == Digest{} ? !a.nonce :
               Codec::deriveAccountId(a.key) == id), "BALANCE");
    owners.insert(id);
  });
  for (const auto &id : owners) {
    E::require(after.accounts.at(id).available == amountAt(available, id), "BALANCE");
  }

  changes(before.stakes, after.stakes, [&](const auto &id, const auto *prior, const auto &p) {
    if (prior) {
      E::require(prior->owner == p.owner && prior->validatorId == p.validatorId, "STAKE");
      for (const auto *ids : {&prior->lockedLots, &prior->unbondingLots}) {
        for (const auto &lot : *ids) {
          E::require(assigned.erase(lot), "STAKE_LOT");
          linked.insert(lot);
        }
      }
    }
    const auto count = p.lockedLots.size() + p.unbondingLots.size();
    const auto total = after.locked(p);
    E::require(after.accounts.contains(p.owner) && count <= 256 && p.unlockAmount <= total &&
               (!p.unlockAmount == !p.unlockEpoch), "STAKE");
    for (const auto *ids : {&p.lockedLots, &p.unbondingLots}) {
      for (const auto &lot : *ids) {
        // A full release changes the list, never the position. Every new
        // deposit, top-up or split creates a fresh lot, even for one owner.
        if (before.lots.contains(lot)) {
          E::require(prior &&
                     (std::binary_search(prior->lockedLots.begin(), prior->lockedLots.end(), lot) ||
                      std::binary_search(prior->unbondingLots.begin(), prior->unbondingLots.end(), lot)),
                     "STAKE_LOT");
        }
        E::require(assigned.emplace(lot, id), "STAKE_LOT");
        linked.insert(lot);
      }
    }
    if (p.unlockEpoch || (prior && prior->unlockEpoch)) {
      maturities.set({p.validatorId, id}, count == 256 ? 0 : p.unlockEpoch);
    }
    locked.insert_or_assign(id, total);
    positions.insert(p.validatorId);
  });
  changes(before.validators, after.validators, [&](const auto &id, const auto *prior,
                                                    const auto &v) {
    if (prior) {
      E::require(prior->positionId == v.positionId && prior->owner == v.owner &&
                 keys.erase(prior->consensusKey) &&
                 (prior->pendingKey == Digest{} || keys.erase(prior->pendingKey)), "REGISTRY");
    }
    positions.insert(id);
  });
  changes(before.validators, after.validators, [&](const auto &id, const auto *, const auto &v) {
    E::require(keys.emplace(v.consensusKey, true) &&
               (v.pendingKey == Digest{}) == (v.rotationEpoch == 0) &&
               (!v.rotationEpoch || keys.emplace(v.pendingKey, true)), "REGISTRY");
    if (v.status == 1 || v.status == 2 || v.status == 3) candidates.emplace(id, true);
    else candidates.erase(id);
  });
  for (const auto &id : positions) {
    const auto *v = after.validators.get(id);
    if (!v) continue;
    const auto &p = after.stakes.at(v->positionId);
    E::require(p.owner == v->owner && p.validatorId == id &&
               (v->status != 1 || locked.at(v->positionId) >= initial.minValidatorStake),
               "REGISTRY");
  }
  changes(before.proposals, after.proposals, [&](const auto &id, const auto *prior,
                                                 const auto &p) {
    checkDeposit(after, id, p);
    if (!prior) {
      for (const auto epoch : {p.closeEpoch, p.expiryEpoch}) {
        Ids due;
        if (const auto *current = events.get(epoch)) due = *current;
        E::require(due.size() < 128 && due.emplace(id, true), "PROPOSAL");
        events.insert_or_assign(epoch, std::move(due));
      }
    } else {
      E::require(prior->depositLotId == p.depositLotId && prior->closeEpoch == p.closeEpoch &&
                 prior->openEpoch == p.openEpoch && prior->expiryEpoch == p.expiryEpoch &&
                 prior->kind == p.kind && prior->actionBytes == p.actionBytes &&
                 prior->decision != 4, "PROPOSAL");
      if (prior->decision == 1) E::require(deposits.erase(p.depositLotId), "DEPOSIT");
    }
    if (p.decision == 1) E::require(deposits.emplace(p.depositLotId, id), "DEPOSIT");
    if (p.decision == 4 && p.kind == 2) ++executedSpends;
    linked.insert(p.depositLotId);
  });
  for (const auto &id : linked) {
    const auto &lot = after.lots.at(id);
    const auto *position = assigned.get(id);
    E::require((position != nullptr) == (lot.status == 2 || lot.status == 3) &&
               deposits.contains(id) == (lot.status == 7), "LOT");
    if (position) {
      const auto &p = after.stakes.at(*position);
      const auto &list = lot.status == 2 ? p.lockedLots : p.unbondingLots;
      E::require(p.owner == lot.owner && std::binary_search(list.begin(), list.end(), id),
                 "STAKE_LOT");
    }
  }

  changes(before.votes, after.votes, [&](const auto &key, const auto *prior, const auto &vote) {
    E::require(!prior && vote.choice >= 1 && vote.choice <= 3, "SUPPLY");
    Tally tally{};
    if (const auto *current = tallies.get(key.first)) tally = *current;
    tally[vote.choice] = E::add(tally[vote.choice], vote.snapshotWeight);
    tallies.insert_or_assign(key.first, tally);
  });
  changes(before.spends, after.spends, [&](const auto &id, const auto *prior, const auto &s) {
    const auto &proposal = after.proposals.at(id);
    auto key = E::bytes(s.recipient);
    const auto amount = E::u64(s.amount);
    key.insert(key.end(), amount.begin(), amount.end());
    E::require(!prior && proposal.decision == 4 && proposal.kind == 2 &&
               proposal.actionBytes == key &&
               E::add(proposal.closeEpoch, initial.treasuryTimelockEpochs) <= s.executionEpoch &&
               s.executionEpoch < proposal.expiryEpoch, "SPEND");
    checkPayment(after, id, s);
    disbursed = E::add(disbursed, s.amount);
    const auto epochSpend = E::add(amountAt(spent, s.executionEpoch), s.amount);
    E::require(epochSpend <= after.parametersAt(s.executionEpoch).maxTreasurySpendPerEpoch, "SPEND");
    spent.insert_or_assign(s.executionEpoch, epochSpend);
  });
  changes(before.evidence, after.evidence, [&](const auto &, const auto *prior, const auto &p) {
    E::require(!prior, "DUPLICATE");
    E::require(after.validators.contains(p.offender), "BACKING");
    slashed = E::add(slashed, p.slash);
    StakeBurnWindow latest;
    if (const auto *record = burns.get(p.offender)) latest = *record;
    latest.include(p, initial.epochLengthBlocks);
    burns.insert_or_assign(p.offender, latest);
  });
  changes(before.upgrades, after.upgrades, [&](std::uint64_t height, const auto *prior,
                                               const auto &upgrade) {
    if (prior && prior->status == 1) pendingUpgrade = 0;
    E::require(upgrade.status == 3 ||
               (upgrade.status == 1 && height && !pendingUpgrade), "NETWORK");
    if (upgrade.status == 1) pendingUpgrade = height;
  });
  const auto &s = after.supply;
  E::require(E::add(treasuryBalance, disbursed) == E::add(initialReserve, s.minted), "TREASURY");
  E::require(s.genesis && s.minted == issued && s.slashedBurned == slashed &&
             E::add(E::add(live, slashed), s.burned) == E::add(s.genesis, s.minted), "SUPPLY");
}

void V1ExecutionIndex::checkMembership(const E::State &state) const {
  // A treasury execution marks the proposal before the later system step.
  // Every spend was matched by ID when inserted. Only at the end of the
  // block must the reciprocal relation hold as well.
  E::require(executedSpends == state.spends.size(), "SPEND");
  const auto &schedule = state.schedule;
  const auto &liveWindow = state.live;
  const auto &set = state.active.entries;
  const auto setRoot = Codec::hashValidatorSet(state.active);
  E::require(schedule.setRoot == setRoot && liveWindow.setRoot == setRoot &&
             schedule.lastFinalizedHeight == liveWindow.lastFinalizedHeight &&
             schedule.totalWeight == liveWindow.totalWeight &&
             schedule.entries.size() == set.size() && liveWindow.entries.size() == set.size(),
             "SET_ROOT");
  for (std::size_t i = 0; i < set.size(); ++i) {
    const auto &entry = set[i];
    const auto &id = entry.validatorId;
    const auto &v = state.validators.at(id);
    E::require(schedule.entries[i].validatorId == id && liveWindow.entries[i].validatorId == id &&
               liveWindow.entries[i].weight == entry.weight, "BACKING");
    StakeBurnWindow::requireBacking(state, entry, locked.at(v.positionId), burns.get(id));
  }
  // Each pending or selected validator has its own minimum stake. The
  // genesis supply bound therefore also limits this set in the presence
  // of any number of historical exits.
  E::require(candidates.size() <= Codec::MAX_VALIDATORS, "SIZE");
  for (const auto &[id, unused] : candidates) {
    if (state.validators.at(id).status == 1) continue;
    const auto it = std::ranges::lower_bound(set, id, {}, &Codec::ValidatorEntry::validatorId);
    E::require(it != set.end() && it->validatorId == id, "REGISTRY");
  }
}
} // namespace nodo::consensus::detail
