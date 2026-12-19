#include "consensus/V1Execution.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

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
    const auto &v = s.validators.at(entry.validatorId);
    s.active.entries.push_back({entry.validatorId, v.owner, v.consensusKey,
                                entry.weight, 2});
  }
  require(s.leaves() == leaves, "STATE_ORDER");
  s.audit();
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
    sum = add(sum, lots.at(id).amount);
  }
  return sum;
}

void V1Execution::State::audit() const {
  const auto treasury = digest("TREASURY");
  const auto &initial = parameters.at(0);
  std::map<Digest, std::uint64_t> balances;
  std::set<Digest> assigned, deposits, members, keys, offenders;
  std::uint64_t total = 0, slashed = 0;
  for (const auto &[id, proof] : evidence) {
    slashed = add(slashed, proof.slash);
    offenders.insert(proof.offender);
  }
  for (const auto &[id, p] : stakes) {
    require(accounts.contains(p.owner) &&
                p.lockedLots.size() + p.unbondingLots.size() <= 256 &&
                p.unlockAmount <= locked(p) && (!p.unlockAmount == !p.unlockEpoch),
            "STAKE");
    for (const auto *ids : {&p.lockedLots, &p.unbondingLots}) {
      for (const auto &key : *ids) {
        const auto &lot = lots.at(key);
        require(assigned.insert(key).second && lot.owner == p.owner &&
                    lot.status == (ids == &p.lockedLots ? 2 : 3), "STAKE_LOT");
      }
    }
  }
  for (const auto &[id, p] : proposals) {
    Bytes key(36);
    std::copy(id.begin(), id.end(), key.begin());
    require(lots.at(p.depositLotId).originId == id &&
                digest("LOT", key) == p.depositLotId, "DEPOSIT");
    if (p.decision == 1) {
      require(deposits.insert(p.depositLotId).second, "DEPOSIT");
    }
    require(spends.contains(id) == (p.kind == 2 && p.decision == 4), "SPEND");
  }
  for (const auto &[id, spend] : spends) {
    const auto &p = proposals.at(id);
    auto key = bytes(spend.recipient);
    const auto amount = u64(spend.amount);
    key.insert(key.end(), amount.begin(), amount.end());
    require(p.actionBytes == key &&
                add(p.closeEpoch, initial.treasuryTimelockEpochs) <= spend.executionEpoch &&
                spend.executionEpoch < p.expiryEpoch, "SPEND");
  }
  for (const auto &[id, lot] : lots) {
    require(lot.amount && lot.status >= 1 && lot.status <= 7 &&
                assigned.contains(id) == (lot.status == 2 || lot.status == 3) &&
                deposits.contains(id) == (lot.status == 7), "LOT");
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
  require(supply.genesis && slashed == supply.slashedBurned &&
              add(add(total, slashed), supply.burned) == add(supply.genesis, supply.minted),
          "SUPPLY");
  for (const auto &[owner, account] : accounts) {
    require(owner != treasury && balances[owner] == account.available &&
                (account.key == Digest{} ? !account.nonce :
                 Codec::deriveAccountId(account.key) == owner), "BALANCE");
  }
  const auto setRoot = Codec::hashValidatorSet(active);
  require(schedule.setRoot == setRoot && live.setRoot == setRoot &&
              schedule.lastFinalizedHeight == live.lastFinalizedHeight &&
              schedule.entries.size() == active.entries.size() &&
              live.entries.size() == active.entries.size(), "SET_ROOT");
  for (std::size_t i = 0; i < active.entries.size(); ++i) {
    const auto &entry = active.entries[i];
    const auto &id = entry.validatorId;
    const auto &v = validators.at(id);
    require(members.insert(id).second && schedule.entries[i].validatorId == id &&
                live.entries[i].validatorId == id && live.entries[i].weight == entry.weight &&
                v.status >= 2 && v.status <= 4 && v.owner == entry.owner &&
                v.consensusKey == entry.consensusKey && entry.weight >= initial.minValidatorStake &&
                (v.status == 4 ? offenders.contains(id) :
                 locked(stakes.at(v.positionId)) >= entry.weight), "BACKING");
  }
  for (const auto &[id, v] : validators) {
    const auto &p = stakes.at(v.positionId);
    require(p.owner == v.owner && p.validatorId == id &&
                ((v.status != 2 && v.status != 3) || members.contains(id)) &&
                keys.insert(v.consensusKey).second &&
                (v.pendingKey == Digest{}) == (v.rotationEpoch == 0) &&
                (!v.rotationEpoch || keys.insert(v.pendingKey).second), "REGISTRY");
  }
}

} // namespace nodo::consensus
