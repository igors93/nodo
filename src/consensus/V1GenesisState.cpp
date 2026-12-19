#include "consensus/V1GenesisState.hpp"

#include "consensus/V1LivenessAccountability.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>

#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

namespace nodo::consensus {
namespace {

using Codec = serialization::V1CanonicalCodec;
using Digest = Codec::Digest;
using Leaves = std::vector<Codec::StateLeaf>;
using Number = std::unique_ptr<BIGNUM, decltype(&BN_free)>;

Number constant(const char *hex) {
  BIGNUM *value = nullptr;
  if (!BN_hex2bn(&value, hex)) {
    BN_free(value);
    throw std::runtime_error("cannot load Ed25519 public parameters");
  }
  return Number(value, BN_free);
}

void credit(std::uint64_t &balance, std::uint64_t amount) {
  if (amount > std::numeric_limits<std::uint64_t>::max() - balance) {
    throw std::invalid_argument("genesis allocation overflows u64");
  }
  balance += amount;
}

void append(Leaves &out, std::uint8_t domain,
            std::span<const unsigned char> key, Codec::StateValueVariant value) {
  out.push_back({domain, {key.begin(), key.end()},
                 Codec::encodeStateValue(domain, value), std::move(value)});
}

template <typename Schedule>
void appendSchedule(Leaves &out, std::uint8_t domain,
                    const Codec::Genesis &genesis, const Digest &setRoot) {
  std::vector<typename Schedule::Validator> members;
  members.reserve(genesis.validators.entries.size());
  for (const auto &member : genesis.validators.entries) {
    members.push_back({member.validatorId, member.weight});
  }
  const auto initial = Schedule::create(genesis.parameters.epochLengthBlocks,
                                        setRoot, members);
  if (!initial) {
    throw std::invalid_argument("cannot initialize genesis schedules");
  }
  const std::vector<unsigned char> singleton(Digest{}.size(), 0);
  append(out, domain, singleton,
         Codec::decodeStateValue(domain, singleton, initial->stateValueBytes()));
}

} // namespace

bool V1GenesisState::validKey(const Codec::PublicKeyBytes &key) {
  // Check the canonical compressed Edwards y and prime-order membership.
  // RFC 7748 maps y to u=(1+y)/(1-y) on Curve25519. Substituting X=u+c,
  // c=486662/3 mod p, gives Y^2=X^3+(1-3c^2)X+(2c^3-c), allowing OpenSSL
  // to check curve membership and [L]P=O. Either sign has the same order.
  // Both x=0 exceptions are excluded (identity or order two).
  static const auto p = constant(
      "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED");
  static const auto order = constant(
      "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED");
  static const auto c = constant(
      "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2451");
  static const auto a = constant(
      "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA984914A144");
  static const auto b = constant(
      "7B425ED097B425ED097B425ED097B425ED097B425ED097B4260B5E9C7710C864");
  static const std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> curve(
      EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), nullptr), EC_GROUP_free);
  auto encoded = key;
  encoded.back() &= 0x7f;
  Number y(BN_lebin2bn(encoded.data(), static_cast<int>(encoded.size()), nullptr),
           BN_free);
  if (!curve || !y || BN_cmp(y.get(), p.get()) >= 0 || BN_is_one(y.get())) {
    return false;
  }
  std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
  Number x(BN_new(), BN_free);
  Number denominator(BN_new(), BN_free);
  std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> point(
      EC_POINT_new(curve.get()), EC_POINT_free);
  if (!ctx || !x || !denominator || !point ||
      !BN_mod_sub(denominator.get(), BN_value_one(), y.get(), p.get(), ctx.get()) ||
      !BN_mod_inverse(x.get(), denominator.get(), p.get(), ctx.get()) ||
      !BN_add_word(y.get(), 1) ||
      !BN_mod_mul(x.get(), x.get(), y.get(), p.get(), ctx.get()) ||
      !BN_mod_add(x.get(), x.get(), c.get(), p.get(), ctx.get())) {
    return false;
  }
  // A non-point is ordinary malformed input. Discard errors raised while
  // decoding it without disturbing any earlier errors on this thread.
  ERR_set_mark();
  const bool valid =
      EC_POINT_set_compressed_coordinates(curve.get(), point.get(), x.get(), 0,
                                          ctx.get()) == 1 &&
      EC_POINT_mul(curve.get(), point.get(), nullptr, point.get(), order.get(),
                   ctx.get()) == 1 &&
      EC_POINT_is_at_infinity(curve.get(), point.get()) == 1;
  ERR_pop_to_mark();
  return valid;
}

Leaves V1GenesisState::derive(const Codec::Genesis &genesis) {
  // Enforce kind-1 limits, ordering, positive amounts, ID bindings, ACTIVE
  // membership and the total issuance cap even for typed callers.
  try {
    (void)Codec::encodeGenesis(genesis);
  } catch (const std::length_error &e) {
    throw std::invalid_argument(e.what());
  }
  const auto treasury = serialization::V1EncodingPrimitives::hash("TREASURY", {});
  std::map<Digest, Codec::AccountStateValue> accounts;
  for (const auto &key : genesis.initialAccounts) {
    const auto owner = Codec::deriveAccountId(key);
    if (owner == treasury || !validKey(key)) {
      throw std::invalid_argument("invalid genesis account key or reserved ID");
    }
    accounts.emplace(owner, Codec::AccountStateValue{0, 0, key});
  }

  std::uint64_t supply = 0;
  std::map<Digest, const Codec::GenesisLot *> unassigned;
  for (const auto &lot : genesis.initialLots) {
    credit(supply, lot.amount);
    if (lot.status == 4) {
      if (lot.owner != treasury) {
        throw std::invalid_argument("genesis treasury lot has a private owner");
      }
      continue;
    }
    const auto owner = accounts.find(lot.owner);
    if (owner == accounts.end()) {
      throw std::invalid_argument("genesis lot owner has no initial account");
    }
    if (lot.status == 1) {
      credit(owner->second.available, lot.amount);
    } else {
      unassigned.emplace(lot.lotId, &lot);
    }
  }

  Leaves leaves;
  leaves.reserve(accounts.size() + genesis.initialLots.size() +
                 genesis.initialStakes.size() + genesis.validators.entries.size() +
                 4);
  for (const auto &[id, account] : accounts) {
    append(leaves, 1, id, account);
  }
  for (const auto &lot : genesis.initialLots) {
    append(leaves, 2, lot.lotId, Codec::CoinLotStateValue{
        lot.originId, lot.owner, lot.amount, 0, lot.status, 0});
  }

  struct Backing {
    const Codec::GenesisStake &stake;
    std::uint64_t weight;
  };
  std::map<Digest, Backing> positions;
  for (const auto &stake : genesis.initialStakes) {
    std::uint64_t weight = 0;
    for (const auto &id : stake.lotIds) {
      const auto lot = unassigned.find(id);
      if (lot == unassigned.end() || lot->second->owner != stake.owner) {
        throw std::invalid_argument("missing, reused or foreign genesis stake lot");
      }
      credit(weight, lot->second->amount);
      unassigned.erase(lot);
    }
    if (!positions.emplace(stake.validatorId, Backing{stake, weight}).second) {
      throw std::invalid_argument("multiple genesis positions for one validator");
    }
    append(leaves, 3, stake.positionId, Codec::StakeStateValue{
        stake.owner, stake.validatorId, stake.lotIds, {}, 0, 0, 0});
  }
  if (!unassigned.empty() || positions.size() != genesis.validators.entries.size()) {
    throw std::invalid_argument("unassigned genesis backing or missing position");
  }
  for (const auto &member : genesis.validators.entries) {
    const auto position = positions.find(member.validatorId);
    if (position == positions.end() ||
        position->second.stake.owner != member.owner ||
        position->second.weight != member.weight ||
        member.weight < genesis.parameters.minValidatorStake ||
        !validKey(member.consensusKey)) {
      throw std::invalid_argument("invalid genesis validator or stake backing");
    }
    append(leaves, 4, member.validatorId, Codec::ValidatorStateValue{
        member.owner, member.consensusKey, member.status, 0, 0, 0,
        position->second.stake.positionId, {}, 0});
  }

  append(leaves, 8, Digest{}, Codec::SupplyStateValue{supply, 0, 0, 0});
  append(leaves, 9, std::array<unsigned char, 8>{},
         Codec::ParameterScheduleStateValue{genesis.parameters});
  const auto setRoot = Codec::hashValidatorSet(genesis.validators);
  appendSchedule<V1WeightedProposerSchedule>(leaves, 12, genesis, setRoot);
  appendSchedule<V1LivenessAccountability>(leaves, 13, genesis, setRoot);
  return leaves;
}

} // namespace nodo::consensus
