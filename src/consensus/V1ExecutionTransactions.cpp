#include "consensus/V1Execution.hpp"

#include "consensus/V1GenesisState.hpp"
#include "economics/V1ResourceFee.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <variant>

namespace nodo::consensus {
namespace {

using Codec = V1Execution::Codec;
using State = V1Execution::State;
using Digest = Codec::Digest;
using Meter = economics::V1ResourceFee;
constexpr auto maxU64 = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint8_t available = 1, staked = 2, unbonding = 3, spentLot = 5,
                       deposit = 7;
constexpr std::uint8_t pending = 1, active = 2, exiting = 3, jailed = 4, exited = 5;

void insertLot(std::vector<Digest> &lots, const Digest &key) {
  lots.insert(std::lower_bound(lots.begin(), lots.end(), key), key);
}

Digest lotId(const Digest &txid, std::uint8_t index) {
  auto data = V1Execution::bytes(txid);
  data.insert(data.end(), {0, 0, 0, index}); // u32(0) or u32(1)
  return V1Execution::digest("LOT", data);
}

void checkUnusedKey(const State &state, const Codec::PublicKeyBytes &key) {
  V1Execution::require(V1GenesisState::validKey(key) &&
                           !state.validators.contains(Codec::deriveValidatorId(key)),
                       "VALIDATOR_KEY");
  for (const auto &[id, entry] : state.validators) {
    V1Execution::require(key != entry.consensusKey && key != entry.pendingKey,
                         "VALIDATOR_KEY");
  }
}

// Consume mature lots in ID order. A partial last lot retains its original
// provenance and deadline in exactly one new unbonding output.
std::optional<Codec::CoinLotStateValue>
withdraw(State &state, Codec::StakeStateValue &position, std::uint64_t amount,
         std::int64_t now) {
  auto &ids = position.unbondingLots;
  auto it = ids.begin();
  while (it != ids.end() && amount != 0) {
    const auto lot = state.lots.at(*it);
    if (lot.unlockTime > now) {
      ++it;
      continue;
    }
    state.lots.update(*it, [](auto &entry) { entry.status = spentLot; });
    it = ids.erase(it);
    if (lot.amount > amount) {
      auto remainder = lot;
      remainder.amount -= amount;
      remainder.status = unbonding;
      return remainder;
    }
    amount -= lot.amount;
  }
  V1Execution::require(amount == 0, "STAKE_STATE");
  return std::nullopt;
}

// Compute the ADR 0009 floor before inspecting lots. Final work and price
// depend on the receipt's actual effects and are checked by transactionReceipt.
std::uint64_t debitRequired(const Codec::Transaction &tx,
                           const Codec::ParameterSet &p, std::uint64_t price,
                           std::size_t encodedSize) {
  const Meter::Parameters limits{p.maxTxBytes, p.maxBlockBytes, p.maxTxUnits,
                                 p.maxBlockUnits, p.feeBase, p.feePerUnit};
  const auto base = Meter::transactionUnits(
      limits, {tx.type, static_cast<std::uint32_t>(encodedSize),
               Meter::kEmptyReceiptBytes, static_cast<std::uint32_t>(tx.inputLots.size()),
               0, 0});
  V1Execution::require(base.has_value(), "SIZE");
  const auto minimum = Meter::minimumFee(limits, price, *base);
  const auto amount = tx.type <= 3 || tx.type == 6 || tx.type == 11 ? tx.amount : 0;
  V1Execution::require(minimum && tx.fee >= *minimum && tx.fee <= maxU64 - amount,
                       "FEE");
  return tx.fee + amount;
}

} // namespace

void V1Execution::transaction(const Codec::Transaction &tx) {
  const auto wire = Codec::encodeTransaction(tx);
  require(wire.size() <= params.maxTxBytes, "SIZE");
  const auto sender = Codec::deriveAccountId(tx.senderKey);
  const auto reserve = digest("TREASURY");
  auto account = state.accounts.find(sender);
  require(V1GenesisState::validKey(tx.senderKey) && sender != reserve &&
              (account == state.accounts.end() || account->second.key == Digest{} ||
               account->second.key == tx.senderKey),
          "AUTH");
  const auto horizon = 2 * params.epochLengthBlocks;
  require(height <= maxU64 - horizon && height <= tx.expiryHeight &&
              tx.expiryHeight <= height + horizon,
          "HEIGHT");
  const auto lastEpoch = maxU64 / params.epochLengthBlocks;
  const bool representable = epoch < lastEpoch &&
                             params.activationDelayEpochs < lastEpoch - epoch;
  if (tx.type == 3 || tx.type == 4 || (tx.type >= 6 && tx.type <= 9)) {
    require(representable, "HEIGHT");
  }
  const auto due = representable ? epoch + params.activationDelayEpochs : 0;
  const auto nonce = account == state.accounts.end() ? 0 : account->second.nonce;
  require(nonce < maxU64 && tx.nonce == nonce + 1, "NONCE");
  const auto debit = debitRequired(tx, params, header.baseFeePerUnit, wire.size());

  std::uint64_t total = 0;
  for (const auto &key : tx.inputLots) {
    auto it = state.lots.find(key);
    require(it != state.lots.end() && it->second.owner == sender &&
                it->second.status == available,
            "LOT");
    total = add(total, it->second.amount);
    state.lots.update(key, [](auto &lot) { lot.status = spentLot; });
  }
  const auto &payload = tx.decodedPayload;
  if (tx.type == 1) {
    const auto &recipient = std::get<Codec::TransferPayload>(payload).recipient;
    require(recipient != reserve && recipient != sender, "LOT");
  }
  require(account != state.accounts.end() && total >= debit &&
              account->second.available >= total,
          "BALANCE");
  state.accounts.insert_or_assign(sender, {tx.nonce, account->second.available - total,
                                           tx.senderKey});
  state.supply.burned = add(state.supply.burned, tx.type == 2 ? debit : tx.fee);
  const auto change = total - debit;
  const auto id = digest("TXID", wire);
  std::uint32_t outputs = 0;
  const auto create = [&](std::uint8_t index, std::uint64_t amount,
                          std::uint8_t status, const Digest &owner) {
    if (status == available) {
      credit(owner, amount);
    }
    ++outputs;
    return output(lotId(id, index), id, owner, amount, status);
  };
  const auto owned = [&](const Digest &key) -> const Codec::StakeStateValue & {
    auto it = state.stakes.find(key);
    require(it != state.stakes.end() && it->second.owner == sender, "STAKE_OWNER");
    return it->second;
  };
  const auto bound = [&](const Digest &key, const Codec::StakeStateValue &stake)
      -> const Codec::ValidatorStateValue * {
    const auto it = state.validators.find(stake.validatorId);
    return it != state.validators.end() && it->second.positionId == key
               ? &it->second
               : nullptr;
  };
  const auto validator = [&](const Digest &key) {
    auto it = state.validators.find(key);
    require(it != state.validators.end() && it->second.owner == sender,
            "VALIDATOR_STATE");
    return it->second;
  };

  switch (tx.type) {
  case 1:
    create(0, tx.amount, available, std::get<Codec::TransferPayload>(payload).recipient);
    break;
  case 2:
    break; // Debit and burn above, only change may remain.
  case 3: {
    const auto &target = std::get<Codec::StakeDepositPayload>(payload).validator;
    require(!state.validators.contains(target), "STAKE_STATE");
    const auto position = digest("POSITION", bytes(id));
    require(!state.stakes.contains(position), "DUPLICATE");
    const auto lot = create(0, tx.amount, staked, sender);
    state.stakes.emplace(position, Codec::StakeStateValue{
        sender, target, {lot}, {}, due, 0, 0});
    break;
  }
  case 4: {
    const auto &key = std::get<Codec::StakeUnlockPayload>(payload).position;
    auto stake = owned(key);
    const auto locked = state.locked(stake);
    require(!stake.unlockAmount && locked >= tx.amount, "STAKE_STATE");
    if (const auto *v = bound(key, stake)) {
      require(v->status == jailed || v->status == exited ||
                  (v->status == active && locked - tx.amount >= params.minValidatorStake),
              "STAKE_STATE");
    }
    stake.unlockAmount = tx.amount;
    stake.unlockEpoch = due;
    state.stakes.insert_or_assign(key, std::move(stake));
    break;
  }
  case 5: {
    const auto &key = std::get<Codec::StakeWithdrawPayload>(payload).position;
    auto stake = owned(key);
    if (bound(key, stake)) {
      for (const auto &offense : offenses) {
        require(offense.validator != stake.validatorId, "STAKE_STATE");
      }
    }
    const auto remainder = withdraw(state, stake, tx.amount, now);
    create(0, add(change, tx.amount), available, sender);
    if (remainder) {
      ++outputs;
      insertLot(stake.unbondingLots,
                output(lotId(id, 1), remainder->originId, sender, remainder->amount,
                       unbonding, remainder->unlockTime));
    }
    state.stakes.insert_or_assign(key, std::move(stake));
    break;
  }
  case 6: {
    const auto &key = std::get<Codec::StakeTopUpPayload>(payload).position;
    auto stake = owned(key);
    const auto *v = bound(key, stake);
    require(!stake.unlockAmount &&
                stake.lockedLots.size() + stake.unbondingLots.size() < 128 &&
                (!v || (v->status != exiting && v->status != exited)),
            "STAKE_STATE");
    insertLot(stake.lockedLots, create(0, tx.amount, staked, sender));
    stake.eligibleEpoch = due;
    state.stakes.insert_or_assign(key, std::move(stake));
    break;
  }
  case 7: {
    const auto &p = std::get<Codec::ValidatorRegisterPayload>(payload);
    const auto &stake = owned(p.position);
    checkUnusedKey(state, p.consensusKey);
    require(Codec::deriveValidatorId(p.consensusKey) == stake.validatorId,
            "VALIDATOR_KEY");
    require(!stake.unlockAmount && state.locked(stake) >= params.minValidatorStake,
            "VALIDATOR_STATE");
    state.validators.emplace(stake.validatorId, Codec::ValidatorStateValue{
        sender, p.consensusKey, pending, due, 0, 0, p.position, {}, 0});
    break;
  }
  case 8: {
    const auto &key = std::get<Codec::ValidatorExitRequestPayload>(payload).validator;
    auto v = validator(key);
    auto stake = state.stakes.at(v.positionId);
    require((v.status == pending || v.status == active) && !stake.unlockAmount,
            "VALIDATOR_STATE");
    v.exitEpoch = due;
    if (v.status == pending) {
      v.status = exited;
      stake.unlockAmount = state.locked(stake);
      stake.unlockEpoch = due;
      state.stakes.insert_or_assign(v.positionId, std::move(stake));
    } else {
      v.status = exiting;
    }
    v.pendingKey = {};
    v.rotationEpoch = 0;
    state.validators.insert_or_assign(key, v);
    break;
  }
  case 9: {
    const auto &key = std::get<Codec::ValidatorUnjailRequestPayload>(payload).validator;
    auto v = validator(key);
    const auto &stake = state.stakes.at(v.positionId);
    const auto &set = state.active.entries;
    require(v.status == jailed && v.jailedUntil <= now && !stake.unlockAmount &&
                state.locked(stake) >= params.minValidatorStake &&
                std::none_of(set.begin(), set.end(),
                             [&](const auto &entry) { return entry.validatorId == key; }),
            "VALIDATOR_STATE");
    v.status = pending;
    v.activationEpoch = due;
    v.jailedUntil = 0;
    state.validators.insert_or_assign(key, v);
    break;
  }
  case 10: {
    const auto &p = std::get<Codec::ValidatorKeyRotatePayload>(payload);
    checkUnusedKey(state, p.newKey);
    auto v = validator(p.validator);
    require(v.status == active && v.pendingKey == Digest{} && representable &&
                due <= p.activationEpoch && p.activationEpoch < lastEpoch,
            "VALIDATOR_STATE");
    v.pendingKey = p.newKey;
    v.rotationEpoch = p.activationEpoch;
    state.validators.insert_or_assign(p.validator, v);
    break;
  }
  case 11:
    governance(tx, sender, id, create(0, tx.amount, deposit, sender));
    break;
  case 12:
  case 13:
    governance(tx, sender, id, {});
    break;
  default:
    require(false, "TYPE");
  }
  if (change && tx.type != 5) {
    create(1, change, available, sender);
  }
  transactionReceipt(tx, outputs);
}

} // namespace nodo::consensus
