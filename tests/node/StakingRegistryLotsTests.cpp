#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "node/StakingRegistry.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "serialization/ObjectCodec.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
using namespace nodo;
using Registry = node::StakingRegistry;
using Amount = utils::Amount;
using Hash = crypto::Hash256;
using test::require;
constexpr Amount principal{2'000'011};
constexpr Amount minimum{core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS};

Hash genesis(const std::string &owner, const std::string &validator) {
  return config::GenesisStakeLot::deriveId(owner, validator, principal);
}

template <typename F> void reject(F action) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::logic_error("Invalid stake lot operation was accepted.");
}

template <typename F> void unchanged(const Registry &registry, F action) {
  const auto before = registry;
  reject(std::move(action));
  require(before.sharesWith(registry) && before.encode() == registry.encode(),
          "Rejected operation altered live stake.");
}

Registry restart(const Registry &before) {
  const auto encoded = before.encode();
  const auto after = Registry::decode(encoded);
  require(serialization::isObject(serialization::ObjectKind::BACKED_STAKING_STATE, encoded) &&
              before.isValid() && after.isValid() && after.isBacked() &&
              after.stakeLots() == before.stakeLots() && after.encode() == encoded,
          "Stake backing did not survive a canonical restart.");
  return after;
}

void checkGenesis() {
  auto registry = Registry::backed();
  const auto id = genesis("owner", "one");
  unchanged(registry, [&] { registry.seedGenesis("other", "one", principal, id); });
  unchanged(registry, [&] { registry.seedGenesis("owner", "two", principal, id); });
  unchanged(registry, [&] { registry.seedGenesis("owner", "one", principal, {}); });
  const auto small = minimum - Amount{1};
  unchanged(registry, [&] {
    registry.seedGenesis("owner", "one", small, config::GenesisStakeLot::deriveId("owner", "one", small));
  });
  registry.seedGenesis("owner", "one", principal, id);
  unchanged(registry, [&] { registry.seedGenesis("owner", "one", principal, id); });
  unchanged(registry, [&] { registry.seedGenesis("other", "one", principal, genesis("other", "one")); });
  unchanged(registry, [&] { registry.setAccount("one", economics::StakeAccount("one", principal + principal)); });
  unchanged(registry, [&] { registry.deposit("owner", "two", principal, 1, false, id, true); });
  unchanged(registry, [&] { registry.deposit("owner", "two", principal, 1, false); });
  unchanged(registry, [&] { registry.deposit("owner", "two", principal, 1, false, Hash{}); });
  registry.seedGenesis("owner", "two", principal, genesis("owner", "two"));
  registry = restart(registry);
  require(registry.activeStake("owner", "one") == principal &&
              registry.stakeLots().size() == 2 && registry.registrationLot("one")->lotId == id &&
              registry.registrationLot("two")->lotId != id,
          "One owner may fund two validators only through distinct lots.");
  reject([&] { (void)Registry::decodeHistorical(registry.encode()); });
  auto legacy = Registry::historical();
  unchanged(legacy, [&] { legacy.seedGenesis("owner", "one", principal, id); });
}

void checkRegistrationAndRotation() {
  auto registry = Registry::backed();
  const auto reg = crypto::sha256("register");
  const auto delegate = crypto::sha256("delegate");
  const auto topUp = crypto::sha256("top up");
  unchanged(registry, [&] { registry.deposit("owner", "one", minimum - Amount{1}, 1, false, reg, true); });
  registry.deposit("owner", "one", principal, 1, false, reg, true);
  unchanged(registry, [&] { registry.deposit("owner", "two", principal, 1, false, reg, true); });
  unchanged(registry, [&] { registry.deposit("other", "one", principal, 1, false, delegate, true); });
  unchanged(registry, [&] { registry.seedGenesis("owner", "two", principal, genesis("owner", "two")); });
  registry.deposit("owner", "one", Amount{75}, 1, true, topUp);
  registry.deposit("delegate", "one", Amount{24}, 1, false, delegate);
  registry = restart(registry);
  const auto activation = node::ValidatorSetSchedule::activationHeight(1);
  require(registry.activeStakeFor("one").isZero() &&
              !registry.activatePending(activation - 1) && registry.activatePending(activation),
          "Pending stake must not vote before the activation boundary.");
  require(registry.activeStakeFor("one") == principal + Amount{99},
          "Activation failed to conserve all three lots.");
  const auto rotation = crypto::sha256("rotation");
  unchanged(registry, [&] { registry.rotateValidatorAddress("one", "two", "delegate", activation, rotation); });
  registry.rotateValidatorAddress("one", "two", "owner", activation, rotation);
  registry = restart(registry);
  unchanged(registry, [&] { registry.deposit("delegate", "one", Amount{1}, activation, false, delegate); });
  unchanged(registry, [&] { registry.deposit("owner", "two", minimum, activation, true, rotation); });
  unchanged(registry, [&] { registry.deposit("owner", "two", principal, activation, false, reg, true); });
  require(!registry.hasAccount("one") && !registry.registrationLot("one") &&
              registry.registrationLot("two")->lotId == reg &&
              registry.currentAddressFor("one") == "two" && registry.stakeLots().size() == 3,
          "A retired key retained collateral or created a replacement lot.");
  for (const auto &[id, lot] : registry.stakeLots()) {
    require(lot.originalValidatorAddress == "one" && lot.validatorAddress == "two" &&
                lot.ownerAddress == (id == delegate ? "delegate" : "owner") &&
                lot.registration == (id == reg) && lot.activeAmount == lot.originalAmount,
            "Lot ownership changed during rotation.");
  }

  constexpr auto when = 1'900'000'000LL;
  const auto unlock = crypto::sha256("unlock");
  unchanged(registry, [&] {
    registry.requestUnlock("delegate", "two", Amount{25}, activation, when, unlock);
  });
  registry.requestUnlock("delegate", "two", Amount{20}, activation, when, unlock);
  registry.applyPenaltyState("two", Amount{10}, true, false, activation);
  registry = restart(registry);
  const auto &penalized = registry.stakeLots().at(delegate);
  require(penalized.activeAmount.isZero() && penalized.pendingUnbondingAmount == Amount{14} &&
              penalized.slashedAmount == Amount{10} && registry.activeStakeFor("two").isZero(),
          "A partially consumed penalty credited a second owner or failed to jail.");
  registry.unjail("two");
  const auto mature = activation + Registry::UNBONDING_DELAY_BLOCKS;
  const auto deadline = when + node::AccountabilityWindow::kUnbondingSeconds +
                        node::AccountabilityWindow::kFutureBlockSkewSeconds;
  const auto withdraw = crypto::sha256("withdraw");
  unchanged(registry, [&] { registry.withdraw("delegate", "two", Amount{15}, mature, deadline, withdraw); });
  unchanged(registry, [&] { registry.withdraw("delegate", "two", Amount{14}, mature, deadline - 1, withdraw); });
  unchanged(registry, [&] { registry.withdraw("owner", "two", Amount{14}, mature, deadline, withdraw); });
  registry.withdraw("delegate", "two", Amount{14}, mature, deadline, withdraw);
  registry = restart(registry);
  const auto &spent = registry.stakeLots().at(delegate);
  require(spent.lockedAmount().isZero() && spent.slashedAmount + spent.withdrawnAmount == spent.originalAmount,
          "Spent lot retained live stake.");
  unchanged(registry, [&] { registry.deposit("delegate", "three", Amount{24}, mature, false, delegate); });
  registry.requestValidatorExit("owner", "two", mature, deadline, crypto::sha256("exit"));
  registry.applyPenaltyState("two", principal + Amount{85}, true, true, mature);
  registry = restart(registry);
  require(registry.accountFor("two")->tombstoned() && registry.activeStakeFor("two").isZero(),
          "Tombstoned collateral still authorizes voting.");
  unchanged(registry, [&] { registry.applyPenaltyState("two", principal + Amount{85}, false, false, mature); });
}

void checkMaturities() {
  auto registry = Registry::backed();
  const auto first = crypto::sha256("first lot");
  const auto later = crypto::sha256("second lot");
  const auto same = crypto::sha256("third lot");
  const auto boundary = node::ValidatorSetSchedule::activationHeight(1);
  const auto second = node::ValidatorSetSchedule::activationHeight(boundary - 1);
  const auto third = node::ValidatorSetSchedule::activationHeight(boundary);
  registry.deposit("owner", "one", principal, 1, false, first, true);
  registry.deposit("owner", "one", Amount{50}, boundary - 1, true, later);
  registry.applyPenaltyState("one", Amount{3}, false, false, boundary - 1);
  registry = restart(registry);
  unchanged(registry, [&] { registry.deposit("owner", "one", Amount{12}, boundary, true, same); });
  require(registry.activatePending(boundary) && registry.activeStakeFor("one") == principal &&
              registry.stakeLots().at(later).pendingActivationAmount == Amount{47},
          "A top-up or penalty delayed the first maturity or advanced a later lot.");
  registry.deposit("owner", "one", Amount{12}, boundary, true, same);
  registry = restart(registry);
  require(!registry.activatePending(second - 1) && registry.activatePending(second) &&
              registry.activeStakeFor("one") == principal + Amount{47} &&
              !registry.activatePending(second),
          "The second activation included funds deposited one epoch later.");
  registry = restart(registry);
  require(registry.activatePending(third) && registry.activeStakeFor("one") == principal + Amount{59},
          "Top-up on a maturity height lost its own activation deadline.");
  (void)restart(registry);
}

void checkMultiplePenalizedOwners() {
  auto registry = Registry::backed();
  const auto primary = genesis("a", "one");
  const auto delegated = crypto::sha256("b deposit");
  const auto pending = crypto::sha256("c deposit");
  registry.seedGenesis("a", "one", principal, primary);
  registry.deposit("b", "one", Amount{50}, 1, false, delegated);
  const auto boundary = node::ValidatorSetSchedule::activationHeight(1);
  require(registry.activatePending(boundary), "Expected a matured delegation.");
  registry.requestUnlock("b", "one", Amount{30}, boundary, 1234, crypto::sha256("unlock b"));
  registry.deposit("c", "one", Amount{20}, boundary, false, pending);
  registry.applyPenaltyState("one", principal + Amount{25}, true, false, boundary);
  registry = restart(registry);
  require(registry.stakeLots().at(primary).lockedAmount().isZero() &&
              registry.stakeLots().at(delegated).activeAmount.isZero() &&
              registry.stakeLots().at(delegated).pendingUnbondingAmount == Amount{25} &&
              registry.stakeLots().at(pending).pendingActivationAmount == Amount{20},
          "Penalty applied out of owner order or consumed the wrong collateral bucket.");
  const auto total = principal + Amount{70};
  registry.applyPenaltyState("one", total, true, false, boundary + 1);
  registry = restart(registry);
  require(registry.stakeLots().at(pending).slashedAmount == Amount{20} &&
              registry.stakeLots().at(delegated).slashedAmount == Amount{50},
          "A depleted first owner prevented slashing the remaining owners.");
  registry.applyPenaltyState("one", total, true, true, boundary + 1);
  registry = restart(registry);
  require(registry.lifecycleRecords().back().action == node::StakeAction::SLASH_AND_TOMBSTONE &&
              registry.lifecycleRecords().back().amount.isZero() &&
              registry.accountFor("one")->slashedAmount() == total &&
              registry.accountFor("one")->tombstoned(),
          "A zero-debit tombstone must preserve the exact exhausted balance.");
  const auto before = registry;
  registry.applyPenaltyState("one", total, true, true, boundary + 2);
  require(before.sharesWith(registry), "Repeated a zero-debit tombstone.");
  unchanged(registry, [&] { registry.unjail("one"); });
  unchanged(registry, [&] {
    registry.rotateValidatorAddress("one", "two", "a", boundary + 2, crypto::sha256("late rotation"));
  });
}

void checkTampering() {
  auto registry = Registry::backed();
  const auto first = genesis("owner", "one");
  const auto second = crypto::sha256("funding");
  registry.seedGenesis("owner", "one", principal, first);
  registry.deposit("other", "one", Amount{500}, 1, false, second);
  registry.requestUnlock("owner", "one", Amount{42}, 1, 19'876, crypto::sha256("unlock tamper"));
  registry = restart(registry);
  const auto bytes = registry.encode();
  const auto tx = bytes.find(second.toBytes());
  const auto lot = bytes.rfind(second.toBytes());
  const auto old = bytes.rfind(first.toBytes());
  require(tx < lot && lot != std::string::npos && old != std::string::npos,
          "Missing explicit lot IDs and transaction history.");
  const auto rejectBytes = [&](std::size_t at, const std::string &value) {
    auto corrupt = bytes;
    corrupt.replace(at, value.size(), value);
    require(corrupt != bytes, "No corruption applied.");
    reject([&] { (void)Registry::decode(corrupt); });
  };
  const auto &last = registry.lifecycleRecords().back();
  const auto record = last.encode();
  require(last.blockTimestamp() == 19'876, "Missing committed unlock time.");
  rejectBytes(bytes.find(record) + record.size() - 1, std::string(1, '\0'));
  rejectBytes(lot, first.toBytes());
  rejectBytes(old, second.toBytes());
  rejectBytes(lot, crypto::sha256("other ID").toBytes());
  rejectBytes(tx, crypto::sha256("different tx").toBytes());
  rejectBytes(bytes.find("other", lot), "owner");
  rejectBytes(bytes.find("one", old), "two");
  reject([&] { (void)Registry::decode(bytes.substr(0, bytes.size() - 1)); });
  rejectBytes(bytes.size() - 1, std::string(1, '\1'));
}

} // namespace

int main() {
  try {
    checkGenesis();
    checkRegistrationAndRotation();
    checkMaturities();
    checkMultiplePenalizedOwners();
    checkTampering();
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
