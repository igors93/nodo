#include "node/StakingRegistry.hpp"

#include "config/NetworkParameters.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace nodo::node {
namespace {
using Amount = utils::Amount;
using Hash = crypto::Hash256;
using Ids = utils::PersistentMap<Hash, bool>;
using Action = StakeAction;
constexpr auto minimum = core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS;

void require(bool condition, const char *message) {
  if (!condition) throw std::invalid_argument(message);
}

bool funding(Action action) {
  return action == Action::DEPOSIT || action == Action::TOP_UP || action == Action::REGISTER;
}

bool penalty(Action action) {
  return action == Action::SLASH || action == Action::SLASH_AND_TOMBSTONE;
}
} // namespace

// The ledger is a second derivation of position amounts, using only genesis
// allocations and ordered stake events. A restored position or account never
// creates money. All indices refer to immutable lot IDs and can be rebuilt.
struct StakingRegistry::LotLedger {
  using Schedule = utils::PersistentMap<std::pair<std::uint64_t, Hash>, bool>;
  struct Holding {
    Position position;
    Ids all;
    Ids active;
    Schedule pending;
    Ids unbonding;
  };

  StakeLots lots;
  utils::PersistentMap<Hash, Holding> holdings;
  utils::PersistentMap<std::string, Hash> registrations;
  // Every transaction is consumed once. An atomic rotation emits one
  // consecutive record per owner, all referencing that same transaction.
  Ids used;
  using Owners = utils::PersistentMap<std::string, bool>;
  utils::PersistentMap<std::string, Owners> validators;
  utils::PersistentMap<std::string, Owners> slashable;
  Owners tombstones;
  std::uint64_t height = 0;
  Hash rotation;
  std::string previousKey, nextKey;

  void issue(Holding &holding, const std::string &owner, const std::string &validator,
             Amount amount, const Hash &id, bool registration) {
    const bool genesis = height == 0;
    if (registration) {
      require(amount.rawUnits() >= minimum && registrations.emplace(validator, id),
              "Invalid or repeated validator registration lot.");
    }
    StakeLot lot;
    lot.lotId = id;
    lot.ownerAddress = owner;
    lot.originalValidatorAddress = lot.validatorAddress = validator;
    lot.registration = registration;
    lot.lockHeight = height;
    lot.originalAmount = amount;
    auto &position = holding.position;
    if (holding.all.empty()) {
      position.positionId = stakePositionId(owner, validator);
      position.lockHeight = genesis ? 1 : height;
    }
    if (genesis) {
      lot.activeAmount = position.activeAmount = amount;
      position.activationHeight = 1;
      holding.active.emplace(id, true);
    } else {
      lot.pendingActivationAmount = amount;
      position.pendingActivationAmount = position.pendingActivationAmount + amount;
      const auto maturity = ValidatorSetSchedule::activationHeight(height);
      holding.pending.emplace(std::pair{maturity, id}, true);
      position.activationHeight = holding.pending.begin()->first.first;
      require(position.activationHeight > height, "Unprocessed stake maturity at deposit.");
    }
    require(lots.emplace(id, std::move(lot)) && holding.all.emplace(id, true),
            "Duplicate stake lot ID.");
  }

  void seed(const std::string &owner, const std::string &validator, Amount amount,
            const Hash &id) {
    require(!height && !id.isZero() && used.emplace(id, true) &&
                id == config::GenesisStakeLot::deriveId(owner, validator, amount) &&
                validators.emplace(validator, Owners{{owner, true}}),
            "Invalid or duplicated genesis stake lot.");
    slashable.emplace(validator, Owners{{owner, true}});
    Holding holding;
    issue(holding, owner, validator, amount, id, true);
    const auto key = holding.position.positionId;
    require(holdings.emplace(key, std::move(holding)), "Duplicate genesis stake position.");
  }

  // Earliest deadline first for activation. Pending penalties consume the
  // latest deadlines first, preserving earlier scheduled activations.
  std::pair<Amount, std::uint64_t> due(const Holding &h, std::uint64_t boundary) const {
    require(!h.pending.empty() && h.pending.begin()->first.first == boundary,
            "Early or late stake activation.");
    Amount amount;
    for (const auto &[key, present] : h.pending) {
      (void)present;
      if (key.first != boundary) return {amount, key.first};
      amount = amount + lots.at(key.second).pendingActivationAmount;
    }
    return {amount, boundary};
  }

  // Within the active and unbonding buckets consume in ascending ID order.
  // Each transfer moves only the requested fraction. Retired IDs stay reserved.
  template <typename Index>
  void move(Amount amount, Index &from, Amount StakeLot::*source,
            Ids *to, Amount StakeLot::*destination) {
    while (amount.isPositive()) {
      require(!from.empty(), "Insufficient locked coins in stake lot bucket.");
      auto key = from.begin()->first;
      Hash id;
      if constexpr (std::is_same_v<Index, Schedule>) {
        if (!to) key = from.rbegin()->first;
        id = key.second;
      } else {
        id = key;
      }
      auto lot = lots.at(id);
      const auto take = std::min(amount, lot.*source);
      require(take.isPositive(), "Empty lot in spendable stake index.");
      lot.*source = lot.*source - take;
      lot.*destination = lot.*destination + take;
      if ((lot.*source).isZero()) from.erase(key);
      if (to) to->emplace(id, true);
      lots.insert_or_assign(id, std::move(lot));
      amount = amount - take;
    }
  }

  void slash(Holding &h, Amount amount) {
    auto &p = h.position;
    const auto consume = [&](auto &ids, Amount StakeLot::*source, Amount &available) {
      const auto take = std::min(amount, available);
      move(take, ids, source, nullptr, &StakeLot::slashedAmount);
      available = available - take;
      p.slashedAmount = p.slashedAmount + take;
      amount = amount - take;
    };
    consume(h.active, &StakeLot::activeAmount, p.activeAmount);
    consume(h.pending, &StakeLot::pendingActivationAmount, p.pendingActivationAmount);
    consume(h.unbonding, &StakeLot::pendingUnbondingAmount, p.pendingUnbondingAmount);
    require(amount.isZero(), "Slash exceeds locked lots.");
  }

  void rotate(const StakeLifecycleRecord &r, Holding &h) {
    if (rotation.isZero()) {
      require(used.emplace(*r.transactionId, true) && !validators.contains(r.validatorAddress),
              "Reused rotation or existing validator address.");
      rotation = *r.transactionId;
      previousKey = r.previousValidatorAddress;
      nextKey = r.validatorAddress;
      require(registrations.contains(previousKey) && !tombstones.contains(previousKey),
              "Rotation requires a live registration.");
    }
    require(rotation == *r.transactionId && previousKey == r.previousValidatorAddress &&
                nextKey == r.validatorAddress && height == r.blockHeight,
            "Incomplete or mixed validator rotation.");
    const auto &p = h.position;
    require(!h.all.empty() &&
                r.amount == p.activeAmount + p.pendingActivationAmount + p.pendingUnbondingAmount,
            "Rotation stake differs from locked lots.");
    auto owners = validators.at(previousKey);
    require(!owners.empty() && owners.begin()->first == r.ownerAddress,
            "Rotation must move all positions in owner order.");
    owners.erase(r.ownerAddress);
    const bool complete = owners.empty();
    // The empty source remains reserved forever.
    validators.insert_or_assign(previousKey, std::move(owners));
    for (const auto &[id, present] : h.all) {
      (void)present;
      lots.update(id, [&](StakeLot &lot) { lot.validatorAddress = nextKey; });
    }
    holdings.erase(h.position.positionId);
    h.position.positionId = stakePositionId(r.ownerAddress, nextKey);
    if (complete) {
      slashable.erase(previousKey);
      const auto id = registrations.at(previousKey);
      registrations.erase(previousKey);
      registrations.insert_or_assign(nextKey, id);
      rotation = {};
    }
  }

  void apply(const StakeLifecycleRecord &r) {
    const bool rotating = r.action == Action::VALIDATOR_KEY_ROTATE;
    const bool automatic = r.action == Action::ACTIVATE || penalty(r.action);
    const bool tombstone = r.action == Action::SLASH_AND_TOMBSTONE;
    require(r.blockHeight >= height && (r.amount.isPositive() || rotating || tombstone) &&
                (rotation.isZero() || (rotating && height == r.blockHeight)) &&
                (automatic ? !r.transactionId : r.transactionId && !r.transactionId->isZero()),
            "Invalid stake event height, action or funding transaction.");
    height = r.blockHeight;
    const auto &address = r.validatorAddress;
    const auto &owner = r.ownerAddress;
    const auto key = stakePositionId(owner, rotating ? r.previousValidatorAddress : address);
    const auto *existing = holdings.get(key);
    require(existing || r.action == Action::DEPOSIT || r.action == Action::REGISTER,
            "Stake action has no source position.");
    auto h = existing ? *existing : Holding{};
    auto &p = h.position;
    if (rotating) {
      rotate(r, h);
    } else if (!automatic) {
      require(used.emplace(*r.transactionId, true), "Repeated stake transaction.");
    }

    const auto *current = validators.get(address);
    require(!current || !current->empty(), "Cannot reuse an old validator key.");
    auto owners = current ? *current : Owners{};
    owners.emplace(owner, true);
    validators.insert_or_assign(address, std::move(owners));
    const auto amount = r.amount;
    require(!tombstones.contains(address) || (tombstone && amount.isPositive()),
            "Invalid event after a permanent tombstone.");
    const auto *available = slashable.get(address);
    auto liveOwners = available ? *available : Owners{};
    if (funding(r.action)) {
      require(p.pendingUnbondingAmount.isZero(), "Deposit to an unbonding position.");
      issue(h, owner, address, amount, *r.transactionId, r.action == Action::REGISTER);
    } else if (r.action == Action::ACTIVATE) {
      const auto [mature, next] = due(h, height);
      require(amount == mature && height == p.activationHeight, "Incorrect stake activation amount.");
      p.activationHeight = next;
      move(amount, h.pending, &StakeLot::pendingActivationAmount, &h.active, &StakeLot::activeAmount);
      p.pendingActivationAmount = p.pendingActivationAmount - amount;
      p.activeAmount = p.activeAmount + amount;
    } else if (r.action == Action::UNLOCK || r.action == Action::VALIDATOR_EXIT_UNBOND) {
      constexpr auto delay = AccountabilityWindow::kUnbondingSeconds +
                             AccountabilityWindow::kFutureBlockSkewSeconds;
      if (r.action == Action::VALIDATOR_EXIT_UNBOND) {
        require(registrations.contains(address) && lots.at(registrations.at(address)).ownerAddress == owner,
                "Validator exit must be made by the registration owner.");
      }
      require(height <= std::numeric_limits<std::uint64_t>::max() - UNBONDING_DELAY_BLOCKS &&
                  r.blockTimestamp() > 0 &&
                  r.blockTimestamp() <= std::numeric_limits<std::int64_t>::max() - delay &&
                  (r.action != Action::VALIDATOR_EXIT_UNBOND || amount == p.activeAmount),
              "Invalid stake unbonding event.");
      move(amount, h.active, &StakeLot::activeAmount, &h.unbonding, &StakeLot::pendingUnbondingAmount);
      p.activeAmount = p.activeAmount - amount;
      p.pendingUnbondingAmount = p.pendingUnbondingAmount + amount;
      p.unbondingStartHeight = height;
      p.unbondingStartTime = r.blockTimestamp();
      p.withdrawableHeight = height + UNBONDING_DELAY_BLOCKS;
      p.withdrawableTime = r.blockTimestamp() + delay;
    } else if (r.action == Action::WITHDRAW) {
      require(height >= p.withdrawableHeight && r.blockTimestamp() >= p.withdrawableTime,
              "Immature stake withdrawal.");
      move(amount, h.unbonding, &StakeLot::pendingUnbondingAmount, nullptr, &StakeLot::withdrawnAmount);
      p.pendingUnbondingAmount = p.pendingUnbondingAmount - amount;
      p.withdrawnAmount = p.withdrawnAmount + amount;
    } else if (penalty(r.action)) {
      if (amount.isPositive()) {
        require(!liveOwners.empty() && liveOwners.begin()->first == owner,
                "Noncanonical order of penalized stake owners.");
      } else {
        require(validators.at(address).begin()->first == owner,
                "Invalid zero-debit tombstone owner.");
      }
      if (tombstone) tombstones.emplace(address, true);
      slash(h, amount);
    } else {
      require(rotating, "Unknown stake action.");
    }
    require(p.activeAmount == r.activeAfter && p.pendingActivationAmount == r.pendingActivationAfter &&
                p.pendingUnbondingAmount == r.pendingUnbondingAfter && p.slashedAmount == r.slashedAfter &&
                p.activationHeight == r.activationHeight && p.withdrawableHeight == r.withdrawableHeight,
            "Stake lifecycle amounts or deadlines disagree with locked lots.");
    if (p.activeAmount.isPositive() || p.pendingActivationAmount.isPositive() ||
        p.pendingUnbondingAmount.isPositive()) {
      liveOwners.emplace(owner, true);
    } else {
      liveOwners.erase(owner);
    }
    slashable.insert_or_assign(address, std::move(liveOwners));
    const auto destination = p.positionId;
    holdings.insert_or_assign(destination, std::move(h));
  }
};

bool StakingRegistry::activatePending(std::uint64_t boundaryHeight) {
  if (boundaryHeight == 0 || !m_nextActivation || boundaryHeight < *m_nextActivation)
    return false;

  bool changed = false;
  std::optional<std::uint64_t> next;
  const auto before = m_positionsByValidatorAndOwner;
  for (const auto &[validator, stored] : before) {
    const economics::StakeAccount current = accountOrDefault(validator);
    if (current.tombstoned())
      continue;
    auto positions = stored;
    for (const auto &[owner, pending] : stored) {
      if (!pending.pendingActivationAmount.isPositive()) {
        continue;
      }
      if (pending.activationHeight > boundaryHeight) {
        if (!next || pending.activationHeight < *next) {
          next = pending.activationHeight;
        }
      } else {
        Position position = pending;
        auto activated = position.pendingActivationAmount;
        if (isBacked()) {
          const auto maturity = m_backing->due(m_backing->holdings.at(position.positionId), boundaryHeight);
          activated = maturity.first;
          position.activationHeight = maturity.second;
          if (maturity.second > boundaryHeight && (!next || maturity.second < *next)) {
            next = maturity.second;
          }
        }
        position.activeAmount = position.activeAmount + activated;
        position.pendingActivationAmount = position.pendingActivationAmount - activated;
        position.status = StakePositionStatus::ACTIVE;
        appendLifecycleRecord(
            StakeAction::ACTIVATE, std::nullopt, owner, validator, activated,
            boundaryHeight, position);
        positions.insert_or_assign(owner, position);
      }
    }
    if (!positions.sharesWith(stored)) {
      m_positionsByValidatorAndOwner.insert_or_assign(validator,
                                                      std::move(positions));
      rewriteAccountFromPositions(validator, current.jailed(),
                                  current.tombstoned());
      changed = true;
    }
  }
  m_nextActivation = next;
  return changed;
}

StakingRegistry StakingRegistry::backed() {
  StakingRegistry registry;
  registry.replaceBacking(std::make_shared<LotLedger>());
  return registry;
}

const StakingRegistry::StakeLots &StakingRegistry::stakeLots() const {
  static const StakeLots empty;
  return isBacked() ? m_backing->lots : empty;
}

const StakeLot *StakingRegistry::registrationLot(const std::string &validator) const {
  if (!isBacked()) return nullptr;
  const auto *id = m_backing->registrations.get(validator);
  return id ? m_backing->lots.get(*id) : nullptr;
}

void StakingRegistry::seedGenesis(const std::string &owner, const std::string &validator,
                                  Amount amount, const Hash &id) {
  require(isBacked() && !hasAccount(validator), "Invalid stake genesis state.");
  auto ledger = std::make_shared<LotLedger>(*m_backing);
  ledger->seed(owner, validator, amount, id);
  auto position = ledger->holdings.at(stakePositionId(owner, validator)).position;
  position.status = StakePositionStatus::ACTIVE;
  m_positionsByValidatorAndOwner.emplace(validator, Positions{{owner, position}});
  m_accounts.emplace(validator, economics::StakeAccount(validator, amount));
  replaceBacking(std::move(ledger));
}

void StakingRegistry::checkStakeEvent(std::uint64_t height,
                                      const std::optional<Hash> &transactionId) const {
  if (!isBacked()) return;
  require(height >= m_backing->height && transactionId && !transactionId->isZero() &&
              !m_backing->used.contains(*transactionId),
          "Stake action requires a distinct transaction at a valid height.");
}

void StakingRegistry::advanceBacking(const StakeLifecycleRecord &record) {
  auto next = std::make_shared<LotLedger>(*m_backing);
  next->apply(record);
  replaceBacking(std::move(next));
}

void StakingRegistry::restoreBacking(const StakeLots &lots) {
  // Only genesis IDs are external inputs. All later allocations and every
  // movement must be reproducible from the authenticated event stream.
  auto ledger = std::make_shared<LotLedger>();
  for (const auto &[id, lot] : lots) {
    if (!lot.lockHeight) {
      ledger->seed(lot.ownerAddress, lot.originalValidatorAddress, lot.originalAmount, id);
    }
  }
  for (const auto &record : m_lifecycleRecords) ledger->apply(record);
  require(ledger->lots == lots, "Restored stake lots differ from their funding history.");
  replaceBacking(std::move(ledger));
  require(isValid(), "Restored stake positions do not match locked lots.");
}

bool StakingRegistry::backingIsValid() const {
  if (!m_backing->rotation.isZero() || m_accounts.size() != m_positionsByValidatorAndOwner.size())
    return false;
  std::size_t positions = 0;
  std::size_t count = 0;
  for (const auto &[validator, owned] : m_positionsByValidatorAndOwner) {
    const auto *account = accountFor(validator);
    if (owned.empty() || !account || (account->tombstoned() && !account->jailed()) ||
        account->tombstoned() != m_backing->tombstones.contains(validator)) return false;
    for (const auto &[owner, position] : owned) {
      ++positions;
      const auto *holding = m_backing->holdings.get(position.positionId);
      if (!holding || holding->all.empty()) return false;
      auto projected = holding->position;
      projected.status = position.status;
      if (position != projected) return false;
      Amount active, pending, unbonding, withdrawn, slashed;
      for (const auto &[id, present] : holding->all) {
        ++count;
        const auto *lot = m_backing->lots.get(id);
        if (!present || !lot || lot->lotId != id || lot->validatorAddress != validator ||
            lot->ownerAddress != owner || lot->originalAmount.isZero() ||
            lot->registration != (registrationLot(validator) == lot) ||
            lot->activeAmount.isPositive() != holding->active.contains(id) ||
            (lot->pendingActivationAmount.isPositive() &&
             (!lot->lockHeight || !holding->pending.contains(
                 {ValidatorSetSchedule::activationHeight(lot->lockHeight), id}))) ||
            lot->pendingUnbondingAmount.isPositive() != holding->unbonding.contains(id) ||
            lot->originalAmount != lot->lockedAmount() + lot->withdrawnAmount + lot->slashedAmount)
          return false;
        active = active + lot->activeAmount;
        pending = pending + lot->pendingActivationAmount;
        unbonding = unbonding + lot->pendingUnbondingAmount;
        withdrawn = withdrawn + lot->withdrawnAmount;
        slashed = slashed + lot->slashedAmount;
      }
      if (position.activeAmount != active || position.pendingActivationAmount != pending ||
          position.pendingUnbondingAmount != unbonding || position.withdrawnAmount != withdrawn ||
          position.slashedAmount != slashed) return false;
    }
  }
  return positions == m_backing->holdings.size() && count == m_backing->lots.size();
}
} // namespace nodo::node
