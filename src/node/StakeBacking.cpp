#include "node/StakeBacking.hpp"

#include "node/ValidatorSetSchedule.hpp"
#include "node/FeeEconomics.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>

namespace nodo::node {
namespace {
using Amount = utils::Amount;

void require(bool valid, const char *message) {
  if (!valid) throw std::invalid_argument(message);
}

using Balances = std::map<std::string, Amount>;
using Heights = std::map<std::string, std::uint64_t>;
} // namespace

// These data depend only on the immutable lot ledger and its events.
// Never cache the outcome of checking a particular account state, voting
// set, genesis, penalty decision or height against that ledger.
struct StakingRegistry::CollateralIndex {
  Amount locked;
  std::size_t allocations = 0;
  std::uint64_t confirmedThrough = 0;
  Balances reserved, active, debited;
  Heights due, introduced, retired;
  std::map<std::string, std::set<std::uint64_t>> exhausted;
  std::map<std::pair<std::uint64_t, std::string>, Amount> byHeight;

  explicit CollateralIndex(const StakingRegistry &staking) {
    Balances principal;
    for (const auto &[id, lot] : staking.stakeLots()) {
      (void)id;
      if (!lot.lockHeight) principal[lot.validatorAddress] = lot.originalAmount;
    }
    for (const auto &event : staking.lifecycleRecords()) {
      const bool activation = event.action == StakeAction::ACTIVATE;
      require(event.blockHeight && (!activation || ValidatorSetSchedule::isBoundary(event.blockHeight - 1)),
              "Invalid height for stake transition.");
      confirmedThrough = std::max(confirmedThrough, event.blockHeight - (activation ? 1 : 0));
      const auto key = staking.currentAddressFor(event.validatorAddress);
      auto &available = principal[key];
      if (event.action == StakeAction::REGISTER || event.action == StakeAction::DEPOSIT ||
          event.action == StakeAction::TOP_UP) {
        available = available + event.amount;
      } else if (event.action == StakeAction::WITHDRAW) {
        available = available - event.amount;
      } else if (event.action == StakeAction::SLASH || event.action == StakeAction::SLASH_AND_TOMBSTONE) {
        available = available - event.amount;
        if (available.isZero() && event.amount.isPositive()) exhausted[key].insert(event.blockHeight);
        auto &debit = byHeight[{event.blockHeight, key}];
        debit = debit + event.amount;
      } else if (event.action == StakeAction::VALIDATOR_KEY_ROTATE) {
        introduced.emplace(event.validatorAddress, ValidatorSetSchedule::activationHeight(event.blockHeight));
        retired.emplace(event.previousValidatorAddress, event.blockHeight);
      }
    }
    for (const auto &[id, lot] : staking.stakeLots()) {
      require(lot.lotId == id &&
                  lot.validatorAddress == staking.currentAddressFor(lot.originalValidatorAddress) &&
                  lot.lockedAmount() + lot.withdrawnAmount + lot.slashedAmount == lot.originalAmount,
              "Invalid stake-lot identity or principal.");
      confirmedThrough = std::max(confirmedThrough, lot.lockHeight);
      if (!lot.lockHeight) ++allocations;
      const auto &key = lot.validatorAddress;
      if (lot.pendingActivationAmount.isPositive()) {
        const auto deadline = ValidatorSetSchedule::activationHeight(lot.lockHeight) - 1;
        auto &first = due[key];
        if (!first || first > deadline) first = deadline;
      }
      locked = locked + lot.lockedAmount();
      active[key] = active[key] + lot.activeAmount;
      reserved[key] = reserved[key] + lot.activeAmount + lot.pendingUnbondingAmount;
      if (lot.slashedAmount.isPositive()) debited[key] = debited[key] + lot.slashedAmount;
    }
  }
};

struct StakingRegistry::CollateralCache {
  std::once_flag initialized;
  std::optional<CollateralIndex> index;
};

void StakingRegistry::replaceBacking(std::shared_ptr<const LotLedger> ledger) {
  m_collateral = std::make_shared<CollateralCache>();
  m_backing = std::move(ledger);
}

const StakingRegistry::CollateralIndex &StakingRegistry::collateralIndex() const {
  require(isBacked() && m_collateral, "Missing stake ledger.");
  std::call_once(m_collateral->initialized, [&] { m_collateral->index.emplace(*this); });
  return *m_collateral->index;
}

StakingRegistry StakeBacking::initial(const config::GenesisConfig &genesis,
                                      const core::ValidatorRegistry &validators) {
  require(genesis.isValid(), "Invalid genesis allocations.");
  const bool historical = genesis.networkParameters().isHistoricalReplay();
  auto result = historical ? StakingRegistry::historical() : StakingRegistry::backed();
  for (const auto &validator : genesis.bootstrapValidators()) {
    const auto address = validator.validatorAddress();
    const auto *entry = validators.entryForAddress(address);
    require(entry && entry->eligibleForConsensus(), "Missing genesis validator.");
    if (historical) {
      // Reproduce the certified 0.13 bytes solely for read-only historical replay.
      result.setAccount(address, economics::StakeAccount(address, Amount(entry->stakeAmount())));
      continue;
    }
    const auto &lot = validator.stakeLot();
    require(entry->ownerAddress() == lot.ownerAddress && entry->stakeAmount() == lot.amount.rawUnits(),
            "Genesis registration differs from the locked allocation.");
    result.seedGenesis(lot.ownerAddress, address, lot.amount, lot.id);
  }
  require(validators.size() == genesis.bootstrapValidators().size() && result.isValid(),
          "Invalid initial validator backing.");
  return result;
}

void StakeBacking::verify(const core::AccountStateView &accounts,
                          const ProtocolExecutionState &state, std::uint64_t height,
                          const config::GenesisConfig *genesis) {
  const auto &staking = state.staking;
  if (genesis && genesis->networkParameters().isHistoricalReplay()) {
    require(staking.isHistorical(), "Wrong historical staking codec.");
    return;
  }
  require(staking.isBacked() && !state.governance.isHistorical() && accounts.isConsistent(),
          "The current profile requires a committed stake-lot ledger.");
  const auto &index = staking.collateralIndex();
  require(index.confirmedThrough <= height, "Stake event is outside the confirmed execution history.");
  for (const auto &[address, deadline] : index.due) {
    const auto *account = staking.accountFor(address);
    require(account && (account->tombstoned() || deadline > height),
            "Pending stake missed its scheduled activation.");
  }
  state.lots.verify(accounts, state, height, genesis);
  require(accounts.totalBalance() + index.locked + state.lots.deposits() == state.supply,
          "Liquid, deposited and staked lots differ from live supply.");
  if (genesis) {
    if (!height) require(genesis->initialSupply() == state.supply, "Incorrect genesis supply.");
    require(index.allocations == genesis->bootstrapValidators().size(), "Unexpected genesis stake lots.");
    for (const auto &validator : genesis->bootstrapValidators()) {
      const auto &source = validator.stakeLot();
      const auto *lot = staking.stakeLots().get(source.id);
      require(lot && !lot->lockHeight && lot->registration &&
                  lot->originalValidatorAddress == source.validatorAddress &&
                  lot->ownerAddress == source.ownerAddress && lot->originalAmount == source.amount,
              "Stake ledger does not preserve the pinned genesis allocation.");
    }
  }
  for (const auto &address : state.validators.validatorAddresses()) {
    const auto *entry = state.validators.entryForAddress(address);
    const auto *lot = staking.registrationLot(address);
    const auto *account = staking.accountFor(address);
    require(account && lot && entry && lot->ownerAddress == entry->ownerAddress() &&
                (height || entry->eligibleForConsensus()) &&
                (!entry->jailed() || account->jailed()) && (!account->tombstoned() || entry->exited()) &&
                lot->originalAmount.rawUnits() >= core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS &&
                !staking.isSupersededAddress(address) &&
                entry->stakeAmount() == (account->jailed() ? 0 : index.active.at(address).rawUnits()),
            "Validator stake or owner differs from funded registration.");
  }
  for (const auto &[address, account] : staking.accounts()) {
    bool jailed = false, tombstoned = false;
    for (const auto &key : staking.addressesForStake(address)) {
      jailed |= state.penaltyLedger.validatorIsJailed(key);
      tombstoned |= state.penaltyLedger.validatorIsTombstoned(key);
    }
    // Temporary jail may have ended through an authorized unjail. A
    // permanent tombstone has no corresponding release transition.
    require((!account.jailed() || jailed || tombstoned) && account.tombstoned() == tombstoned,
            "Stake restriction differs from the penalty ledger.");
    require(!staking.registrationLot(address) || state.validators.hasValidator(address),
            "Orphan validator registration.");
  }
  if (!index.debited.empty() || state.penaltyLedger.size() || state.burns.slashCount()) {
    auto debited = index.debited;
    auto byHeight = index.byHeight;
    std::size_t matched = 0;
    for (const auto &decision : state.penaltyLedger.allDecisions()) {
      const auto address = staking.currentAddressFor(decision.validatorAddress());
      const auto *account = staking.accountFor(address);
      require(account && staking.registrationLot(address) &&
                  (!decision.tombstonesValidator() || account->tombstoned()),
              "Penalty has no funded validator lineage.");
      const auto burn = state.burns.find(decision.evidenceId());
      // The sole reason for burning less than the decision requested is
      // exhaustion of that lineage. A later deposit cannot erase this fact.
      if (!burn) {
        require(!decision.slashAmountRawUnits() || index.exhausted.contains(address),
                "A nonzero penalty has no debit or evidence of exhaustion.");
        continue;
      }
      if (burn->amount().rawUnits() < decision.slashAmountRawUnits())
        require(index.exhausted.contains(address) &&
                    index.exhausted.at(address).contains(burn->blockHeight()),
                "Partial penalty left available collateral.");
      ++matched;
      require(burn->burnType() == economics::BurnType::SLASH_BURN &&
                  decision.validatorAddress() == burn->sourceAddress() &&
                  burn->blockHeight() && burn->epoch() == FeeEconomics::accountingEpoch(burn->blockHeight()) &&
                  burn->blockHeight() <= height && burn->amount().rawUnits() <= decision.slashAmountRawUnits(),
              "Unproven stake burn.");
      auto &atHeight = byHeight[{burn->blockHeight(), address}];
      atHeight = atHeight - burn->amount();
      auto &remaining = debited[address];
      remaining = remaining - burn->amount();
    }
    for (const auto &[key, remainder] : byHeight) {
      (void)key;
      require(remainder.isZero(), "Stake loss has no matching burn at the same height.");
    }
    require(matched == state.burns.slashCount(), "Slash burn has no penalty decision.");
    for (const auto &[address, remaining] : debited) {
      (void)address;
      require(remaining.isZero(), "Slashed stake differs from the burn ledger.");
    }
  }
}

bool StakeBacking::hasVoted(const StakingRegistry &staking, const GovernanceExecutor &governance,
                            const crypto::Hash256 &proposal, const std::string &key) {
  if (!staking.isBacked()) return governance.hasVote(proposal, key);
  for (const auto &address : staking.addressesForStake(staking.currentAddressFor(key)))
    if (governance.hasVote(proposal, address)) return true;
  return false;
}

namespace {
void checkWeights(const ProtocolExecutionState &state, const core::ValidatorRegistry &selection,
                  std::uint64_t height, const Balances &backing, const Heights &introduced) {
  const auto &staking = state.staking;
  require(staking.isBacked() && height && selection.totalConsensusWeight(),
          "No funded voting set.");
  const auto epoch = (height - 1) / NODO_VALIDATOR_EPOCH_BLOCKS + 1;
  std::set<std::string> assigned;
  for (const auto &key : selection.eligibleValidatorAddresses()) {
    const auto address = staking.currentAddressFor(key);
    const auto *entry = state.validators.entryForAddress(address);
    const auto *voter = selection.entryForAddress(key);
    const auto *registration = staking.registrationLot(address);
    require(assigned.insert(address).second && entry && registration && voter &&
                entry->ownerAddress() == voter->ownerAddress() &&
                voter->registrationRecord().activationEpoch() <= epoch &&
                (!introduced.contains(key) || introduced.at(key) <= height) &&
                (key != address || entry->registrationRecord().activationEpoch() <= epoch) &&
                (!registration->lockHeight ||
                 ValidatorSetSchedule::activationHeight(registration->lockHeight) <= height),
            "Unknown, premature, duplicated or misattributed voting stake.");
    const auto available = backing.find(address);
    require(available != backing.end() &&
                available->second.rawUnits() >= selection.consensusWeightFor(key),
            "Consensus weight exceeds reserved stake.");
  }
}

// Replay each position once in height order. A later deposit must never
// authenticate an earlier QC. An already finalized slash cannot change
// which funds were reserved when a previous voting set was frozen.
class EpochCollateral {
public:
  explicit EpochCollateral(const StakingRegistry &staking) : m_staking(staking) {
    for (const auto &[id, lot] : staking.stakeLots()) {
      (void)id;
      if (!lot.lockHeight) set(lot.validatorAddress, lot.ownerAddress, lot.originalAmount);
    }
  }

  const Balances &at(std::uint64_t height) {
    const auto first = height - (height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    const auto &events = m_staking.lifecycleRecords();
    while (m_cursor < events.size()) {
      const auto &event = events[m_cursor];
      if (event.blockHeight > first ||
          (event.blockHeight == first && event.action != StakeAction::ACTIVATE)) break;
      set(m_staking.currentAddressFor(event.validatorAddress), event.ownerAddress,
          event.activeAfter + event.pendingUnbondingAfter);
      ++m_cursor;
    }
    return m_balances;
  }

private:
  void set(const std::string &address, const std::string &owner, Amount amount) {
    auto &previous = m_positions[{address, owner}];
    auto &total = m_balances[address];
    total = total - previous + amount;
    previous = amount;
  }

  const StakingRegistry &m_staking;
  std::size_t m_cursor = 0;
  std::map<std::pair<std::string, std::string>, Amount> m_positions;
  Balances m_balances;
};
} // namespace

void StakeBacking::verifyGovernance(const ProtocolExecutionState &state) {
  const auto &staking = state.staking;
  if (!staking.isBacked()) return;
  const auto &index = staking.collateralIndex();
  struct Vote { std::uint64_t height, weight; std::string address; };
  std::vector<Vote> ballots;
  for (const auto &proposal : state.governance.allProposalRecords()) {
    std::set<std::string> voted;
    for (const auto &vote : proposal.votes) {
      const auto &key = vote.validatorAddress;
      const auto address = staking.currentAddressFor(key);
      const auto *lot = staking.registrationLot(address);
      require(lot && vote.castHeight && voted.insert(address).second &&
                  (!lot->lockHeight || ValidatorSetSchedule::activationHeight(lot->lockHeight) <= vote.castHeight) &&
                  (!index.introduced.contains(key) || index.introduced.at(key) <= vote.castHeight) &&
                  (!index.retired.contains(key) || index.retired.at(key) >= vote.castHeight),
              "Governance vote reuses or predates a validator's stake.");
      ballots.push_back({vote.castHeight, vote.weight, address});
    }
  }
  if (ballots.empty()) return;
  // Ballots are encoded by proposal. Sort once to audit every proposal
  // against a single forward traversal of the stake event stream.
  std::ranges::sort(ballots, {}, &Vote::height);
  EpochCollateral collateral(staking);
  for (const auto &vote : ballots) {
    const auto &balances = collateral.at(vote.height);
    const auto balance = balances.find(vote.address);
    require(balance != balances.end() && vote.weight && vote.weight <= balance->second.rawUnits(),
            "Governance vote exceeds the stake reserved in its epoch.");
  }
}

void StakeBacking::verifySelection(const ProtocolExecutionState &state,
                                   const core::ValidatorRegistry &selection,
                                   std::uint64_t votingHeight) {
  require(votingHeight != 0, "Missing voting height.");
  const auto &staking = state.staking;
  const auto &index = staking.collateralIndex();
  if (votingHeight == 1 && !index.confirmedThrough)
    require(selection.sharesWith(state.validators) || selection.encode() == state.validators.encode(),
            "Initial voting set differs from the funded registry.");
  // Only an authenticated penalty can reduce reserved funds mid-epoch.
  // Do not scan unrelated transaction burns when checking that exception.
  if (state.burns.slashCount()) {
    const auto first = votingHeight - (votingHeight - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    std::optional<Balances> beforeLoss;
    for (const auto &decision : state.penaltyLedger.allDecisions()) {
      const auto burn = state.burns.find(decision.evidenceId());
      if (!burn || burn->blockHeight() < first || burn->blockHeight() >= votingHeight) continue;
      require(burn->burnType() == economics::BurnType::SLASH_BURN &&
                  decision.validatorAddress() == burn->sourceAddress(),
              "Frozen voting set has unproven stake loss.");
      if (!beforeLoss) beforeLoss.emplace(index.reserved);
      auto &total = (*beforeLoss)[staking.currentAddressFor(burn->sourceAddress())];
      total = total + burn->amount();
    }
    if (beforeLoss) {
      checkWeights(state, selection, votingHeight, *beforeLoss, index.introduced);
      checkWeights(state, selection, votingHeight, EpochCollateral(staking).at(votingHeight), index.introduced);
      return;
    }
  }
  checkWeights(state, selection, votingHeight, index.reserved, index.introduced);
}

void StakeBacking::verifyWindow(const ProtocolExecutionState &state,
                                const core::ValidatorSetHistory &history,
                                const config::GenesisConfig &genesis) {
  require(history.firstRecordedHeight() && history.highestRecordedHeight(), "Empty voting history.");
  if (history.firstRecordedHeight() == 1) {
    const auto initial = ProtocolStateTransition::initialExecutionState(genesis);
    require(history.setAt(1).encode() == initial.validators.encode(),
            "Voting history differs from the funded genesis.");
  }
  const auto last = history.highestRecordedHeight();
  const auto start = last > AccountabilityWindow::kEvidenceMaxAgeBlocks + 1
      ? last - AccountabilityWindow::kEvidenceMaxAgeBlocks - 1 : 1;
  EpochCollateral collateral(state.staking);
  for (auto height = std::max(start, history.firstRecordedHeight());;) {
    checkWeights(state, history.setAt(height), height, collateral.at(height),
                 state.staking.collateralIndex().introduced);
    const auto step = NODO_VALIDATOR_EPOCH_BLOCKS - (height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    if (last - height < step) break;
    height += step;
  }
  verifySelection(state, history.setAt(last), last);
}

void StakeBacking::requireWithdrawalCoverage(const StakingRegistry &staking,
    const core::ValidatorSetHistory &history, const std::string &validator,
    Amount amount, std::uint64_t height) {
  const auto first = height > AccountabilityWindow::kEvidenceMaxAgeBlocks
      ? height - AccountabilityWindow::kEvidenceMaxAgeBlocks : 1;
  require(history.hasSet(first) && history.hasSet(height), "Missing withdrawal evidence window.");
  const auto keys = staking.addressesForStake(validator);
  std::uint64_t required = 0;
  for (auto scan = first;;) {
    const auto &set = history.setAt(scan);
    std::uint64_t weight = 0;
    for (const auto &key : keys) {
      const auto votes = set.consensusWeightFor(key);
      if (!votes) continue;
      require(!weight, "Rotated keys share an active voting position.");
      weight = votes;
    }
    required = std::max(required, weight);
    const auto step = NODO_VALIDATOR_EPOCH_BLOCKS - (scan - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    if (height - scan < step) break;
    scan += step;
  }
  const auto after = staking.collateralIndex().reserved.at(validator).trySubtract(amount);
  require(after && after->rawUnits() >= required,
          "Withdrawal would release stake still backing slashable votes.");
}
} // namespace nodo::node
