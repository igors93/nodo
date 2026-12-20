#include "node/MonetaryLots.hpp"

#include "core/TransactionTypePolicy.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/FeeEconomics.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/PersistentVector.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace nodo::node {
namespace {
using Amount = utils::Amount;
using Hash = crypto::Hash256;
using Type = core::TransactionType;
using Burn = economics::BurnRecord;
using Reason = economics::BurnType;
using Record = core::LedgerRecord;
using RecordType = core::LedgerRecordType;
using Writer = serialization::CanonicalWriter;
using Reader = serialization::CanonicalReader;
using Kind = serialization::ObjectKind;
using serialization::readAccount;
using serialization::writeAccount;
using utils::PersistentMap;
constexpr auto treasury = ProtectionTreasury::TREASURY_ADDRESS;
constexpr std::size_t maxBytes = 16U * 1024 * 1024;

void check(bool condition, const char *message) {
  if (!condition) throw std::invalid_argument(message);
}

Hash output(const Hash &origin, std::uint32_t slot) {
  Writer writer;
  writer.writeHash(origin);
  writer.writeUInt32(slot);
  return crypto::taggedHash("LOT", writer.byteString());
}

Hash allocation(const Hash &genesis, const std::string &owner) {
  Writer writer;
  writer.writeHash(genesis);
  writeAccount(writer, owner);
  return crypto::taggedHash("GENESIS/LIQUID", writer.byteString());
}

enum class Event : std::uint8_t { User = 1, Reward, Decision, Slash };

struct Lock {
  std::string owner, validator;
  Amount amount;
  std::uint64_t height;
  bool registration;
};
struct StakeOrder {
  StakeAction action;
  std::string owner, validator, successor;
  Amount amount;
  std::uint64_t height;
};
struct Vote {
  Hash proposal;
  std::string validator;
  core::GovernanceVoteChoice choice;
  std::uint64_t height;
};
struct Deposit {
  std::string owner;
  Amount amount;
  std::uint64_t height;
  std::string payload;
  std::uint64_t decided = 0;
  bool returned = false;
};
struct Spend {
  std::string recipient;
  Amount amount;
  std::uint64_t height;
};
struct Liquid {
  std::string owner;
  Amount amount;
  Hash spentBy;
};
// Largest first, with a canonical ID tie-breaker. A stream of dust cannot
// hide the owner's larger coins behind a long prefix of small inputs.
using Key = std::pair<std::uint64_t, Hash>;
using Wallet = PersistentMap<Key, bool>;
Key key(Amount amount, const Hash &id) {
  return {UINT64_MAX - amount.rawUnits(), id};
}
} // namespace

struct MonetaryLots::Data {
  std::shared_ptr<const std::string> initial;
  Hash genesisId;
  std::string network, chain;
  utils::PersistentVector<std::string> entries;
  std::size_t bytes = 0;
  std::uint64_t height = 0;
  core::AccountStateView balances;
  PersistentMap<Hash, Liquid> liquid;
  PersistentMap<std::string, Wallet> wallets;
  PersistentMap<Hash, bool> reserved, transactions;
  PersistentMap<Hash, Lock> stakes;
  PersistentMap<Hash, StakeOrder> orders;
  PersistentMap<std::string, std::string> registrationOwners;
  PersistentMap<Hash, Vote> votes;
  PersistentMap<Hash, Deposit> proposals;
  PersistentMap<Hash, bool> open;
  PersistentMap<Hash, Spend> treasuryPayments;
  economics::BurnHistory burns;
  // Cumulative issuance can exceed the live money limit after burns.
  // Every intermediate live supply still has to fit in Amount.
  unsigned __int128 issued = 0, destroyed = 0;
  Amount parentSupply, deposited, locked, fees, treasuryInitial, treasurySpent;
  Event phase = Event::User;
  Hash lastDecision;

  Amount supply() const {
    check(issued >= destroyed, "Burned more than issued.");
    return Amount(issued - destroyed);
  }

  void reserve(const Hash &id) {
    check(!id.isZero() && reserved.emplace(id, true), "Duplicate or zero monetary lot ID.");
  }
  void setBalance(const std::string &who, Amount value, std::uint64_t nonce) {
    check(balances.putAccount({who, value, nonce}), "Invalid independently derived lot balance.");
  }
  void credit(const Hash &id, const std::string &who, Amount amount) {
    check(amount.isPositive() && !who.empty(), "Invalid liquid lot.");
    reserve(id);
    liquid.emplace(id, Liquid{who, amount, {}});
    auto wallet = wallets.contains(who) ? wallets.at(who) : Wallet{};
    wallet.emplace(key(amount, id), true);
    wallets.insert_or_assign(who, std::move(wallet));
    const auto account = balances.accountOrDefault(who);
    setBalance(who, account.balance() + amount, account.nonce());
  }

  // Replay and live execution select the same inputs. Explicit IDs never
  // fall back to automatic selection, even on a shortfall.
  Amount take(const std::string &owner, Amount target, const Hash &cause,
              const std::vector<Hash> &ids, std::uint64_t nonce, std::size_t limit) {
    const auto account = balances.accountOrDefault(owner);
    auto wallet = wallets.contains(owner) ? wallets.at(owner) : Wallet{};
    Amount total;
    const auto consume = [&](Hash id) {
      const auto *lot = liquid.get(id);
      check(lot && lot->owner == owner && lot->spentBy.isZero() &&
                wallet.erase(key(lot->amount, id)), "Missing, spent or unauthorized monetary lot.");
      total = total + lot->amount;
      liquid.update(id, [&](Liquid &value) { value.spentBy = cause; });
    };
    if (!ids.empty()) {
      check(ids.size() <= limit, "Too many input lots.");
      Hash previous;
      for (const auto &id : ids) {
        check(previous < id, "Unordered or duplicate lot input.");
        consume(id);
        previous = id;
      }
    } else {
      for (std::size_t used = 0; total < target; ++used) {
        check(!wallet.empty() && used < limit, "Insufficient spendable lots within the input limit.");
        consume(wallet.begin()->first.second);
      }
    }
    check(total >= target, "Named lots do not fund the signed debit.");
    wallets.insert_or_assign(owner, std::move(wallet));
    setBalance(owner, account.balance() - total, nonce);
    return total - target;
  }

  void burn(const Burn &record) {
    check(record.isValid() && record.blockHeight() == height &&
              record.epoch() == FeeEconomics::accountingEpoch(height),
          "Invalid burn in monetary ledger.");
    burns.add(record);
    destroyed += record.amount().rawUnits();
    check(destroyed <= issued, "Burn exceeds issued lots.");
  }
  void closeFees() {
    if (fees.isPositive()) {
      burn(Burn(Burn::feeBurnId(height), height, FeeEconomics::accountingEpoch(height),
                "nodo_fee_pool", fees, Reason::FEE_BURN));
      fees = {};
    }
  }
  void advance(std::uint64_t h) {
    check(h && h >= height && h < UINT64_MAX, "Monetary events out of order.");
    if (height != h) {
      closeFees();
      height = h;
      parentSupply = supply();
      phase = Event::User;
      lastDecision = {};
    }
  }

  void transaction(const core::Transaction &tx, const Spend &payment) {
    std::string reason;
    const auto &sender = tx.fromAddress();
    const auto &to = tx.toAddress();
    const auto &id = tx.id();
    const auto before = balances.accountOrDefault(sender);
    check(tx.chainId() == chain && sender != treasury &&
              core::TransactionTypePolicyRegistry::validateShape(tx, reason) &&
              before.nonce() != UINT64_MAX && tx.nonce() == before.nonce() + 1 &&
              transactions.emplace(id, true), "Invalid monetary transaction identity or nonce.");
    const auto debit = core::TransactionTypePolicyRegistry::maximumDebit(tx);
    const auto amount = tx.amount();
    auto change = take(sender, debit, id, tx.inputCoinLotIds(), tx.nonce(),
                       tx.hasExplicitInputCoinLotIds() ? 128 : core::TransactionTypePolicyRegistry::automaticInputs);
    fees = fees + tx.fee();
    const auto order = [&](StakeAction action, std::string successor = {}) {
      orders.emplace(id, StakeOrder{action, sender, to, std::move(successor), amount, height});
    };
    const auto requireOwner = [&](const std::string &validator) {
      const auto *owner = registrationOwners.get(validator);
      check(owner && *owner == sender, "Signed order does not own the validator registration.");
    };
    switch (tx.type()) {
    case Type::TRANSFER:
      check(sender != to && to != treasury, "Invalid transfer destination.");
      credit(output(id, 0), to, amount);
      break;
    case Type::BURN:
      burn(Burn(id, height, FeeEconomics::accountingEpoch(height), sender, amount, Reason::VOLUNTARY_BURN));
      break;
    case Type::VALIDATOR_REGISTER:
    case Type::STAKE_TOP_UP:
    case Type::STAKE_DEPOSIT:
      if (tx.type() == Type::VALIDATOR_REGISTER)
        check(registrationOwners.emplace(to, sender), "Duplicate validator funding.");
      reserve(id);
      order(tx.type() == Type::VALIDATOR_REGISTER ? StakeAction::REGISTER :
            tx.type() == Type::STAKE_TOP_UP ? StakeAction::TOP_UP : StakeAction::DEPOSIT);
      stakes.emplace(id, Lock{sender, to, amount, height, tx.type() == Type::VALIDATOR_REGISTER});
      locked = locked + amount;
      break;
    case Type::STAKE_UNLOCK:
      order(StakeAction::UNLOCK);
      break;
    case Type::VALIDATOR_UNJAIL_REQUEST:
      requireOwner(to);
      break;
    case Type::VALIDATOR_EXIT_REQUEST:
      requireOwner(to);
      order(StakeAction::VALIDATOR_EXIT_UNBOND);
      break;
    case Type::VALIDATOR_KEY_ROTATE: {
      requireOwner(to);
      const auto rotation = core::ValidatorKeyRotationPayload::decode(tx.data());
      const auto successor = rotation.newValidatorAddress();
      check(rotation.oldValidatorAddress() == to && registrationOwners.emplace(successor, sender),
            "Invalid validator rotation order.");
      registrationOwners.insert_or_assign(to, std::string{}); // Retire the old key permanently.
      order(StakeAction::VALIDATOR_KEY_ROTATE, successor);
      break;
    }
    case Type::STAKE_WITHDRAW:
      order(StakeAction::WITHDRAW);
      locked = locked - amount;
      change = change + amount;
      break;
    case Type::GOVERNANCE_PROPOSE:
      check(amount.isPositive(), "A funded proposal deposit is mandatory.");
      reserve(output(id, 0));
      proposals.emplace(id, Deposit{sender, amount, height, tx.data()});
      open.emplace(id, true);
      deposited = deposited + amount;
      break;
    case Type::GOVERNANCE_VOTE: {
      const auto vote = core::GovernanceVotePayload::decode(tx.data());
      requireOwner(vote.validatorAddress());
      check(vote.proposalId() == Hash::parseHex(to, "vote target") &&
                open.contains(vote.proposalId()), "Missing open proposal deposit.");
      votes.emplace(id, Vote{vote.proposalId(), vote.validatorAddress(), vote.choice(), height});
      break;
    }
    case Type::GOVERNANCE_EXECUTE: {
      const auto proposal = Hash::parseHex(to, "treasury proposal");
      check(proposals.contains(proposal) && proposals.at(proposal).returned &&
                payment.recipient != treasury && payment.amount.isPositive() &&
                treasuryPayments.emplace(proposal, payment), "Invalid or repeated treasury debit.");
      const auto proposalTerms = core::GovernanceProposalPayload::decode(proposals.at(proposal).payload);
      check(proposalTerms.type() == core::GovernanceProposalType::TREASURY_SPEND &&
                proposalTerms.treasuryRecipient() == payment.recipient &&
                proposalTerms.treasuryAmountRaw() == payment.amount.rawUnits(),
            "Treasury debit does not match the funded proposal.");
      // The treasury is one reserved allocation, like a stake position.
      // A partial draw consumes that portion once, without creating a
      // third user output or a spendable change coin for the treasury.
      treasurySpent = treasurySpent + payment.amount;
      setBalance(treasury, treasuryInitial - treasurySpent,
                 balances.accountOrDefault(treasury).nonce());
      credit(output(id, 0), payment.recipient, payment.amount);
      break;
    }
    default: throw std::invalid_argument("Undefined monetary transaction.");
    }
    if (change.isPositive()) credit(output(id, 1), sender, change);
  }

  // A list of credits alone would let a decoder accept arbitrary issuance.
  // Recompute the distribution from the canonical epoch bundle and the
  // independently derived parent supply, including on snapshot restore.
  void rewardBundle(const std::string &payload) {
    check(EpochRewardSettlementService::isSettlementHeight(height),
          "Issuance outside an epoch boundary.");
    Reader reader(payload);
    std::vector<Record> records;
    while (reader.remaining()) {
      auto record = Record::decode(reader.readString());
      const auto type = record.type();
      check(type == RecordType::VALIDATION_WORK || type == RecordType::VALIDATOR_SCORE ||
                type == RecordType::PROTECTION_EPOCH || type == RecordType::GENESIS_REWARD,
            "Unexpected issuance evidence.");
      records.push_back(std::move(record));
    }
    check(!records.empty(), "Missing epoch evidence.");
    const auto settlement = EpochRewardSettlementService::settleCanonicalRecords(
        height, records.front().timestamp(), records, parentSupply, balances);
    check(parentSupply.tryAdd(settlement.totalMinted()).has_value(), "Gross issuance overflow.");
    for (const auto &reward : settlement.distribution().genesisRewardRecords()) {
      issued += reward.amount().rawUnits();
      credit(reward.deterministicId(), reward.validatorAddress(), reward.amount());
    }
    check(balances.stateRoot() == settlement.updatedAccounts().stateRoot(),
          "Reward lots differ from epoch credits.");
  }

  void decision(const Hash &id, bool refund) {
    check(lastDecision < id, "Unordered deposit decisions.");
    lastDecision = id;
    check(open.erase(id), "Proposal deposit already consumed or absent.");
    auto d = proposals.at(id);
    deposited = deposited - d.amount;
    d.decided = height + 1;
    d.returned = refund;
    proposals.insert_or_assign(id, d);
    if (refund) credit(output(id, 2), d.owner, d.amount);
    else burn(Burn(output(id, 0), height, FeeEconomics::accountingEpoch(height),
                   d.owner, d.amount, Reason::GOVERNANCE_DEPOSIT_BURN));
  }

  // Each event has a single canonical representation. Rebuilding the
  // spend index executes these same checks, never a snapshot of balances.
  void append(Event type, std::uint64_t h, std::string_view payload) {
    advance(h);
    check(type >= phase && !(phase == Event::Reward && type == phase),
          "Noncanonical monetary event order.");
    if (type != Event::User) closeFees();
    phase = type;
    Writer writer;
    writer.writeUInt8(static_cast<std::uint8_t>(type));
    writer.writeUInt64(h);
    writer.writeString(payload);
    const auto frame = writer.byteString();
    check(frame.size() <= maxBytes - bytes, "Monetary lot domain exceeds its read limit.");
    bytes += frame.size();
    entries.push_back(frame);
  }
  void replay(Event event, std::uint64_t h, const std::string &payload,
              const crypto::ProtocolCryptoContext &context) {
    append(event, h, payload);
    switch (event) {
    case Event::User: {
      Reader reader(payload);
      const auto tx = core::Transaction::decode(reader.readString());
      check(tx.verifyAuthorization(chain, context.policy(), crypto::SecurityContext::USER_TRANSACTION,
                                   context.userSignatureProvider()), "Invalid monetary authorization.");
      Spend payment{};
      if (tx.type() == Type::GOVERNANCE_EXECUTE)
        payment = {readAccount(reader), reader.readAmount(), height};
      reader.requireFullyConsumed();
      transaction(tx, payment);
      break;
    }
    case Event::Reward: rewardBundle(payload); break;
    case Event::Decision: {
      Reader reader(payload);
      const auto id = reader.readHash();
      const auto refund = reader.readBool();
      reader.requireFullyConsumed();
      decision(id, refund);
      break;
    }
    case Event::Slash: {
      const auto record = Burn::decode(payload);
      check(record.burnType() == Reason::SLASH_BURN, "Invalid stake debit.");
      locked = locked - record.amount();
      burn(record);
      break;
    }
    default: throw std::invalid_argument("Unknown monetary event.");
    }
  }

  static std::string seed(const config::GenesisConfig &genesis) {
    Writer writer;
    writer.writeHash(genesis.deterministicId());
    writer.writeString(genesis.networkParameters().networkName());
    writer.writeString(genesis.networkParameters().chainId());
    writer.writeUInt32(static_cast<std::uint32_t>(genesis.genesisAccounts().size()));
    for (const auto &account : genesis.genesisAccounts()) {
      writeAccount(writer, account.address());
      writer.writeAmount(account.balance());
      writer.writeUInt64(account.nonce());
    }
    writer.writeUInt32(static_cast<std::uint32_t>(genesis.bootstrapValidators().size()));
    for (const auto &validator : genesis.bootstrapValidators()) {
      const auto &source = validator.stakeLot();
      writer.writeHash(source.id);
      writeAccount(writer, source.ownerAddress);
      writeAccount(writer, source.validatorAddress);
      writer.writeAmount(source.amount);
    }
    return writer.byteString();
  }

  explicit Data(std::string seed) : initial(std::make_shared<const std::string>(std::move(seed))) {
    Reader reader(*initial);
    genesisId = reader.readHash();
    network = reader.readString();
    chain = reader.readString();
    check(!genesisId.isZero() && !network.empty() && !chain.empty(), "Invalid lot genesis identity.");
    for (auto n = reader.readCount(17); n; --n) {
      const auto owner = readAccount(reader);
      const auto amount = reader.readAmount();
      const auto nonce = reader.readUInt64();
      check(!balances.hasAccount(owner), "Duplicate genesis owner.");
      setBalance(owner, {}, nonce);
      if (owner == treasury) {
        treasuryInitial = amount;
        if (amount.isPositive()) reserve(allocation(genesisId, owner));
        setBalance(owner, amount, nonce);
      } else if (amount.isPositive()) {
        credit(allocation(genesisId, owner), owner, amount);
      }
    }
    for (auto n = reader.readCount(42); n; --n) {
      const auto id = reader.readHash();
      const auto owner = readAccount(reader);
      const auto validator = readAccount(reader);
      const auto amount = reader.readAmount();
      check(amount.isPositive() && id == config::GenesisStakeLot::deriveId(owner, validator, amount),
            "Invalid genesis stake funding.");
      reserve(id);
      check(registrationOwners.emplace(validator, owner), "Duplicate genesis validator.");
      stakes.emplace(id, Lock{owner, validator, amount, 0, true});
      locked = locked + amount;
    }
    reader.requireFullyConsumed();
    issued = (balances.totalBalance() + locked).rawUnits();
    bytes = initial->size() + 16;
    check(bytes <= maxBytes && !stakes.empty(), "Missing or oversized lot genesis.");
  }
};

const MonetaryLots::Data &MonetaryLots::data() const {
  check(initialized(), "Missing authenticated monetary lot ledger.");
  return *m_data;
}

MonetaryLots MonetaryLots::genesis(const config::GenesisConfig &genesis) {
  check(genesis.isValid() && !genesis.networkParameters().isHistoricalReplay(),
        "Invalid funded genesis.");
  MonetaryLots result;
  result.m_data = std::make_shared<Data>(Data::seed(genesis));
  check(result.data().supply() == genesis.initialSupply(), "Unfunded genesis supply.");
  return result;
}

std::string MonetaryLots::encode() const {
  const auto &ledger = data();
  Writer writer = serialization::beginObject(Kind::MONETARY_LOTS);
  writer.writeString(*ledger.initial);
  writer.writeUInt32(static_cast<std::uint32_t>(ledger.entries.size()));
  for (const auto &entry : ledger.entries) writer.writeRaw(entry);
  return writer.byteString();
}

MonetaryLots MonetaryLots::decode(std::string_view bytes) {
  auto reader = serialization::openObject(Kind::MONETARY_LOTS, bytes, maxBytes);
  auto ledger = std::make_shared<Data>(reader.readString());
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(ledger->network);
  check(context.isValid(), "Unknown monetary network.");
  for (auto n = reader.readCount(13); n; --n) {
    const auto event = static_cast<Event>(reader.readUInt8());
    const auto h = reader.readUInt64();
    ledger->replay(event, h, reader.readString(), context);
  }
  reader.requireFullyConsumed();
  ledger->closeFees();
  MonetaryLots result;
  result.m_data = std::move(ledger);
  check(result.encode() == bytes, "Noncanonical monetary ledger.");
  return result;
}

std::vector<Hash> MonetaryLots::availableIds(const std::string &owner) const {
  std::vector<Hash> ids;
  if (const auto *wallet = data().wallets.get(owner))
    for (const auto &item : *wallet) ids.push_back(item.first.second);
  std::sort(ids.begin(), ids.end());
  return ids;
}

Amount MonetaryLots::availableBalance(const std::string &owner) const {
  return data().balances.accountOrDefault(owner).balance();
}
Amount MonetaryLots::deposits() const { return data().deposited; }

void MonetaryLots::apply(const core::Transaction &tx, std::uint64_t height,
                         const GovernanceExecutor &governance) {
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(data().network);
  check(context.isValid() && tx.verifyAuthorization(data().chain, context.policy(),
            crypto::SecurityContext::USER_TRANSACTION, context.userSignatureProvider()),
        "Invalid monetary authorization.");
  auto next = std::make_shared<Data>(data());
  Writer payload;
  payload.writeString(tx.encode());
  Spend payment{};
  if (tx.type() == Type::GOVERNANCE_EXECUTE) {
    const auto decision = governance.proposalSnapshot(Hash::parseHex(tx.toAddress(), "proposal"));
    check(decision.executedAtHeight == height && decision.outcome == GovernanceOutcome::TREASURY_EXECUTED,
          "Missing authorized treasury execution.");
    payment = {decision.payload.treasuryRecipient(),
               Amount::fromRawUnits(decision.payload.treasuryAmountRaw()), height};
    writeAccount(payload, payment.recipient);
    payload.writeAmount(payment.amount);
  }
  next->append(Event::User, height, payload.byteString());
  next->transaction(tx, payment);
  m_data = std::move(next);
}

void MonetaryLots::settle(ProtocolExecutionState &state, core::AccountStateView &accounts,
                          std::uint64_t height, Amount fees, const std::vector<Record> &records,
                          const std::vector<Burn> &slashes) {
  auto next = std::make_shared<Data>(data());
  next->advance(height);
  check(next->fees == fees, "Collected fees disagree with signed lot debits.");
  next->closeFees();
  Writer epoch;
  for (const auto &record : records) {
    const auto type = record.type();
    if (type == RecordType::VALIDATION_WORK || type == RecordType::VALIDATOR_SCORE ||
        type == RecordType::PROTECTION_EPOCH || type == RecordType::GENESIS_REWARD)
      epoch.writeString(record.encode());
  }
  if (!epoch.byteString().empty() || EpochRewardSettlementService::isSettlementHeight(height)) {
    next->append(Event::Reward, height, epoch.byteString());
    next->rewardBundle(epoch.byteString());
  }
  // Iterate a stable prefix while consuming the corresponding deposits.
  const auto open = next->open;
  for (const auto &entry : open) {
    const auto id = entry.first;
    const auto proposal = state.governance.proposalSnapshot(id);
    if (!proposal.decidedAtHeight) continue;
    check(proposal.decidedAtHeight == height + 1, "Overdue governance deposit.");
    const auto refund = proposal.tally.approved();
    Writer payload;
    payload.writeHash(id);
    payload.writeBool(refund);
    next->append(Event::Decision, height, payload.byteString());
    next->decision(id, refund);
    const auto &deposit = next->proposals.at(id);
    if (refund) {
      const auto account = accounts.accountOrDefault(deposit.owner);
      check(accounts.putAccount({deposit.owner, account.balance() + deposit.amount, account.nonce()}),
            "Could not release the proposal deposit.");
    } else {
      state.supply = state.supply - deposit.amount;
      state.burns.add(*next->burns.find(output(id, 0)));
    }
  }
  for (const auto &record : slashes) {
    next->append(Event::Slash, height, record.encode());
    check(record.burnType() == Reason::SLASH_BURN, "Expected an actual slashing burn.");
    next->locked = next->locked - record.amount();
    next->burn(record);
  }
  m_data = std::move(next);
}

void MonetaryLots::verify(const core::AccountStateView &accounts,
                          const ProtocolExecutionState &state, std::uint64_t height,
                          const config::GenesisConfig *genesis, Amount pendingFees) const {
  const auto &ledger = data();
  if (genesis) check(*ledger.initial == Data::seed(*genesis), "Lot funding differs from genesis.");
  check(ledger.height <= height && ledger.fees == pendingFees &&
            state.staking.isBacked() && !state.governance.isHistorical(),
        "Incorrect lot profile, height or unsettled fees.");
  check(ledger.balances.stateRoot() == accounts.stateRoot() &&
            ledger.balances.totalBalance() == accounts.totalBalance(),
        "Owner balances or nonces differ from the authenticated lot ledger.");
  check(ledger.burns == state.burns, "Lot burns differ from the monetary burn records.");
  check(ledger.supply() == state.supply &&
            accounts.totalBalance() + ledger.locked + ledger.deposited + pendingFees == state.supply,
        "Monetary lots and live supply do not reconcile with issuance and burns.");

  // A stake ID is also the unique funding ID. All five buckets partition
  // the original debit even after rotation, partial withdrawal or slashing.
  const auto &stake = state.staking;
  check(ledger.stakes.size() == stake.stakeLots().size(), "Missing or extra funded stake lot.");
  Amount active, pending, unbonding;
  unsigned __int128 withdrawn = 0, slashed = 0;
  for (const auto &[id, lot] : stake.stakeLots()) {
    const auto *source = ledger.stakes.get(id);
    check(source && source->owner == lot.ownerAddress && source->validator == lot.originalValidatorAddress &&
              source->amount == lot.originalAmount && source->height == lot.lockHeight &&
              source->registration == lot.registration &&
              source->amount == lot.lockedAmount() + lot.withdrawnAmount + lot.slashedAmount,
          "Stake lot does not match its authorized debit.");
    active = active + lot.activeAmount;
    pending = pending + lot.pendingActivationAmount;
    unbonding = unbonding + lot.pendingUnbondingAmount;
    withdrawn += lot.withdrawnAmount.rawUnits();
    slashed += lot.slashedAmount.rawUnits();
  }
  check(active + pending + unbonding == ledger.locked, "Inconsistent stake partition.");
  auto unmatched = ledger.orders;
  auto ballots = ledger.votes;
  for (const auto &event : stake.lifecycleRecords()) {
    const auto action = event.action;
    if (action != StakeAction::ACTIVATE && action != StakeAction::SLASH &&
        action != StakeAction::SLASH_AND_TOMBSTONE && event.blockHeight) {
      const auto *order = event.transactionId ? ledger.orders.get(*event.transactionId) : nullptr;
      const bool rotation = action == StakeAction::VALIDATOR_KEY_ROTATE;
      const bool exit = action == StakeAction::VALIDATOR_EXIT_UNBOND;
      check(order && order->height == event.blockHeight && order->action == action &&
                (rotation ? order->validator == event.previousValidatorAddress &&
                                order->successor == event.validatorAddress
                          : order->validator == event.validatorAddress &&
                                order->owner == event.ownerAddress &&
                                (exit || order->amount == event.amount)),
            "Stake transition does not match the signed order.");
      // Rotation moves each delegator, but only the registration owner
      // signs it. Every other monetary order can be applied exactly once.
      if (!rotation || order->owner == event.ownerAddress)
        check(unmatched.erase(*event.transactionId), "Repeated stake order.");
    }
    if (action == StakeAction::WITHDRAW) {
      check(withdrawn >= event.amount.rawUnits(), "Stake history exceeds accounted debits.");
      withdrawn -= event.amount.rawUnits();
    } else if (event.action == StakeAction::SLASH || event.action == StakeAction::SLASH_AND_TOMBSTONE) {
      check(slashed >= event.amount.rawUnits(), "Stake history exceeds accounted debits.");
      slashed -= event.amount.rawUnits();
    }
  }
  for (const auto &entry : unmatched)
    check(entry.second.action == StakeAction::VALIDATOR_EXIT_UNBOND,
          "Missing stake movement for signed order.");
  check(withdrawn == 0 && slashed == 0,
        "Unbalanced withdrawals or stake burns.");
  std::size_t payments = 0;
  Amount paidTotal;
  const auto proposals = state.governance.allProposalRecords();
  check(proposals.size() == ledger.proposals.size(), "Missing governance deposit.");
  for (const auto &proposal : proposals) {
    const auto *d = ledger.proposals.get(proposal.proposalId);
    check(d && d->owner == proposal.proposerAddress && d->height == proposal.createdHeight &&
              d->payload == proposal.payload.encode() && d->decided == proposal.decidedAtHeight &&
              (!d->decided || d->returned == proposal.finalTally.approved()),
          "Governance proposal and deposit differ.");
    for (const auto &vote : proposal.votes) {
      const auto *ballot = ledger.votes.get(vote.transactionId);
      check(ballot && ballot->proposal == proposal.proposalId &&
                ballot->validator == vote.validatorAddress && ballot->height == vote.castHeight &&
                ballot->choice == vote.choice && ballots.erase(vote.transactionId),
            "Governance vote and signed ballot differ.");
    }
    if (proposal.outcome == GovernanceOutcome::TREASURY_EXECUTED) {
      const auto *paid = ledger.treasuryPayments.get(proposal.proposalId);
      check(paid && paid->recipient == proposal.payload.treasuryRecipient() &&
                paid->amount.rawUnits() == proposal.payload.treasuryAmountRaw() &&
                paid->height == proposal.executedAtHeight,
            "Treasury output lacks a matching execution.");
      paidTotal = paidTotal + paid->amount;
      ++payments;
    }
  }
  check(ballots.empty(), "Missing governance ballot.");
  check(payments == ledger.treasuryPayments.size() && paidTotal == ledger.treasurySpent &&
            accounts.accountOrDefault(treasury).balance() == ledger.treasuryInitial - paidTotal,
        "Treasury balance does not reconcile with authorized payments.");
}
} // namespace nodo::node
