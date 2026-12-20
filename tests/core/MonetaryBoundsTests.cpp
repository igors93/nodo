#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "core/CoinLotTransactionValidator.hpp"
#include "core/State.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "core/TransactionPayload.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "mempool/Mempool.hpp"
#include "serialization/ObjectCodec.hpp"
#include "staking/SecurityWeight.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using namespace nodo::core;
using test::require;
using test::testHash;
using utils::Amount;

constexpr auto maximum = Amount::fromRawUnits(Amount::MAX_RAW_UNITS);
constexpr Amount one(1);
constexpr std::int64_t now = 1'900'000'000;

template <class Exception = std::invalid_argument, class Operation>
void rejects(Operation op, const char *message) {
  try {
    op();
  } catch (const Exception &) {
    return;
  }
  throw std::runtime_error(message);
}

Transaction transfer(Amount value, Amount fee) {
  return Transaction(TransactionType::TRANSFER, "alice", "bob", value, fee, 1, now);
}

economics::MintRecord mint(std::string name, Amount value) {
  return economics::MintRecord(testHash(name), testHash("auth"), name, value,
      economics::MintReason::GENESIS_ALLOCATION, 1, 0, testHash("genesis"), now);
}

void testMaximumTransfer() {
  State state;
  state.applyMintRecord(mint("alice", maximum));
  const auto before = state.serialize();
  rejects<std::overflow_error>([&] { state.applyMintRecord(mint("bob", one)); },
                               "A second mint exceeded the supply range");
  const economics::GenesisRewardRecord reward(
      1, "bob", one, economics::GenesisRewardReason::NETWORK_PROTECTION,
      testHash("work"), "policy", testHash("accepted"), now);
  rejects<std::overflow_error>([&] { state.applyGenesisRewardRecord(reward); },
                               "Reward overflow accepted");
  require(state.serialize() == before && !state.hasAccount("bob"),
          "Overflowing issuance modified the state");

  const auto bad = transfer(maximum, one);
  require(!CoinLotTransactionValidator::validateTransferTransaction(
              bad, state.coinLotRegistry()).success(),
          "Registry accepted an impossible transfer");
  rejects<std::logic_error>([&] { state.applyTransferTransaction(bad); },
                            "Overflowing transfer applied");
  require(state.serialize() == before, "Invalid transfer consumed coins or a nonce");

  const auto tx = transfer(maximum - one, one);
  state.applyTransferTransaction(Transaction::decode(tx.encode()));
  const auto restored = State::deserialize(state.serialize());
  require(restored.isSupplyAuditable() && restored.totalSupply() == maximum &&
              restored.balanceOf("alice").isZero() && restored.nextNonceOf("alice") == 2 &&
              restored.balanceOf("bob") == maximum - one &&
              restored.balanceOf(State::feePoolAddress()) == one &&
              restored.contentDigest() == state.contentDigest(),
          "Maximum debit lost coins, fees or state on reload");
}

void testLotsAndAccounts() {
  AccountStateView accounts;
  require(accounts.putAccount(AccountState("alice", maximum, 0)), "Maximum balance rejected");
  const auto root = accounts.stateRoot();
  require(!accounts.putAccount(AccountState("bob", one, 0)) && accounts.stateRoot() == root &&
              !accounts.hasAccount("bob") && accounts.isValid(),
          "Aggregate account overflow changed the commitment");
  const TransactionExecutionContext context(accounts, 1, now, true, false, false,
                                             State::feePoolAddress(), nullptr, nullptr);
  const auto good = TransactionExecutionRouter::execute(transfer(maximum - one, one), context);
  require(good.success() && good.accounts().accountOrDefault("alice").balance().isZero() &&
              good.accounts().accountOrDefault("bob").balance() == maximum - one &&
              good.accounts().accountOrDefault(State::feePoolAddress()).balance() == one &&
              good.accounts().isValid(), "Account transfer failed conservation");
  require(!TransactionExecutionRouter::execute(transfer(maximum, one), context).success() &&
              context.accounts().stateRoot() == root, "Failed transfer changed source state");
  require(accounts.eraseAccount("alice") &&
              accounts.putAccount(AccountState("bob", maximum, 0)) && accounts.isValid(),
          "Erasure retained stale balance");

  const auto lot = [](std::string id, Amount value) {
    return CoinLot(testHash(id), testHash("origin"), "alice", value,
                   CoinLotStatus::AVAILABLE, 1, 0, now);
  };
  CoinLotRegistry registry;
  const auto input = lot("input", maximum);
  registry.addLot(input);
  const auto digest = registry.digest();
  rejects<std::overflow_error>([&] { registry.addLot(lot("excess", one)); },
                               "Live lot aggregate overflow accepted");
  rejects<std::overflow_error>([&] {
    registry.consumeLotAndCreateOutputs(input.id(), "alice",
                                       {lot("out", maximum), lot("fee", one)});
  }, "Oversized output sum accepted");
  const Amount half(maximum.rawUnits() / 2);
  rejects([&] {
    registry.consumeLotAndCreateOutputs(input.id(), "alice",
        {lot("duplicate", half), lot("duplicate", half), lot("fee", one)});
  }, "Duplicate IDs in an exact split accepted");
  require(registry.digest() == digest && registry.isValid(),
          "A rejected split consumed the input or published an output");

  registry.lockForSecurity(input.id(), "alice", 501);
  require(staking::SecurityWeight::calculateForCoinLot(registry.lot(input.id()), 1) ==
              276'701'161'105ULL, "Security multiplier overflow before division");
  registry.markSlashed(input.id());
  rejects<std::logic_error>([&] { registry.markSlashed(input.id()); }, "Double slash accepted");
  registry.addLot(lot("replacement", maximum));
  require(registry.isValid() && registry.totalAvailableAmount() == maximum &&
              registry.totalSlashedAmount() == maximum,
          "Historical loss counted as live supply");
}

void testDecodersAndFees() {
  namespace ser = serialization;
  const auto tx = transfer(maximum - one, one);
  const auto raw = tx.encode();
  auto reader = ser::openObject(ser::ObjectKind::TRANSACTION, raw);
  (void)reader.readString();
  (void)reader.readUInt8();
  (void)ser::readAccount(reader);
  (void)ser::readAccount(reader);
  (void)reader.readUInt64();
  (void)reader.readInt64();
  // openObject has already stripped the object prefix from the reader.
  const auto amountOffset = raw.size() - reader.remaining();
  for (auto offset : {amountOffset, amountOffset + 8}) {
    auto bytes = raw;
    bytes.replace(offset, 8, 8, static_cast<char>(0xff));
    rejects([&] { (void)Transaction::decode(bytes); }, "Historical negative field accepted");
  }
  rejects([] { (void)Transaction::decode(transfer(maximum, one).encode()); },
          "Oversized debit decoded");
  const Transaction withdraw(TransactionType::STAKE_WITHDRAW, "alice", "validator",
                             maximum, one, 1, now);
  require(TransactionTypePolicyRegistry::maximumDebit(Transaction::decode(withdraw.encode())) == one,
          "A withdrawal incorrectly charged locked principal again");

  auto proposal = GovernanceProposalPayload::treasurySpend("bob", maximum.rawUnits()).encode();
  require(GovernanceProposalPayload::decode(proposal).treasuryAmountRaw() == maximum.rawUnits(),
          "Maximum treasury amount did not round-trip");
  proposal.replace(proposal.size() - 8, 8, 8, static_cast<char>(0xff));
  rejects([&] { (void)GovernanceProposalPayload::decode(proposal); },
          "Negative treasury amount accepted");

  // The legacy layout stored the treasury field as a signed integer.
  const auto historical = [](std::int64_t amount) {
    auto writer = ser::beginObject(ser::ObjectKind::GOVERNANCE_PROPOSE_DATA);
    writer.writeUInt8(static_cast<std::uint8_t>(GovernanceProposalType::TREASURY_SPEND));
    writer.writeString("Treasury");
    writer.writeString("Historical transfer");
    for (const auto field : {1, 3, 1, 2, 2, 3}) writer.writeUInt64(field);
    writer.writeString("");
    writer.writeString("");
    writer.writeUInt64(0);
    ser::writeAccount(writer, "bob");
    writer.writeInt64(amount);
    return writer.byteString();
  };
  const auto legacy = historical(INT64_MAX);
  const auto decoded = GovernanceProposalPayload::decodeHistorical(legacy);
  require(decoded.treasuryAmountRaw() == maximum.rawUnits() && decoded.encode() == legacy,
          "A valid historical treasury commitment changed");
  rejects([&] { (void)GovernanceProposalPayload::decodeHistorical(historical(INT64_MIN)); },
          "A historical negative treasury spend became a credit");

  using mempool::Mempool;
  const auto last = static_cast<std::uint64_t>(
      static_cast<unsigned __int128>(maximum.rawUnits()) * 100 / 110);
  require(Mempool::minimumReplacementFee(0) == 1 && Mempool::minimumReplacementFee(11) == 13 &&
              Mempool::minimumReplacementFee(last) == maximum.rawUnits(),
          "Replacement bump rounded incorrectly");
  require(Mempool::meetsReplacementFee(Amount(last), maximum) &&
              !Mempool::meetsReplacementFee(Amount(last + 1), maximum),
          "Fee replacement failed at the last representable threshold");
  rejects<std::overflow_error>([&] { (void)Mempool::minimumReplacementFee(last + 1); },
                               "Impossible replacement bump saturated");
}
} // namespace

int main() {
  try {
    testMaximumTransfer();
    testLotsAndAccounts();
    testDecodersAndFees();
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Monetary bounds test failed: " << e.what() << '\n';
    return 1;
  }
}
