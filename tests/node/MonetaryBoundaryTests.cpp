#include "../common/TestFramework.hpp"

#include "config/GenesisRegistry.hpp"
#include "economics/StakeAccount.hpp"
#include "node/ControlledIssuance.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FeeEconomics.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/RewardDistribution.hpp"
#include "node/StakingRegistry.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
using utils::Amount;

constexpr Amount maximum(Amount::MAX_RAW_UNITS);
constexpr Amount one(1);

template <class Operation> void rejects(Operation operation, const char *message) {
  try {
    operation();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

void checkFeesAndRewards() {
  for (const auto fee : {Amount{}, one, Amount(9), Amount(10), maximum - one, maximum}) {
    const auto split = FeeEconomics::buildFeeEconomicBalance(1, fee, false);
    const auto burn = FeeEconomics::buildFeeBurnRecord(split, maximum);
    const auto grants = RewardDistributionCalculator::buildForVoters(
        split.validatorRewardAmount(), {"third", "second", "first"}, 1);
    require(split.active() && burn.active(), "Invalid fee split at a monetary boundary");
    unsigned __int128 rewards = 0;
    for (const auto &reward : grants) {
      require(reward.isValid(), "Invalid validator reward");
      rewards += reward.liquidReward().rawUnits();
      rewards += reward.lockedReward().rawUnits();
    }
    const auto raw = static_cast<unsigned __int128>(fee.rawUnits());
    require(rewards == raw / 2 && split.treasuryAmount().rawUnits() == raw * 3 / 10 &&
                rewards + split.treasuryAmount().rawUnits() + burn.burnAmount().rawUnits() == raw &&
                burn.supplyAfter() + burn.burnAmount() == maximum,
            "Fee distribution lost the rounding residual or created units");
  }
  require(!FeeSplitPolicy(UINT32_MAX, 10001, 0, "policy",
                          FeeEconomics::FEE_SPLIT_POLICY_REASON).isValid(),
          "Wrapped basis points accepted");
  require(!FeeEconomicBalance("ACTIVE", 1, maximum, maximum, one, {},
                              FeeSplitPolicy::protocolDefault().digest(),
                              FeeEconomics::FEE_BALANCE_REASON).isValid(),
          "Overflowing fee sum accepted");
  const auto split = FeeEconomics::buildFeeEconomicBalance(1, maximum, false);
  rejects([&] { FeeEconomics::buildFeeBurnRecord(split, split.burnAmount() - one); },
          "Burn beyond available supply accepted");
}

void checkSupply() {
  const auto annual = MonetaryFirewall::annualMintLimit(maximum, MonetaryFirewallRule::protocolDefault());
  require(annual.rawUnits() == maximum.rawUnits() / 25, "Annual inflation calculation overflowed");
  const auto audit = MonetaryFirewall::buildEpochRewardAuditWithSupplyBefore(
      1, maximum - one, one, Amount(2), {}, {});
  const auto &ledger = audit.supplyLedger();
  require(audit.passed() && ledger.netSupplyChange().rawUnits() == -1 &&
              ledger.netSupplyChange().applyTo(ledger.supplyBefore()) == ledger.supplyAfter(),
          "Signed net change failed to reconcile issuance and burning");
  require(!SupplyLedgerSnapshot(1, maximum, one, one, {}, maximum).isValid() &&
              !SupplyLedgerSnapshot(1, {}, {}, one, {}, maximum).isValid(),
          "Gross overflow or burn underflow hidden by a net change");
  rejects([] { MonetaryFirewall::buildEpochRewardAuditWithSupplyBefore(
                   1, maximum, one, one, {}, {}); },
          "Gross issuance overflow accepted");
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto cap = MonetaryFirewall::annualMintLimit(genesis.initialSupply(),
                                                     MonetaryFirewallRule::protocolDefault());
  require(ControlledIssuance::buildInflationEpochSnapshot(genesis, 1, cap)
              .remainingMintCapacity().isZero(), "Incorrect mint capacity");
  rejects([&] { ControlledIssuance::buildInflationEpochSnapshot(genesis, 1, cap + one); },
          "Mint cap exceeded");
  rejects([&] { ControlledIssuance::buildInflationEpochSnapshot(genesis, UINT64_MAX, {}); },
          "Issuance epoch height wrapped");
}

void checkStake(bool historical) {
  auto registry = historical ? StakingRegistry::historical() : StakingRegistry();
  const auto decode = historical ? &StakingRegistry::decodeHistorical : &StakingRegistry::decode;
  registry.setAccount("validator", economics::StakeAccount("validator", maximum - one));
  registry.deposit("other", "validator", one, 1, false);
  require(registry.isValid() && registry.accountOrDefault("validator").bondedAmount() == maximum,
          "Aggregate stake rejected its maximum");
  const auto bytes = registry.encode();
  auto positions = registry.positions();
  positions.push_back(positions.front());
  rejects([&] { StakingRegistry::restore(
                    {registry.accounts().begin(), registry.accounts().end()}, positions, {}); },
          "Duplicate owner position accepted on restore");
  rejects([&] { registry.deposit("third", "validator", one, 1, false); },
          "A separate position overflowed an aggregate stake account");
  require(registry.encode() == bytes, "Rejected deposit published partial stake");
  require(decode(bytes).encode() == bytes, "Stake round trip changed the monetary encoding");
  serialization::CanonicalWriter legacy;
  legacy.writeInt64(INT64_MAX);
  auto corrupted = bytes;
  const auto offset = corrupted.find(legacy.byteString());
  require(offset != std::string::npos, "Historical amount encoding changed");
  corrupted.replace(offset, 8, 8, static_cast<char>(0xff));
  rejects([&] { decode(corrupted); }, "A negative legacy stake became a credit");

  registry.applyPenaltyState("validator", maximum, true, false, 2);
  const auto penalized = registry.encode();
  require(registry.accountOrDefault("validator").slashedAmount() == maximum &&
              registry.ownedStake("other", "validator").isZero() &&
              registry.ownedStake("validator", "validator").isZero() &&
              decode(penalized).encode() == penalized,
          "Full penalty failed to consume exactly the collateral");
  registry.applyPenaltyState("validator", maximum, true, false, 2);
  require(registry.encode() == penalized, "Replaying a penalty debited stake twice");
  StakingRegistry small;
  small.setAccount("validator", economics::StakeAccount("validator", one));
  const auto before = small.encode();
  rejects([&] { small.applyPenaltyState("validator", Amount(2), true, false, 1); },
          "Penalty exceeded bonded stake");
  require(small.encode() == before, "Rejected slash changed the account or lifecycle history");
}

void checkReports() {
  const auto policy = economics::MonetaryPolicy::localnetDefault("boundaries", Amount(500000));
  const auto report = economics::EpochMonetaryReport::fromStoredFields(
      policy, policy.policyVersion(), 0, 1, 1, policy.initialSupply(),
      policy.initialSupply(), {}, {}, 1, 0, 0);
  const auto monetary = EpochMonetaryReportStore::encode(report);
  // Burning one unit in one block and replacing it in the next is valid
  // even though a fictitious aggregate mint-first operation would overflow.
  const auto restored = economics::EpochMonetaryReport::fromStoredFields(
      policy, policy.policyVersion(), 0, 1, 2, maximum, maximum, one, one, 2, 1, 1);
  require(EpochMonetaryReportStore::decode(EpochMonetaryReportStore::encode(restored), policy)
              .endingSupply() == maximum, "A valid near-limit epoch failed to reload");
  const auto treasury = EpochTreasuryReportStore::encode(
      economics::EpochTreasuryReport::fromSpendRecords(0, {}));
  for (const std::string value : {"-0", "-1", "9223372036854775808", "18446744073709551616"}) {
    auto replaceZero = [&](std::string text, const std::string &key) {
      const auto index = text.find(key + "0");
      require(index != std::string::npos, "Missing report amount");
      return text.replace(index + key.size(), 1, value);
    };
    const auto alteredMint = replaceZero(monetary, "totalMintedRawUnits=");
    const auto alteredSpend = replaceZero(treasury, "treasurySpendTotalRawUnits=");
    rejects([&] { EpochMonetaryReportStore::decode(alteredMint, policy); },
            "Invalid stored mint accepted");
    rejects([&] { EpochTreasuryReportStore::decode(alteredSpend); },
            "Invalid stored treasury spend accepted");
  }
}
} // namespace

int main() {
  try {
    checkFeesAndRewards();
    checkSupply();
    checkStake(true);
    checkStake(false);
    checkReports();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Monetary boundary checks failed: " << error.what() << '\n';
    return 1;
  }
}
