#include "node/StakingRegistry.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include "economics/StakeAccount.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <set>
#include <stdexcept>
#include <string>

namespace {

using nodo::node::StakingRegistry;
using nodo::economics::StakeAccount;
using nodo::utils::Amount;

void testDefaultIsEmpty() {
    const StakingRegistry reg;
    assert(reg.size() == 0);
    assert(reg.isValid());
}

void testHasAccount() {
    StakingRegistry reg;
    assert(!reg.hasAccount("validator-a"));
    reg.setAccount("validator-a", StakeAccount("validator-a", Amount::fromRawUnits(1'000'000)));
    assert(reg.hasAccount("validator-a"));
    assert(!reg.hasAccount("validator-b"));
}

void testAccountOrDefaultReturnsZeroBond() {
    const StakingRegistry reg;
    const auto acc = reg.accountOrDefault("unknown");
    assert(acc.validatorAddress() == "unknown");
    assert(acc.bondedAmount().isZero());
}

void testSetAndGetAccount() {
    StakingRegistry reg;
    StakeAccount acc("val-1", Amount::fromRawUnits(5'000'000));
    reg.setAccount("val-1", acc);

    const auto* ptr = reg.accountFor("val-1");
    assert(ptr != nullptr);
    assert(ptr->bondedAmount().rawUnits() == 5'000'000);
}

void testSetOverwritesExistingAccount() {
    StakingRegistry reg;
    reg.setAccount("val-1", StakeAccount("val-1", Amount::fromRawUnits(1'000'000)));
    reg.setAccount("val-1", StakeAccount("val-1", Amount::fromRawUnits(3'000'000)));
    assert(reg.size() == 1);
    assert(reg.accountFor("val-1")->bondedAmount().rawUnits() == 3'000'000);
    assert(reg.isValid());
}

void testMultipleValidators() {
    StakingRegistry reg;
    reg.setAccount("val-a", StakeAccount("val-a", Amount::fromRawUnits(1'000'000)));
    reg.setAccount("val-b", StakeAccount("val-b", Amount::fromRawUnits(2'000'000)));
    reg.setAccount("val-c", StakeAccount("val-c", Amount::fromRawUnits(3'000'000)));
    assert(reg.size() == 3);
    assert(reg.hasAccount("val-a"));
    assert(reg.hasAccount("val-b"));
    assert(reg.hasAccount("val-c"));
}

void testIsValid() {
    StakingRegistry reg;
    assert(reg.isValid());
    reg.setAccount("val-x", StakeAccount("val-x", Amount::fromRawUnits(100)));
    assert(reg.isValid());
}

void testSerializeNonEmpty() {
    StakingRegistry reg;
    reg.setAccount("val-1", StakeAccount("val-1", Amount::fromRawUnits(1'000'000)));
    const std::string s = reg.encode();
    assert(!s.empty());
    const StakingRegistry decoded = StakingRegistry::decode(s);
    assert(decoded.encode() == s);
    assert(decoded.size() == 1);
    assert(decoded.positions().size() == 1);
}

void testAccountsMapIsOrdered() {
    StakingRegistry reg;
    reg.setAccount("val-z", StakeAccount("val-z", Amount::fromRawUnits(1)));
    reg.setAccount("val-a", StakeAccount("val-a", Amount::fromRawUnits(2)));
    const auto& map = reg.accounts();
    assert(map.begin()->first == "val-a");
}

void testDepositActivationUnlockWithdrawLifecycle() {
    StakingRegistry reg;
    reg.deposit("owner-a", "val-a", Amount::fromRawUnits(1'000), 10, false, nodo::test::testHash("tx-deposit"));
    assert(reg.pendingActivationStake("owner-a", "val-a").rawUnits() == 1'000);
    assert(reg.activeStake("owner-a", "val-a").isZero());
    const std::uint64_t activation =
        nodo::node::ValidatorSetSchedule::activationHeight(10);
    assert(!reg.activatePending(activation - 1));
    assert(reg.activatePending(activation));
    assert(reg.activeStake("owner-a", "val-a").rawUnits() == 1'000);

    constexpr std::int64_t unlockTime = 1'900'000'000;
    const std::uint64_t unlockHeight = activation + 1;
    const std::uint64_t matureHeight =
        unlockHeight + StakingRegistry::UNBONDING_DELAY_BLOCKS;
    const std::int64_t matureTime = unlockTime +
        nodo::node::AccountabilityWindow::kUnbondingSeconds +
        nodo::node::AccountabilityWindow::kFutureBlockSkewSeconds;
    reg.requestUnlock("owner-a", "val-a", Amount::fromRawUnits(400),
                      unlockHeight, unlockTime, nodo::test::testHash("tx-unlock"));
    assert(reg.activeStake("owner-a", "val-a").rawUnits() == 600);
    assert(reg.pendingUnbondingStake("owner-a", "val-a").rawUnits() == 400);
    assert(reg.withdrawableStake("owner-a", "val-a", matureHeight - 1,
                                 matureTime).isZero());
    assert(reg.withdrawableStake("owner-a", "val-a", matureHeight,
                                 matureTime - 1).isZero());
    assert(reg.withdrawableStake("owner-a", "val-a", matureHeight,
                                 matureTime).rawUnits() == 400);

    reg.withdraw("owner-a", "val-a", Amount::fromRawUnits(400),
                 matureHeight, matureTime, nodo::test::testHash("tx-withdraw"));
    assert(reg.ownedStake("owner-a", "val-a").rawUnits() == 600);
    assert(reg.accountOrDefault("val-a").bondedAmount().rawUnits() == 600);
    assert(reg.lifecycleRecords().size() == 4);
    assert(reg.isValid());
}

void testActivationSkipsValidatorsWithLaterDeposits() {
    StakingRegistry reg;
    const auto later = nodo::node::NODO_VALIDATOR_EPOCH_BLOCKS + 1;
    reg.deposit("owner-a", "val-a", Amount::fromRawUnits(100), 1, false);
    reg.deposit("owner-b", "val-b", Amount::fromRawUnits(200), later, false);
    const auto before = reg;
    const auto first = nodo::node::ValidatorSetSchedule::activationHeight(1);
    assert(reg.activatePending(first));
    assert(reg.activeStakeFor("val-a").rawUnits() == 100);
    assert(reg.pendingActivationStake("owner-b", "val-b").rawUnits() == 200);
    assert(reg.lifecycleRecords().size() == before.lifecycleRecords().size() + 1);
    assert(before.activeStakeFor("val-a").isZero());
    const auto activated = reg;
    assert(!reg.activatePending(first));
    assert(reg.sharesWith(activated));
    assert(reg.activatePending(nodo::node::ValidatorSetSchedule::activationHeight(later)));
    assert(reg.activeStakeFor("val-b").rawUnits() == 200);
    assert(reg.isValid());
}

void testActivationAfterRescheduleAndRestore() {
    StakingRegistry reg;
    const auto later = nodo::node::NODO_VALIDATOR_EPOCH_BLOCKS + 1;
    reg.deposit("owner", "val", Amount::fromRawUnits(100), 1, false);
    reg.deposit("owner", "val", Amount::fromRawUnits(25), later, true);
    auto restored = StakingRegistry::decode(reg.encode());
    const auto original = nodo::node::ValidatorSetSchedule::activationHeight(1);
    const auto due = nodo::node::ValidatorSetSchedule::activationHeight(later);
    assert(!reg.activatePending(original));
    assert(!restored.activatePending(due - 1));
    assert(reg.activatePending(due));
    assert(restored.activatePending(due));
    assert(reg.activeStakeFor("val").rawUnits() == 125);
    assert(restored.encode() == reg.encode());
    assert(!restored.activatePending(due + 1));
}

void testPenaltyStateSlashesActiveStakeAndBlocksWithdrawableAmount() {
    StakingRegistry reg;
    reg.deposit("owner-a", "val-a", Amount::fromRawUnits(1'000), 10, false);
    const std::uint64_t activation =
        nodo::node::ValidatorSetSchedule::activationHeight(10);
    reg.activatePending(activation);
    reg.applyPenaltyState("val-a", Amount::fromRawUnits(250), true, false, activation + 1);

    const auto account = reg.accountOrDefault("val-a");
    assert(account.bondedAmount().rawUnits() == 1'000);
    assert(account.slashedAmount().rawUnits() == 250);
    assert(account.jailed());
    assert(reg.activeStakeFor("val-a").isZero());
    assert(reg.activeStake("owner-a", "val-a").rawUnits() == 750);
    assert(reg.isValid());

    const auto unchanged = reg;
    reg.applyPenaltyState("val-a", account.slashedAmount(), true, false, activation + 2);
    assert(reg.sharesWith(unchanged));
    bool rejected = false;
    try {
        reg.applyPenaltyState("val-a", account.slashedAmount(), true, false, 0);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    assert(rejected && reg.sharesWith(unchanged));
    reg.applyPenaltyState("val-a", account.slashedAmount(), false, false, activation + 3);
    assert(!reg.accountOrDefault("val-a").jailed());
    reg.applyPenaltyState("val-a", account.slashedAmount(), false, true, activation + 4);
    assert(reg.accountOrDefault("val-a").jailed());
    assert(reg.accountOrDefault("val-a").tombstoned());
    assert(reg.isValid());
}

void testHistoricalStakeMigration() {
    using nodo::node::StakeAction;
    const auto execute = [](StakingRegistry &reg) {
        reg.deposit("owner", "old", Amount::fromRawUnits(1'000), 1, false);
        reg.deposit("owner", "old", Amount::fromRawUnits(100), 2, true);
        reg.deposit("other", "other-val", Amount::fromRawUnits(500), 2, false);
        const auto height = nodo::node::ValidatorSetSchedule::activationHeight(2);
        const bool activated = reg.activatePending(height);
        assert(activated);
        reg.rotateValidatorAddress("old", "new", "owner", height + 1);
        reg.requestValidatorExit("other", "other-val", height + 2, 1'900'000'000);
        reg.requestUnlock("owner", "new", Amount::fromRawUnits(100), height + 3, 1'900'000'000);
        const auto mature = height + 3 + StakingRegistry::UNBONDING_DELAY_BLOCKS;
        reg.withdraw("owner", "new", Amount::fromRawUnits(100), mature,
                     1'900'000'000 + nodo::node::AccountabilityWindow::kUnbondingSeconds +
                         nodo::node::AccountabilityWindow::kFutureBlockSkewSeconds);
        reg.applyPenaltyState("new", Amount::fromRawUnits(100), true, false, mature + 1);
        reg.applyPenaltyState("new", Amount::fromRawUnits(150), true, true, mature + 2);
        assert(reg.isValid());
    };
    auto historical = StakingRegistry::historical();
    StakingRegistry current;
    execute(historical);
    execute(current);
    auto oldBytes = historical.encode();
    const auto bytes = current.encode();
    assert(oldBytes.find("stake deposit pending activation") != std::string::npos);
    assert(bytes.find("stake deposit pending activation") == std::string::npos);
    assert(bytes.find("validator key rotation from ") == std::string::npos);
    auto restored = StakingRegistry::decodeHistorical(oldBytes);
    assert(restored.isHistorical() && restored.encode() == oldBytes);
    // Independent hashlib vectors for position zero, owner "owner", validator
    // "old", absent tx, fields struct.pack(">5q3Q",1000,0,1000,0,0,1,86401,0).
    const auto &oldDeposit = restored.lifecycleRecords().front();
    assert(oldDeposit.encode().size() == 134);
    assert(oldDeposit.recordId.toHex() ==
           "b9da0594fd30ab4a0a62914f2fa5a74b4b3f91c3a1eb32447d2af0610af8fe5a");
    assert(oldBytes.find(oldDeposit.encode()) != std::string::npos);
    restored.activateTypedEncoding();
    assert(!restored.isHistorical() && restored.encode() == bytes);
    const auto &typedDeposit = restored.lifecycleRecords().front();
    assert(typedDeposit.encode().size() == 84);
    assert(typedDeposit.recordId.toHex() ==
           "a4cd93b99413498e63ef204c37bc088f054dd57f0dac6f48a75aabfa6d17b889");
    restored.activateTypedEncoding();
    assert(restored.encode() == bytes && historical.encode() == oldBytes);
    auto forged = historical.lifecycleRecords().toVector();
    forged.front().recordId = {};
    const auto imported = StakingRegistry::restore(
        {historical.accounts().begin(), historical.accounts().end()},
        historical.positions(), std::move(forged));
    assert(imported.encode() == bytes);
    const auto reloaded = StakingRegistry::decode(bytes);
    assert(reloaded.encode() == bytes && reloaded.currentAddressFor("old") == "new");
    std::set<StakeAction> actions;
    for (std::size_t i = 0; i < reloaded.lifecycleRecords().size(); ++i) {
        const auto &record = reloaded.lifecycleRecords()[i];
        actions.insert(record.action);
        assert(record.recordId == restored.lifecycleRecords()[i].recordId);
        assert(record.recordId == current.lifecycleRecords()[i].recordId);
        assert(record.recordId == imported.lifecycleRecords()[i].recordId);
        assert(record.recordId != historical.lifecycleRecords()[i].recordId);
        // Independently prepend the big-endian zero-based log index.
        std::string sequence(8, '\0');
        sequence.back() = static_cast<char>(i);
        for (const auto *registry : {&historical, &current}) {
            const auto &entry = registry->lifecycleRecords()[i];
            assert(nodo::crypto::taggedHash("STAKE-LIFECYCLE",
                                           sequence + entry.encode()) == entry.recordId);
        }
        assert(static_cast<unsigned char>(record.encode()[0]) ==
               static_cast<unsigned char>(record.action));
    }
    assert(actions.size() == 9);
    const auto reject = [](const std::string &data, bool legacy) {
        try {
            if (legacy) {
                (void)StakingRegistry::decodeHistorical(data);
            } else {
                (void)StakingRegistry::decode(data);
            }
            assert(false);
        } catch (const std::invalid_argument &) {
        }
    };
    reject(oldBytes, false);
    reject(bytes, true);
    oldBytes.back() ^= 1;
    reject(oldBytes, true);
    auto invalid = bytes;
    invalid.at(invalid.find(current.lifecycleRecords().front().encode())) = 0;
    reject(invalid, false);
}

} // namespace

int main() {
    testDefaultIsEmpty();
    testHasAccount();
    testAccountOrDefaultReturnsZeroBond();
    testSetAndGetAccount();
    testSetOverwritesExistingAccount();
    testMultipleValidators();
    testIsValid();
    testSerializeNonEmpty();
    testAccountsMapIsOrdered();
    testDepositActivationUnlockWithdrawLifecycle();
    testActivationSkipsValidatorsWithLaterDeposits();
    testActivationAfterRescheduleAndRestore();
    testPenaltyStateSlashesActiveStakeAndBlocksWithdrawableAmount();
    testHistoricalStakeMigration();
    return 0;
}
