#include "core/CoinLot.hpp"
#include "economics/EpochEmissionPolicy.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ProtectionEconomicsState.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::core::CoinLot;
using nodo::economics::EpochEmissionPolicy;
using nodo::economics::GenesisRewardReason;
using nodo::economics::GenesisRewardRecord;
using nodo::economics::ProtectionEpoch;
using nodo::economics::ValidationWorkRecord;
using nodo::economics::ValidationWorkResult;
using nodo::economics::ValidationWorkType;
using nodo::economics::ValidatorScoreReason;
using nodo::economics::ValidatorScoreRecord;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& failureMessage
) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

void testEmissionPolicyUsesBootstrapWhenSupplyIsZero() {
    const EpochEmissionPolicy policy =
        EpochEmissionPolicy::developmentDefaultPolicy();

    const Amount cap =
        policy.calculateNewEmissionCap(
            Amount::fromRawUnits(0)
        );

    requireCondition(
        cap == Amount::fromNodo(100),
        "Zero-supply bootstrap emission cap is wrong."
    );
}

void testEmissionPolicyCalculatesInflationCap() {
    const EpochEmissionPolicy policy(
        "TEST_POLICY",
        400,
        365,
        Amount::fromNodo(100)
    );

    const Amount cap =
        policy.calculateNewEmissionCap(
            Amount::fromNodo(1000000)
        );

    requireCondition(
        cap.rawUnits() == 10958904109LL,
        "Inflation emission cap calculation is wrong."
    );
}

void testEmissionExtremesAndRollback() {
    const Amount maximum(Amount::MAX_RAW_UNITS);
    const Amount unit(1);
    const EpochEmissionPolicy large("large", 10000, 1, Amount{});
    const EpochEmissionPolicy many("many", 10000, UINT64_C(1) << 60, Amount{});
    requireCondition(large.calculateNewEmissionCap(maximum) == maximum &&
                         many.calculateNewEmissionCap(maximum) == Amount(7),
                     "The emission ratio must preserve the full denominator.");
    const ProtectionEpoch excess(1, 0, 10, unit, maximum, 10000);
    requireCondition(!excess.isValid(), "Reward pool overflow was accepted.");

    nodo::economics::ProtectionEconomicsState state;
    state.applyProtectionEpochTotals(unit, maximum);
    state.applyAcceptedWork("a", UINT64_MAX);
    state.applyGenesisReward(nodo::test::testHash("max"), "a", maximum, 1, kTimestamp);
    const auto before = state.serialize();
    const auto check = [&](auto apply) {
        bool threw = false;
        try {
            apply();
        } catch (const std::overflow_error&) {
            threw = true;
        }
        requireCondition(threw && state.serialize() == before && !state.hasValidator("b") &&
                             state.rewardCoinLots().size() == 1 &&
                             state.totalSecurityEmission() == unit &&
                             state.totalGenesisRewards() == maximum,
                         "A rejected operation left partial reward state.");
    };
    check([&] { state.applyProtectionEpochTotals(unit, unit); });
    check([&] { state.applyAcceptedWork("b", 1); });
    check([&] { state.applyGenesisReward(nodo::test::testHash("extra"), "b", unit, 2, kTimestamp); });
}

void testProtectionEpochRewardPool() {
    const ProtectionEpoch epoch(
        1,
        0,
        10,
        Amount::fromNodo(25),
        Amount::fromNodo(100),
        7000
    );

    requireCondition(
        epoch.isValid(),
        "Protection epoch should be valid."
    );

    requireCondition(
        epoch.securityEmission() == Amount::fromNodo(70),
        "Protection epoch security emission is wrong."
    );

    requireCondition(
        epoch.rewardPool() == Amount::fromNodo(95),
        "Protection epoch reward pool is wrong."
    );
}

void testValidationWorkRecordRewardContribution() {
    const ValidationWorkRecord acceptedWork(
        "nodo1validator",
        2,
        ValidationWorkType::VERIFY_COIN_EXISTENCE,
        ValidationWorkResult::ACCEPTED,
        nodo::test::testHash("target-hash"),
        nodo::test::testHash("evidence-hash"),
        10,
        kTimestamp
    );

    const ValidationWorkRecord rejectedWork(
        "nodo1validator",
        2,
        ValidationWorkType::VERIFY_COIN_EXISTENCE,
        ValidationWorkResult::REJECTED,
        nodo::test::testHash("target-hash"),
        nodo::test::testHash("evidence-hash"),
        10,
        kTimestamp
    );

    requireCondition(
        acceptedWork.isValid(),
        "Accepted validation work should be structurally valid."
    );

    requireCondition(
        acceptedWork.contributesToReward(),
        "Accepted validation work should contribute to reward."
    );

    requireCondition(
        rejectedWork.isValid(),
        "Rejected validation work should still be structurally valid."
    );

    requireCondition(
        !rejectedWork.contributesToReward(),
        "Rejected validation work must not contribute to reward."
    );
}

void testValidatorScoreIsBoundedTrust() {
    const ValidatorScoreRecord scoreRecord(
        "nodo1validator",
        3,
        70,
        75,
        ValidatorScoreReason::CONSISTENT_VALIDATION,
        nodo::test::testHash("score-evidence"),
        kTimestamp
    );

    requireCondition(
        scoreRecord.isValid(),
        "Validator score record should be valid."
    );

    requireCondition(
        scoreRecord.scoreDelta() == 5,
        "Validator score delta is wrong."
    );

    requireCondition(
        scoreRecord.trustFactorBasisPoints() == 7500,
        "Validator trust factor basis points are wrong."
    );

    const ValidatorScoreRecord invalidScore(
        "nodo1validator",
        3,
        70,
        101,
        ValidatorScoreReason::CONSISTENT_VALIDATION,
        nodo::test::testHash("score-evidence"),
        kTimestamp
    );

    requireCondition(
        !invalidScore.isValid(),
        "Validator score above 100 should be invalid."
    );
}

void testGenesisRewardCreatesTraceableCoinLot() {
    const GenesisRewardRecord reward(
        4,
        "nodo1validator",
        Amount::fromNodo(12),
        GenesisRewardReason::NETWORK_PROTECTION,
        nodo::test::testHash("work-summary-hash"),
        "NODO_EPOCH_EMISSION_POLICY_V1",
        nodo::test::testHash("accepted-block-hash"),
        kTimestamp
    );

    requireCondition(
        reward.isValid(),
        "Genesis reward record should be valid."
    );

    const nodo::crypto::Hash256 firstId =
        reward.deterministicId();

    const nodo::crypto::Hash256 secondId =
        reward.deterministicId();

    requireCondition(
        firstId == secondId,
        "Genesis reward deterministic id is not deterministic."
    );

    requireCondition(
        !firstId.isZero() && firstId.size() == 32,
        "Genesis reward id should be a 32-byte Hash256."
    );

    const CoinLot lot =
        reward.createRewardCoinLot(10);

    requireCondition(
        lot.isValid(),
        "Genesis reward coin lot should be valid."
    );

    requireCondition(
        lot.originMintRecordId() == firstId,
        "Reward coin lot should reference the GenesisReward id."
    );

    requireCondition(
        lot.ownerAddress() == reward.validatorAddress(),
        "Reward coin lot owner should be the validator."
    );

    requireCondition(
        lot.amount() == reward.amount(),
        "Reward coin lot amount should match reward amount."
    );

    requireCondition(
        lot.isAvailable(),
        "Reward coin lot should be available after creation."
    );
}

} // namespace

int main() {
    try {
        testEmissionPolicyUsesBootstrapWhenSupplyIsZero();
        testEmissionPolicyCalculatesInflationCap();
        testEmissionExtremesAndRollback();
        testProtectionEpochRewardPool();
        testValidationWorkRecordRewardContribution();
        testValidatorScoreIsBoundedTrust();
        testGenesisRewardCreatesTraceableCoinLot();

        std::cout << "Nodo protection economics tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo protection economics tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
