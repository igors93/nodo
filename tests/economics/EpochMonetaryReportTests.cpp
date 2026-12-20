#include "../common/HashTestSupport.hpp"
#include "economics/EpochMonetaryReport.hpp"
#include "economics/SupplyDelta.hpp"

#include <cassert>
#include <string>
#include <vector>

namespace {

nodo::economics::MonetaryPolicy testPolicy() {
    return nodo::economics::MonetaryPolicy::localnetDefault(
        "nodo-epoch-report-test", nodo::utils::Amount::fromRawUnits(100000)
    );
}

nodo::utils::Amount initialSupply() {
    return testPolicy().initialSupply();
}

nodo::economics::SupplyDelta noOpDelta(
    std::uint64_t blockHeight,
    const std::string& hash,
    std::uint64_t epoch,
    nodo::utils::Amount supply
) {
    return nodo::economics::SupplyDelta::noOp(blockHeight, nodo::test::testHash(hash), epoch, supply);
}

nodo::economics::MintRecord makeMint(
    const std::string& id,
    std::int64_t rawUnits,
    std::uint64_t blockHeight,
    const std::string& blockHash,
    std::uint64_t epoch
) {
    return nodo::economics::MintRecord(
        nodo::test::testHash(id), nodo::test::testHash("epoch-report-auth"), "nodo_epoch_report_recipient",
        nodo::utils::Amount::fromRawUnits(rawUnits),
        nodo::economics::MintReason::GENESIS_ALLOCATION,
        epoch, blockHeight, nodo::test::testHash(blockHash), 1900000000
    );
}

nodo::economics::SupplyDelta mintDelta(
    std::uint64_t blockHeight,
    const std::string& hash,
    std::uint64_t epoch,
    nodo::utils::Amount supplyBefore,
    std::int64_t mintRaw
) {
    return nodo::economics::SupplyDelta(
        blockHeight, nodo::test::testHash(hash), epoch,
        supplyBefore,
        nodo::utils::Amount::fromRawUnits(mintRaw),
        nodo::utils::Amount::fromRawUnits(0),
        supplyBefore + nodo::utils::Amount::fromRawUnits(mintRaw),
        {makeMint("mint-" + hash, mintRaw, blockHeight, hash, epoch)},
        {}
    );
}

nodo::economics::BurnRecord makeBurn(
    const std::string& id,
    std::int64_t rawUnits,
    std::uint64_t blockHeight,
    std::uint64_t epoch
) {
    return nodo::economics::BurnRecord(
        nodo::test::testHash(id), blockHeight, epoch, "nodo_fee_pool",
        nodo::utils::Amount::fromRawUnits(rawUnits),
        nodo::economics::BurnType::FEE_BURN
    );
}

nodo::economics::SupplyDelta burnDelta(
    std::uint64_t blockHeight,
    const std::string& hash,
    std::uint64_t epoch,
    nodo::utils::Amount supplyBefore,
    std::int64_t burnRaw
) {
    return nodo::economics::SupplyDelta(
        blockHeight, nodo::test::testHash(hash), epoch,
        supplyBefore,
        nodo::utils::Amount::fromRawUnits(0),
        nodo::utils::Amount::fromRawUnits(burnRaw),
        supplyBefore - nodo::utils::Amount::fromRawUnits(burnRaw),
        {},
        {makeBurn("burn-" + hash, burnRaw, blockHeight, epoch)}
    );
}

void testBurnAndReissueAtMaximum() {
    using namespace nodo::economics;
    const auto maximum = nodo::utils::Amount::fromRawUnits(INT64_MAX);
    const auto policy = MonetaryPolicy::localnetDefault("epoch-limit", maximum);
    const auto burn = burnDelta(1, "burn", 0, maximum, INT64_MAX);
    const auto mint = mintDelta(2, "mint", 0, burn.supplyAfter(), INT64_MAX);
    const auto live = EpochMonetaryReport::fromDeltas(policy, 0, 1, 2, {burn, mint});
    assert(live.isValid() && live.endingSupply() == maximum);
    const auto stored = EpochMonetaryReport::fromStoredFields(
        policy, policy.policyVersion(), 0, 1, 2, maximum, maximum, maximum, maximum, 2, 1, 1);
    assert(stored.isValid() && stored.serialize() == live.serialize());

    // The balances still fit but the cumulative burn would exceed the report format.
    const auto extra = burnDelta(3, "extra", 0, maximum, 1);
    assert(!EpochMonetaryReport::fromDeltas(policy, 0, 1, 3, {burn, mint, extra}).isValid());
}

void testReportFromEmptySequence() {
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 0, 10, {}
    );
    assert(report.isValid());
    assert(report.deltaCount() == 0);
    assert(report.totalMinted() == nodo::utils::Amount::fromRawUnits(0));
    assert(report.totalBurned() == nodo::utils::Amount::fromRawUnits(0));
    assert(report.startingSupply() == initialSupply());
    assert(report.endingSupply() == initialSupply());
    assert(report.mintRecordCount() == 0);
    assert(report.burnRecordCount() == 0);
}

void testReportFromNoOpDeltas() {
    const auto supply = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        noOpDelta(1, "hash-noop-1", 0, supply),
        noOpDelta(2, "hash-noop-2", 0, supply)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 2, deltas
    );
    assert(report.isValid());
    assert(report.deltaCount() == 2);
    assert(report.startingSupply() == supply);
    assert(report.endingSupply() == supply);
}

void testReportSumsBurnedAmount() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        burnDelta(1, "hash-1", 0, s0, 50),
        burnDelta(2, "hash-2", 0, nodo::utils::Amount::fromRawUnits(s0.rawUnits() - 50), 30)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 2, deltas
    );
    assert(report.isValid());
    assert(report.totalBurned() == nodo::utils::Amount::fromRawUnits(80));
    assert(report.totalMinted() == nodo::utils::Amount::fromRawUnits(0));
    assert(report.burnRecordCount() == 2);
    assert(report.mintRecordCount() == 0);
}

void testReportSumsMintedAmount() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        mintDelta(1, "hash-mint-1", 0, s0, 40),
        mintDelta(2, "hash-mint-2", 0, nodo::utils::Amount::fromRawUnits(s0.rawUnits() + 40), 60)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 2, deltas
    );
    assert(report.isValid());
    assert(report.totalMinted() == nodo::utils::Amount::fromRawUnits(100));
    assert(report.totalBurned() == nodo::utils::Amount::fromRawUnits(0));
    assert(report.mintRecordCount() == 2);
    assert(report.burnRecordCount() == 0);
}

void testReportEndingSupplyEqualsLastDeltaSupplyAfter() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        burnDelta(1, "hash-A", 0, s0, 20)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 1, deltas
    );
    assert(report.isValid());
    assert(report.endingSupply() == nodo::utils::Amount::fromRawUnits(s0.rawUnits() - 20));
}

void testReportRejectsContinuityFailure() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        burnDelta(1, "hash-B", 0, s0, 20),
        burnDelta(2, "hash-C", 0, s0, 10)  // wrong: should be 980
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 2, deltas
    );
    assert(!report.isValid());
    assert(report.rejectionReason().find("continuity") != std::string::npos);
}

void testReportRejectsSequenceNotStartingAtPolicySupply() {
    const auto wrongSupply = nodo::utils::Amount::fromRawUnits(1000);
    std::vector<nodo::economics::SupplyDelta> deltas = {
        noOpDelta(1, "hash-reset", 0, wrongSupply)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 1, deltas
    );
    assert(!report.isValid());
    assert(report.rejectionReason().find("expected supplyBefore") != std::string::npos);
}

void testReportSerializationIncludesKeyFields() {
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 1, 5, 10, {}
    );
    const std::string s = report.serialize();
    assert(!s.empty());
    assert(s.find("epoch=1") != std::string::npos);
    assert(s.find("deltaCount=0") != std::string::npos);
    assert(s.find("mintRecordCount=0") != std::string::npos);
    assert(s.find("burnRecordCount=0") != std::string::npos);
}

void testReportRejectsInvalidPolicy() {
    const nodo::economics::MonetaryPolicy badPolicy;
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        badPolicy, 0, 0, 0, {}
    );
    assert(!report.isValid());
}

// startingSupply must equal first delta's supplyBefore, not policy.initialSupply().
void testReportStartingSupplyEqualsFirstDeltaSupplyBefore() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        noOpDelta(1, "hash-sv-1", 0, s0)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 1, deltas
    );
    assert(report.isValid());
    assert(report.startingSupply() == s0);
    assert(report.startingSupply() == deltas[0].supplyBefore());
}

// endingSupply must equal last delta's supplyAfter.
void testReportEndingSupplyEqualsLastDeltaSupplyAfterExplicit() {
    const auto s0 = initialSupply();
    std::vector<nodo::economics::SupplyDelta> deltas = {
        burnDelta(1, "hash-end-explicit", 0, s0, 100)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 1, deltas
    );
    assert(report.isValid());
    assert(report.endingSupply() == deltas[0].supplyAfter());
    assert(report.endingSupply() == nodo::utils::Amount::fromRawUnits(s0.rawUnits() - 100));
}

// Two burn deltas accumulate totals correctly and startingSupply tracks first delta.
void testReportFromTwoBurnDeltasAccumulates() {
    const auto s0 = initialSupply();
    const auto s1 = nodo::utils::Amount::fromRawUnits(s0.rawUnits() - 50);
    std::vector<nodo::economics::SupplyDelta> deltas = {
        burnDelta(1, "hash-acc-1", 0, s0, 50),
        burnDelta(2, "hash-acc-2", 0, s1, 30)
    };
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 1, 2, deltas
    );
    assert(report.isValid());
    assert(report.startingSupply() == s0);
    assert(report.totalBurned() == nodo::utils::Amount::fromRawUnits(80));
    assert(report.endingSupply() == nodo::utils::Amount::fromRawUnits(s0.rawUnits() - 80));
}

// Empty sequence uses policy initial supply.
void testReportEmptySequenceUsesGenesisSupply() {
    const auto report = nodo::economics::EpochMonetaryReport::fromDeltas(
        testPolicy(), 0, 0, 0, {}
    );
    assert(report.isValid());
    assert(report.startingSupply() == testPolicy().initialSupply());
    assert(report.endingSupply() == testPolicy().initialSupply());
}

} // namespace

int main() {
    testBurnAndReissueAtMaximum();
    testReportFromEmptySequence();
    testReportFromNoOpDeltas();
    testReportSumsBurnedAmount();
    testReportSumsMintedAmount();
    testReportEndingSupplyEqualsLastDeltaSupplyAfter();
    testReportRejectsContinuityFailure();
    testReportRejectsSequenceNotStartingAtPolicySupply();
    testReportSerializationIncludesKeyFields();
    testReportRejectsInvalidPolicy();
    testReportStartingSupplyEqualsFirstDeltaSupplyBefore();
    testReportEndingSupplyEqualsLastDeltaSupplyAfterExplicit();
    testReportFromTwoBurnDeltasAccumulates();
    testReportEmptySequenceUsesGenesisSupply();
    return 0;
}
