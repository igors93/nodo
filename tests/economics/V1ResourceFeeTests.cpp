#include "../common/TestFramework.hpp"
#include "economics/V1ResourceFee.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <vector>

namespace {

using nodo::economics::V1ResourceFee;
using nodo::test::require;

V1ResourceFee::Parameters parameters() {
  return {262'144, 1'048'576, 524'288, 5'000'000, 1, 1};
}

void testParameterBounds() {
  auto value = parameters();
  require(V1ResourceFee::validParameters(value),
          "the reference parameter set must be admissible");
  value.maxBlockUnits = 4'999'999;
  require(!V1ResourceFee::validParameters(value),
          "the block must reserve the worst-case liveness update");
  value = parameters();
  value.maxTxUnits = 524'289;
  require(V1ResourceFee::validParameters(value),
          "larger blocks may admit a larger transaction unit limit");
  value.maxTxUnits = 2'500'001;
  require(!V1ResourceFee::validParameters(value),
          "a transaction cannot exceed half a block's unit limit");
  value = parameters();
  value.maxBlockBytes = value.maxTxBytes + 16;
  require(!V1ResourceFee::validParameters(value),
          "the former isolated-transaction bound omits mandatory work");
  value.maxTxBytes = 427;
  value.maxBlockBytes = 64'462;
  require(!V1ResourceFee::validParameters(value),
          "even the longest one-input payload must remain reachable");
  value.maxTxBytes = 428;
  value.maxTxUnits = 44'552;
  require(V1ResourceFee::validParameters(value),
          "both lower bounds are inclusive");
  --value.maxBlockBytes;
  require(!V1ResourceFee::validParameters(value), "one body byte short");
  ++value.maxBlockBytes;
  --value.maxTxUnits;
  require(!V1ResourceFee::validParameters(value), "one user unit short");
  value = parameters();
  value.feePerUnitFloor = 0;
  require(!V1ResourceFee::validParameters(value),
          "a zero minimum unit price enables free-byte spam");
  value = parameters();
  value.feePerUnitFloor = std::numeric_limits<std::uint64_t>::max();
  require(!V1ResourceFee::validParameters(value),
          "genesis parameters must not overflow a maximal required fee");
}

void testMeterAndFee() {
  const auto policy = parameters();
  const V1ResourceFee::TransactionWork work{1, 249, 92, 1, 1, 0};
  const auto units = V1ResourceFee::transactionUnits(policy, work);
  require(units == 2'005,
          "transaction bytes, receipt, signature, lot work and type cost must agree");
  require(V1ResourceFee::minimumFee(policy, 1, *units) == 2'006,
          "the base fee and per-unit floor must be charged exactly");
  require(V1ResourceFee::evidenceUnits(421) == 2'981,
          "two evidence signatures and validation work must be charged");
  require(V1ResourceFee::systemRecordUnits({238, 124, 1}) == 1'450 &&
              !V1ResourceFee::systemRecordUnits({100, 156, 2}),
          "only a canonical system record with one effect can be charged");
  require(!V1ResourceFee::livenessRecordUnits({105, 124, 1}, 0) &&
              V1ResourceFee::livenessRecordUnits({105, 124, 1}, 1) == 1'445 &&
              V1ResourceFee::livenessRecordUnits({105, 124, 1}, 3) == 1'701 &&
              V1ResourceFee::livenessRecordUnits({105, 124, 1}, 4) == 1'829 &&
              V1ResourceFee::livenessRecordUnits({105, 124, 1}, 9'619) ==
                  1'232'549 &&
              !V1ResourceFee::livenessRecordUnits({105, 124, 1}, 9'620) &&
              !V1ResourceFee::livenessRecordUnits({106, 124, 1}, 4),
          "liveness work must be charged by the complete active set");
  require(!V1ResourceFee::systemRecordUnits({105, 65'532, 2'045}) &&
              V1ResourceFee::evidenceUnits(1'459) == 4'019 &&
              !V1ResourceFee::evidenceUnits(1'460),
          "wire framing alone cannot authorize larger evidence or receipts");
  constexpr std::array<std::uint64_t, 13> surcharges = {
      256, 128, 512, 512, 512, 512, 1'024,
      384, 384, 768, 768, 512, 1'536};
  for (std::uint8_t type = 1;
       type <= static_cast<std::uint8_t>(surcharges.size()); ++type) {
    require(V1ResourceFee::transactionUnits(
                policy, {type, 249, 92, 1, 1, 0}) ==
                1'749 + surcharges[type - 1],
            "every v1 transaction type must have the documented surcharge");
  }
  require(!V1ResourceFee::transactionUnits(policy, {14, 249, 92, 1, 1, 0}) &&
              !V1ResourceFee::transactionUnits(policy, {1, 249, 92, 129, 1, 0}) &&
              !V1ResourceFee::transactionUnits(policy, {1, 249, 92, 1, 1, 1}) &&
              !V1ResourceFee::transactionUnits(policy, {1, 249, 65'537, 1, 1, 0}) &&
              !V1ResourceFee::evidenceUnits(262'145) &&
              !V1ResourceFee::systemRecordUnits({100, 92, 2046}),
          "unknown types and unbounded work must fail before charging");
  require(!V1ResourceFee::minimumFee(
              policy, std::numeric_limits<std::uint64_t>::max(), 2),
          "dynamic base fees must not wrap a u64 transaction fee");
}

void testJointReservation() {
  using Meter = V1ResourceFee;
  const auto maximum = std::numeric_limits<std::uint64_t>::max();
  require(Meter::kBodyOverhead == 64'034 && Meter::kReservedUnits == 1'577'278 &&
              Meter::kReservedNestedReceipts == 28'080 &&
              Meter::kMaxBodyAndNestedReceipts == 2'096'313,
          "reconcile all four independently derived ADR 0009 limits");
  require(Meter::fitsFinalizedArtifact(1'048'576, 1'047'737) &&
              !Meter::fitsFinalizedArtifact(1'048'576, 1'047'738) &&
              !Meter::fitsFinalizedArtifact(1'048'577, 0) &&
              !Meter::fitsFinalizedArtifact(maximum, 1) &&
              !Meter::fitsFinalizedArtifact(20, maximum),
          "artifact reservation must include singleton sync and never wrap");

  // For every transaction byte cap, use the least legal joint budgets.
  // Larger block caps only increase capacity and tx units never exceed M/2.
  auto p = parameters();
  for (std::uint32_t bytes = 428; bytes <= 262'144; ++bytes) {
    p.maxTxBytes = bytes;
    p.maxBlockBytes = bytes + 64'034;
    p.maxTxUnits = bytes + 44'124;
    const auto units = Meter::transactionUnits(p, {13, bytes, 8284, 128, 2, 256});
    require(units && *units == p.maxTxUnits &&
                *units + 1'577'278 <= p.maxBlockUnits,
            "maximum work must fit every transaction byte cap");
    --p.maxBlockBytes;
    require(!Meter::validParameters(p), "must reject every one-byte deficit");
    ++p.maxBlockBytes;
    --p.maxTxUnits;
    require(!Meter::validParameters(p), "must reject every one-unit deficit");
  }
  p = parameters();
  p.maxTxUnits = 2'500'000;
  std::vector<std::uint64_t> records(164, 1317);
  records.back() += 128 * 9619;
  records.push_back(1450);
  const std::vector<std::uint64_t> proofs(32, 4019);
  std::array<std::uint64_t, 2> users{2'500'000, 922'722};
  require(Meter::blockUnits(p, 1'048'576, users, proofs, records) == 5'000'000,
          "joint unit limit including every mandatory and contingent record");
  --users.back();
  require(Meter::blockUnits(p, 1'048'576, users, proofs, records) == 4'999'999,
          "joint work one unit below the total cap");
  users.back() += 2;
  require(!Meter::blockUnits(p, 1'048'576, users, proofs, records),
          "one unit too many despite remaining user quota");
}

void testAdjacentLimits() {
  using Meter = V1ResourceFee;
  const auto p = parameters();
  for (int delta : {-1, 0, 1}) {
    const auto adjacent = [=](std::uint32_t limit) {
      return static_cast<std::uint32_t>(static_cast<int>(limit) + delta);
    };
    const bool fits = delta <= 0;
    const auto tx = [&](std::uint32_t bytes, std::uint32_t inputs,
                        std::uint32_t outputs, std::uint32_t effects) {
      return Meter::transactionUnits(
          p, {1, bytes, 92 + 32 * effects, inputs, outputs, effects}).has_value();
    };
    require(tx(adjacent(262144), 1, 1, 1) == fits &&
                tx(249, adjacent(128), 1, 1) == fits &&
                tx(249, 1, adjacent(2), 1) == fits &&
                tx(249, 1, 1, adjacent(256)) == fits,
            "transaction byte, lot or receipt effect boundary");
    require(Meter::evidenceUnits(adjacent(1459)).has_value() == fits &&
                Meter::livenessRecordUnits({105, 124, 1}, adjacent(9619)).has_value() == fits,
            "proof byte or historical set boundary");
    require(Meter::fitsFinalizedArtifact(1'048'576, adjacent(1'047'737)) == fits,
            "nested receipt boundary after both certificates and singleton overhead");
    // Independent meter inputs isolate each bound even when a real block
    // would exhaust another budget first.
    const std::array<std::uint64_t, 1> one{adjacent(524'288)};
    const std::array<std::uint64_t, 8> users{
        500'000, 500'000, 500'000, 500'000, 500'000, 500'000, 500'000, adjacent(250'000)};
    const std::vector<std::uint64_t> entries(adjacent(4096), 1);
    const std::vector<std::uint64_t> proofs(adjacent(32), 1);
    require(Meter::blockUnits(p, adjacent(1'048'576), {}, {}, {}).has_value() == fits &&
                Meter::blockUnits(p, 20, one, {}, {}).has_value() == fits &&
                Meter::blockUnits(p, 20, users, {}, {}).has_value() == fits &&
                Meter::blockUnits(p, 20, entries, {}, {}).has_value() == fits &&
                Meter::blockUnits(p, 20, {}, proofs, {}).has_value() == fits &&
                Meter::blockUnits(p, 20, {}, {}, entries).has_value() == fits,
            "body, single user, reserved work or list count boundary");
  }
}

void testBlockBudget() {
  const auto policy = parameters();
  const std::array<std::uint64_t, 1> transactions{2'005};
  const std::array<std::uint64_t, 1> evidence{2'981};
  const std::array<std::uint64_t, 1> system{1'317};
  require(V1ResourceFee::blockUnits(policy, 300, transactions, evidence,
                                    system) == 6'303,
          "the header must commit the recomputed sum of every work class");
  const std::array<std::uint64_t, 3> completeSystem{1'317, 1'317, 1'829};
  require(V1ResourceFee::blockUnits(policy, 300, transactions, evidence,
                                    completeSystem) == 9'449,
          "both mandatory per-height transitions must enter the block total");
  require(V1ResourceFee::blockUnits(policy, 20, {}, {}, {}) == 0,
          "an empty body has zero execution units");
  const std::array<std::uint64_t, 8> tooManyUserUnits{
      500'000, 500'000, 500'000, 500'000,
      500'000, 500'000, 500'000, 250'001};
  require(!V1ResourceFee::blockUnits(policy, 300, tooManyUserUnits, {}, {}),
          "user transactions cannot consume the reserved quarter");
  const std::array<std::uint64_t, 8> userCap{
      500'000, 500'000, 500'000, 500'000,
      500'000, 500'000, 500'000, 250'000};
  require(V1ResourceFee::blockUnits(policy, 300, userCap, {}, {}) == 3'750'000,
          "the user budget boundary is inclusive");
  const std::array<std::uint64_t, 2> overBlock{1'250'000, 1};
  require(!V1ResourceFee::blockUnits(policy, 300, userCap, {}, overBlock),
          "system work may not overflow the total block cap");
  const std::vector<std::uint64_t> tooMuchEvidence(33, 1);
  require(!V1ResourceFee::blockUnits(policy, 300, {}, tooMuchEvidence, {}),
          "evidence count must be capped independently of unit cost");
}

void testBaseFeeAdjustment() {
  constexpr std::uint64_t maximum = 5'000'000;
  constexpr std::uint64_t target = maximum / 2;
  require(V1ResourceFee::nextBaseFee(100, target, maximum, 1) == 100 &&
              V1ResourceFee::nextBaseFee(100, maximum, maximum, 1) == 112 &&
              V1ResourceFee::nextBaseFee(100, 0, maximum, 1) == 88,
          "base fee moves by at most one eighth at the utilization extremes");
  require(V1ResourceFee::nextBaseFee(1, target + 1, maximum, 1) == 2 &&
              V1ResourceFee::nextBaseFee(100, target - 1, maximum, 1) == 100,
          "upward minimum step and downward truncation must be exact");
  require(V1ResourceFee::nextBaseFee(100, 0, maximum, 200) == 200,
          "an activated child floor applies without rewriting the parent");
  require(V1ResourceFee::nextBaseFee(
              std::numeric_limits<std::uint64_t>::max(), maximum, maximum, 1) ==
              std::numeric_limits<std::uint64_t>::max(),
          "base fee saturation must not wrap");
  require(!V1ResourceFee::nextBaseFee(0, 0, maximum, 1) &&
              !V1ResourceFee::nextBaseFee(1, maximum + 1, maximum, 1) &&
              !V1ResourceFee::nextBaseFee(1, 0, maximum, 0),
          "invalid parent commitment or child floor must fail closed");
}

} // namespace

int main() {
  try {
    testParameterBounds();
    testMeterAndFee();
    testJointReservation();
    testAdjacentLimits();
    testBlockBudget();
    testBaseFeeAdjustment();
    std::cout << "V1 resource and fee reference tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 resource and fee reference tests failed: " << error.what()
              << '\n';
    return 1;
  }
}
