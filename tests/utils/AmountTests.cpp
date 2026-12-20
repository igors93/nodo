#include "utils/Amount.hpp"

#include <cassert>
#include <stdexcept>
#include <limits>
#include <type_traits>
#include <random>

namespace {

using nodo::utils::Amount;
using nodo::utils::AmountDelta;

static_assert(std::is_unsigned_v<decltype(Amount{}.rawUnits())>);
static_assert(sizeof(Amount) == sizeof(std::uint64_t));
static_assert(!std::is_constructible_v<Amount, double>);
static_assert(!std::is_constructible_v<Amount, bool>);
static_assert(!std::is_convertible_v<AmountDelta, Amount>);
static_assert(!std::is_convertible_v<std::uint64_t, Amount>);
static_assert(Amount::MAX_RAW_UNITS == INT64_MAX);

template <class Error, class Operation> void rejects(Operation operation) {
  bool rejected = false;
  try { operation(); } catch (const Error &) { rejected = true; }
  assert(rejected);
}

void testInputAndScale() {
  constexpr auto max = Amount::MAX_RAW_UNITS;
  constexpr auto high = static_cast<unsigned __int128>(1) << 96;
  constexpr auto top = Amount(max);
  rejects<std::invalid_argument>([] { (void)Amount(INT64_MIN); });
  rejects<std::invalid_argument>([] { (void)Amount::fromRawUnits(-1); });
  rejects<std::overflow_error>([] { (void)Amount::fromRawUnits(UINT64_MAX); });
  rejects<std::overflow_error>([&] { (void)Amount(max + 1); });
  rejects<std::overflow_error>([&] { (void)Amount::fromRawUnits(high + 1); });
  rejects<std::overflow_error>([&] { (void)Amount::fromNodo(high); });
  rejects<std::overflow_error>([&] { (void)top.mulDiv(2, 1); });
  rejects<std::overflow_error>([&] { (void)top.mulDiv(high, 1); });
  rejects<std::invalid_argument>([&] { (void)top.mulDiv(0, 0); });
  rejects<std::invalid_argument>([&] { (void)top.mulDiv(-1, 1); });
  rejects<std::invalid_argument>([&] { (void)top.mulDiv(1, -1); });
  assert(top.mulDiv(UINT64_MAX, UINT64_MAX) == top);
  assert(top.mulDiv(2, 3).rawUnits() == 6'148'914'691'236'517'204ULL);
  assert(top.toString() == "92233720368.54775807 NODO");
  assert(Amount::parseRawUnits("9223372036854775807") == top);
  assert(Amount::parseRawUnits("0").isZero());
  for (const auto text : {"", "-1", "-0", "+1", " 1", "1 ", "01", "1.0", "1e6",
                          "9223372036854775808", "18446744073709551616"}) {
    rejects<std::invalid_argument>([&] { (void)Amount::parseRawUnits(text); });
  }
}

void testAccountingAndConservation() {
  constexpr auto top = Amount(Amount::MAX_RAW_UNITS);
  assert(AmountDelta::between({}, top).rawUnits() == -INT64_MAX);
  assert(AmountDelta::fromRawUnits(-INT64_MAX).applyTo(top).isZero());
  assert(AmountDelta::fromRawUnits(INT64_MAX).applyTo({}) == top);
  rejects<std::overflow_error>([] { (void)AmountDelta::fromRawUnits(INT64_MIN); });
  rejects<std::overflow_error>([] { (void)AmountDelta::fromRawUnits(UINT64_MAX); });
  rejects<std::underflow_error>([] { (void)AmountDelta::fromRawUnits(-1).applyTo({}); });
  rejects<std::overflow_error>([&] { (void)AmountDelta::fromRawUnits(1).applyTo(top); });

  std::mt19937_64 rng(311);
  for (int i = 0; i < 10000; ++i) {
    const Amount a(rng() & Amount::MAX_RAW_UNITS), b(rng() & Amount::MAX_RAW_UNITS);
    const auto exact = static_cast<unsigned __int128>(a.rawUnits()) + b.rawUnits();
    const auto sum = a.tryAdd(b);
    assert(sum.has_value() == (exact <= Amount::MAX_RAW_UNITS));
    if (sum) assert(sum->rawUnits() == exact && *sum - b == a);
    const auto difference = a.trySubtract(b);
    assert(difference.has_value() == (a >= b));
    if (difference) assert(*difference + b == a);
    assert(AmountDelta::between(a, b).applyTo(b) == a);
    const auto charge = a.mulDiv(b.rawUnits(), Amount::MAX_RAW_UNITS);
    const auto left = a - charge;
    assert((top - a) + charge + left == top);
  }
}

void testFromNodoZero() {
  const Amount a = Amount::fromNodo(0);
  assert(a.isZero());
  assert(a.rawUnits() == 0);
}

void testFromNodoSmallValue() {
  const Amount a = Amount::fromNodo(1);
  assert(a.rawUnits() == Amount::UNITS_PER_NODO);
  assert(a.isPositive());
}

void testFromNodoMaxSafeValue() {
  const std::int64_t maxSafe = INT64_MAX / Amount::UNITS_PER_NODO;
  const Amount a = Amount::fromNodo(maxSafe);
  assert(a.rawUnits() == maxSafe * Amount::UNITS_PER_NODO);
  assert(a.isPositive());
}

void testFromNodoOverflowThrows() {
  const std::int64_t overflowValue = INT64_MAX / Amount::UNITS_PER_NODO + 1;
  bool threw = false;
  try {
    Amount::fromNodo(overflowValue);
  } catch (const std::overflow_error &) {
    threw = true;
  }
  assert(threw &&
         "fromNodo must throw std::overflow_error for overflow values");
}

void testFromNodoNegativeThrows() {
  bool threw = false;
  try {
    Amount::fromNodo(-1);
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  assert(threw && "fromNodo must throw for negative values");
}

void testFromRawUnitsValid() {
  const Amount a = Amount::fromRawUnits(42);
  assert(a.rawUnits() == 42);
}

void testAdditionOverflowThrows() {
  const Amount large = Amount::fromRawUnits(INT64_MAX);
  const Amount one = Amount::fromRawUnits(1);
  bool threw = false;
  try {
    large + one;
  } catch (const std::overflow_error &) {
    threw = true;
  }
  assert(threw && "Addition must throw on overflow");
}

void testSubtractionUnderflowThrows() {
  const Amount small = Amount::fromRawUnits(5);
  const Amount large = Amount::fromRawUnits(10);
  bool threw = false;
  try {
    small - large;
  } catch (const std::underflow_error &) {
    threw = true;
  }
  assert(threw && "Subtraction must throw when result would be negative");
}

} // namespace

int main() {
  testInputAndScale();
  testAccountingAndConservation();
  testFromNodoZero();
  testFromNodoSmallValue();
  testFromNodoMaxSafeValue();
  testFromNodoOverflowThrows();
  testFromNodoNegativeThrows();
  testFromRawUnitsValid();
  testAdditionOverflowThrows();
  testSubtractionUnderflowThrows();
  return 0;
}
