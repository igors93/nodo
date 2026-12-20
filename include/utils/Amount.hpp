#ifndef NODO_UTILS_AMOUNT_HPP
#define NODO_UTILS_AMOUNT_HPP

#include <compare>
#include <concepts>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace nodo::utils {

namespace detail {
// Check the caller's original width and sign before any implicit conversion.
// Strict C++ modes do not necessarily classify __int128 as std::integral.
template <typename T>
concept UnitInteger = (std::integral<T> && !std::same_as<T, bool>) ||
                      std::same_as<T, __int128> || std::same_as<T, unsigned __int128>;

template <UnitInteger T>
constexpr std::uint64_t checkedUnsigned(T value, std::uint64_t limit) {
  if constexpr (std::numeric_limits<T>::is_signed) {
    if (value < 0) throw std::invalid_argument("Negative monetary value.");
  }
  if (static_cast<unsigned __int128>(value) > limit)
    throw std::overflow_error("Monetary value exceeds its allowed range.");
  return static_cast<std::uint64_t>(value);
}
} // namespace detail

class Amount {
public:
  static constexpr std::uint64_t UNITS_PER_NODO = 100'000'000;
  // The development ledger historically encoded nonnegative i64. Retain
  // the high-bit restriction so no historical negative can become a credit.
  static constexpr std::uint64_t MAX_RAW_UNITS = INT64_MAX;

  constexpr Amount() = default;
  template <detail::UnitInteger T>
  explicit constexpr Amount(T units)
      : m_rawUnits(detail::checkedUnsigned(units, MAX_RAW_UNITS)) {}

  template <detail::UnitInteger T>
  static constexpr Amount fromRawUnits(T units) { return Amount(units); }

  template <detail::UnitInteger T>
  static constexpr Amount fromNodo(T whole) {
    return Amount(detail::checkedUnsigned(whole, MAX_RAW_UNITS / UNITS_PER_NODO) *
                  UNITS_PER_NODO);
  }

  static Amount parseRawUnits(std::string_view text);
  [[nodiscard]] constexpr std::uint64_t rawUnits() const { return m_rawUnits; }
  // Only for legacy signed interfaces. Every representable Amount fits.
  [[nodiscard]] constexpr std::int64_t signedRawUnits() const {
    return static_cast<std::int64_t>(m_rawUnits);
  }
  constexpr bool isZero() const { return m_rawUnits == 0; }
  constexpr bool isPositive() const { return m_rawUnits != 0; }
  std::string toString() const;

  [[nodiscard]] std::optional<Amount> tryAdd(Amount other) const noexcept;
  [[nodiscard]] std::optional<Amount> trySubtract(Amount other) const noexcept;
  Amount operator+(Amount other) const;
  Amount operator-(Amount other) const;
  constexpr auto operator<=>(const Amount &) const = default;

  // Floor once, after the full product. A valid quotient may have a
  // numerator larger than either the ledger limit or UINT64_MAX.
  template <detail::UnitInteger N, detail::UnitInteger D>
  [[nodiscard]] constexpr Amount mulDiv(N numerator, D denominator) const {
    const auto factor = detail::checkedUnsigned(numerator, UINT64_MAX);
    const auto divisor = detail::checkedUnsigned(denominator, UINT64_MAX);
    if (!divisor) throw std::invalid_argument("Zero monetary divisor.");
    return Amount(static_cast<unsigned __int128>(m_rawUnits) * factor / divisor);
  }

private:
  std::uint64_t m_rawUnits = 0;
};

// Signed changes are differences between two valid balances. They never
// implicitly convert to a balance, and their magnitude fits in Amount.
class AmountDelta {
public:
  constexpr AmountDelta() = default;
  static constexpr AmountDelta between(Amount after, Amount before) {
    return AmountDelta(after.signedRawUnits() - before.signedRawUnits());
  }
  template <detail::UnitInteger T>
  static constexpr AmountDelta fromRawUnits(T change) {
    if constexpr (std::numeric_limits<T>::is_signed) {
      if (change < -static_cast<__int128>(Amount::MAX_RAW_UNITS) ||
          change > static_cast<__int128>(Amount::MAX_RAW_UNITS))
        throw std::overflow_error("Invalid monetary change.");
    } else {
      detail::checkedUnsigned(change, Amount::MAX_RAW_UNITS);
    }
    return AmountDelta(static_cast<std::int64_t>(change));
  }
  constexpr std::int64_t rawUnits() const { return m_change; }
  [[nodiscard]] Amount applyTo(Amount balance) const;
  constexpr auto operator<=>(const AmountDelta &) const = default;

private:
  explicit constexpr AmountDelta(std::int64_t change) : m_change(change) {}
  std::int64_t m_change = 0;
};

} // namespace nodo::utils

#endif
