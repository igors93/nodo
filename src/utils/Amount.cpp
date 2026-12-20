#include "utils/Amount.hpp"

#include <charconv>

namespace nodo::utils {

Amount Amount::parseRawUnits(std::string_view text) {
  if (text.empty() || (text.size() > 1 && text.front() == '0'))
    throw std::invalid_argument("Noncanonical monetary value.");
  std::uint64_t value = 0;
  const auto end = text.data() + text.size();
  const auto [next, error] = std::from_chars(text.data(), end, value);
  if (error != std::errc{} || next != end || value > MAX_RAW_UNITS)
    throw std::invalid_argument("Invalid monetary value.");
  return Amount(value);
}

std::string Amount::toString() const {
  const auto fraction = std::to_string(m_rawUnits % UNITS_PER_NODO);
  return std::to_string(m_rawUnits / UNITS_PER_NODO) + "." +
         std::string(8 - fraction.size(), '0') + fraction + " NODO";
}

std::optional<Amount> Amount::tryAdd(Amount other) const noexcept {
  if (other.m_rawUnits > MAX_RAW_UNITS - m_rawUnits) return std::nullopt;
  return Amount(m_rawUnits + other.m_rawUnits);
}

std::optional<Amount> Amount::trySubtract(Amount other) const noexcept {
  if (other > *this) return std::nullopt;
  return Amount(m_rawUnits - other.m_rawUnits);
}

Amount Amount::operator+(Amount other) const {
  if (const auto sum = tryAdd(other)) return *sum;
  throw std::overflow_error("Amount addition overflow.");
}

Amount Amount::operator-(Amount other) const {
  if (const auto difference = trySubtract(other)) return *difference;
  throw std::underflow_error("Amount subtraction would create a negative value.");
}

Amount AmountDelta::applyTo(Amount balance) const {
  return m_change < 0 ? balance - Amount(-m_change) : balance + Amount(m_change);
}

} // namespace nodo::utils
