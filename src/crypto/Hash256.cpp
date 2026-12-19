#include "crypto/Hash256.hpp"

#include "crypto/hash.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace nodo::crypto {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

int lowerHexValue(char digit) noexcept {
  if (digit >= '0' && digit <= '9') {
    return digit - '0';
  }
  if (digit >= 'a' && digit <= 'f') {
    return digit - 'a' + 10;
  }
  return -1;
}

Hash256 digestParts(const unsigned char *const *parts,
                    const unsigned long long *sizes, unsigned int count) {
  Hash256::Bytes digest{};
  if (nodo_hash_digest_parts(parts, sizes, count, digest.data(),
                             static_cast<unsigned int>(digest.size())) != 1) {
    throw std::runtime_error("SHA-256 calculation failed.");
  }
  return Hash256(digest);
}

} // namespace

std::optional<Hash256>
Hash256::fromBytes(std::span<const std::uint8_t> bytes) noexcept {
  if (bytes.size() != SIZE) {
    return std::nullopt;
  }
  Bytes value{};
  std::copy(bytes.begin(), bytes.end(), value.begin());
  return Hash256(value);
}

bool Hash256::isCanonicalHex(std::string_view hex) noexcept {
  return hex.size() == HEX_SIZE &&
         std::all_of(hex.begin(), hex.end(),
                     [](char digit) { return lowerHexValue(digit) >= 0; });
}

std::optional<Hash256> Hash256::fromHex(std::string_view hex) noexcept {
  if (!isCanonicalHex(hex)) {
    return std::nullopt;
  }
  Bytes value{};
  for (std::size_t index = 0; index < SIZE; ++index) {
    value[index] = static_cast<std::uint8_t>(
        (lowerHexValue(hex[index * 2]) << 4) | lowerHexValue(hex[index * 2 + 1]));
  }
  return Hash256(value);
}

Hash256 Hash256::parseHex(std::string_view hex, std::string_view fieldName) {
  const std::optional<Hash256> parsed = fromHex(hex);
  if (!parsed.has_value()) {
    throw std::invalid_argument(
        "Field '" + std::string(fieldName) +
        "' is not a canonical 32-byte hash (64 lowercase hex digits).");
  }
  return *parsed;
}

bool Hash256::isZero() const noexcept {
  return std::all_of(m_bytes.begin(), m_bytes.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

std::string Hash256::toBytes() const {
  return std::string(m_bytes.begin(), m_bytes.end());
}

std::string Hash256::toHex() const {
  std::string hex(HEX_SIZE, '0');
  for (std::size_t index = 0; index < SIZE; ++index) {
    hex[index * 2] = kHexDigits[m_bytes[index] >> 4];
    hex[index * 2 + 1] = kHexDigits[m_bytes[index] & 0x0f];
  }
  return hex;
}

Hash256 sha256(std::span<const std::uint8_t> bytes) {
  const unsigned char *parts[1] = {bytes.data()};
  const unsigned long long sizes[1] = {
      static_cast<unsigned long long>(bytes.size())};
  return digestParts(parts, sizes, 1U);
}

Hash256 sha256(std::string_view bytes) {
  return sha256(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()));
}

Hash256 sha256Concat(
    std::initializer_list<std::span<const std::uint8_t>> parts) {
  std::vector<const unsigned char *> pointers;
  std::vector<unsigned long long> sizes;
  pointers.reserve(parts.size());
  sizes.reserve(parts.size());
  for (const std::span<const std::uint8_t> part : parts) {
    pointers.push_back(part.data());
    sizes.push_back(static_cast<unsigned long long>(part.size()));
  }
  return digestParts(pointers.data(), sizes.data(),
                     static_cast<unsigned int>(pointers.size()));
}

Hash256 taggedHash(std::string_view domain,
                   std::initializer_list<std::string_view> parts) {
  if (domain.empty() || domain.size() > 64 ||
      !std::all_of(domain.begin(), domain.end(), [](unsigned char character) {
        return character >= 0x21 && character <= 0x7e;
      })) {
    throw std::invalid_argument("Invalid hash domain.");
  }
  constexpr std::string_view kPrefix = "NODO/V1/";
  constexpr std::string_view kSeparator("\0", 1);
  std::vector<const unsigned char *> pointers;
  std::vector<unsigned long long> sizes;
  pointers.reserve(parts.size() + 3);
  sizes.reserve(parts.size() + 3);
  const auto append = [&](std::string_view part) {
    pointers.push_back(reinterpret_cast<const unsigned char *>(part.data()));
    sizes.push_back(static_cast<unsigned long long>(part.size()));
  };
  append(kPrefix);
  append(domain);
  append(kSeparator);
  for (const std::string_view part : parts) {
    append(part);
  }
  return digestParts(pointers.data(), sizes.data(),
                     static_cast<unsigned int>(pointers.size()));
}

Hash256 taggedHash(std::string_view domain, std::string_view bytes) {
  return taggedHash(domain, {bytes});
}

Hash256 taggedHash(std::string_view domain,
                   std::span<const std::uint8_t> bytes) {
  return taggedHash(domain, std::string_view(
                                reinterpret_cast<const char *>(bytes.data()),
                                bytes.size()));
}

} // namespace nodo::crypto

std::size_t std::hash<nodo::crypto::Hash256>::operator()(
    const nodo::crypto::Hash256 &value) const noexcept {
  // The value is already a uniformly distributed digest; its leading bytes
  // are a sufficient bucket key.
  std::size_t key = 0;
  std::memcpy(&key, value.data(), sizeof(key));
  return key;
}
