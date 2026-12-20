#pragma once

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace nodo::storage::detail {

inline void putU32LE(std::uint8_t *dst, std::uint32_t v) noexcept {
  dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
  dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
  dst[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFU);
  dst[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFU);
}

inline void putU64LE(std::uint8_t *dst, std::uint64_t v) noexcept {
  for (std::size_t i = 0; i < 8; ++i) {
    dst[i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xFFU);
  }
}

inline std::uint32_t getU32LE(const std::uint8_t *src) noexcept {
  return static_cast<std::uint32_t>(src[0]) |
         (static_cast<std::uint32_t>(src[1]) << 8) |
         (static_cast<std::uint32_t>(src[2]) << 16) |
         (static_cast<std::uint32_t>(src[3]) << 24);
}

inline std::uint64_t getU64LE(const std::uint8_t *src) noexcept {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    v |= static_cast<std::uint64_t>(src[i]) << (i * 8);
  }
  return v;
}

inline std::uint64_t fnv1a64(const std::uint8_t *data, std::size_t len,
                             std::uint64_t seed = 14695981039346656037ULL) noexcept {
  std::uint64_t hash = seed;
  for (std::size_t i = 0; i < len; ++i) {
    hash ^= static_cast<std::uint64_t>(data[i]);
    hash *= 1099511628211ULL;
  }
  return hash;
}

inline crypto::Hash256 readHashBytes(const std::uint8_t *src) {
  crypto::Hash256::Bytes bytes{};
  std::memcpy(bytes.data(), src, crypto::Hash256::SIZE);
  return crypto::Hash256(bytes);
}

} // namespace nodo::storage::detail
