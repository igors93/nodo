#ifndef NODO_CRYPTO_HASH256_HPP
#define NODO_CRYPTO_HASH256_HPP

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace nodo::crypto {

/*
 * Hash256 is the fixed 32-byte binary value of a SHA-256 digest.
 *
 * Every block ID, parent link, transaction and record ID, Merkle node and
 * protocol root is held, compared, ordered and combined as these 32 raw
 * bytes. Hexadecimal is only a textual rendering for external interfaces
 * (the nodo/0.x text serializations, files, peer messages, JSON-RPC, CLI and
 * logs) and must be produced with toHex() and read back with fromHex() or
 * parseHex().
 *
 * The textual form is canonical: exactly 64 lowercase hexadecimal digits.
 * Upper-case, short, long, prefixed or padded spellings are rejected, so a
 * hash has exactly one accepted spelling and text records cannot be made
 * malleable through alternative encodings of the same digest.
 *
 * Byte-wise ordering equals the ordering of the canonical spelling, so
 * ordered containers keyed by Hash256 keep the iteration order the former
 * hex-string keys had.
 *
 * A default-constructed Hash256 is the all-zero value. Protocol v1 uses the
 * all-zero value only as the committed parent ID of genesis (ADR 0005); it is
 * never used to signal an absent or special hash. Optional hashes are
 * modelled with std::optional<Hash256> and special parents with a typed
 * kind (see core::BlockParent).
 */
class Hash256 {
public:
  static constexpr std::size_t SIZE = 32;
  static constexpr std::size_t HEX_SIZE = SIZE * 2;
  using Bytes = std::array<std::uint8_t, SIZE>;

  constexpr Hash256() noexcept = default;
  constexpr explicit Hash256(const Bytes &bytes) noexcept : m_bytes(bytes) {}

  static constexpr Hash256 zero() noexcept { return Hash256(); }

  // Exactly SIZE bytes, or nullopt.
  static std::optional<Hash256>
  fromBytes(std::span<const std::uint8_t> bytes) noexcept;

  // Canonical spelling only (64 lowercase hex digits), or nullopt.
  static std::optional<Hash256> fromHex(std::string_view hex) noexcept;

  // Canonical spelling only. Throws std::invalid_argument naming fieldName.
  static Hash256 parseHex(std::string_view hex,
                          std::string_view fieldName = "hash");

  static bool isCanonicalHex(std::string_view hex) noexcept;

  const Bytes &bytes() const noexcept { return m_bytes; }
  const std::uint8_t *data() const noexcept { return m_bytes.data(); }
  static constexpr std::size_t size() noexcept { return SIZE; }
  std::span<const std::uint8_t, SIZE> span() const noexcept {
    return std::span<const std::uint8_t, SIZE>(m_bytes);
  }

  bool isZero() const noexcept;

  // The 32 raw bytes as a byte string, for fields that hold bytes.
  std::string toBytes() const;

  // Canonical textual rendering for external interfaces.
  std::string toHex() const;

  friend constexpr bool operator==(const Hash256 &,
                                   const Hash256 &) noexcept = default;
  friend constexpr std::strong_ordering
  operator<=>(const Hash256 &, const Hash256 &) noexcept = default;

private:
  Bytes m_bytes{};
};

/*
 * SHA-256 over raw bytes. Hashing failures are never silent: a failure of
 * the underlying provider throws std::runtime_error and no digest is
 * produced.
 */
Hash256 sha256(std::span<const std::uint8_t> bytes);
Hash256 sha256(std::string_view bytes);

/*
 * SHA-256 over the concatenation of parts, without building an
 * intermediate buffer. Used for domain-separated binary preimages such as
 * prefix || left || right.
 */
Hash256 sha256Concat(
    std::initializer_list<std::span<const std::uint8_t>> parts);

/*
 * The protocol hash rule of ADR 0008:
 *   H(domain, bytes) = SHA-256("NODO/V1/" || domain || 0x00 || bytes)
 * Every protocol commitment, identifier and signed digest uses it. `domain` is
 * 1..64 printable ASCII characters and is fixed per purpose, so two purposes
 * never share a preimage. Throws std::invalid_argument for any other domain.
 */
Hash256 taggedHash(std::string_view domain,
                   std::span<const std::uint8_t> bytes);
Hash256 taggedHash(std::string_view domain, std::string_view bytes);
// The same digest over bytes held in several places, without joining them.
Hash256 taggedHash(std::string_view domain,
                   std::initializer_list<std::string_view> parts);

} // namespace nodo::crypto

template <> struct std::hash<nodo::crypto::Hash256> {
  std::size_t operator()(const nodo::crypto::Hash256 &value) const noexcept;
};

#endif
