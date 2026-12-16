#ifndef NODO_TESTS_COMMON_HASH_TEST_SUPPORT_HPP
#define NODO_TESTS_COMMON_HASH_TEST_SUPPORT_HPP

#include "crypto/Hash256.hpp"

#include <string>
#include <string_view>

namespace nodo::test {

// A distinct, deterministic 32-byte hash for a test label. Tests use it where
// they previously wrote placeholder hash strings such as "block-hash-a":
// different labels give different hashes, and no label can produce a
// non-canonical or sentinel value.
inline crypto::Hash256 testHash(std::string_view label) {
  return crypto::sha256(label);
}

// Canonical text of testHash(label), for textual records (for example a mint
// record's source block reference) that must name the same block.
inline std::string testHashText(std::string_view label) {
  return testHash(label).toHex();
}

// A hash spelled as canonical hex in the test source (for example a fixed
// "aaaa..." fixture). Throws if the spelling is not canonical.
inline crypto::Hash256 hexHash(std::string_view canonicalHex) {
  return crypto::Hash256::parseHex(canonicalHex, "test hash");
}

// The hash whose canonical hex is 64 copies of one hex digit.
inline crypto::Hash256 repeatedHash(char hexDigit) {
  return hexHash(std::string(crypto::Hash256::HEX_SIZE, hexDigit));
}

} // namespace nodo::test

#endif
