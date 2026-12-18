#include "crypto/Hash256.hpp"
#include "crypto/hash.h"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

using nodo::crypto::Hash256;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

const std::string kAbcHex =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const std::string kEmptyHex =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

void testKnownVectorsAreBinaryDigests() {
  const Hash256 abc = nodo::crypto::sha256(std::string_view("abc"));
  requireCondition(abc.toHex() == kAbcHex, "sha256(abc) mismatch.");
  requireCondition(abc.bytes()[0] == 0xba && abc.bytes()[31] == 0xad,
                   "Hash256 must hold the raw digest bytes.");
  requireCondition(Hash256::size() == 32 && abc.span().size() == 32,
                   "Hash256 must be exactly 32 bytes.");
  requireCondition(
      nodo::crypto::sha256(std::string_view()).toHex() == kEmptyHex,
      "sha256(empty) mismatch.");

  const std::vector<std::uint8_t> bytes = {'a', 'b', 'c'};
  requireCondition(nodo::crypto::sha256(bytes) == abc,
                   "Byte and string inputs must hash identically.");
}

void testCanonicalHexIsTheOnlyAcceptedSpelling() {
  const Hash256 abc = nodo::crypto::sha256(std::string_view("abc"));
  const std::optional<Hash256> parsed = Hash256::fromHex(kAbcHex);
  requireCondition(parsed.has_value() && *parsed == abc,
                   "Canonical hex must round-trip.");

  std::string upper = kAbcHex;
  std::transform(upper.begin(), upper.end(), upper.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  const std::vector<std::string> rejected = {
      "",
      "GENESIS",
      "SNAPSHOT",
      "nil",
      upper,
      kAbcHex.substr(0, 63),
      kAbcHex + "0",
      "0x" + kAbcHex.substr(2),
      " " + kAbcHex.substr(1),
      kAbcHex.substr(0, 63) + "g",
  };
  for (const std::string &text : rejected) {
    requireCondition(!Hash256::fromHex(text).has_value(),
                     "Non-canonical hash text was accepted: '" + text + "'.");
    requireCondition(!Hash256::isCanonicalHex(text),
                     "isCanonicalHex accepted: '" + text + "'.");
  }

  bool threw = false;
  try {
    (void)Hash256::parseHex("GENESIS", "previousHash");
  } catch (const std::invalid_argument &error) {
    threw = std::string(error.what()).find("previousHash") != std::string::npos;
  }
  requireCondition(threw, "parseHex must reject text and name the field.");
}

void testBytesConstructionAndZero() {
  const std::vector<std::uint8_t> thirtyOne(31, 1);
  const std::vector<std::uint8_t> thirtyThree(33, 1);
  const std::vector<std::uint8_t> thirtyTwo(32, 7);
  requireCondition(!Hash256::fromBytes(thirtyOne).has_value() &&
                       !Hash256::fromBytes(thirtyThree).has_value(),
                   "fromBytes must require exactly 32 bytes.");
  const std::optional<Hash256> sevens = Hash256::fromBytes(thirtyTwo);
  requireCondition(
      sevens.has_value() && !sevens->isZero() &&
          sevens->toHex() ==
              "0707070707070707070707070707070707070707070707070707070707070707",
      "fromBytes must copy the raw bytes.");

  const Hash256 defaultValue;
  requireCondition(defaultValue.isZero() && defaultValue == Hash256::zero() &&
                       defaultValue.toHex() == std::string(64, '0'),
                   "Default Hash256 must be the all-zero value.");
}

void testOrderingMatchesCanonicalHexOrdering() {
  std::vector<Hash256> hashes;
  for (int i = 0; i < 64; ++i) {
    hashes.push_back(nodo::crypto::sha256("ordering-" + std::to_string(i)));
  }
  std::vector<Hash256> byBytes = hashes;
  std::sort(byBytes.begin(), byBytes.end());
  std::vector<Hash256> byHex = hashes;
  std::sort(byHex.begin(), byHex.end(), [](const Hash256 &l, const Hash256 &r) {
    return l.toHex() < r.toHex();
  });
  requireCondition(byBytes == byHex,
                   "Byte order must equal canonical hex order so ordered "
                   "containers keep their previous iteration order.");

  std::unordered_set<Hash256> set(hashes.begin(), hashes.end());
  requireCondition(set.size() == hashes.size() &&
                       set.count(hashes.front()) == 1,
                   "Hash256 must be usable as an unordered key.");
}

void testConcatHashesTheExactConcatenation() {
  const Hash256 left = nodo::crypto::sha256(std::string_view("left"));
  const Hash256 right = nodo::crypto::sha256(std::string_view("right"));
  std::vector<std::uint8_t> joined(left.bytes().begin(), left.bytes().end());
  joined.insert(joined.end(), right.bytes().begin(), right.bytes().end());
  requireCondition(joined.size() == 64, "Two digests must join to 64 bytes.");
  requireCondition(
      nodo::crypto::sha256Concat({left.span(), right.span()}) ==
          nodo::crypto::sha256(joined),
      "sha256Concat must hash the raw concatenation.");
  requireCondition(
      nodo::crypto::sha256Concat({left.span(), right.span()}) !=
          nodo::crypto::sha256(left.toHex() + right.toHex()),
      "Binary concatenation must differ from the legacy hex concatenation.");
}

void testCBoundaryFailsClosed() {
  unsigned char out[NODO_HASH_DIGEST_SIZE] = {};
  const unsigned char data[] = {'a', 'b', 'c'};
  requireCondition(nodo_hash_digest(data, 3, out, sizeof(out)) == 1,
                   "Digest of valid input must succeed.");
  requireCondition(Hash256::fromBytes(std::span<const std::uint8_t>(out, 32))
                           ->toHex() == kAbcHex,
                   "C digest must match the SHA-256 vector.");
  requireCondition(nodo_hash_digest(data, 3, nullptr, 32) == 0,
                   "A missing output buffer must fail.");
  requireCondition(nodo_hash_digest(data, 3, out, 31) == 0,
                   "A short output buffer must fail.");
  requireCondition(nodo_hash_digest(nullptr, 5, out, sizeof(out)) == 0,
                   "A null input with a non-zero size must fail.");
  requireCondition(nodo_hash_digest(nullptr, 0, out, sizeof(out)) == 1,
                   "A null empty input is the empty message.");
}

void testTaggedHashSeparatesDomainsAndHashesEveryByte() {
  const std::string withNul("abc\0def", 7);
  const Hash256 tagged = nodo::crypto::taggedHash("TEST", withNul);
  requireCondition(tagged == nodo::crypto::sha256("NODO/V1/TEST" +
                                                  std::string(1, '\0') + withNul),
                   "H(domain, bytes) must follow the ADR 0008 rule.");
  requireCondition(tagged != nodo::crypto::taggedHash("TEST", "abc"),
                   "A NUL byte must not end the preimage.");
  requireCondition(tagged != nodo::crypto::taggedHash("TEST2", withNul),
                   "Domains must separate equal inputs.");
  for (const std::string &domain :
       {std::string(), std::string(65, 'A'), std::string("A\nB"),
        std::string("A\0B", 3)}) {
    bool threw = false;
    try {
      (void)nodo::crypto::taggedHash(domain, "abc");
    } catch (const std::invalid_argument &) {
      threw = true;
    }
    requireCondition(threw, "An invalid hash domain must be refused.");
  }
  requireCondition(tagged.toBytes().size() == 32 &&
                       tagged.toHex() != tagged.toBytes(),
                   "toBytes() gives the raw digest.");
}

void testCanonicalFixedWidthHashField() {
  const Hash256 abc = nodo::crypto::sha256(std::string_view("abc"));
  nodo::serialization::CanonicalWriter writer;
  writer.writeHash(abc);
  requireCondition(writer.bytes().size() == 32,
                   "writeHash must write 32 raw bytes and no length prefix.");
  nodo::serialization::CanonicalReader reader(writer.bytes());
  requireCondition(reader.readHash() == abc && reader.fullyConsumed(),
                   "readHash must round-trip writeHash.");

  nodo::serialization::CanonicalReader truncated(
      std::vector<unsigned char>(31, 0));
  bool threw = false;
  try {
    (void)truncated.readHash();
  } catch (const std::exception &) {
    threw = true;
  }
  requireCondition(threw, "A truncated hash field must be rejected.");
}

} // namespace

int main() {
  try {
    testKnownVectorsAreBinaryDigests();
    testCanonicalHexIsTheOnlyAcceptedSpelling();
    testBytesConstructionAndZero();
    testOrderingMatchesCanonicalHexOrdering();
    testConcatHashesTheExactConcatenation();
    testCBoundaryFailsClosed();
    testTaggedHashSeparatesDomainsAndHashesEveryByte();
    testCanonicalFixedWidthHashField();
    std::cout << "Hash256 tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Hash256 tests failed: " << error.what() << "\n";
    return 1;
  }
}
