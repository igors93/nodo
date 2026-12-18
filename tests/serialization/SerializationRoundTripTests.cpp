#include "../common/HashTestSupport.hpp"
#include "economics/MintRecord.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::economics::MintReason;
using nodo::economics::MintRecord;
using nodo::test::testHash;
using nodo::utils::Amount;

constexpr std::int64_t kTestTimestamp = 1700000000;

void requireCondition(bool condition, const std::string &failureMessage) {
  if (!condition) {
    throw std::runtime_error(failureMessage);
  }
}

void requireRejected(const std::string &bytes, const std::string &message) {
  bool rejected = false;
  try {
    (void)MintRecord::decode(bytes);
  } catch (const std::exception &) {
    rejected = true;
  }
  requireCondition(rejected, message);
}

MintRecord sampleMint() {
  return MintRecord(testHash("mint_test_codec_001"), testHash("auth_test_001"),
                    "igor", Amount::fromNodo(1000),
                    MintReason::GENESIS_ALLOCATION, 0, 0, testHash("genesis"),
                    kTestTimestamp);
}

void testMintRecordRoundTrip() {
  const MintRecord original = sampleMint();
  const std::string bytes = original.encode();
  const MintRecord rebuilt = MintRecord::decode(bytes);
  requireCondition(rebuilt.isValid(), "the decoded mint record is invalid");
  requireCondition(rebuilt.encode() == bytes, "re-encoding changed the bytes");
  requireCondition(rebuilt.id() == original.id() &&
                       rebuilt.authorizationId() == original.authorizationId() &&
                       rebuilt.sourceBlockHash() == original.sourceBlockHash(),
                   "identifiers must survive as 32 raw bytes");
  requireCondition(bytes.find(original.id().toBytes()) != std::string::npos &&
                       bytes.find(original.id().toHex()) == std::string::npos,
                   "identifiers are stored raw, never as hex");
}

void testMintRecordRejectsNonCanonicalBytes() {
  const std::string bytes = sampleMint().encode();
  requireRejected("", "empty input");
  requireRejected(bytes + std::string(1, '\0'), "trailing bytes");
  for (std::size_t size = 0; size < bytes.size(); ++size) {
    requireRejected(bytes.substr(0, size), "a truncated record");
  }

  // Every other version or kind is another format.
  std::string otherVersion = bytes;
  otherVersion[5] = 1;
  requireRejected(otherVersion, "a record with the v1 version number");
  std::string otherKind = bytes;
  otherKind[7] = static_cast<char>(otherKind[7] + 1);
  requireRejected(otherKind, "a record with another object kind");
}

void testMintRecordRejectsNegativeAmount() {
  std::string bytes = sampleMint().encode();
  nodo::serialization::CanonicalWriter amount;
  amount.writeInt64(Amount::fromNodo(1000).rawUnits());
  nodo::serialization::CanonicalWriter negative;
  negative.writeInt64(-1);
  const std::size_t position = bytes.find(amount.byteString());
  requireCondition(position != std::string::npos, "fixture has its amount");
  bytes.replace(position, 8, negative.byteString());
  requireRejected(bytes, "a mint record with a negative amount");
}

void testLegacyTextIsRejected() {
  requireRejected("MintRecord{id=mint_test_codec_001;authorizationId=auth_test_001;"
                  "recipient=igor;amountRaw=100000000000;"
                  "reason=GENESIS_ALLOCATION;epoch=0;sourceBlockIndex=0;"
                  "sourceBlockHash=GENESIS;timestamp=1700000000}",
                  "the nodo/0.11 text form has no decoder");
}

} // namespace

int main() {
  try {
    testMintRecordRoundTrip();
    testMintRecordRejectsNonCanonicalBytes();
    testMintRecordRejectsNegativeAmount();
    testLegacyTextIsRejected();

    std::cout << "Nodo serialization round-trip tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo serialization round-trip tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
