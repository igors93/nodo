#include "config/GenesisDocumentCodec.hpp"

#include "config/GenesisRegistry.hpp"
#include "storage/AtomicFile.hpp"

#include "../common/TestnetCandidateGenesisFixture.hpp"

#include <cassert>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace {

using nodo::config::GenesisConfig;
using nodo::config::GenesisDocumentCodec;

std::string replaceOnce(std::string text, const std::string &from,
                        const std::string &to) {
  const std::size_t position = text.find(from);
  assert(position != std::string::npos);
  text.replace(position, from.size(), to);
  return text;
}

std::string lineValue(const std::string &text, const std::string &key) {
  const std::string prefix = "\n" + key + "=";
  const std::size_t start = text.find(prefix);
  assert(start != std::string::npos);
  const std::size_t valueStart = start + prefix.size();
  return text.substr(valueStart, text.find('\n', valueStart) - valueStart);
}

std::string replaceValue(const std::string &text, const std::string &key,
                         const std::string &value) {
  return replaceOnce(text, "\n" + key + "=" + lineValue(text, key) + "\n",
                     "\n" + key + "=" + value + "\n");
}

std::string removeLine(const std::string &text, const std::string &key) {
  return replaceOnce(text, "\n" + key + "=" + lineValue(text, key) + "\n",
                     "\n");
}

void requireRejected(const std::string &contents,
                     const std::string &expectedFragment) {
  try {
    (void)GenesisDocumentCodec::decode(contents);
  } catch (const std::invalid_argument &error) {
    assert(std::string(error.what()).find(expectedFragment) !=
           std::string::npos);
    return;
  }
  assert(false && "decode should have rejected the document");
}

std::string validDocument() {
  return GenesisDocumentCodec::encode(
      nodo::tests::testnetCandidateTestGenesis());
}

void testRoundTripPreservesGenesisIdentity() {
  const GenesisConfig original = nodo::tests::testnetCandidateTestGenesis();
  const std::string encoded = GenesisDocumentCodec::encode(original);
  const GenesisConfig decoded = GenesisDocumentCodec::decode(encoded);

  assert(decoded.deterministicId() == original.deterministicId());
  assert(GenesisDocumentCodec::encode(decoded) == encoded);
  assert(encoded.rfind(GenesisDocumentCodec::VERSION, 0) == 0);
}

// Network parameters come from the code profile, never from the document.
void testDocumentCarriesNoNetworkParameters() {
  const std::string encoded = validDocument();
  assert(encoded.find("quorum") == std::string::npos);
  assert(encoded.find("minimumFee") == std::string::npos);
  assert(encoded.find("network=testnet-candidate\n") != std::string::npos);
}

void testBuiltInGenesisRoundTrips() {
  const GenesisConfig localnet =
      nodo::config::GenesisRegistry::get("localnet").genesis();
  const GenesisConfig decoded =
      GenesisDocumentCodec::decode(GenesisDocumentCodec::encode(localnet));
  assert(decoded.deterministicId() == localnet.deterministicId());
}

void testWindowsLineEndingsAccepted() {
  std::string crlf;
  for (const char character : validDocument()) {
    if (character == '\n') {
      crlf += "\r\n";
    } else {
      crlf += character;
    }
  }
  assert(GenesisDocumentCodec::decode(crlf).deterministicId() ==
         nodo::tests::testnetCandidateTestGenesis().deterministicId());
}

void testRejectsWrongVersion() {
  requireRejected(replaceOnce(validDocument(), GenesisDocumentCodec::VERSION,
                              "NODO_GENESIS_DOCUMENT_V0"),
                  "Unsupported key-value file version");
}

void testRejectsUnknownField() {
  requireRejected(validDocument() + "quorumThresholdNumerator=1\n",
                  "Unknown key-value field");
}

void testRejectsMissingField() {
  requireRejected(removeLine(validDocument(), "validator.2.publicKey"),
                  "validator.2.publicKey");
  requireRejected(removeLine(validDocument(), "validator.2.proofOfPossession"),
                  "validator.2.proofOfPossession");
}

void testRejectsInvalidPossessionProof() {
  const std::string document = validDocument();
  requireRejected(replaceValue(document, "validator.0.proofOfPossession",
                               lineValue(document, "validator.1.proofOfPossession")),
                  "invalid");
  std::string tampered = lineValue(document, "validator.0.proofOfPossession");
  tampered[10] = tampered[10] == '0' ? '1' : '0';
  requireRejected(replaceValue(document, "validator.0.proofOfPossession", tampered),
                  "invalid");
}

void testRejectsChainIdMismatch() {
  requireRejected(replaceValue(validDocument(), "chainId", "nodo-forged-1"),
                  "chain id");
}

void testRejectsProtocolVersionMismatch() {
  requireRejected(
      replaceValue(validDocument(), "protocolVersion", "nodo/9.9"),
      "protocol version");
}

void testRejectsMainnetAndUnknownNetworks() {
  requireRejected(replaceValue(validDocument(), "network", "mainnet"),
                  "unsupported network");
  requireRejected(replaceValue(validDocument(), "network", "fantasy"),
                  "unsupported network");
}

void testRejectsNonCanonicalPublicKey() {
  const std::string document = validDocument();
  std::string upper = lineValue(document, "validator.0.publicKey");
  for (char &character : upper) {
    if (character >= 'a' && character <= 'f') {
      character = static_cast<char>(character - 'a' + 'A');
    }
  }
  requireRejected(replaceValue(document, "validator.0.publicKey", upper),
                  "lowercase hex");
  requireRejected(replaceValue(document, "validator.0.publicKey", "abcd"),
                  "48-byte");
}

void testRejectsNonBlsValidatorAlgorithm() {
  requireRejected(replaceValue(validDocument(), "validator.0.algorithm",
                               "CLASSIC_ED25519"),
                  "BLS12_381");
}

void testRejectsBadAddressChecksum() {
  const std::string document = validDocument();
  std::string owner = lineValue(document, "validator.1.ownerAddress");
  owner.back() = owner.back() == '0' ? '1' : '0';
  requireRejected(replaceValue(document, "validator.1.ownerAddress", owner),
                  "not a valid Nodo address");
}

void testRejectsDuplicateValidator() {
  const std::string document = validDocument();
  const std::string duplicate = replaceValue(
      replaceValue(document, "validator.3.publicKey",
                   lineValue(document, "validator.0.publicKey")),
      "validator.3.proofOfPossession",
      lineValue(document, "validator.0.proofOfPossession"));
  requireRejected(duplicate,
                  "duplicates an earlier validator");
}

void testRejectsTooFewValidators() {
  std::string document = validDocument();
  for (const char *name : {"algorithm", "publicKey", "proofOfPossession", "activationEpoch",
                           "stakeRaw", "stakeLotId", "stakeLotOwner", "stakeLotValidator",
                           "stakeLotAmountRaw", "metadataHash", "ownerAddress"}) {
    document = removeLine(document, std::string("validator.3.") + name);
  }
  document = replaceValue(document, "validatorCount", "3");
  requireRejected(document, "at least 4 are required");
}

void testWeightOnlyGenesisIsHistorical() {
  const auto file = std::filesystem::path(NODO_TEST_SPEC_DIRECTORY).parent_path().parent_path() /
                    "tests/fixtures/storage/schema-4/genesis.nodo";
  const auto original = nodo::storage::AtomicFile::readTextFile(file);
  const auto pin = nodo::crypto::Hash256::parseHex(
      "68ab3d70b3f42ff514aa3f4ccbebfed8cf4d4b6884872b50b4c079f7e1c265d1");
  const auto legacy = GenesisDocumentCodec::decodeHistorical(original, pin);
  const auto &old = legacy.bootstrapValidators().front();
  assert(old.isHistorical() && old.historicalWeight() == 1 && old.stakeLot().id.isZero());
  assert(legacy.initialSupply().rawUnits() == 1'000'000'000'000);
  assert(GenesisDocumentCodec::encode(legacy) == original);
  requireRejected(original, "Unsupported key-value file version");

  const auto current = nodo::config::GenesisRegistry::get("localnet").genesis();
  const auto &fresh = current.bootstrapValidators().front();
  assert(fresh.validatorAddress() == old.validatorAddress());
  assert(!fresh.isHistorical() && fresh.stakeRaw() == 1'000'000);
  assert(current.initialSupply() == legacy.initialSupply() + fresh.stakeLot().amount);
  assert(current.deterministicId() != pin);
  const GenesisConfig mixed(current.networkParameters(), current.genesisTimestamp(),
                            {old}, current.genesisAccounts(), current.genesisMemo());
  assert(!mixed.isValid() && !nodo::config::GenesisBuilder::build(mixed).built());
  try {
    (void)GenesisDocumentCodec::encode(mixed);
    assert(false && "Historical voting weights must never become current allocations");
  } catch (const std::invalid_argument &) {
  }
}

void testRequiresCanonicalLockedAllocation() {
  const auto doc = validDocument();
  assert(doc.find("bootstrapWeight=") == std::string::npos);
  for (const char *name : {"stakeRaw", "stakeLotId", "stakeLotOwner", "stakeLotValidator",
                           "stakeLotAmountRaw", "ownerAddress"}) {
    const auto key = std::string("validator.0.") + name;
    requireRejected(removeLine(doc, key), key);
  }
  requireRejected(replaceOnce(doc, GenesisDocumentCodec::VERSION,
                               GenesisDocumentCodec::HISTORICAL_VERSION),
                  "Unsupported key-value file version");
  requireRejected(doc + "validator.0.bootstrapWeight=1\n", "Unknown key-value field");
  requireRejected(replaceValue(doc, "validator.0.stakeRaw", "-1"), "unsigned integer");
  requireRejected(replaceValue(doc, "validator.0.stakeRaw", "01000000"), "leading zeros");
  requireRejected(replaceValue(doc, "validator.0.stakeLotAmountRaw", "9223372036854775808"),
                  "exceeds its maximum");
  requireRejected(replaceValue(doc, "validator.0.stakeLotId", std::string(64, 'A')),
                  "canonical 32-byte hash");
  requireRejected(replaceValue(doc, "validator.0.stakeLotId", std::string(64, '0')), "invalid");
  requireRejected(replaceValue(doc, "validator.2.stakeLotId",
                               lineValue(doc, "validator.0.stakeLotId")), "duplicates");
  requireRejected(replaceValue(doc, "validator.0.stakeLotAmountRaw", "1"), "invalid");
  requireRejected(replaceValue(doc, "validator.0.stakeRaw", "1000001"), "invalid");
  for (const char *name : {"stakeLotOwner", "stakeLotValidator", "ownerAddress"}) {
    requireRejected(replaceValue(doc, std::string("validator.0.") + name,
                                 lineValue(doc, std::string("validator.1.") + name)), "invalid");
  }
  requireRejected(replaceValue(doc, "account.0.balanceRaw", "9223372036854775807"),
                  "does not describe a valid genesis");
}

void testRejectsMalformedNumbers() {
  requireRejected(
      replaceValue(validDocument(), "account.0.balanceRaw", "-5"),
      "not an unsigned integer");
  requireRejected(replaceValue(validDocument(), "genesisTimestamp", "01"),
                  "leading zeros");
  requireRejected(replaceValue(validDocument(), "validatorCount", "1001"),
                  "exceeds its maximum");
}

void testRejectsZeroTimestamp() {
  requireRejected(replaceValue(validDocument(), "genesisTimestamp", "0"),
                  "does not describe a valid genesis");
}

} // namespace

int main() {
  testRoundTripPreservesGenesisIdentity();
  testDocumentCarriesNoNetworkParameters();
  testBuiltInGenesisRoundTrips();
  testWindowsLineEndingsAccepted();
  testRejectsWrongVersion();
  testRejectsUnknownField();
  testRejectsMissingField();
  testRejectsInvalidPossessionProof();
  testRejectsChainIdMismatch();
  testRejectsProtocolVersionMismatch();
  testRejectsMainnetAndUnknownNetworks();
  testRejectsNonCanonicalPublicKey();
  testRejectsNonBlsValidatorAlgorithm();
  testRejectsBadAddressChecksum();
  testRejectsDuplicateValidator();
  testRejectsTooFewValidators();
  testWeightOnlyGenesisIsHistorical();
  testRequiresCanonicalLockedAllocation();
  testRejectsMalformedNumbers();
  testRejectsZeroTimestamp();
  return 0;
}
