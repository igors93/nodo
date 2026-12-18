#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "../common/VectorFile.hpp"

#include "consensus/ValidatorVoteRecord.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "core/MerkleTree.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/SigningDomain.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "p2p/NetworkEnvelope.hpp"
#include "serialization/ObjectCodec.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <vector>

// Checks the nodo/0.x runtime encoding (ADR 0016) against
// docs/spec/runtime-profile-vectors.json, which is generated without any C++
// code, and against the parts of the v1 vectors the runtime shares.
namespace {

using namespace nodo;
using test::require;
using test::testHash;
using test::VectorFile;
using test::VectorRecord;

constexpr std::int64_t kTime = 1900000000;

std::string raw(const VectorRecord &vector, const std::string &field) {
  const test::Bytes bytes = vector.bytes(field);
  return std::string(bytes.begin(), bytes.end());
}

core::MerkleKind merkleKind(const std::string &name) {
  if (name == "record") {
    return core::MerkleKind::RECORD;
  }
  return name == "receipt" ? core::MerkleKind::RECEIPT
                           : core::MerkleKind::STATE_DOMAIN;
}

std::vector<std::string> elementsOf(const VectorRecord &vector) {
  std::vector<std::string> elements;
  for (const std::string &hex : vector.lists.at("elements_hex")) {
    const test::Bytes bytes = hex.empty() ? test::Bytes{} : crypto::hexDecode(hex);
    elements.emplace_back(bytes.begin(), bytes.end());
  }
  return elements;
}

bool decodes(const std::function<void()> &decode) {
  try {
    decode();
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

// The runtime hash and Merkle code must satisfy the published v1 vectors.
void testSharedRulesMatchV1Vectors() {
  const VectorFile v1(test::readSpecFile("v1-conformance-vectors.json"));
  for (const VectorRecord &vector : v1.section("hashes", 7)) {
    require(crypto::taggedHash(vector.text("domain"), raw(vector, "input_hex"))
                    .toHex() == vector.text("digest_hex"),
            "v1 domain hash " + vector.text("domain"));
  }
  std::size_t receipts = 0;
  for (const VectorRecord &vector : v1.section("merkle_roots", 8)) {
    if (vector.text("kind") == "receipt") {
      require(core::MerkleTree::buildRoot(core::MerkleKind::RECEIPT,
                                          elementsOf(vector))
                      .toHex() == vector.text("root_hex"),
              "v1 receipt root");
      ++receipts;
    }
  }
  require(receipts > 0, "the v1 vectors have a receipt root");
}

struct Samples {
  std::string sender;
  std::string recipient;
  std::map<std::string, std::string> bytes;
  std::map<std::string, crypto::Hash256> ids;
  std::map<std::string, std::string> preimages;
  std::map<std::string, crypto::Hash256> digests;
};

Samples buildSamples(const VectorFile &file) {
  Samples samples;
  std::vector<std::string> addresses;
  for (const VectorRecord &vector : file.section("accounts", 2)) {
    const crypto::PublicKey key(crypto::CryptoAlgorithm::CLASSIC_ED25519,
                                vector.text("public_key_hex"));
    const crypto::Address address =
        crypto::AddressDerivation::deriveFromPublicKey(key);
    require(address.value() == vector.text("address"), "derived address");
    const auto payload = address.payload();
    require(payload.has_value() &&
                crypto::hexEncode(payload->data(), payload->size()) ==
                    vector.text("payload_hex"),
            "address payload");
    addresses.push_back(address.value());
  }
  samples.sender = addresses[0];
  samples.recipient = addresses[1];
  const auto amount = [](std::int64_t units) {
    return utils::Amount::fromRawUnits(units);
  };

  core::Transaction transfer(
      core::TransactionType::TRANSFER, samples.sender, samples.recipient,
      amount(1000), amount(25), 7, kTime,
      std::vector<crypto::Hash256>{testHash("lot-a"), testHash("lot-b")});
  transfer.withChainId("nodo-localnet-1");
  const core::GovernanceVotePayload choice(
      testHash("proposal"), samples.sender, core::GovernanceVoteChoice::YES);
  core::Transaction vote(core::TransactionType::GOVERNANCE_VOTE, samples.sender,
                         testHash("proposal").toHex(), amount(0), amount(25), 7,
                         kTime, choice.encode());
  vote.withChainId("nodo-localnet-1");

  const economics::ValidationWorkRecord work(
      "validator-a", 3, economics::ValidationWorkType::VALIDATE_BLOCK,
      economics::ValidationWorkResult::ACCEPTED, testHash("target"),
      testHash("evidence"), 2, kTime);
  const economics::MintRecord mint(
      testHash("mint"), testHash("authorization"), samples.recipient,
      amount(5000), economics::MintReason::GENESIS_ALLOCATION, 1, 9,
      testHash("source-block"), kTime);
  const core::LedgerRecord workRecord =
      core::LedgerRecord::fromValidationWorkRecord(work, kTime);
  const core::LedgerRecord mintRecord =
      core::LedgerRecord::fromMintRecord(mint, kTime);
  const core::Block block(1, testHash("parent"), {workRecord, mintRecord},
                          kTime, testHash("state"), testHash("receipts"));
  const p2p::NetworkEnvelope envelope(
      "localnet", "nodo-localnet-1", "nodo/0.13", p2p::NetworkMessageType::PING,
      "node-a", kTime, 60, std::string("\0payload\xff", 9));

  const crypto::PublicKey fixtureKey = crypto::PublicKey::fromMaterialBytes(
      crypto::CryptoAlgorithm::BLS12_381, test::Bytes(48, 0x8a));
  crypto::SignatureBundle fixtureSignature;
  fixtureSignature.addSignature(crypto::Signature(
      crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1, crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL,
      crypto::CryptoAlgorithm::BLS12_381, fixtureKey, crypto::hexEncode(test::Bytes(96, 0x9b))));
  const consensus::SignedProposalHeader header{
      block.header(), testHash("genesis"), samples.sender, 2, kTime, 1, testHash("prevote-qc"), fixtureSignature};
  auto alternate = header;
  ++alternate.header.timestamp;
  alternate.validRound.reset();
  alternate.prevoteQcHash = {};
  const consensus::ProposerEquivocationEvidence evidence(header, alternate, kTime + 2);
  require(consensus::ProposerEquivocationEvidence::decode(evidence.encode()).encode() == evidence.encode(),
          "runtime double-proposal vector must round-trip");

  samples.bytes = {{"transfer", transfer.signingPayload()},
                   {"governance_vote", vote.signingPayload()},
                   {"validation_work", work.encode()},
                   {"work_record", workRecord.encode()},
                   {"mint_record", mintRecord.encode()},
                   {"block_header", block.header().encode()},
                   {"signed_proposal_header", header.encode()},
                   {"double_proposal_evidence", evidence.encode()},
                   {"block", block.encode()},
                   {"network_envelope", envelope.encode()}};
  samples.ids = {{"transfer", transfer.id()},
                 {"governance_vote", vote.id()},
                 {"validation_work", work.deterministicId()},
                 {"work_record", workRecord.id()},
                 {"mint_record", mintRecord.id()},
                 {"block_header", block.header().blockId()},
                 {"signed_proposal_header", crypto::taggedHash("PROPOSAL-HEADER", header.encode())},
                 {"double_proposal_evidence", evidence.evidenceId()},
                 {"block", block.hash()},
                 {"network_envelope", envelope.messageId()}};

  const auto votePayload = [](const consensus::VoteBlockHash &hash,
                              consensus::ValidatorVoteDecision decision) {
    return consensus::ValidatorVoteRecord::buildAggregateSigningPayload(
        12, hash, testHash("parent"), 2, decision, "vote-reason", kTime);
  };
  samples.preimages = {
      {"transfer", transfer.signingPayload()},
      {"proposal", header.signingPayload()},
      {"precommit", votePayload(testHash("block"),
                                consensus::ValidatorVoteDecision::PRECOMMIT)},
      {"nil_prevote", votePayload(std::nullopt,
                                  consensus::ValidatorVoteDecision::PREVOTE)}};
  for (const auto &[name, preimage] : samples.preimages) {
    samples.digests[name] = crypto::signingDigest(
        name == "transfer" ? crypto::SigningDomain::USER_TRANSACTION
        : name == "proposal" ? crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL
                             : crypto::SigningDomain::VALIDATOR_VOTE,
        preimage);
  }
  return samples;
}

void testRuntimeMatchesIndependentVectors(const VectorFile &file,
                                          const Samples &samples) {
  for (const VectorRecord &vector : file.section("merkle_roots", 12)) {
    require(core::MerkleTree::buildRoot(merkleKind(vector.text("kind")),
                                        elementsOf(vector))
                    .toHex() == vector.text("root_hex"),
            "runtime Merkle root " + vector.text("kind"));
  }
  for (const VectorRecord &vector : file.section("objects", 10)) {
    const std::string &name = vector.text("name");
    const std::string &bytes = samples.bytes.at(name);
    require(crypto::hexEncode(
                reinterpret_cast<const unsigned char *>(bytes.data()),
                bytes.size()) == vector.text("bytes_hex"),
            "canonical bytes of " + name);
    require(samples.ids.at(name).toHex() == vector.text("id_hex"),
            "ID of " + name);
    require(serialization::objectKindOf(bytes) == vector.number("kind"),
            "object kind of " + name);
  }
  for (const VectorRecord &vector : file.section("signing_digests", 4)) {
    const std::string &name = vector.text("name");
    require(samples.preimages.at(name) == raw(vector, "preimage_hex"),
            "signing preimage of " + name);
    require(samples.digests.at(name).toHex() == vector.text("digest_hex"),
            "signing digest of " + name);
  }
  for (const VectorRecord &vector : file.section("invalid_records", 7)) {
    const std::string bytes = raw(vector, "bytes_hex");
    require(!decodes([&] { (void)core::LedgerRecord::decode(bytes); }),
            "invalid record accepted: " + vector.text("name"));
  }
}

// Neither protocol may read an object of the other one.
void testRuntimeAndV1RejectEachOther(const Samples &samples) {
  using V1 = serialization::V1CanonicalCodec;
  for (const auto &[name, bytes] : samples.bytes) {
    require(!decodes([&, &encoded = bytes] {
              (void)V1::decodeTopLevel(
                  test::Bytes(encoded.begin(), encoded.end()));
            }),
            "v1 accepted the runtime object " + name);
  }

  const std::string objects = test::readSpecFile("v1-object-vectors.json");
  const std::string field = "\"bytes_hex\": \"";
  std::size_t count = 0;
  for (std::size_t at = objects.find(field); at != std::string::npos;
       at = objects.find(field, at + 1)) {
    const std::size_t start = at + field.size();
    const test::Bytes bytes = crypto::hexDecode(
        objects.substr(start, objects.find('"', start) - start));
    const std::string object(bytes.begin(), bytes.end());
    require(!serialization::objectKindOf(object).has_value(),
            "the runtime recognised a v1 prefix");
    require(!decodes([&] { (void)core::Transaction::decode(object); }) &&
                !decodes([&] { (void)core::Block::decode(object); }) &&
                !decodes([&] { (void)core::BlockHeader::decode(object); }) &&
                !decodes([&] {
                  (void)consensus::ValidatorVoteRecord::decode(object);
                }) &&
                !decodes([&] { (void)p2p::NetworkEnvelope::decode(object); }),
            "the runtime accepted a v1 object");
    ++count;
  }
  require(count == 15, "every v1 top-level kind was tried");
}

// Identifiers and addresses enter a hash as raw bytes only.
void testNoHexInsideObjects(const Samples &samples) {
  for (const auto &[name, bytes] : samples.bytes) {
    std::size_t run = 0;
    for (const char c : bytes) {
      const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
      run = hex ? run + 1 : 0;
      require(run < 20, "hexadecimal text inside " + name);
    }
    require(bytes.find(samples.sender) == std::string::npos &&
                bytes.find(samples.recipient) == std::string::npos,
            "an address is spelled as text inside " + name);
  }
  // A label cannot smuggle the text of an address or an ID into an object.
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, samples.sender);
  require(writer.byteString().size() == 21, "an address takes 1 + 20 bytes");
  for (const std::string &text : {samples.sender, testHash("id").toHex()}) {
    serialization::CanonicalWriter forged;
    forged.writeUInt8(0);
    forged.writeString(text);
    require(!decodes([&] {
              serialization::CanonicalReader reader(forged.bytes());
              (void)serialization::readAccount(reader);
            }),
            "a label spelling an address or ID was accepted");
  }
}

} // namespace

int main() {
  try {
    const VectorFile file(test::readSpecFile("runtime-profile-vectors.json"));
    const Samples samples = buildSamples(file);
    testSharedRulesMatchV1Vectors();
    testRuntimeMatchesIndependentVectors(file, samples);
    testRuntimeAndV1RejectEachOther(samples);
    testNoHexInsideObjects(samples);
    std::cout << "Runtime profile vector tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Runtime profile vector tests failed: " << error.what() << "\n";
    return 1;
  }
}
