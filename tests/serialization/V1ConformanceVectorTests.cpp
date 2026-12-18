#include "../common/TestFramework.hpp"

#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

// Checks docs/spec/v1-conformance-vectors.json, which is generated without any
// C++ code, against the node's codec (roadmap 2.11).
namespace {

using Codec = nodo::serialization::V1CanonicalCodec;
using Primitives = nodo::serialization::V1EncodingPrimitives;
using Bytes = std::vector<unsigned char>;
using nodo::test::require;

// The vector file is an object of arrays of flat objects whose values are
// strings, unsigned integers or arrays of strings. This reads just that shape.
struct Record {
  std::map<std::string, std::string> scalars;
  std::map<std::string, std::vector<std::string>> lists;

  const std::string &text(const std::string &name) const {
    const auto found = scalars.find(name);
    require(found != scalars.end(), "missing vector field " + name);
    return found->second;
  }
  std::uint64_t number(const std::string &name) const {
    return std::stoull(text(name));
  }
  Bytes bytes(const std::string &name) const {
    const std::string &hex = text(name);
    return hex.empty() ? Bytes{} : nodo::crypto::hexDecode(hex);
  }
  template <typename Array> Array array(const std::string &name) const {
    const Bytes raw = bytes(name);
    Array result{};
    require(raw.size() == result.size(), "wrong vector field size " + name);
    std::copy(raw.begin(), raw.end(), result.begin());
    return result;
  }
};

class VectorFile {
public:
  explicit VectorFile(std::string text) : m_text(std::move(text)) {
    expect('{');
    do {
      const std::string section = string();
      expect(':');
      if (peek() == '[') {
        records(m_sections[section]);
      } else {
        (void)scalar();
      }
    } while (next(','));
    expect('}');
  }

  const std::vector<Record> &section(const std::string &name,
                                     std::size_t expectedCount) const {
    const auto found = m_sections.find(name);
    require(found != m_sections.end() && found->second.size() == expectedCount,
            "unexpected number of vectors in " + name);
    return found->second;
  }

private:
  std::string m_text;
  std::size_t m_at = 0;
  std::map<std::string, std::vector<Record>> m_sections;

  char peek() {
    m_at = m_text.find_first_not_of(" \r\n", m_at);
    require(m_at != std::string::npos, "vector file ends early");
    return m_text[m_at];
  }
  bool next(char expected) {
    if (peek() != expected) {
      return false;
    }
    ++m_at;
    return true;
  }
  void expect(char expected) {
    require(next(expected),
            std::string("vector file expects '") + expected + "'");
  }
  std::string string() {
    expect('"');
    const std::size_t end = m_text.find('"', m_at);
    require(end != std::string::npos, "unterminated vector string");
    const std::string value = m_text.substr(m_at, end - m_at);
    require(value.find('\\') == std::string::npos, "escaped vector string");
    m_at = end + 1;
    return value;
  }
  std::string scalar() {
    if (peek() == '"') {
      return string();
    }
    const std::size_t end = m_text.find_first_not_of("0123456789", m_at);
    require(end > m_at, "unsupported vector value");
    const std::string value = m_text.substr(m_at, end - m_at);
    m_at = end;
    return value;
  }
  void records(std::vector<Record> &out) {
    expect('[');
    do {
      Record record;
      expect('{');
      do {
        const std::string name = string();
        expect(':');
        if (next('[')) {
          auto &values = record.lists[name];
          while (!next(']')) {
            values.push_back(string());
            (void)next(',');
          }
        } else {
          record.scalars[name] = scalar();
        }
      } while (next(','));
      expect('}');
      out.push_back(std::move(record));
    } while (next(','));
    expect(']');
  }
};

std::string readSpecFile(const std::string &name) {
  std::filesystem::path prefix;
  for (int depth = 0; depth < 6; ++depth, prefix /= "..") {
    std::ifstream file(prefix / "docs" / "spec" / name, std::ios::binary);
    if (file.is_open()) {
      return std::string(std::istreambuf_iterator<char>(file),
                         std::istreambuf_iterator<char>());
    }
  }
  throw std::runtime_error("cannot find docs/spec/" + name);
}

template <typename Action> bool rejects(Action &&action) {
  try {
    action();
    return false;
  } catch (const std::exception &) {
    return true;
  }
}

void testHashesAndIdentities(const VectorFile &file) {
  for (const Record &v : file.section("hashes", 7)) {
    require(Primitives::hex(
                Primitives::hash(v.text("domain"), v.bytes("input_hex"))) ==
                v.text("digest_hex"),
            "domain hash " + v.text("domain"));
  }
  for (const Record &v : file.section("merkle_roots", 8)) {
    std::vector<Bytes> elements;
    for (const std::string &element : v.lists.at("elements_hex")) {
      elements.push_back(nodo::crypto::hexDecode(element));
    }
    require(Primitives::hex(Primitives::merkleRoot(v.text("kind"), elements)) ==
                v.text("root_hex"),
            "Merkle root " + v.text("kind"));
  }
  for (const Record &v : file.section("identities", 4)) {
    const auto key = v.array<Codec::PublicKeyBytes>("public_key_hex");
    require(Primitives::hex(Codec::deriveAccountId(key)) ==
                    v.text("account_id_hex") &&
                Primitives::hex(Codec::deriveValidatorId(key)) ==
                    v.text("validator_id_hex") &&
                Primitives::hex(Codec::derivePeerId(key)) ==
                    v.text("peer_id_hex"),
            "key identities");
  }
}

void testObjectIds(const VectorFile &file) {
  // The object bytes live in the older file; take them by name.
  const std::string objects = readSpecFile("v1-object-vectors.json");
  for (const Record &v : file.section("object_ids", 14)) {
    const std::string &name = v.text("object");
    const std::size_t entry = objects.find("\"" + name + "\": {");
    require(entry != std::string::npos, "missing object vector " + name);
    const std::string field = "\"bytes_hex\": \"";
    const std::size_t start = objects.find(field, entry) + field.size();
    const Bytes raw = nodo::crypto::hexDecode(
        objects.substr(start, objects.find('"', start) - start));
    require(Primitives::hex(Primitives::hash(
                v.text("domain"),
                Codec::encodeTopLevel(Codec::decodeTopLevel(raw)))) ==
                v.text("id_hex"),
            "object ID of " + name);
  }
}

void testSignatures(const VectorFile &file) {
  for (const Record &v : file.section("signatures", 6)) {
    const std::string &domain = v.text("domain");
    const Bytes preimage = v.bytes("preimage_hex");
    const auto seed = v.array<Codec::PrivateKeyBytes>("secret_seed_hex");
    const auto key = v.array<Codec::PublicKeyBytes>("public_key_hex");
    const auto signature = v.array<Codec::SignatureBytes>("signature_hex");
    require(Codec::deriveEd25519PublicKey(seed) == key,
            "public key of " + v.text("name"));
    require(Primitives::hex(Primitives::hash(domain, preimage)) ==
                v.text("digest_hex"),
            "signing digest of " + v.text("name"));
    require(Codec::signDomainPreimage(domain, preimage, seed) == signature,
            "deterministic signature of " + v.text("name"));
    require(Codec::verifyDomainPreimage(domain, preimage, key, signature),
            "signature must verify: " + v.text("name"));
  }
  for (const Record &v : file.section("invalid_signatures", 7)) {
    require(!Codec::verifyDomainPreimage(
                v.text("domain"), v.bytes("preimage_hex"),
                v.array<Codec::PublicKeyBytes>("public_key_hex"),
                v.array<Codec::SignatureBytes>("signature_hex")),
            "signature must be rejected: " + v.text("name"));
  }
}

void testTypedObjects(const VectorFile &file) {
  for (const Record &v : file.section("transactions", 17)) {
    const Bytes raw = v.bytes("transaction_hex");
    const auto tx = Codec::decodeTransaction(raw);
    require(Codec::encodeTransaction(tx) == raw &&
                tx.type == v.number("type") &&
                tx.amount == v.number("amount") &&
                tx.payloadBytes == v.bytes("payload_hex") &&
                Codec::verifyTransactionSignature(tx) &&
                Primitives::hex(Codec::hashTransaction(tx)) ==
                    v.text("txid_hex"),
            "transaction vector " + v.text("name"));
  }
  for (const Record &v : file.section("state_leaves", 13)) {
    const Bytes raw = v.bytes("leaf_hex");
    const auto leaf = Codec::decodeStateLeaf(raw);
    require(Codec::encodeStateLeaf(leaf) == raw &&
                leaf.domain == v.number("domain") &&
                Primitives::hex(Codec::hashStateValue(leaf.valueBytes)) ==
                    v.text("value_hash_hex"),
            "state leaf vector " + v.text("name"));
  }
  for (const Record &v : file.section("system_records", 10)) {
    const Bytes raw = v.bytes("record_hex");
    const auto record = Codec::decodeSystemRecord(raw);
    require(Codec::encodeSystemRecord(record) == raw &&
                record.tag == v.number("tag") &&
                Primitives::hex(Codec::hashSystemRecord(record)) ==
                    v.text("record_id_hex"),
            "system record vector " + v.text("name"));
  }
  for (const Record &v : file.section("network_messages", 21)) {
    const Bytes raw = v.bytes("envelope_hex");
    const auto envelope = Codec::decodeNetworkEnvelope(raw);
    require(Codec::encodeNetworkEnvelope(envelope) == raw &&
                envelope.type == v.number("type") &&
                envelope.payloadBytes == v.bytes("payload_hex") &&
                Primitives::hex(envelope.payloadHash) ==
                    v.text("payload_hash_hex"),
            "network message vector " + v.text("name"));
  }
}

void testInvalidInputs(const VectorFile &file) {
  const std::map<std::string, std::function<void(const Bytes &)>> decoders{
      {"top_level", [](const Bytes &raw) { (void)Codec::decodeTopLevel(raw); }},
      {"state_leaf",
       [](const Bytes &raw) { (void)Codec::decodeStateLeaf(raw); }},
      {"system_record",
       [](const Bytes &raw) { (void)Codec::decodeSystemRecord(raw); }},
      {"peer_record",
       [](const Bytes &raw) { (void)Codec::decodeSignedPeerRecord(raw); }},
  };
  for (const Record &v : file.section("invalid", 63)) {
    const Bytes raw = v.bytes("bytes_hex");
    require(rejects([&] { decoders.at(v.text("schema"))(raw); }),
            "invalid vector was accepted: " + v.text("name"));
  }
}

void appendNested(Bytes &out, const Bytes &bytes) {
  const auto size = static_cast<std::uint32_t>(bytes.size());
  for (int shift = 24; shift >= 0; shift -= 8) {
    out.push_back(static_cast<unsigned char>(size >> shift));
  }
  out.insert(out.end(), bytes.begin(), bytes.end());
}

// The schema bytes of evidence that carries two complete signed objects.
Bytes evidencePayload(Bytes first, Bytes second) {
  if (second < first) {
    std::swap(first, second);
  }
  Bytes out{2};
  appendNested(out, first);
  appendNested(out, second);
  return out;
}

// The schema bytes of a body with no transactions, zero or one proof and no
// system records.
Bytes bodyPayload(const Bytes &evidence) {
  Bytes out{0, 0, 0, 0, 0, 0, 0, 0};
  if (!evidence.empty()) {
    out.back() = 1;
    appendNested(out, evidence);
  }
  out.insert(out.end(), 4, 0);
  return out;
}

// Built from bytes, because the encoder would validate every inner level.
Bytes proposalBytes(const Bytes &evidence, std::int64_t time) {
  using Kind = Primitives::Kind;
  const Bytes body = bodyPayload(evidence);
  const Bytes completeBody = Primitives::topLevel(Kind::BLOCK_BODY, body);
  Codec::Header header;
  header.chainId = "test";
  header.height = 2;
  header.time = time;
  header.bodyBytes = static_cast<std::uint32_t>(completeBody.size());
  header.bodyRoot = Primitives::hash("BODY", completeBody);
  header.txRoot = Primitives::merkleRoot("tx", {});
  std::vector<Bytes> leaves;
  if (!evidence.empty()) {
    leaves.push_back(Primitives::topLevel(Kind::EVIDENCE, evidence));
  }
  header.evidenceRoot = Primitives::merkleRoot("evidence", leaves);
  Bytes payload;
  appendNested(payload, Codec::encodeHeaderPayload(header));
  appendNested(payload, body);
  payload.insert(payload.end(), 2 + 64, 0); // no proof of lock; signature
  return Primitives::topLevel(Kind::PROPOSAL, payload);
}

// A DOUBLE_PROPOSAL proof carries complete proposals, whose bodies may carry
// evidence again. Decoding used to take five times longer per level, so 10 KB
// used seconds, and 200 levels overflowed the stack.
void testDeeplyNestedEvidence() {
  const auto wrap = [](Bytes evidence, int levels) {
    for (int level = 0; level < levels; ++level) {
      evidence = evidencePayload(proposalBytes(evidence, 1),
                                 proposalBytes({}, 2));
    }
    return Primitives::topLevel(Primitives::Kind::EVIDENCE, evidence);
  };
  const Bytes raw = wrap({}, 200);
  require(raw.size() > 200000, "the nested object must be near its byte cap");
  require(Codec::encodeEvidence(Codec::decodeEvidence(raw)) == raw,
          "nested evidence within the byte cap must decode");

  // The innermost level is still validated: equal headers are no conflict.
  Bytes sameHeader = proposalBytes({}, 1);
  sameHeader.back() = 1;
  const Bytes broken = evidencePayload(proposalBytes({}, 1), sameHeader);
  require(rejects([&] { (void)Codec::decodeEvidence(wrap(broken, 5)); }),
          "an invalid proof must be rejected at any depth");
  require(rejects([&] {
            (void)Codec::decodeBlockBodyPayload(bodyPayload(broken));
          }),
          "a block body must reject a proof without a conflict");
}

// Everything the encoder accepts must decode inside its container.
void testLargestSystemRecordDecodesInABlockBody() {
  Codec::BlockBody body;
  body.systemRecords.push_back(
      Codec::SystemRecord{1, {}, {}, Bytes(262144, 7)});
  require(Codec::decodeBlockBody(Codec::encodeBlockBody(body)) == body,
          "the largest system record must decode in a block body");
}

} // namespace

int main() {
  try {
    const VectorFile file(readSpecFile("v1-conformance-vectors.json"));
    testHashesAndIdentities(file);
    testObjectIds(file);
    testSignatures(file);
    testTypedObjects(file);
    testInvalidInputs(file);
    testDeeplyNestedEvidence();
    testLargestSystemRecordDecodesInABlockBody();
    std::cout << "V1 conformance vector tests passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 conformance vector tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
