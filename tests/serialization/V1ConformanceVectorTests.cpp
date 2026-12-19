#include "../common/TestFramework.hpp"
#include "../common/V1ProposalContext.hpp"
#include "../common/VectorFile.hpp"

#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <set>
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

using nodo::test::readSpecFile;
using nodo::test::VectorFile;
using Record = nodo::test::VectorRecord;

template <typename Action> bool rejects(Action &&action) {
  try {
    action();
    return false;
  } catch (const std::exception &) {
    return true;
  }
}

// Use only for fixtures within one epoch or to test a wrong historical key.
Codec::ValidatorSetAt always(const Codec::ValidatorSet &set) {
  return [&set](std::uint64_t) { return &set; };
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

Bytes objectBytes(const std::string &objects, const std::string &name) {
  const std::size_t entry = objects.find("\"" + name + "\": {");
  require(entry != std::string::npos, "missing object vector " + name);
  const std::string field = "\"bytes_hex\": \"";
  const std::size_t start = objects.find(field, entry) + field.size();
  return nodo::crypto::hexDecode(
      objects.substr(start, objects.find('"', start) - start));
}

void testObjectIds(const VectorFile &file) {
  const std::string objects = readSpecFile("v1-object-vectors.json");
  for (const Record &v : file.section("object_ids", 15)) {
    const std::string &name = v.text("object");
    const Bytes raw = objectBytes(objects, name);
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
  for (const Record &v : file.section("invalid_signatures", 9)) {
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

void testStatePages(const VectorFile &file) {
  for (const Record &v : file.section("state_pages", 3)) {
    const Bytes raw = v.bytes("bytes_hex");
    const auto page = Codec::decodeStateSnapshot(raw);
    require(Codec::encodeStateSnapshot(page) == raw &&
                page.firstIndex == v.number("first") &&
                page.leaves.size() == v.number("count") &&
                page.leafCount == v.number("leaves"),
            "state page vector " + v.text("name"));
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
  for (const Record &v : file.section("invalid", 131)) {
    const Bytes raw = v.bytes("bytes_hex");
    require(rejects([&] { decoders.at(v.text("schema"))(raw); }),
            "invalid vector was accepted: " + v.text("name"));
  }
}

void testSignedPrevoteAttachments() {
  using Admission = nodo::consensus::V1ProposalAdmission;
  const VectorFile file(readSpecFile("v1-proposal-vectors.json"));
  const auto &contexts = file.section("contexts", 7);
  const auto edge = std::find_if(contexts.begin(), contexts.end(), [](const auto &v) {
    return v.text("name") == "epoch_start";
  });
  require(edge != contexts.end(), "missing key rotation context");
  const auto history = nodo::test::v1::proposalContext(*edge);
  auto admission = Admission::create(history);
  require(admission && history.parent, "authenticated rotation boundary");
  const auto height = history.parent->height + 1;
  const auto at = [&](std::uint64_t h) -> const Codec::ValidatorSet * {
    if (h == height) return &history.validators;
    if (h == height - 1) return &history.parentValidators;
    return nullptr;
  };
  // The proof needs only the signing set at the offense height. A parent QC
  // or a current certificate could be unavailable during delayed reporting.
  const auto offense = [&](std::uint64_t h) {
    return h == height ? &history.validators : nullptr;
  };

  std::set<Codec::Digest> ids;
  for (const auto &row : file.section("prevote_attachments", 18)) {
    const auto &name = row.text("name");
    const auto raw = row.bytes("bytes_hex");
    const auto p = Codec::decodeProposalFields(raw);
    const auto header = Codec::signedProposalHeader(p);
    const auto signedBytes = Codec::encodeSignedProposalHeader(header);
    const auto expected = name == "creation_round" || name == "previous_round";
    require(p.header.height == height && p.parentQc && p.validRound &&
                p.validPrevoteQc && header.prevoteQcHash ==
                    Codec::hashQuorumCertificate(*p.validPrevoteQc) &&
                Codec::verifyObjectSignatures(signedBytes, offense) &&
                !Codec::verifyObjectSignatures(signedBytes, always(history.parentValidators)),
            name + ": rotated signer must authenticate the actual attachment");
    require(Codec::verifyQuorumCertificate(*p.parentQc, history.parentValidators) &&
                Codec::verifyQuorumCertificate(*p.validPrevoteQc, history.validators) ==
                    (row.number("active_quorum") == 1),
            name + ": each certificate must use the set for its own height");
    if (name == "previous_set") {
      require(Codec::verifyQuorumCertificate(*p.validPrevoteQc, history.parentValidators),
              "the old set genuinely signed this inapplicable certificate");
    }
    if (!row.text("other_header_hex").empty()) {
      const auto other = Codec::decodeHeader(row.bytes("other_header_hex"));
      require(p.validPrevoteQc->blockId == Codec::hashHeader(other) &&
                  Codec::hashHeader(other) != Codec::hashHeader(p.header),
              name + ": a different value has a valid quorum");
      auto changed = p.header;
      if (name == "different_parent") changed.parentId = other.parentId;
      if (name == "different_parent_qc") changed.parentQcHash = other.parentQcHash;
      require(name == "different_value" || changed == other,
              name + ": only one parent commitment differs");
    }
    const auto result = admission->admit(raw);
    require(Admission::name(result.outcome) == row.text("outcome") &&
                result.outcome == (expected ? Admission::Outcome::ADMITTED
                                            : Admission::Outcome::B_QC) &&
                Codec::verifyProposalPrevote(p, history.validators) == expected &&
                Codec::verifyObjectSignatures(raw, at) == expected &&
                !Codec::verifyObjectSignatures(raw, offense),
            name + ": admission must check the attachment after authenticating the signer");

    const auto bytes = row.bytes("evidence_hex");
    const auto proof = Codec::decodeEvidence(bytes);
    const auto id = Codec::hashEvidence(proof);
    require(bytes.size() == 1459 && proof.kind == 2 &&
                proof.firstSignedObject.size() == 721 && proof.secondSignedObject.size() == 721 &&
                (proof.firstSignedObject == signedBytes || proof.secondSignedObject == signedBytes) &&
                Codec::encodeEvidence(proof) == bytes && Primitives::hex(id) == row.text("evidence_id_hex") &&
                ids.insert(id).second && Codec::verifyObjectSignatures(bytes, offense) &&
                !Codec::verifyObjectSignatures(bytes, always(history.parentValidators)),
            name + ": an invalid attachment cannot suppress independently signed evidence");
    auto replaced = header;
    replaced.prevoteQcHash.front() ^= 1;
    require(!Codec::verifyObjectSignatures(Codec::encodeSignedProposalHeader(replaced), offense),
            name + ": a substituted certificate digest invalidates the signature");
  }
}

void testMaximumBodyEquivocation(const VectorFile &file) {
  using Kind = Primitives::Kind;
  const auto published = Codec::decodeValidatorSet(
      objectBytes(readSpecFile("v1-object-vectors.json"), "validator_set"));
  for (const Record &v : file.section("double_proposal_evidence", 1)) {
    const auto raw = v.bytes("bytes_hex");
    const auto proof = Codec::decodeEvidence(raw);
    require(Primitives::hex(Codec::hashEvidence(proof)) == v.text("id_hex") &&
                Codec::verifyObjectSignatures(raw, always(published)),
            "published double-proposal proof must verify on sync");
  }

  Codec::PrivateKeyBytes secret{};
  secret.fill(1);
  const auto key = Codec::deriveEd25519PublicKey(secret);
  const auto proposer = Codec::deriveValidatorId(key);
  const Codec::ValidatorSet validators{{{proposer, {}, key, 100, 2}}};

  const auto maxBodySize = Primitives::maxObjectBytes(Kind::BLOCK_BODY);
  // 20 framing bytes, two nested digest records (105 bytes each) and 250
  // nested BURN transactions of 241 + 32 * input_count bytes reach 1 MiB.
  Codec::BlockBody base;
  std::vector<Bytes> txLeaves;
  const std::string chainId(64, 'a');
  for (std::size_t i = 0; i < 250U; ++i) {
    Codec::Transaction tx;
    tx.chainId = chainId;
    tx.type = 2;
    tx.senderKey = key;
    tx.nonce = i + 1;
    tx.expiryHeight = 2;
    tx.amount = 1;
    tx.fee = 1;
    tx.decodedPayload = Codec::BurnPayload{};
    for (std::size_t j = 0; j < (i < 128U ? 124U : 123U); ++j) {
      Codec::Digest lot{};
      lot[30] = static_cast<unsigned char>(i + 1);
      lot[31] = static_cast<unsigned char>(j + 1);
      tx.inputLots.push_back(lot);
    }
    tx.signature = Codec::signDomainPreimage(
        "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), secret);
    txLeaves.push_back(Codec::encodeTransaction(tx));
    base.transactions.push_back(tx);
  }
  const auto txRoot = Primitives::merkleRoot("tx", txLeaves);
  const auto makeProposal = [&](unsigned char content) {
    Codec::Proposal proposal;
    auto &body = proposal.body;
    body = base;
    body.systemRecords.push_back({10, {}, {}, Bytes(32, content)});
    body.systemRecords.push_back({9, {}, {}, Bytes(32, content)});

    auto &header = proposal.header;
    header.chainId = chainId;
    header.height = 1;
    header.ruleSetHash.fill(0x91);
    header.nextRuleSetHash = header.ruleSetHash;
    header.round = 1;
    header.time = 1;
    header.proposer = proposer;
    header.validatorSetRoot = Codec::hashValidatorSet(validators);
    header.bodyBytes = static_cast<std::uint32_t>(Codec::encodeBlockBody(body).size());
    header.bodyRoot = Codec::hashBlockBody(body);
    header.txRoot = txRoot;
    header.evidenceRoot = Primitives::merkleRoot("evidence", {});
    proposal.round = header.round;
    proposal.proposer = proposer;
    proposal.signature = Codec::signDomainPreimage(
        "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(proposal), secret);
    return proposal;
  };
  const auto a = makeProposal(1);
  const auto b = makeProposal(2);
  require(a.header.bodyBytes == maxBodySize && b.header.bodyBytes == maxBodySize,
          "both proposal bodies must reach the wire limit");
  require(Codec::verifyObjectSignatures(Codec::encodeProposal(a), always(validators)) &&
              Codec::verifyObjectSignatures(Codec::encodeProposal(b), always(validators)),
          "both maximum-body proposals must verify");

  auto first = Codec::encodeSignedProposalHeader(Codec::signedProposalHeader(a));
  auto second = Codec::encodeSignedProposalHeader(Codec::signedProposalHeader(b));
  if (second < first) {
    std::swap(first, second);
  }
  const Codec::Evidence proof{2, first, second};
  const auto encoded = Codec::encodeEvidence(proof);
  require(encoded.size() == 1459 && Codec::decodeEvidence(encoded) == proof,
          "two maximum-size proposals must produce constant-size evidence");
  Codec::BlockBody inclusion;
  inclusion.evidence.push_back(proof);
  require(Codec::verifyObjectSignatures(Codec::encodeBlockBody(inclusion), always(validators)),
          "evidence must fit and verify in a subsequent block body");

  auto adulterated = proof;
  adulterated.firstSignedObject.back() ^= 1;
  require(!Codec::verifyObjectSignatures(Codec::encodeEvidence(adulterated), always(validators)),
          "a structurally canonical proof with an invalid signature must fail");
  adulterated = proof;
  adulterated.firstSignedObject = Codec::encodeProposal(a);
  require(rejects([&] { (void)Codec::encodeEvidence(adulterated); }),
          "evidence must reject an embedded full proposal");

  auto changedBody = a;
  changedBody.body.systemRecords.front().newValue.front() ^= 1;
  require(rejects([&] { (void)Codec::encodeProposal(changedBody); }),
          "changing the block contents must invalidate the signed body commitment");
  auto changedHeader = a;
  changedHeader.header.stateRoot.front() ^= 1;
  require(!Codec::verifySignedProposalHeader(Codec::signedProposalHeader(changedHeader), key),
          "changing a header commitment must invalidate the signature");
}

// Everything the encoder accepts must decode inside its container.
void testLargestSystemRecordDecodesInABlockBody() {
  Codec::BlockBody body;
  const Codec::UpgradeScheduleStateValue upgrade{1, 2, {}, {}, {}, {}, {}, 1};
  body.systemRecords.push_back({8, {}, {}, Codec::encodeStateValue(11, upgrade)});
  require(Codec::decodeBlockBody(Codec::encodeBlockBody(body)) == body,
          "the largest system record must decode in a block body");
  body.systemRecords.front().newValue.push_back(0);
  require(rejects([&] { (void)Codec::encodeBlockBody(body); }),
          "trailing bytes in an upgrade record must fail");
}

} // namespace

int main() {
  try {
    const VectorFile file(readSpecFile("v1-conformance-vectors.json"));
    testHashesAndIdentities(file);
    testObjectIds(file);
    testSignatures(file);
    testTypedObjects(file);
    testStatePages(file);
    testInvalidInputs(file);
    testSignedPrevoteAttachments();
    testMaximumBodyEquivocation(file);
    testLargestSystemRecordDecodesInABlockBody();
    std::cout << "V1 conformance vector tests passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 conformance vector tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
