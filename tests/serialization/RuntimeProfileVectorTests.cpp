#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "../common/VectorFile.hpp"

#include "consensus/QuorumCertificate.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "core/MerkleTree.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionPayload.hpp"
#include "core/TransactionReceipt.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/SigningDomain.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "node/SignedBlockProposalMessage.hpp"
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

// Reproduce the py-ecc fixtures through the native BLST signer, then feed
// their wire bytes into the same decoders and verifiers used by consensus.
struct BlsContext {
  crypto::Bls12381SignatureProvider provider;
  crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  core::ValidatorRegistry registry;
  std::map<std::string, crypto::KeyPair> keys;
};

void checkValidatorSet(const VectorFile &file, BlsContext &context) {
  using BLS = crypto::Bls12381SignatureProvider;
  const auto &validators = file.section("bls_validators", 4);
  for (const auto &member : validators) {
    const auto pair = crypto::KeyPair::createDeterministicBls12381KeyPair(
        member.text("seed"));
    const auto &key = pair.publicKey();
    const auto address = crypto::AddressDerivation::deriveFromPublicKey(key);
    const auto pop = BLS::createProofOfPossession(
        key, pair.privateKeyForSigningOnly());
    const auto payload = member.array<crypto::Address::Payload>("payload_hex");
    require(key.keyMaterial() == member.text("public_key_hex") &&
                address.value() == member.text("address") &&
                address.payload() == payload && pop == member.text("pop_hex") &&
                BLS::verifyProofOfPossession(key, pop),
            "BLS identity and proof of possession");
    const core::ValidatorRegistrationRecord record(
        address.value(), key, 1, "runtime-vector", kTime - 1, pop);
    const auto wire = raw(member, "registration_hex");
    require(record.encode() == wire &&
                core::ValidatorRegistrationRecord::decode(wire).encode() == wire &&
                context.registry
                    .registerValidator(record, member.number("weight"), address.value())
                    .accepted(),
            "registration with authenticated BLS key");
    context.keys.emplace(address.value(), pair);
  }
  require(!BLS::verifyProofOfPossession(context.keys.begin()->second.publicKey(),
                                        validators.back().text("pop_hex")),
          "a proof for a different BLS key must fail");
  const auto &expected = file.section("bls_registry", 1).front();
  const auto wire = raw(expected, "bytes_hex");
  require(context.registry.encode() == wire &&
              core::ValidatorRegistry::decode(wire).encode() == wire &&
              context.registry.validatorSetRoot().toHex() ==
                  expected.text("root_hex") &&
              context.registry.totalConsensusWeight() ==
                  expected.number("total_weight"),
          "canonical validator set and voting weights");
}

consensus::QuorumCertificate checkCertificate(
    const VectorFile &file, const BlsContext &context, const core::Block &block,
    consensus::ValidatorVoteDecision step) {
  using Step = consensus::ValidatorVoteDecision;
  using Vote = consensus::ValidatorVoteRecord;
  using QC = consensus::QuorumCertificate;
  const bool prevote = step == Step::PREVOTE;
  const std::string prefix = block.metered() ? "metered_" : "";
  const auto &certificates = file.section(prefix + "bls_certificates", 2);
  const auto &expected = certificates[prevote ? 0 : 1];
  const auto round = expected.number("round");
  require(expected.text("name") == (prevote ? "prevote" : "precommit") &&
              expected.number("decision") == static_cast<unsigned>(step) &&
              round == (prevote ? 1u : 2u),
          "certificate phase and round");
  std::vector<Vote> votes;
  for (const auto &item : file.section(prefix + "bls_votes", 6)) {
    if (item.text("name") != expected.text("name")) {
      continue;
    }
    const auto &address = item.text("address");
    const auto &pair = context.keys.at(address);
    const auto vote = Vote::createVote(
        address, pair.publicKey(), pair.privateKeyForSigningOnly(), 1,
        block.hash(), testHash("parent"), round, step,
        item.number("vote_time"), context.provider);
    const auto digest = crypto::signingDigest(crypto::SigningDomain::VALIDATOR_VOTE,
                                              vote.signingPayload());
    const auto &bundle = vote.signatureBundle();
    require(item.number("round") == round &&
                item.number("decision") == static_cast<unsigned>(step) &&
                item.text("reason") == vote.reason().wire() &&
                vote.signingPayload() == raw(item, "preimage_hex") &&
                digest.toHex() == item.text("digest_hex") &&
                bundle.encode() == raw(item, "bundle_hex") &&
                bundle.signatures().size() == 1 &&
                bundle.signatures().front().signatureHex() ==
                    item.text("signature_hex"),
            "native vote signature under the vote domain");
    const auto wire = raw(item, "bytes_hex");
    votes.push_back(Vote::decode(wire));
    require(vote.encode() == wire && votes.back().encode() == wire &&
                votes.back().deterministicId().toHex() == item.text("id_hex") &&
                votes.back().verify(context.policy, context.provider),
            "signed vote canonical bytes and verification");
  }
  const auto result = consensus::QuorumCertificateBuilder::buildFromVotes(
      1, block.hash(), testHash("parent"), round, votes, context.registry,
      context.policy, context.provider, 2, 3, step);
  require(votes.size() == 3 && result.certified(),
          "build weighted QC: " + result.reason());
  const auto &registry = file.section("bls_registry", 1).front();
  const auto wire = raw(expected, "bytes_hex");
  const auto qc = QC::decode(wire, step);
  require(result.certificate().encode() == wire && qc.encode() == wire &&
              qc.certificateHash().toHex() == expected.text("id_hex") &&
              serialization::objectKindOf(wire) == expected.number("kind") &&
              qc.signerBitmapHex() == expected.text("bitmap_hex") &&
              qc.aggregateSignature() == expected.text("aggregate_hex") &&
              qc.signedVotingWeight() == expected.number("signed_weight") &&
              qc.requiredVotingWeight() == registry.number("required_weight") &&
              qc.verify(context.registry, context.policy, context.provider, step),
          "canonical aggregate and authenticated QC");
  const auto otherStep = prevote ? Step::PRECOMMIT : Step::PREVOTE;
  require(!decodes([&] { (void)QC::decode(wire, otherStep); }) &&
              !qc.verify(context.registry, context.policy, context.provider, otherStep),
          "certificate cannot be reused for a different phase");
  auto substituted = wire;
  const auto other = raw(certificates[prevote ? 1 : 0], "aggregate_hex");
  substituted.replace(wire.size() - other.size(), other.size(), other);
  require(!QC::decode(substituted, step).verify(
              context.registry, context.policy, context.provider, step),
          "a valid aggregate over different votes must fail");
  return qc;
}

consensus::SignedProposalHeader checkProposal(
    const VectorRecord &item, const BlsContext &context, const core::Block &block,
    const consensus::ProposalJustification &proof) {
  using Proposal = node::SignedBlockProposalMessage;
  const auto &address = item.text("address");
  const auto &pair = context.keys.at(address);
  const auto wire = raw(item, "bytes_hex");
  const auto header = block.metered()
      ? Proposal::decodeHeader(wire)
      : consensus::SignedProposalHeader::decode(raw(item, "header_hex"));
  const auto digest = crypto::signingDigest(
      crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL, header.signingPayload());
  require(header.encode() == raw(item, "header_hex") &&
              header.signingPayload() == raw(item, "preimage_hex") &&
              digest.toHex() == item.text("digest_hex") &&
              header.signature.signatures().size() == 1 &&
              header.signature.signatures().front().signatureHex() ==
                  item.text("signature_hex") &&
              header.verify(address, context.registry, context.policy,
                            context.provider),
          "isolated signed proposal header");
  if (!block.metered()) {
    // Only the explicit historical signature/evidence codec reads this
    // narrower slot. A live proposal must use the current fixed width.
    auto historical = Proposal::makeHeader(block, address, 2, kTime + 3, testHash("genesis"), proof);
    historical.historicalPadding = true;
    historical.signature = crypto::SignatureBundle::createSignature(
        historical.signingPayload(), pair.publicKey(), pair.privateKeyForSigningOnly(),
        context.provider, crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);
    auto writer = serialization::beginObject(serialization::ObjectKind::PROPOSAL);
    writer.writeRaw(historical.encode());
    writer.writeString(proof.encode());
    writer.writeString(block.encode());
    require(header.historicalPadding && writer.byteString() == wire &&
                historical.encode() == header.encode() &&
                !decodes([&] { (void)Proposal::decode(wire); }),
            "historical proposal fixture and live wire separation");
    return header;
  }
  const auto proposal = Proposal::sign(
      block, address, pair.publicKey(), pair.privateKeyForSigningOnly(), 2,
      kTime + 3, context.provider, testHash("genesis"), proof);
  const auto decoded = Proposal::decode(wire);
  const bool justified = proof.hasUnlockCertificate();
  const auto qc = justified ? proof.unlockCertificate().encode() : "";
  require(item.text("name") == (justified ? "reproposal" : "alternate") &&
              raw(item, "prevote_qc_hex") == qc &&
              decoded.blockBytes() == raw(item, "block_hex") &&
              decoded.signedHeader().encode() == header.encode() &&
              decoded.encode() == wire && proposal.encode() == wire &&
              decoded.verify(address, context.registry, context.policy,
                             context.provider),
          "signed proposal, body and attached PREVOTE commitment");
  return header;
}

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
      "localnet", "nodo-localnet-1", "nodo/0.14", p2p::NetworkMessageType::PING,
      "node-a", kTime, 60, std::string("\0payload\xff", 9));

  const core::Block metered(1, testHash("parent"), {workRecord, mintRecord},
                            kTime, testHash("state"), testHash("receipts"), {1, 4567, 0});
  const auto receipt = core::TransactionReceipt::applied(
      testHash("tx"), core::TransactionType::TRANSFER, samples.sender, samples.recipient,
      amount(1000), amount(5000), 6, 7, testHash("state"), {"accounts", "coin_lots"}).metered(2500);
  const p2p::NetworkEnvelope current(
      "localnet", "nodo-localnet-1", config::kProtocolVersion, p2p::NetworkMessageType::PING,
      "node-a", kTime, 60, std::string("\0payload\xff", 9));
  const auto &meteredObjects = file.section("metered_objects", 6);
  const auto check = [&](std::size_t at, const std::string &name, const std::string &bytes,
                         const crypto::Hash256 &id) {
    const auto &item = meteredObjects[at];
    require(item.text("name") == name && raw(item, "bytes_hex") == bytes &&
                serialization::objectKindOf(bytes) == item.number("kind") &&
                item.text("id_hex") == id.toHex(),
            "metered runtime vector for " + name);
  };
  check(0, "block_header", metered.header().encode(), metered.hash());
  check(1, "block", metered.encode(), metered.hash());
  check(2, "receipt", receipt.encode(), receipt.receiptHash());
  check(3, "network_envelope", current.encode(), current.messageId());
  require(core::Block::decode(raw(meteredObjects[1], "bytes_hex")).resources() ==
              metered.resources() &&
              core::TransactionReceipt::decode(raw(meteredObjects[2], "bytes_hex")).resourceUnits() ==
                  receipt.resourceUnits(),
          "metered block and receipt units survive round trip");

  BlsContext context;
  checkValidatorSet(file, context);
  const auto prevote = checkCertificate(
      file, context, block, consensus::ValidatorVoteDecision::PREVOTE);
  checkCertificate(file, context, block, consensus::ValidatorVoteDecision::PRECOMMIT);
  const auto &proposals = file.section("bls_proposals", 2);
  const auto header = checkProposal(
      proposals[0], context, block,
      consensus::ProposalJustification::unlockQuorumCertificate(prevote));
  const core::Block otherBlock(1, testHash("parent"), {workRecord, mintRecord},
                               kTime + 1, testHash("state"), testHash("receipts"));
  const auto alternate = checkProposal(proposals[1], context, otherBlock,
                                        consensus::ProposalJustification::none());
  const consensus::ProposerEquivocationEvidence evidence(header, alternate, kTime + 7);
  const auto decoded =
      consensus::ProposerEquivocationEvidence::decode(evidence.encode());
  core::ValidatorSetHistory history;
  require(decoded.encode() == evidence.encode() &&
              history.recordSet(1, context.registry),
          "canonical evidence and historical validator set");
  const auto verified = [&](const consensus::ProposerEquivocationEvidence &pair) {
    return consensus::SlashingEvidenceVerifier::verifyProposerEquivocationForHistory(
               pair, 1, history, "nodo-localnet-1", testHash("genesis"),
               context.policy, context.provider)
        .accepted();
  };
  require(verified(decoded), "body-free evidence authenticates both headers");
  auto forged = header;
  forged.signature = alternate.signature;
  require(!verified(consensus::ProposerEquivocationEvidence(
              forged, alternate, kTime + 7)),
          "a header cannot borrow the conflicting signature");

  const auto meteredPrevote = checkCertificate(
      file, context, metered, consensus::ValidatorVoteDecision::PREVOTE);
  checkCertificate(file, context, metered, consensus::ValidatorVoteDecision::PRECOMMIT);
  const auto &currentProposals = file.section("metered_bls_proposals", 2);
  const auto signedMetered = checkProposal(
      currentProposals[0], context, metered,
      consensus::ProposalJustification::unlockQuorumCertificate(meteredPrevote));
  const core::Block conflict(1, testHash("parent"), {workRecord, mintRecord},
                             kTime + 1, testHash("state"), testHash("receipts"), metered.resources());
  const auto signedConflict = checkProposal(
      currentProposals[1], context, conflict, consensus::ProposalJustification::none());
  const consensus::ProposerEquivocationEvidence pair(signedMetered, signedConflict, kTime + 7);
  check(4, "signed_proposal_header", signedMetered.encode(),
        crypto::taggedHash("PROPOSAL-HEADER", signedMetered.encode()));
  check(5, "double_proposal_evidence", pair.encode(), pair.evidenceId());
  require(!signedMetered.historicalPadding && signedMetered.encode().size() == 469 &&
              pair.encode().size() == 954 &&
              verified(consensus::ProposerEquivocationEvidence::decode(pair.encode())),
          "metered proposal evidence and slot sizes");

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
        12, hash, testHash("parent"), 2, decision,
        consensus::VoteReason::fromWire("vote-reason"), kTime);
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
