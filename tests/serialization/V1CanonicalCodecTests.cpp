#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"
#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Codec = nodo::serialization::V1CanonicalCodec;
using Primitives = nodo::serialization::V1EncodingPrimitives;
using Kind = Codec::Kind;
using Digest = Codec::Digest;
using PublicKeyBytes = Codec::PublicKeyBytes;
using PrivateKeyBytes = Codec::PrivateKeyBytes;
using SignatureBytes = Codec::SignatureBytes;
using nodo::test::require;

template <typename Action> bool rejects(Action &&action) {
  try {
    action();
  } catch (const std::invalid_argument &) {
    return true;
  }
  return false;
}

// These fixtures stay inside one epoch, so one set is the whole history.
Codec::ValidatorSetAt always(const Codec::ValidatorSet &set) {
  return [&set](std::uint64_t) { return &set; };
}

Digest filledDigest(unsigned char value) {
  Digest d{};
  d.fill(value);
  return d;
}

std::vector<unsigned char> stateKey(const Digest &digest) {
  return {digest.begin(), digest.end()};
}

std::vector<unsigned char> stateU64Key(std::uint64_t value) {
  std::vector<unsigned char> key(8U);
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[key.size() - 1U - i] =
        static_cast<unsigned char>((value >> (i * 8U)) & 0xffU);
  }
  return key;
}

SignatureBytes sigFromHex(const std::string &hex) {
  const auto raw = nodo::crypto::hexDecode(hex);
  require(raw.size() == 64U, "expected 64-byte hex signature");
  SignatureBytes out{};
  std::copy_n(raw.begin(), 64, out.begin());
  return out;
}

struct VectorEntry {
  std::uint16_t kind = 0;
  std::string name;
  std::size_t byteLength = 0;
  std::string bytesHex;
  std::string sha256Hex;
  std::string domainTag;
};

Digest rawSha256(const std::vector<unsigned char> &bytes) {
  Digest digest{};
  unsigned int length = 0;
  if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length,
                 EVP_sha256(), nullptr) != 1 ||
      length != digest.size()) {
    throw std::runtime_error("OpenSSL SHA-256 failed");
  }
  return digest;
}

std::vector<VectorEntry> parseTopLevelVectors(const std::string &json) {
  std::vector<VectorEntry> result;
  const std::regex re(
      R"re("([^"]+)"\s*:\s*\{\s*"kind"\s*:\s*(\d+)\s*,\s*"size"\s*:\s*(\d+)\s*,\s*"bytes_hex"\s*:\s*"([0-9a-f]+)"\s*,\s*"sha256_hex"\s*:\s*"([0-9a-f]+)"\s*\})re");
  const std::array<std::string, 15> domains{
      "GENESIS", "TXID",     "BLOCK",    "BODY",     "RECEIPT",
      "VOTE",    "PROPOSAL", "QC",       "EVIDENCE", "VALSET",
      "PARAMS",  "ARTIFACT", "SNAPSHOT", "NET-MSG", "PROPOSAL-HEADER"};
  auto begin = std::sregex_iterator(json.begin(), json.end(), re);
  auto end = std::sregex_iterator();
  for (auto it = begin; it != end; ++it) {
    VectorEntry entry;
    entry.name = (*it)[1].str();
    entry.kind = static_cast<std::uint16_t>(std::stoul((*it)[2].str()));
    entry.byteLength = static_cast<std::size_t>(std::stoull((*it)[3].str()));
    entry.bytesHex = (*it)[4].str();
    entry.sha256Hex = (*it)[5].str();
    require(entry.kind >= 1U && entry.kind <= domains.size(),
            "vector kind must be in the closed v1 registry");
    entry.domainTag = domains[entry.kind - 1U];
    result.push_back(entry);
  }
  return result;
}

std::string extractHexField(const std::string &json,
                            const std::string &field) {
  const std::regex re("\\\"" + field + R"re("\s*:\s*"([0-9a-f]+)")re");
  std::smatch match;
  require(std::regex_search(json, match, re), "missing field " + field);
  return match[1].str();
}

std::string extractNamedSubfieldHex(const std::string &json,
                                    const std::string &section,
                                    const std::string &field) {
  const auto secPos = json.find("\"" + section + "\"");
  require(secPos != std::string::npos, "missing section " + section);
  const std::regex re("\"" + field + R"re("\s*:\s*"([0-9a-f]+)")re");
  std::smatch match;
  const std::string tail = json.substr(secPos);
  require(std::regex_search(tail, match, re),
          "missing field " + field + " in section " + section);
  return match[1].str();
}

void testPublishedFourteenKindAndHandshakeVectors() {
  const std::string json = nodo::test::readSpecFile("v1-object-vectors.json");
  const auto vectors = parseTopLevelVectors(json);
  require(vectors.size() == 15U,
          "v1-object-vectors.json must contain all 15 top-level kinds");

  const PrivateKeyBytes seed0 = filledDigest(0x01);
  const PrivateKeyBytes seed1 = filledDigest(0x02);

  const PublicKeyBytes pub0 = Codec::deriveEd25519PublicKey(seed0);
  const PublicKeyBytes pub1 = Codec::deriveEd25519PublicKey(seed1);

  require(Primitives::hex(pub0) ==
              extractHexField(json, "signer_public_key_hex"),
          "Ed25519 public key derivation for seed0 must match vector");
  require(Primitives::hex(pub1) ==
              extractHexField(json, "proposal_signer_public_key_hex") &&
              Primitives::hex(pub1) ==
              extractNamedSubfieldHex(json, "handshake_transcript",
                                      "responder_public_key_hex"),
          "Ed25519 public key derivation for seed1 must match vector");

  Codec::ValidatorSet activeSet;
  for (const auto &vec : vectors) {
    const auto raw = nodo::crypto::hexDecode(vec.bytesHex);
    require(raw.size() == vec.byteLength,
            "vector byte_length must match decoded hex length for " + vec.name);
    require(Primitives::hex(rawSha256(raw)) == vec.sha256Hex,
            "vector sha256 must match for " + vec.name);

    Codec::TopLevelObject decoded;
    try {
      decoded = Codec::decodeTopLevel(raw);
    } catch (const std::exception &error) {
      throw std::runtime_error("failed to decode published " + vec.name +
                               " vector: " + error.what());
    }
    require(static_cast<std::uint16_t>(decoded.kind) == vec.kind,
            "decoded kind must match vector kind for " + vec.name);
    const auto reencoded = Codec::encodeTopLevel(decoded);
    require(reencoded == raw,
            "re-encoded top-level bytes must match byte-for-byte for " +
                vec.name);
    const Digest expectedDomainHash =
        Primitives::hash(vec.domainTag, reencoded);

    if (decoded.kind == Kind::VALIDATOR_SET) {
      activeSet = std::get<Codec::ValidatorSet>(decoded.object);
      require(Codec::hashValidatorSet(activeSet) == expectedDomainHash,
              "hashValidatorSet must match vector");
    } else if (decoded.kind == Kind::TRANSACTION) {
      const auto &tx = std::get<Codec::Transaction>(decoded.object);
      require(Codec::verifyTransactionSignature(tx),
              "published transaction vector signature must verify");
      require(Codec::hashTransaction(tx) == expectedDomainHash,
              "hashTransaction must use the TXID domain");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), seed0);
      require(expectedSig == tx.signature,
              "deterministic Ed25519 signing must reproduce tx vector signature");
    } else if (decoded.kind == Kind::VOTE) {
      const auto &vote = std::get<Codec::Vote>(decoded.object);
      require(Codec::verifyVoteSignature(vote, pub0),
              "published vote vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/VOTE", Codec::encodeVoteUnsignedPreimage(vote), seed0);
      require(expectedSig == vote.signature,
              "deterministic Ed25519 signing must reproduce vote vector signature");
    } else if (decoded.kind == Kind::PROPOSAL) {
      const auto &prop = std::get<Codec::Proposal>(decoded.object);
      const auto commitment = Codec::signedProposalHeader(prop);
      require(Codec::verifySignedProposalHeader(commitment, pub1) &&
                  !Codec::verifySignedProposalHeader(commitment, pub0),
              "published proposal vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(prop), seed1);
      require(
          expectedSig == prop.signature,
          "deterministic Ed25519 signing must reproduce proposal vector signature");
    } else if (decoded.kind == Kind::SIGNED_PROPOSAL_HEADER) {
      require(Codec::verifySignedProposalHeader(
                  std::get<Codec::SignedProposalHeader>(decoded.object), pub1),
              "published compact proposal signature must verify");
    } else if (decoded.kind == Kind::NETWORK_ENVELOPE) {
      const auto &env = std::get<Codec::NetworkEnvelope>(decoded.object);
      require(Codec::verifyNetworkEnvelopeSignature(env, pub0),
              "published network envelope vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/ENVELOPE", Codec::encodeNetworkEnvelopeUnsignedPreimage(env),
          seed0);
      require(
          expectedSig == env.signature,
          "deterministic Ed25519 signing must reproduce envelope vector signature");
    } else if (decoded.kind == Kind::HEADER) {
      require(Codec::hashHeader(std::get<Codec::Header>(decoded.object)) ==
                  expectedDomainHash,
              "hashHeader must use the BLOCK domain");
    }

    // Reject trailing byte on every top-level kind.
    auto withTrailing = raw;
    withTrailing.push_back(0x00);
    bool trailingRejected = false;
    try {
      (void)Codec::decodeTopLevel(withTrailing);
    } catch (const std::exception &) {
      trailingRejected = true;
    }
    require(trailingRejected,
            "trailing byte must be rejected for top-level kind " + vec.name);

    // Reject truncated byte on every top-level kind.
    auto truncated = raw;
    truncated.pop_back();
    bool truncatedRejected = false;
    try {
      (void)Codec::decodeTopLevel(truncated);
    } catch (const std::exception &) {
      truncatedRejected = true;
    }
    require(truncatedRejected,
            "truncated byte must be rejected for top-level kind " + vec.name);
  }

  for (const auto &vec : vectors) {
    const auto raw = nodo::crypto::hexDecode(vec.bytesHex);
    require(Codec::verifyObjectSignatures(raw, always(activeSet), &pub0),
            "invalid signatures for vector " + vec.name);
  }
  const auto envelopeBytes =
      nodo::crypto::hexDecode(vectors.at(static_cast<std::size_t>(Kind::NETWORK_ENVELOPE) - 1).bytesHex);
  require(!Codec::verifyObjectSignatures(
              envelopeBytes, always(activeSet)),
          "network admission must fail closed without an authenticated peer key");
  require(!Codec::verifyObjectSignatures(
              envelopeBytes, always(activeSet),
              &pub1),
          "network admission must reject an envelope signed by another peer");
  auto tamperedEnvelopeBytes = envelopeBytes;
  tamperedEnvelopeBytes.back() ^= 0x01U;
  require(!Codec::verifyObjectSignatures(
              tamperedEnvelopeBytes, always(activeSet),
              &pub0),
          "network admission must reject a corrupted envelope signature");

  bool unknownSigningDomainRejected = false;
  try {
    (void)Codec::signDomainPreimage("SIGN/NET", {}, seed0);
  } catch (const std::invalid_argument &) {
    unknownSigningDomainRejected = true;
  }
  require(unknownSigningDomainRejected,
          "signing must reject domains outside the frozen v1 registry");
  require(!Codec::verifyDomainPreimage("SIGN/NET", {}, pub0, {}),
          "verification must reject domains outside the frozen v1 registry");

  // Handshake transcript vector verification.
  const auto transcriptBytes = nodo::crypto::hexDecode(
      extractNamedSubfieldHex(json, "handshake_transcript", "preimage_hex"));
  const auto expectedTranscriptSig = sigFromHex(extractNamedSubfieldHex(
      json, "handshake_transcript", "signature_hex"));

  const auto transcript = [&] {
    try {
      return Codec::decodeHandshakeTranscript(transcriptBytes);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("handshake transcript vector: ") +
                               error.what());
    }
  }();
  require(Codec::encodeHandshakeTranscript(transcript) == transcriptBytes,
          "HandshakeTranscript must round-trip byte-for-byte");
  require(Codec::signDomainPreimage("SIGN/HANDSHAKE", transcriptBytes, seed0) ==
              expectedTranscriptSig,
          "HandshakeTranscript signature must match initiator seed0 vector");
  Codec::AuthMessage authMsg{
      Primitives::hash("HANDSHAKE-MSG", transcript.initiatorHello),
      Primitives::hash("HANDSHAKE-MSG", transcript.responderChallenge),
      expectedTranscriptSig};
  require(Codec::verifyHandshakeAuth(transcript, authMsg, pub0),
          "verifyHandshakeAuth must accept initiator signature");
  require(!Codec::verifyHandshakeAuth(transcript, authMsg, pub1),
          "verifyHandshakeAuth must reject wrong signer key");

  // SignedPeerRecord vector verification.
  const auto peerRecordBytes = nodo::crypto::hexDecode(
      extractNamedSubfieldHex(json, "signed_peer_record", "record_hex"));
  const auto peerPreimage = nodo::crypto::hexDecode(
      extractNamedSubfieldHex(json, "signed_peer_record", "preimage_hex"));
  const auto peerRecord = [&] {
    try {
      return Codec::decodeSignedPeerRecord(peerRecordBytes);
    } catch (const std::exception &error) {
      throw std::runtime_error(std::string("signed peer record vector: ") +
                               error.what());
    }
  }();
  require(Codec::encodeSignedPeerRecord(peerRecord) == peerRecordBytes,
          "SignedPeerRecord must round-trip byte-for-byte");
  require(Codec::encodeSignedPeerRecordUnsignedPreimage(peerRecord) ==
              peerPreimage,
          "SignedPeerRecord SIGN/PEER preimage must match vector");
  require(Codec::verifySignedPeerRecord(peerRecord),
          "SignedPeerRecord signature must verify");
}

void testHeaderRuleCommitments() {
  Codec::Header genesis;
  genesis.chainId = "test";
  genesis.time = 1;
  genesis.ruleSetHash = filledDigest(0x91);
  genesis.nextRuleSetHash = genesis.ruleSetHash;
  require(Codec::decodeHeader(Codec::encodeHeader(genesis)) == genesis,
          "genesis must retain its v1 rules");

  auto invalid = genesis;
  invalid.parentId = filledDigest(0x11);
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "genesis must not have a parent");
  invalid = genesis;
  invalid.parentQcHash = filledDigest(0x12);
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "genesis must not have a parent QC");

  auto boundary = genesis;
  boundary.nextProtocolVersion = 2;
  boundary.nextRuleSetHash = filledDigest(0x92);
  require(rejects([&] { (void)Codec::encodeHeader(boundary); }),
          "genesis cannot announce a protocol upgrade");
  boundary.height = 3456;
  boundary.parentId = filledDigest(0x11);
  boundary.parentQcHash = filledDigest(0x12);
  const auto encoded = Codec::encodeHeader(boundary);
  require(Codec::decodeHeader(encoded) == boundary,
          "the last v1 header can commit to version 2");

  // The independent conformance corpus checks the corresponding wire inputs.
  invalid = boundary;
  invalid.protocolVersion = 2;
  invalid.ruleSetHash = boundary.nextRuleSetHash;
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "a v1 prefix cannot carry an active v2 header");
  invalid = boundary;
  invalid.nextProtocolVersion = 3;
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "a v1 header cannot skip a version");
  invalid.nextProtocolVersion = 1;
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "a changed rule hash requires a new version");
  invalid = boundary;
  invalid.ruleSetHash = {};
  require(rejects([&] { (void)Codec::encodeHeader(invalid); }),
          "an active v1 rule hash cannot be zero");
}

void testCapacityAtGenesisAndChange() {
  const auto vectors = parseTopLevelVectors(
      nodo::test::readSpecFile("v1-object-vectors.json"));
  auto genesis = Codec::decodeGenesis(nodo::crypto::hexDecode(
      vectors.at(static_cast<std::size_t>(Kind::GENESIS) - 1U).bytesHex));
  auto &p = genesis.parameters;
  p.maxBlockBytes = p.maxTxBytes + 64'034;
  p.maxTxUnits = p.maxTxBytes + 44'124;
  require(Codec::decodeGenesis(Codec::encodeGenesis(genesis)) == genesis,
          "genesis must admit exact joint capacity");
  --p.maxBlockBytes;
  require(rejects([&] { (void)Codec::encodeGenesis(genesis); }) &&
              rejects([&] {
                (void)Codec::encodeStateValue(
                    9, Codec::ParameterScheduleStateValue{p});
              }),
          "genesis and scheduled parameter leaves share capacity limits");
  ++p.maxBlockBytes;
  --p.maxTxUnits;
  require(rejects([&] { (void)Codec::encodeGenesis(genesis); }),
          "genesis must reserve transaction work including effects");
  ++p.maxTxUnits;
  const auto change = [&](std::uint8_t tag, std::uint64_t value) {
    return Codec::applyParameterChange(p, {tag, value, 2});
  };
  require(rejects([&] { (void)change(4, p.maxBlockBytes - 1); }) &&
              rejects([&] { (void)change(5, p.maxTxUnits - 1); }) &&
              rejects([&] { (void)change(3, 427); }) &&
              rejects([&] { (void)change(4, (1ULL << 32) + 999'999); }) &&
              rejects([&] { (void)change(2, ~std::uint64_t{0}); }),
          "changing one field cannot invalidate capacity or wrap a fee");
  const auto lower = change(3, 428);
  const auto small = Codec::applyParameterChange(lower, {4, 64'462, 3});
  require(small.maxTxBytes == 428 && small.maxBlockBytes == 64'462 &&
              rejects([&] {
                (void)Codec::applyParameterChange(small, {3, 429, 4});
              }),
          "validate each replacement against the last scheduled row");
}

void testValidatorKeyRotation() {
  const auto vectors = parseTopLevelVectors(
      nodo::test::readSpecFile("v1-object-vectors.json"));
  const auto bytes = [&](Kind kind) {
    return nodo::crypto::hexDecode(
        vectors.at(static_cast<std::size_t>(kind) - 1U).bytesHex);
  };
  const auto original = Codec::decodeValidatorSet(bytes(Kind::VALIDATOR_SET));
  auto rotated = original;
  auto vote = Codec::decodeVote(bytes(Kind::VOTE));
  const auto entry = std::find_if(
      rotated.entries.begin(), rotated.entries.end(),
      [&](const auto &item) { return item.validatorId == vote.validatorId; });
  require(entry != rotated.entries.end(), "vote signer is in the genesis set");
  const auto seed = filledDigest(0x71);
  entry->consensusKey = Codec::deriveEd25519PublicKey(seed);
  const auto rotatedRoot = Codec::hashValidatorSet(rotated);
  require(Codec::decodeValidatorSet(Codec::encodeValidatorSet(rotated)) ==
              rotated && rotatedRoot != Codec::hashValidatorSet(original),
          "rotation retains the ID and changes the set commitment");

  auto genesis = Codec::decodeGenesis(bytes(Kind::GENESIS));
  genesis.validators = rotated;
  require(rejects([&] { (void)Codec::encodeGenesis(genesis); }),
          "genesis IDs must derive from the registration key");
  genesis.validators = original;
  genesis.initialLots.front().status = 7;
  require(rejects([&] { (void)Codec::encodeGenesis(genesis); }),
          "proposal deposits cannot appear in genesis");

  vote.signature = Codec::signDomainPreimage(
      "SIGN/VOTE", Codec::encodeVoteUnsignedPreimage(vote), seed);
  const auto signedVote = Codec::encodeVote(vote);
  require(Codec::verifyVoteSignature(vote, *entry) &&
              !Codec::verifyVoteSignature(vote, entry->consensusKey),
          "a key alone cannot authenticate a different registration ID");
  require(Codec::verifyObjectSignatures(
              signedVote, always(rotated)) &&
              !Codec::verifyObjectSignatures(
                  signedVote, always(original)) &&
              !Codec::verifyObjectSignatures(
                  bytes(Kind::VOTE), always(rotated)),
          "votes must use the consensus key authorized at that height");
  auto qc = Codec::decodeQuorumCertificate(bytes(Kind::QUORUM_CERTIFICATE));
  qc.setRoot = rotatedRoot;
  require(!Codec::verifyObjectSignatures(
              Codec::encodeQuorumCertificate(qc), always(rotated)),
          "a new set root alone cannot authorize an old signature");
  for (auto &member : qc.votes) {
    if (member.validatorId == vote.validatorId) {
      member = {vote.validatorId, vote.voteTime, vote.signature};
    }
  }
  require(Codec::verifyObjectSignatures(
              Codec::encodeQuorumCertificate(qc), always(rotated)),
          "QC verification must resolve the rotated key by stable ID");
  auto duplicate = rotated;
  duplicate.entries[1].consensusKey = duplicate.entries[0].consensusKey;
  require(!Codec::verifyObjectSignatures(
              signedVote, always(duplicate)),
          "an ambiguous key assignment cannot authenticate a vote");
  vote.validatorId = Codec::deriveValidatorId(entry->consensusKey);
  vote.signature = Codec::signDomainPreimage(
      "SIGN/VOTE", Codec::encodeVoteUnsignedPreimage(vote), seed);
  require(!Codec::verifyVoteSignature(vote, *entry) &&
              !Codec::verifyObjectSignatures(
                  Codec::encodeVote(vote), always(rotated)),
          "rotation does not authorize the ID derived from the new key");

  auto proposal = Codec::decodeProposal(bytes(Kind::PROPOSAL));
  require(proposal.header.round == 0 && proposal.round == 1 &&
              proposal.header.proposer == original.entries.at(0).validatorId &&
              proposal.proposer == original.entries.at(1).validatorId,
          "equal genesis weights break both round ties by validator ID");
  proposal.validRound.reset();
  proposal.validPrevoteQc.reset();
  require(rejects([&] { (void)Codec::encodeProposalUnsignedPreimage(proposal); }),
          "an earlier value needs its PREVOTE certificate");
  // A fresh value in the rotated validator's own slot.
  proposal.round = static_cast<std::uint64_t>(entry - rotated.entries.begin());
  proposal.proposer = entry->validatorId;
  proposal.header.round = proposal.round;
  proposal.header.proposer = proposal.proposer;
  proposal.header.validatorSetRoot = rotatedRoot;
  proposal.signature = Codec::signDomainPreimage(
      "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(proposal), seed);
  const auto header = Codec::encodeSignedProposalHeader(
      Codec::signedProposalHeader(proposal));
  const auto commitment = Codec::signedProposalHeader(proposal);
  require(Codec::verifySignedProposalHeader(commitment, *entry) &&
              !Codec::verifySignedProposalHeader(commitment, entry->consensusKey),
          "a rotated proposal requires the historical identity binding");
  require(Codec::verifyObjectSignatures(
              Codec::encodeProposal(proposal), always(rotated)) &&
              Codec::verifyObjectSignatures(header, always(rotated)) &&
              !Codec::verifyObjectSignatures(header, always(original)),
          "proposals and compact headers use the rotated consensus key");

  auto snapshot = Codec::decodeStateSnapshot(bytes(Kind::STATE_SNAPSHOT));
  const auto &first = rotated.entries[0];
  const auto &second = rotated.entries[1];
  auto registrySnapshot = [&](const PublicKeyBytes &pendingKey) {
    const Codec::ValidatorStateValue a{first.owner, first.consensusKey,
                                      2, 0, 0, 0, filledDigest(1), pendingKey, 3};
    const Codec::ValidatorStateValue b{second.owner, second.consensusKey,
                                      2, 0, 0, 0, filledDigest(2), {}, 0};
    snapshot.leaves = {{4, stateKey(first.validatorId), {}, a},
                       {4, stateKey(second.validatorId), {}, b}};
    snapshot.leafCount = 2;
    snapshot.header.stateRoot = Primitives::merkleRoot(
        "state", {Codec::encodeStateLeaf(snapshot.leaves[0]),
                  Codec::encodeStateLeaf(snapshot.leaves[1])});
    return Codec::encodeStateSnapshot(snapshot);
  };
  const auto valid = registrySnapshot(
      Codec::deriveEd25519PublicKey(filledDigest(0x72)));
  require(Codec::encodeStateSnapshot(Codec::decodeStateSnapshot(valid)) == valid,
          "a snapshot preserves queued key rotations");
  require(rejects([&] { (void)registrySnapshot(second.consensusKey); }),
          "a pending key cannot already belong to another validator");
}

void testAllThirteenTransactionPayloadsAndFiveGovernanceActions() {
  const PrivateKeyBytes senderSeed = filledDigest(0x11);
  const PublicKeyBytes senderPub = Codec::deriveEd25519PublicKey(senderSeed);
  const Digest genesisHash = filledDigest(0x70);
  const Digest targetDigest = filledDigest(0x88);
  const Digest lot0 = filledDigest(0x31);
  const Digest lot1 = filledDigest(0x32);

  auto makeSignedTx = [&](std::uint8_t type, std::uint64_t amount,
                          const Codec::TransactionPayloadVariant &payload) {
    Codec::Transaction tx;
    tx.chainId = "nodo-v1-test";
    tx.genesisHash = genesisHash;
    tx.type = type;
    tx.senderKey = senderPub;
    tx.nonce = 1;
    tx.expiryHeight = 100;
    tx.amount = amount;
    tx.fee = 10;
    tx.inputLots = {lot0, lot1};
    tx.decodedPayload = payload;
    tx.payloadBytes = Codec::encodeTransactionPayload(type, amount, payload);
    tx.signature = Codec::signDomainPreimage(
        "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), senderSeed);
    return tx;
  };

  // Test all 5 governance actions inside type 11 GOVERNANCE_PROPOSE.
  const std::array<Codec::GovernanceAction, 5> govActions{{
      {1U, Codec::ParameterChangeAction{1U, 500U, 2U}},
      {2U, Codec::TreasurySpendAction{targetDigest, 2500U}},
      {3U, Codec::TextAction{}},
      {4U,
       Codec::ProtocolUpgradeAction{2U, 86400U, filledDigest(0x91),
                                    filledDigest(0x92), filledDigest(0x93)}},
      {5U, Codec::UpgradeCancelAction{86400U, filledDigest(0x94)}},
  }};

  for (const auto &act : govActions) {
    const auto actBytes = Codec::encodeGovernanceAction(act);
    const auto decodedAct = Codec::decodeGovernanceAction(act.kind, actBytes);
    require(decodedAct == act,
            "governance action kind must round-trip cleanly");

    Codec::GovernanceProposePayload propPayload;
    propPayload.kind = act.kind;
    propPayload.titleHash = filledDigest(0x55);
    propPayload.actionBytes = actBytes;
    propPayload.decodedAction = act;
    propPayload.expiryEpoch = 5;

    const auto tx = makeSignedTx(11U, 1000U, propPayload);
    const auto encoded = Codec::encodeTransaction(tx);
    const auto decoded = Codec::decodeTransaction(encoded);
    require(decoded == tx && Codec::verifyTransactionSignature(decoded),
            "GOVERNANCE_PROPOSE transaction must round-trip and verify for all "
            "5 governance actions");
  }

  // Test all 13 transaction types.
  const std::vector<
      std::pair<std::uint8_t, Codec::TransactionPayloadVariant>>
      cases{
          {1U, Codec::TransferPayload{targetDigest}},
          {2U, Codec::BurnPayload{}},
          {3U, Codec::StakeDepositPayload{targetDigest}},
          {4U, Codec::StakeUnlockPayload{targetDigest}},
          {5U, Codec::StakeWithdrawPayload{targetDigest}},
          {6U, Codec::StakeTopUpPayload{targetDigest}},
          {7U, Codec::ValidatorRegisterPayload{senderPub, targetDigest}},
          {8U, Codec::ValidatorExitRequestPayload{targetDigest}},
          {9U, Codec::ValidatorUnjailRequestPayload{targetDigest}},
          {10U,
           Codec::ValidatorKeyRotatePayload{targetDigest, senderPub, 4U}},
          {11U,
           Codec::GovernanceProposePayload{
               3U, filledDigest(0x55), {}, {3U, Codec::TextAction{}}, 5U}},
          {12U, Codec::GovernanceVotePayload{targetDigest, 1U, targetDigest}},
          {13U, Codec::GovernanceExecutePayload{targetDigest}},
      };

  for (const auto &[type, payload] : cases) {
    const std::uint64_t amount = (type <= 6U || type == 11U) ? 500U : 0U;
    const auto tx = makeSignedTx(type, amount, payload);
    const auto bytes = Codec::encodeTransaction(tx);
    const auto decoded = Codec::decodeTransaction(bytes);
    require(decoded == tx && Codec::verifyTransactionSignature(decoded),
            "transaction type must round-trip and verify signature");

    // Wrong amount class must be rejected.
    const std::uint64_t badAmount = (amount == 0U) ? 1U : 0U;
    bool badAmountRejected = false;
    try {
      (void)Codec::encodeTransactionPayload(type, badAmount, payload);
    } catch (const std::invalid_argument &) {
      badAmountRejected = true;
    }
    require(badAmountRejected,
            "prohibited amount class must be rejected for tx type");
  }

  // Reject unsorted or duplicate input lots.
  auto badLotsTx =
      makeSignedTx(1U, 500U, Codec::TransferPayload{targetDigest});
  badLotsTx.inputLots = {lot1, lot0};
  bool unsortedLotsRejected = false;
  try {
    (void)Codec::encodeTransaction(badLotsTx);
  } catch (const std::invalid_argument &) {
    unsortedLotsRejected = true;
  }
  require(unsortedLotsRejected, "unsorted input_lots must be rejected");

  // Reject invalid chain_id and non-NFC UTF-8 strings.
  auto badChainTx =
      makeSignedTx(1U, 500U, Codec::TransferPayload{targetDigest});
  badChainTx.chainId = "Invalid_Uppercase";
  bool badChainRejected = false;
  try {
    (void)Codec::encodeTransaction(badChainTx);
  } catch (const std::invalid_argument &) {
    badChainRejected = true;
  }
  require(badChainRejected, "uppercase chain_id must be rejected");
}

void testAllTwentyOneNetworkPayloadsAndFraming() {
  const std::string json = nodo::test::readSpecFile("v1-object-vectors.json");
  const auto vectors = parseTopLevelVectors(json);
  const auto proposalVec =
       Codec::decodeProposal(nodo::crypto::hexDecode(vectors[6].bytesHex));
  const auto voteVec =
      Codec::decodeVote(nodo::crypto::hexDecode(vectors[5].bytesHex));
  const auto qcVec = Codec::decodeQuorumCertificate(
      nodo::crypto::hexDecode(vectors[7].bytesHex));
  const auto artifactVec = Codec::decodeFinalizedArtifact(
      nodo::crypto::hexDecode(vectors[11].bytesHex));
  const auto evidenceVec =
      Codec::decodeEvidence(nodo::crypto::hexDecode(vectors[8].bytesHex));
  const auto txVec =
      Codec::decodeTransaction(nodo::crypto::hexDecode(vectors[1].bytesHex));
  const auto setVec =
      Codec::decodeValidatorSet(nodo::crypto::hexDecode(vectors[9].bytesHex));
  const auto pageVec = Codec::decodeStateSnapshot(
      nodo::crypto::hexDecode(vectors[12].bytesHex));
  const auto peerRecordVec = Codec::decodeSignedPeerRecord(
      nodo::crypto::hexDecode(
          extractNamedSubfieldHex(json, "signed_peer_record", "record_hex")));

  const PrivateKeyBytes peerSeed = filledDigest(0x33);
  const PublicKeyBytes peerPub = Codec::deriveEd25519PublicKey(peerSeed);
  const Digest peerId = Codec::derivePeerId(peerPub);
  const Digest d1 = filledDigest(0x41);
  const Digest d2 = filledDigest(0x42);

  const std::vector<std::pair<std::uint16_t, Codec::NetworkMessageVariant>>
      messages{
          {1U, Codec::HelloMessage{peerId, peerPub, d1, 1U}},
          {2U, Codec::ChallengeMessage{peerId, peerPub, d1, d2}},
          {3U, Codec::AuthMessage{d1, d2, SignatureBytes{}}},
          {4U,
           Codec::StatusMessage{1U, d1, d2, qcVec.setRoot, 1U, d1, 0U, 1U, d1,
                                {1U, 2U}}},
          {5U, Codec::TxInvMessage{{d1, d2}}},
          {6U, Codec::TxRequestMessage{7U, {d1, d2}}},
          {7U, Codec::TxBodyMessage{7U, {txVec}}},
          {8U, Codec::ProposalMessage{proposalVec}},
          {9U, Codec::VoteMessage{voteVec}},
          {10U, Codec::QcMessage{qcVec}},
          {11U, Codec::FinalizedMessage{artifactVec}},
          {12U, Codec::BlockRangeRequestMessage{9U, 1U, 2U}},
          {13U, Codec::BlockRangeResponseMessage{9U, {artifactVec}}},
          {14U, Codec::CheckpointMessage{artifactVec.header, setVec, qcVec}},
          {15U, Codec::EvidenceInvMessage{{d1}}},
          {16U, Codec::EvidenceBodyMessage{11U, {evidenceVec}}},
          {17U, Codec::SnapshotManifestMessage{12U, pageVec.header, 1U, 1U}},
          {18U, Codec::SnapshotChunkMessage{12U, 0U, pageVec}},
          {19U, Codec::PeerExchangeMessage{{peerRecordVec}}},
          {20U, Codec::PingMessage{42U}},
          {21U, Codec::PongMessage{42U}},
      };

  require(messages.size() == 21U, "must test all 21 network message types");

  for (const auto &[type, msg] : messages) {
    Codec::NetworkEnvelope env;
    env.chainId = "nodo-v1-test";
    env.genesisHash = filledDigest(0x70);
    env.type = type;
    env.senderId = peerId;
    env.sequence = type;
    env.createdAt = 1760000010;
    env.ttlSeconds = 60;
    env.decodedPayload = msg;
    env.payloadBytes = Codec::encodeNetworkPayload(type, msg);
    env.payloadHash = Primitives::hash("NET-PAYLOAD", env.payloadBytes);
    env.signature = Codec::signDomainPreimage(
        "SIGN/ENVELOPE", Codec::encodeNetworkEnvelopeUnsignedPreimage(env),
        peerSeed);

    const auto framed = Codec::encodeNetworkFrame(env);
    const auto decoded = Codec::decodeNetworkFrame(framed);
    require(decoded == env,
            "network message type must round-trip through framed envelope");
    require(Codec::verifyNetworkEnvelopeSignature(decoded, peerPub),
            "network envelope signature must verify");
  }

  // Reject unsorted STATUS supported_versions.
  bool badStatusRejected = false;
  try {
    (void)Codec::encodeNetworkPayload(
        4U, Codec::StatusMessage{1U, d1, d2, d1, 1U, d1, 0U, 1U, d1, {2U, 1U}});
  } catch (const std::invalid_argument &) {
    badStatusRejected = true;
  }
  require(badStatusRejected,
          "unsorted STATUS supported_versions must be rejected");
}

void testAllThirteenStateDomainsAndTenSystemRecords() {
  const PrivateKeyBytes seed0 = filledDigest(0x11);
  const PublicKeyBytes pub0 = Codec::deriveEd25519PublicKey(seed0);
  const Digest acct0 = Codec::deriveAccountId(pub0);
  const Digest val0 = Codec::deriveValidatorId(pub0);
  const Digest d1 = filledDigest(0x21);
  const Digest d2 = filledDigest(0x22);
  const Digest zeroKey{};

  // Verify Domain 12 (PROPOSER_SCHEDULE) matches 1.13 signed i128 vector.
  Digest id1{}, id2{}, id3{}, id4{};
  id1.fill(1);
  id2.fill(2);
  id3.fill(3);
  id4.fill(4);
  Codec::ProposerScheduleStateValue schedVal;
  schedVal.setRoot = filledDigest(0xaa);
  schedVal.lastFinalizedHeight = 1;
  schedVal.totalWeight = 6;
  schedVal.entries = {
      {id1, 1},
      {id2, -3},
      {id3, 1},
      {id4, 1},
  };
  const auto schedBytes = Codec::encodeStateValue(12U, schedVal);
  require(Primitives::hex(Codec::hashStateValue(schedBytes)) ==
              "a178e9d58e90af1ced3dda5bd114d00b1cc836570fa0032792bb36a8b319768a",
          "Domain 12 PROPOSER_SCHEDULE state value must match 1.13 vector");
  const Codec::StateLeaf schedLeaf{12U, stateKey(zeroKey), schedBytes,
                                   schedVal};
  require(Codec::decodeStateLeaf(Codec::encodeStateLeaf(schedLeaf)) ==
              schedLeaf,
          "Domain 12 PROPOSER_SCHEDULE leaf must round-trip cleanly");

  // Verify Domain 13 (LIVENESS_WINDOW) matches 1.14 vector.
  auto suffixId = [](unsigned char s) {
    Digest d{};
    d.back() = s;
    return d;
  };
  Codec::LivenessWindowStateValue liveVal;
  liveVal.setRoot = suffixId(99);
  liveVal.lastFinalizedHeight = 0;
  liveVal.epoch = 0;
  liveVal.observedHeights = 0;
  liveVal.totalWeight = 10;
  liveVal.entries = {
      {suffixId(1), 4, 0},
      {suffixId(2), 3, 0},
      {suffixId(3), 2, 0},
      {suffixId(4), 1, 0},
  };
  const auto liveBytes = Codec::encodeStateValue(13U, liveVal);
  require(Primitives::hex(Codec::hashStateValue(liveBytes)) ==
              "6a87da18306fbcb88a69a4c705acadc873460eb4cbe5eb591a138dfbfa0196b0",
          "Domain 13 LIVENESS_WINDOW state value must match 1.14 vector");
  const Codec::StateLeaf liveLeaf{13U, stateKey(zeroKey), liveBytes, liveVal};
  require(Codec::decodeStateLeaf(Codec::encodeStateLeaf(liveLeaf)) == liveLeaf,
          "Domain 13 LIVENESS_WINDOW leaf must round-trip cleanly");

  // Verify remaining Domains 1..11 round-trip cleanly.
  Codec::ParameterSet params{
      28800U, 3U,       10000U,   65536U,   1048576U, 5000000U,
      109660U, 1U,      1U,       1000U,    100000U,  2U,
      3333U,  2U,       2419200U, 1814400U, 1209600U, 6U,
      500U,   1000U,    2419200U};
  auto zeroBaseFee = params;
  zeroBaseFee.feeBase = 0;
  require(Codec::decodeParameterSet(Codec::encodeParameterSet(zeroBaseFee)) ==
              zeroBaseFee,
          "fee_base is an unsigned value and may canonically be zero");
  auto excessiveClockSkew = params;
  excessiveClockSkew.maxFutureSkewSeconds = 31U;
  bool excessiveClockSkewRejected = false;
  try {
    (void)Codec::encodeParameterSet(excessiveClockSkew);
  } catch (const std::invalid_argument &) {
    excessiveClockSkewRejected = true;
  }
  require(excessiveClockSkewRejected,
          "parameter codec must enforce the 30-second future-skew cap");

  const std::vector<Codec::StateLeaf> domainLeaves{
      {1U, stateKey(acct0), {}, Codec::AccountStateValue{1U, 1000U, pub0}},
      {2U, stateKey(d1), {},
       Codec::CoinLotStateValue{d2, acct0, 1000U, 1U, 1U, 0}},
      {3U, stateKey(d1), {},
       Codec::StakeStateValue{acct0, val0, {d1}, {d2}, 2U}},
      {4U, stateKey(val0), {},
       Codec::ValidatorStateValue{acct0, pub0, 2U, 0U, 0U, 0, d1, {}, 0}},
      {5U, stateKey(d1), {},
       Codec::ProposalStateValue{3U,
                                 {},
                                 {3U, Codec::TextAction{}},
                                 d2,
                                 1U,
                                 3U,
                                 5U,
                                 1U}},
      {6U,
       [&]() {
         auto key = stateKey(d1);
         const auto validator = stateKey(val0);
         key.insert(key.end(), validator.begin(), validator.end());
         return key;
       }(),
       {}, Codec::GovernanceVoteStateValue{1U, 100000U}},
      {7U, stateKey(d1), {},
       Codec::TreasuryExecutionStateValue{acct0, 500U, 2U}},
      {8U, stateKey(zeroKey), {},
       Codec::SupplyStateValue{100000U, 5000U, 1000U, 500U}},
      {9U, stateU64Key(2U), {}, Codec::ParameterScheduleStateValue{params}},
      {10U, stateKey(d1), {}, Codec::EvidenceStateValue{6U, val0, 500U}},
      {11U, stateU64Key(100U), {},
       Codec::UpgradeScheduleStateValue{1U, 2U, d1, d2, d1, d2, d1, 1U}},
      schedLeaf,
      liveLeaf,
  };

  require(domainLeaves.size() == 13U, "must test all 13 state leaf domains");
  for (const auto &leaf : domainLeaves) {
    const auto encoded = Codec::encodeStateLeaf(leaf);
    const auto decoded = Codec::decodeStateLeaf(encoded);
    require(decoded.domain == leaf.domain && decoded.key == leaf.key &&
                decoded.decodedValue == leaf.decodedValue,
            "state leaf domain must round-trip cleanly");
  }
  const Codec::StateLeaf recipient{
      1U, stateKey(acct0), {}, Codec::AccountStateValue{0U, 1000U, {}}};
  require(Codec::decodeStateLeaf(Codec::encodeStateLeaf(recipient)).decodedValue ==
              recipient.decodedValue,
          "a first-time recipient may have an undisclosed account key");

  Codec::StakeStateValue full{acct0, val0, {}, {}, 2U};
  for (unsigned int i = 0; i < 256U; ++i) {
    full.lockedLots.push_back(suffixId(static_cast<unsigned char>(i)));
  }
  const auto bytes = Codec::encodeStateValue(3U, full);
  require(Codec::decodeStateValue(3U, stateKey(d1), bytes) ==
              Codec::StateValueVariant{full},
          "a position with 256 linked lots must round-trip");
  auto extra = d1;
  extra[0] = 1;
  full.unbondingLots.push_back(extra);
  require(rejects([&] { (void)Codec::encodeStateValue(3U, full); }),
          "the unbonding list shares the locked list's bound");

  // Test all 10 system transition record tags (Tags 1..10).
  const auto scheduleHash = Codec::hashStateValue(schedBytes);
  const auto livenessHash = Codec::hashStateValue(liveBytes);
  const std::vector<Codec::SystemRecord> sysRecords{
      {1U, suffixId(1), d1, stateKey(d2)},
      {4U, suffixId(4), d1, stateKey(d2)},
      {7U, suffixId(7), d1, stateKey(d2)},
      {8U, suffixId(8), d1, Codec::encodeStateValue(11U, domainLeaves[10].decodedValue)},
      {5U, suffixId(5), d1, stateKey(d2)},
      {6U, suffixId(6), d1, stateKey(d2)},
      {2U, suffixId(2), d1, stateKey(d2)},
      {3U, suffixId(3), d1, stateKey(d2)},
      {10U, suffixId(10), d1, stateKey(livenessHash)},
      {9U, suffixId(9), d1, stateKey(scheduleHash)},
  };

  require(sysRecords.size() == 10U,
          "must test all 10 system transition record tags");
  for (const auto &rec : sysRecords) {
    const auto encoded = Codec::encodeSystemRecord(rec);
    const auto decoded = Codec::decodeSystemRecord(encoded);
    require(decoded == rec, "system transition record must round-trip cleanly");
    (void)Codec::hashSystemRecord(decoded);
  }
  Codec::BlockBody body{{}, {}, sysRecords};
  require(Codec::decodeBlockBody(Codec::encodeBlockBody(body)) == body,
          "system records preserve phase order and governance execution order");
  body.systemRecords.insert(body.systemRecords.begin() + 1,
                            Codec::SystemRecord{1U, suffixId(0), d1, stateKey(d2)});
  require(rejects([&] { (void)Codec::encodeBlockBody(body); }),
          "slash records must be sorted by evidence ID");
}

void testGenesisUnbondingAndJailDurationBounds() {
  const auto vectors = parseTopLevelVectors(
      nodo::test::readSpecFile("v1-object-vectors.json"));
  const auto genesisBytes = nodo::crypto::hexDecode(
      vectors.at(static_cast<std::size_t>(Kind::GENESIS) - 1U).bytesHex);
  const auto base = Codec::decodeGenesis(genesisBytes);

  // Valid 28-day case must remain accepted.
  auto valid28 = base;
  valid28.parameters.unbondingSeconds = 2419200U;
  valid28.parameters.jailSeconds = 2419200U;
  require(Codec::decodeGenesis(Codec::encodeGenesis(valid28)) == valid28,
          "28-day unbonding and jail durations must remain accepted");

  // Values below the 28-day minimum must remain rejected.
  auto belowMin = valid28;
  belowMin.parameters.unbondingSeconds = 2419199U;
  require(rejects([&] { (void)Codec::encodeParameterSet(belowMin.parameters); }) &&
              rejects([&] { (void)Codec::encodeGenesis(belowMin); }),
          "unbonding duration below 28 days must be rejected");

  // INT64_MAX durations cannot produce a valid positive signed deadline.
  auto impossible = valid28;
  impossible.parameters.unbondingSeconds =
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
  impossible.parameters.jailSeconds = impossible.parameters.unbondingSeconds;
  require(rejects([&] { (void)Codec::encodeParameterSet(impossible.parameters); }) &&
              rejects([&] { (void)Codec::encodeGenesis(impossible); }),
          "INT64_MAX unbonding/jail durations must be rejected");

  // Exact genesis deadline boundary: genesisTime + activationDelay * L * T + jail <= INT64_MAX.
  const std::uint64_t epochDuration =
      base.parameters.epochLengthBlocks * base.parameters.targetBlockSeconds;
  const std::uint64_t firstSettlementTime =
      static_cast<std::uint64_t>(base.genesisTime) +
      base.parameters.activationDelayEpochs * epochDuration;
  const std::uint64_t maxRepresentableDuration =
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) -
      firstSettlementTime;

  auto exactBoundary = valid28;
  exactBoundary.parameters.unbondingSeconds = maxRepresentableDuration;
  exactBoundary.parameters.jailSeconds = maxRepresentableDuration;
  require(Codec::decodeGenesis(Codec::encodeGenesis(exactBoundary)) ==
              exactBoundary,
          "exact representable genesis deadline bound must be accepted");

  auto onePastGenesisBound = exactBoundary;
  onePastGenesisBound.parameters.jailSeconds = maxRepresentableDuration + 1U;
  require(rejects([&] { (void)Codec::encodeGenesis(onePastGenesisBound); }),
          "jail duration overflowing signed 64-bit time at first settlement must be rejected at genesis");

  auto onePastUnbondingBound = exactBoundary;
  onePastUnbondingBound.parameters.unbondingSeconds = maxRepresentableDuration + 1U;
  onePastUnbondingBound.parameters.jailSeconds = maxRepresentableDuration + 1U;
  require(rejects([&] { (void)Codec::encodeGenesis(onePastUnbondingBound); }),
          "unbonding duration overflowing signed 64-bit time at first settlement must be rejected at genesis");

  // Even 28-day durations must be rejected when genesisTime is too close to INT64_MAX.
  auto lateGenesis = valid28;
  lateGenesis.genesisTime =
      std::numeric_limits<std::int64_t>::max() - 100;
  require(rejects([&] { (void)Codec::encodeGenesis(lateGenesis); }),
          "genesis time leaving no room for 28-day deadline must be rejected");
}

} // namespace

int main() {
  try {
    const auto run = [](std::string_view name, const auto &test) {
      try {
        test();
      } catch (const std::exception &error) {
        throw std::runtime_error(std::string(name) + ": " + error.what());
      }
    };
    run("published vectors", testPublishedFourteenKindAndHandshakeVectors);
    run("header rule commitments", testHeaderRuleCommitments);
    run("genesis and scheduled capacity", testCapacityAtGenesisAndChange);
    run("validator key rotation", testValidatorKeyRotation);
    run("transaction payloads and governance actions",
        testAllThirteenTransactionPayloadsAndFiveGovernanceActions);
    run("network payloads and framing",
        testAllTwentyOneNetworkPayloadsAndFraming);
    run("state domains and system records",
        testAllThirteenStateDomainsAndTenSystemRecords);
    run("genesis unbonding and jail duration bounds",
        testGenesisUnbondingAndJailDurationBounds);
    std::cout << "V1 canonical codec tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 canonical codec tests failed: " << error.what() << '\n';
    return 1;
  }
}
