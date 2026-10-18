#include "../common/TestFramework.hpp"
#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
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

Digest filledDigest(unsigned char value) {
  Digest d{};
  d.fill(value);
  return d;
}

Digest digestFromHex(const std::string &hex) {
  const auto raw = nodo::crypto::hexDecode(hex);
  require(raw.size() == 32U, "expected 32-byte hex digest");
  Digest out{};
  std::copy_n(raw.begin(), 32, out.begin());
  return out;
}

SignatureBytes sigFromHex(const std::string &hex) {
  const auto raw = nodo::crypto::hexDecode(hex);
  require(raw.size() == 64U, "expected 64-byte hex signature");
  SignatureBytes out{};
  std::copy_n(raw.begin(), 64, out.begin());
  return out;
}

std::string loadVectorsJsonFile() {
  const std::array<std::filesystem::path, 4> candidates{
      "docs/spec/v1-object-vectors.json",
      "../docs/spec/v1-object-vectors.json",
      "../../docs/spec/v1-object-vectors.json",
      "../../../docs/spec/v1-object-vectors.json"};
  for (const auto &path : candidates) {
    if (std::filesystem::exists(path)) {
      std::ifstream in(path);
      std::ostringstream ss;
      ss << in.rdbuf();
      return ss.str();
    }
  }
  throw std::runtime_error("unable to locate docs/spec/v1-object-vectors.json");
}

struct VectorEntry {
  std::uint16_t kind = 0;
  std::string name;
  std::size_t byteLength = 0;
  std::string bytesHex;
  std::string sha256Hex;
  std::string domainTag;
  std::string domainHashHex;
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
      R"re(\{\s*"kind"\s*:\s*(\d+)\s*,\s*"name"\s*:\s*"([^"]+)"\s*,\s*"byte_length"\s*:\s*(\d+)\s*,\s*"bytes_hex"\s*:\s*"([0-9a-f]+)"\s*,\s*"sha256"\s*:\s*"([0-9a-f]+)"\s*,\s*"domain_tag"\s*:\s*"([^"]+)"\s*,\s*"domain_hash"\s*:\s*"([0-9a-f]+)"\s*\})re");
  auto begin = std::sregex_iterator(json.begin(), json.end(), re);
  auto end = std::sregex_iterator();
  for (auto it = begin; it != end; ++it) {
    VectorEntry entry;
    entry.kind = static_cast<std::uint16_t>(std::stoul((*it)[1].str()));
    entry.name = (*it)[2].str();
    entry.byteLength = static_cast<std::size_t>(std::stoull((*it)[3].str()));
    entry.bytesHex = (*it)[4].str();
    entry.sha256Hex = (*it)[5].str();
    entry.domainTag = (*it)[6].str();
    entry.domainHashHex = (*it)[7].str();
    result.push_back(entry);
  }
  return result;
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
  const std::string json = loadVectorsJsonFile();
  const auto vectors = parseTopLevelVectors(json);
  require(vectors.size() == 14U,
          "v1-object-vectors.json must contain all 14 top-level kinds");

  const PrivateKeyBytes seed0 = filledDigest(0x11);
  const PrivateKeyBytes seed1 = filledDigest(0x22);
  const PrivateKeyBytes seed2 = filledDigest(0x33);
  const PrivateKeyBytes seed3 = filledDigest(0x44);

  const PublicKeyBytes pub0 = Codec::deriveEd25519PublicKey(seed0);
  const PublicKeyBytes valPub = Codec::deriveEd25519PublicKey(seed1);
  const PublicKeyBytes peerPub = Codec::deriveEd25519PublicKey(seed2);
  const PublicKeyBytes respPub = Codec::deriveEd25519PublicKey(seed3);

  require(Primitives::hex(pub0) ==
              "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
          "Ed25519 public key derivation for seed0 must match vector");
  require(Primitives::hex(valPub) ==
              "197f6b23e16c8532c6abd8c7f3c4f529d60e56633b9b3388181f2a33202e83c3",
          "Ed25519 public key derivation for seed1 must match vector");
  require(Primitives::hex(peerPub) ==
              "73d9f12c956b00666987e3c3f888641139a6d7768198c24885f6582765bd29c8",
          "Ed25519 public key derivation for seed2 must match vector");
  require(Primitives::hex(respPub) ==
              "2ac96b1f8c469a4761614b912b51bf67b875ffc729ea002bb4d3ba88b517f70b",
          "Ed25519 public key derivation for seed3 must match vector");

  Codec::ValidatorSet activeSet;
  for (const auto &vec : vectors) {
    const auto raw = nodo::crypto::hexDecode(vec.bytesHex);
    require(raw.size() == vec.byteLength,
            "vector byte_length must match decoded hex length for " + vec.name);
    require(Primitives::hex(rawSha256(raw)) == vec.sha256Hex,
            "vector sha256 must match for " + vec.name);

    const auto decoded = Codec::decodeTopLevel(raw);
    require(static_cast<std::uint16_t>(decoded.kind) == vec.kind,
            "decoded kind must match vector kind for " + vec.name);
    const auto reencoded = Codec::encodeTopLevel(decoded);
    require(reencoded == raw,
            "re-encoded top-level bytes must match byte-for-byte for " +
                vec.name);
    require(Primitives::hex(Primitives::hash(vec.domainTag, reencoded)) ==
                vec.domainHashHex,
            "domain hash must match published vector for " + vec.name);

    if (decoded.kind == Kind::VALIDATOR_SET) {
      activeSet = std::get<Codec::ValidatorSet>(decoded.object);
      require(Primitives::hex(Codec::hashValidatorSet(activeSet)) ==
                  vec.domainHashHex,
              "hashValidatorSet must match vector");
    } else if (decoded.kind == Kind::TRANSACTION) {
      const auto &tx = std::get<Codec::Transaction>(decoded.object);
      require(Codec::verifyTransactionSignature(tx),
              "published transaction vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/TX", Codec::encodeTransactionUnsignedPreimage(tx), seed0);
      require(expectedSig == tx.signature,
              "deterministic Ed25519 signing must reproduce tx vector signature");
    } else if (decoded.kind == Kind::VOTE) {
      const auto &vote = std::get<Codec::Vote>(decoded.object);
      require(Codec::verifyVoteSignature(vote, valPub),
              "published vote vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/VOTE", Codec::encodeVoteUnsignedPreimage(vote), seed1);
      require(expectedSig == vote.signature,
              "deterministic Ed25519 signing must reproduce vote vector signature");
    } else if (decoded.kind == Kind::PROPOSAL) {
      const auto &prop = std::get<Codec::Proposal>(decoded.object);
      require(Codec::verifyProposalSignature(prop, valPub),
              "published proposal vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(prop), seed1);
      require(
          expectedSig == prop.signature,
          "deterministic Ed25519 signing must reproduce proposal vector signature");
    } else if (decoded.kind == Kind::NETWORK_ENVELOPE) {
      const auto &env = std::get<Codec::NetworkEnvelope>(decoded.object);
      require(Codec::verifyNetworkEnvelopeSignature(env, peerPub),
              "published network envelope vector signature must verify");
      const auto expectedSig = Codec::signDomainPreimage(
          "SIGN/NET", Codec::encodeNetworkEnvelopeUnsignedPreimage(env), seed2);
      require(
          expectedSig == env.signature,
          "deterministic Ed25519 signing must reproduce envelope vector signature");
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

  // Verify unified pipeline gate across all 6 stages for all 14 vector objects.
  const std::array<Codec::PipelineStage, 6> stages{
      Codec::PipelineStage::PRODUCTION, Codec::PipelineStage::VOTING,
      Codec::PipelineStage::REPLAY,     Codec::PipelineStage::IMPORT,
      Codec::PipelineStage::STORAGE,    Codec::PipelineStage::SYNC};
  for (const auto &vec : vectors) {
    const auto raw = nodo::crypto::hexDecode(vec.bytesHex);
    for (const auto stage : stages) {
      require(Codec::verifyCanonicalObjectForStage(stage, raw, activeSet),
              "pipeline stage verification must accept valid vector " +
                  vec.name);
    }
  }

  // Handshake transcript vector verification.
  const auto transcriptBytes = nodo::crypto::hexDecode(
      extractNamedSubfieldHex(json, "handshake_transcript", "bytes_hex"));
  const auto expectedSignHash = digestFromHex(
      extractNamedSubfieldHex(json, "handshake_transcript", "sign_hash"));
  const auto expectedTranscriptSig = sigFromHex(extractNamedSubfieldHex(
      json, "handshake_transcript", "responder_signature_hex"));

  const auto transcript = Codec::decodeHandshakeTranscript(transcriptBytes);
  require(Codec::encodeHandshakeTranscript(transcript) == transcriptBytes,
          "HandshakeTranscript must round-trip byte-for-byte");
  require(Primitives::hash("SIGN/HANDSHAKE", transcriptBytes) ==
              expectedSignHash,
          "HandshakeTranscript SIGN/HANDSHAKE hash must match vector");
  require(Codec::signDomainPreimage("SIGN/HANDSHAKE", transcriptBytes, seed3) ==
              expectedTranscriptSig,
          "HandshakeTranscript signature must match responder seed3 vector");
  Codec::AuthMessage authMsg{transcript.helloHash, transcript.challengeHash,
                             expectedTranscriptSig};
  require(Codec::verifyHandshakeAuth(transcript, authMsg, respPub),
          "verifyHandshakeAuth must accept responder signature");
  require(!Codec::verifyHandshakeAuth(transcript, authMsg, peerPub),
          "verifyHandshakeAuth must reject wrong signer key");

  // SignedPeerRecord vector verification.
  const auto peerRecordBytes = nodo::crypto::hexDecode(
      extractNamedSubfieldHex(json, "signed_peer_record", "bytes_hex"));
  const auto expectedPeerSignHash = digestFromHex(
      extractNamedSubfieldHex(json, "signed_peer_record", "sign_hash"));
  const auto peerRecord = Codec::decodeSignedPeerRecord(peerRecordBytes);
  require(Codec::encodeSignedPeerRecord(peerRecord) == peerRecordBytes,
          "SignedPeerRecord must round-trip byte-for-byte");
  require(Primitives::hash(
              "SIGN/PEER",
              Codec::encodeSignedPeerRecordUnsignedPreimage(peerRecord)) ==
              expectedPeerSignHash,
          "SignedPeerRecord SIGN/PEER hash must match vector");
  require(Codec::verifySignedPeerRecord(peerRecord),
          "SignedPeerRecord signature must verify");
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
  const std::string json = loadVectorsJsonFile();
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
  const auto peerRecordVec = Codec::decodeSignedPeerRecord(
      nodo::crypto::hexDecode(
          extractNamedSubfieldHex(json, "signed_peer_record", "bytes_hex")));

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
          {14U,
           Codec::CheckpointMessage{1U,
                                    *qcVec.blockId,
                                    1U,
                                    d1,
                                    artifactVec.header.stateRoot,
                                    qcVec}},
          {15U, Codec::EvidenceInvMessage{{d1}}},
          {16U, Codec::EvidenceBodyMessage{11U, {evidenceVec}}},
          {17U,
           Codec::SnapshotManifestMessage{12U, 1U, *qcVec.blockId, 1U, d1, d2,
                                          {d1}}},
          {18U,
           Codec::SnapshotChunkMessage{
               12U, 0U, {0x01, 0x02, 0x03, 0x04}, {d1, d2}}},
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
        "SIGN/NET", Codec::encodeNetworkEnvelopeUnsignedPreimage(env),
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
  schedVal.epoch = 0;
  schedVal.height = 1;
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
  const Codec::StateLeaf schedLeaf{12U, zeroKey, schedBytes, schedVal};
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
  liveVal.epoch = 0;
  liveVal.windowStartHeight = 1;
  liveVal.lastObservedHeight = 0;
  liveVal.setRoot = suffixId(99);
  liveVal.totalWeight = 10;
  liveVal.entries = {
      {suffixId(1), 4, 0, 0},
      {suffixId(2), 3, 0, 0},
      {suffixId(3), 2, 0, 0},
      {suffixId(4), 1, 0, 0},
  };
  const auto liveBytes = Codec::encodeStateValue(13U, liveVal);
  require(Primitives::hex(Codec::hashStateValue(liveBytes)) ==
              "6a87da18306fbcb88a69a4c705acadc873460eb4cbe5eb591a138dfbfa0196b0",
          "Domain 13 LIVENESS_WINDOW state value must match 1.14 vector");
  const Codec::StateLeaf liveLeaf{13U, zeroKey, liveBytes, liveVal};
  require(Codec::decodeStateLeaf(Codec::encodeStateLeaf(liveLeaf)) == liveLeaf,
          "Domain 13 LIVENESS_WINDOW leaf must round-trip cleanly");

  // Verify remaining Domains 1..11 round-trip cleanly.
  Codec::ParameterSet params{
      1U, 28800U, 3U, 6U, 64U, 10000U, 3333U, 2U, 2419200U, 1814400U,
      2419200U, 1209600U, 500U, 1000U, 1U, 1U, 65536U, 2097152U, 50000U,
      2000000U, 1000U, 2U, 1U, 100000U};
  Codec::ValidatorEntry valEntry{val0, acct0, pub0, 100000U, 2U};

  const std::vector<Codec::StateLeaf> domainLeaves{
      {1U, acct0, {}, Codec::AccountStateValue{acct0, pub0, 1U}},
      {2U, d1, {},
       Codec::CoinLotStateValue{d1, d2, acct0, 1000U, 1U, 1U, std::nullopt}},
      {3U, d1, {},
       Codec::StakePositionStateValue{d1, acct0, val0, 1000U, 0U, std::nullopt,
                                      {d2}}},
      {4U, val0, {},
       Codec::ValidatorStateValue{val0, acct0, pub0, std::nullopt, std::nullopt,
                                  100000U, 2U, 0U, std::nullopt, std::nullopt}},
      {5U, d1, {}, Codec::EpochSetStateValue{1U, d2, 100000U, {valEntry}}},
      {6U, d1, {},
       Codec::ProposalStateValue{d1,
                                 acct0,
                                 3U,
                                 d2,
                                 {},
                                 {3U, Codec::TextAction{}},
                                 1000U,
                                 d2,
                                 1U,
                                 3U,
                                 5U,
                                 d2,
                                 100000U,
                                 1U}},
      {7U, d1, {},
       Codec::GovernanceVoteStateValue{d1, val0, acct0, 1U, 100000U}},
      {8U, zeroKey, {},
       Codec::ParameterStateValue{params,
                                  {Codec::StagedParameterChange{1U, 2U, 3U}}}},
      {9U, zeroKey, {}, Codec::TreasuryStateValue{5000U, 1U, 0U, {d1, d2}}},
      {10U, d1, {},
       Codec::EvidenceRecordStateValue{d1, 1U, val0, 5U, 6U, 500U, 1762419200}},
      {11U, zeroKey, {},
       Codec::SupplySummaryStateValue{100000U, 5000U, 1000U, 4000U, 90000U, 0U,
                                      10000U}},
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

  // Test all 10 system transition record tags (Tags 1..10).
  const std::vector<Codec::SystemRecord> sysRecords{
      {1U, Codec::EpochIssuanceRecord{1U, 500U, d1}},
      {2U, Codec::ValidatorSetTransitionRecord{1U, d1, d2, {id1}, {id2}, {id3}}},
      {3U, Codec::ProposalDecisionRecord{d1, 2U, 2U, 80000U, 0U, 20000U, d2}},
      {4U, Codec::ProposalExpireRecord{d1, 5U}},
      {5U, Codec::ParameterActivationRecord{3U, 1U, 1U, 2U, d1}},
      {6U, Codec::ProtocolUpgradeScheduleRecord{d1, 2U, 86400U, d1, d2, id1}},
      {7U, Codec::ProtocolUpgradeCancelRecord{d1, 86400U, d2}},
      {8U,
       Codec::ProposerPriorityTransitionRecord{1U, 0U, id2, id2, false,
                                               Codec::hashStateValue(schedBytes)}},
      {9U,
       Codec::LivenessWindowTransitionRecord{
           2U, 1U, suffixId(99), {suffixId(1), suffixId(2)}, false,
           Codec::hashStateValue(liveBytes)}},
      {10U,
       Codec::InactivityJailTransitionRecord{1U, suffixId(3), 0U, 287U,
                                             1760086400}},
  };

  require(sysRecords.size() == 10U,
          "must test all 10 system transition record tags");
  for (const auto &rec : sysRecords) {
    const auto encoded = Codec::encodeSystemRecord(rec);
    const auto decoded = Codec::decodeSystemRecord(encoded);
    require(decoded == rec, "system transition record must round-trip cleanly");
    (void)Codec::hashSystemRecord(decoded);
  }
}

} // namespace

int main() {
  try {
    testPublishedFourteenKindAndHandshakeVectors();
    testAllThirteenTransactionPayloadsAndFiveGovernanceActions();
    testAllTwentyOneNetworkPayloadsAndFraming();
    testAllThirteenStateDomainsAndTenSystemRecords();
    std::cout << "V1 canonical codec tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 canonical codec tests failed: " << error.what() << '\n';
    return 1;
  }
}
