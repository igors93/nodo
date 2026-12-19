#include "FuzzSupport.hpp"
#include "HandshakeFixture.hpp"
#include "V1Checks.hpp"

#include "config/ProtocolVersion.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "p2p/DiscoveryService.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/PeerHandshakeManager.hpp"
#include "p2p/PeerReconnectionPolicy.hpp"
#include "p2p/TcpTransportFrameCodec.hpp"
#include "p2p/TransportFrameCodec.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <string>

namespace {

using namespace nodo;
using Messages = serialization::ProtocolMessageCodec;
using Sync = node::PersistentBlockStateSyncCodec;

void checkV1Payload(const fuzz::Selected &input) {
  // The message tag comes from the signed envelope, so it is untrusted too.
  if (input.size == 0) {
    return;
  }
  const std::uint16_t type = input.data[0];
  const fuzz::Bytes bytes(input.data + 1, input.data + input.size);
  const auto payload = fuzz::canonical(
      "V1CanonicalCodec::decodeNetworkPayload", bytes,
      [&] { return fuzz::V1::decodeNetworkPayload(type, bytes); },
      [&](const auto &value) {
        return fuzz::V1::encodeNetworkPayload(type, value);
      });
  if (payload && fuzz::observer) {
    fuzz::observed(("V1 message " + std::to_string(type)).c_str());
  }
}

// The development handshake reads both of its messages from the payload of a
// structurally valid envelope.
void checkHandshake(const std::string &payload) {
  static const p2p::GossipMeshConfig config =
      fuzz::handshakeConfig("fuzz-local");
  static const std::string genuineHello = fuzz::genuineHello();
  const auto envelope = [&](p2p::NetworkMessageType type) {
    return p2p::NetworkEnvelope("nodo-localnet", "nodo-localnet-1",
                                config::kProtocolVersion, type, "fuzz-peer",
                                fuzz::kHandshakeTime, 60, payload);
  };
  const auto accepted = fuzz::decode("PeerHandshakeManager::validateHello", [&] {
    using Manager = p2p::PeerHandshakeManager;
    const auto challenge = Manager::challengeFromEnvelope(
        config, envelope(p2p::NetworkMessageType::PEER_CHALLENGE),
        fuzz::kHandshakeTime);
    fuzz::observed("PeerHandshakeManager::challengeFromEnvelope", challenge.has_value());
    fuzz::require(!challenge.has_value() || challenge->encode() == payload,
                  "PeerHandshakeManager::challengeFromEnvelope",
                  "accepted input is not canonical");
    const p2p::NetworkEnvelope hello =
        envelope(p2p::NetworkMessageType::PEER_HELLO);
    (void)Manager::challengeNonceFromHello(hello);
    (void)Manager::ephemeralPublicKeyFromHello(hello);
    return Manager::validateHello(config, hello, fuzz::kIssuedNonce,
                                  fuzz::kLocalSessionKey, fuzz::kHandshakeTime)
        .accepted();
  });
  fuzz::require(accepted.has_value(), "PeerHandshakeManager",
                "a malformed handshake must be rejected, not thrown");
  // Only the identity key can produce an accepted hello, and it signed one.
  fuzz::require(*accepted == (payload == genuineHello),
                "PeerHandshakeManager::validateHello",
                "only the exact signed hello may be accepted");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 19);
  if (!input.has_value()) {
    return 0;
  }
  const fuzz::Bytes bytes = input->bytes();

  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(bytes, fuzz::V1::Kind::NETWORK_ENVELOPE);
    break;
  case 1:
    (void)fuzz::canonical(
        "V1CanonicalCodec::decodeNetworkFrame", bytes,
        [&] { return fuzz::V1::decodeNetworkFrame(bytes); },
        [](const auto &value) { return fuzz::V1::encodeNetworkFrame(value); });
    break;
  case 2:
    checkV1Payload(*input);
    break;
  case 3: {
    const auto record = fuzz::canonical(
        "V1CanonicalCodec::decodeSignedPeerRecord", bytes,
        [&] { return fuzz::V1::decodeSignedPeerRecord(bytes); },
        [](const auto &value) {
          return fuzz::V1::encodeSignedPeerRecord(value);
        });
    if (record.has_value()) {
      (void)fuzz::V1::verifySignedPeerRecord(*record);
    }
    break;
  }
  case 4:
    (void)fuzz::canonical(
        "V1CanonicalCodec::decodeHandshakeTranscript", bytes,
        [&] { return fuzz::V1::decodeHandshakeTranscript(bytes); },
        [](const auto &value) {
          return fuzz::V1::encodeHandshakeTranscript(value);
        });
    break;
  case 5: {
    const auto record = fuzz::canonical(
        "V1CanonicalCodec::decodeSystemRecord", bytes,
        [&] { return fuzz::V1::decodeSystemRecord(bytes); },
        [](const auto &value) { return fuzz::V1::encodeSystemRecord(value); });
    if (record && fuzz::observer) {
      fuzz::observed(("V1 record " + std::to_string(record->tag)).c_str());
    }
    break;
  }
  case 6:
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeNetworkEnvelope", bytes,
        [&] { return Messages::decodeNetworkEnvelope(bytes); },
        [](const auto &value) { return Messages::encodeNetworkEnvelope(value); });
    break;
  case 7:
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeChainStatusMessage", bytes,
        [&] { return Messages::decodeChainStatusMessage(bytes); },
        [](const auto &value) {
          return Messages::encodeChainStatusMessage(value);
        });
    break;
  case 8:
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeBlockLocator", bytes,
        [&] { return Messages::decodeBlockLocator(bytes); },
        [](const auto &value) { return Messages::encodeBlockLocator(value); });
    break;
  case 9:
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeNetworkBlockSyncRequest", bytes,
        [&] { return Messages::decodeNetworkBlockSyncRequest(bytes); },
        [](const auto &value) {
          return Messages::encodeNetworkBlockSyncRequest(value);
        });
    break;
  case 10:
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeRoundAdvanceMessage", bytes,
        [&] { return Messages::decodeRoundAdvanceMessage(bytes); },
        [](const auto &value) {
          return Messages::encodeRoundAdvanceMessage(value);
        });
    break;
  case 11:
    (void)fuzz::canonical(
        "TcpTransportFrameCodec::decodeTransportMessage", bytes,
        [&] { return p2p::TcpTransportFrameCodec::decodeTransportMessage(bytes); },
        [](const auto &value) {
          return p2p::TcpTransportFrameCodec::encodeTransportMessage(value);
        });
    break;
  case 12:
    (void)fuzz::canonical(
        "TransportFrameCodec::decodeFrame", bytes,
        [&] { return p2p::TransportFrameCodec::decodeFrame(bytes); },
        [](const auto &value) {
          return p2p::TransportFrameCodec::encodeFrame(value);
        });
    break;
  case 13: {
    const std::string text = input->text();
    const auto status = fuzz::decode("ChainStatusGossipCodec::decode", [&] {
      return node::ChainStatusGossipCodec::decode(text);
    });
    fuzz::require(status.has_value(), "ChainStatusGossipCodec::decode",
                  "malformed input must return nullopt, not throw");
    fuzz::require(!status->has_value() ||
                      node::ChainStatusGossipCodec::encode(**status) == text,
                  "ChainStatusGossipCodec::decode",
                  "accepted input is not canonical");
    break;
  }
  case 14:
    (void)fuzz::canonical(
        "PersistentBlockStateSyncCodec::decodeBlockSyncBatch", bytes,
        [&] { return Sync::decodeBlockSyncBatch(bytes); },
        [](const auto &value) { return Sync::encodeBlockSyncBatch(value); });
    break;
  case 15:
    (void)fuzz::canonical(
        "PersistentBlockStateSyncCodec::decodeCheckpoint", bytes,
        [&] { return Sync::decodeCheckpoint(bytes); },
        [](const auto &value) { return Sync::encodeCheckpoint(value); });
    break;
  case 16: {
    const std::string text = input->text();
    const auto entries =
        fuzz::decode("PeerExchangeService::decodePayload", [&] {
          return p2p::PeerExchangeService::decodePayload(text);
        });
    fuzz::require(entries.has_value(),
                  "PeerExchangeService::decodePayload",
                  "malformed input must return no entries, not throw");
    fuzz::require(entries->empty() ||
                      p2p::PeerExchangeService::encodePayload(*entries) ==
                          text,
                  "PeerExchangeService::decodePayload",
                  "accepted input is not canonical");
    break;
  }
  case 17: {
    const std::string text = input->text();
    const auto datagram = fuzz::decode("DiscoveryDatagram::decode", [&] {
      return p2p::DiscoveryDatagram::decode(text);
    });
    fuzz::require(datagram.has_value(), "DiscoveryDatagram::decode",
                  "malformed input must return nullopt, not throw");
    fuzz::require(!datagram->has_value() ||
                      ((*datagram)->neighbors.size() <=
                           p2p::DiscoveryDatagram::MAX_NEIGHBORS &&
                       (*datagram)->senderTcpPort > 0 &&
                       (*datagram)->senderUdpPort > 0),
                  "DiscoveryDatagram::decode", "an accepted field is invalid");
    fuzz::require(!datagram->has_value() || (*datagram)->encode() == text,
                  "DiscoveryDatagram::decode",
                  "accepted input is not canonical");
    break;
  }
  default:
    checkHandshake(input->text());
    break;
  }
  return 0;
}
