#ifndef NODO_TESTS_COMMON_V1_AUTHENTICATED_PEER_HPP
#define NODO_TESTS_COMMON_V1_AUTHENTICATED_PEER_HPP

#include "TestFramework.hpp"
#include "VectorFile.hpp"

#include "crypto/Hex.hpp"
#include "node/V1NetworkAdmission.hpp"
#include "node/V1ValidationContext.hpp"
#include "p2p/PeerHandshakeReplayGuard.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace nodo::test::v1 {

using Wire = nodo::node::V1NetworkAdmission;
using Codec = nodo::serialization::V1CanonicalCodec;
using Encoding = nodo::serialization::V1EncodingPrimitives;

inline constexpr std::int64_t now = 1800000000;
inline constexpr Codec::PrivateKeyBytes localSeed{91}, remoteSeed{92};

inline Codec::Digest digest(const std::string &hex) {
  const auto raw = nodo::crypto::hexDecode(hex);
  Codec::Digest result{};
  require(raw.size() == result.size(), "expected a 32-byte field");
  std::copy(raw.begin(), raw.end(), result.begin());
  return result;
}

// Signing is test-only. In particular, the receiver never emits HELLO or
// advertises V1, even on an authenticated connection.
struct Peer {
  std::string chain;
  Codec::Digest genesis{};
  std::uint64_t sequence = 0;

  Codec::NetworkEnvelope envelope(Codec::NetworkMessageVariant message,
                                  const Codec::PrivateKeyBytes &signer = remoteSeed,
                                  std::int64_t timestamp = now) {
    Codec::NetworkEnvelope env;
    env.chainId = chain;
    env.genesisHash = genesis;
    env.type = static_cast<std::uint16_t>(message.index() + 1U);
    env.senderId = Codec::derivePeerId(Codec::deriveEd25519PublicKey(signer));
    env.sequence = ++sequence;
    env.createdAt = timestamp;
    env.ttlSeconds = 60;
    env.decodedPayload = std::move(message);
    env.payloadBytes = Codec::encodeNetworkPayload(env.type, env.decodedPayload);
    env.payloadHash = Encoding::hash("NET-PAYLOAD", env.payloadBytes);
    env.signature = Codec::signDomainPreimage(
        "SIGN/ENVELOPE", Codec::encodeNetworkEnvelopeUnsignedPreimage(env), signer);
    return env;
  }

  Bytes frame(Codec::NetworkMessageVariant message) {
    return Codec::encodeNetworkFrame(envelope(std::move(message)));
  }
};

struct Connection {
  nodo::p2p::PeerHandshakeReplayGuard guard;
  Codec::PublicKeyBytes local = Codec::deriveEd25519PublicKey(localSeed);
  Codec::PublicKeyBytes remote = Codec::deriveEd25519PublicKey(remoteSeed);
  Codec::HandshakeTranscript transcript;
  Codec::AuthMessage auth;

  explicit Connection(Peer &peer, bool initiator = false) {
    const auto challenge = guard.issueChallengeMaterial(
        Encoding::hex(Codec::derivePeerId(remote)), now, 60).value();
    const auto localNonce = digest(challenge.nonce);
    const auto ephemeral = digest(challenge.ephemeralPublicKeyHex);
    const auto &first = initiator ? remoteSeed : localSeed;
    const auto &second = initiator ? localSeed : remoteSeed;
    Codec::HelloMessage hello;
    hello.peerId = Codec::derivePeerId(Codec::deriveEd25519PublicKey(first));
    hello.nonce = initiator ? Codec::Digest{7} : localNonce;
    hello.ephemeralKey = initiator ? Codec::Digest{8} : ephemeral;
    transcript.chainId = peer.chain;
    transcript.genesisHash = peer.genesis;
    transcript.initiatorHello = Codec::encodeNetworkEnvelope(peer.envelope(hello, first));
    auth.helloHash = Encoding::hash("HANDSHAKE-MSG", transcript.initiatorHello);
    Codec::ChallengeMessage reply;
    reply.peerId = Codec::derivePeerId(Codec::deriveEd25519PublicKey(second));
    reply.nonce = initiator ? localNonce : Codec::Digest{7};
    reply.ephemeralKey = initiator ? ephemeral : Codec::Digest{8};
    reply.helloHash = auth.helloHash;
    transcript.responderChallenge =
        Codec::encodeNetworkEnvelope(peer.envelope(reply, second));
    auth.challengeHash = Encoding::hash("HANDSHAKE-MSG", transcript.responderChallenge);
    transcript.sessionKeysHash = Encoding::hash("HANDSHAKE-KEYS", Bytes(64, 12));
    transcript.role = initiator ? 1U : 2U;
    auth.transcriptSignature = Codec::signDomainPreimage(
        "SIGN/HANDSHAKE", Codec::encodeHandshakeTranscript(transcript), remoteSeed);
  }
};

struct Receiver {
  nodo::node::V1ValidationContext chain;
  Peer peer;
  Wire wire;

  explicit Receiver(const VectorRecord &genesis)
      : chain(genesis.text("chain"), genesis.array<Codec::Digest>("genesis_hash"),
              genesis.array<Codec::Digest>("rules"), genesis.bytes("genesis_hex")),
        peer{chain.chainId(), chain.genesisHash()}, wire(chain) {}

  bool admit(Codec::NetworkMessageVariant message) {
    return wire.admit(peer.frame(std::move(message)), now);
  }

  void authenticate(bool initiator = false) {
    Connection c(peer, initiator);
    const auto auth = peer.frame(c.auth);
    require(wire.authenticate(c.guard, c.local, c.remote, c.transcript, auth, now),
            "valid authenticated session");
    Wire replay(chain);
    require(!replay.authenticate(c.guard, c.local, c.remote, c.transcript, auth, now),
            "session challenge must be consumed exactly once");
  }
};

} // namespace nodo::test::v1

#endif
