#ifndef NODO_FUZZ_HANDSHAKE_FIXTURE_HPP
#define NODO_FUZZ_HANDSHAKE_FIXTURE_HPP

#include "config/ProtocolVersion.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/KeyPair.hpp"
#include "node/ChainSyncMessages.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/PeerHandshakeManager.hpp"

#include <cstdint>
#include <string>

// One genuine handshake between two fixed identities. The target holds the
// verifier side; the seeds start from messages that really authenticate.
namespace nodo::fuzz {

inline constexpr std::int64_t kHandshakeTime = 1900000000;
inline constexpr const char *kIssuedNonce =
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
inline constexpr const char *kLocalSessionKey =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
inline constexpr const char *kPeerSessionKey =
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

inline p2p::GossipMeshConfig handshakeConfig(const std::string &nodeId) {
  return p2p::GossipMeshConfig(nodeId, "nodo-localnet", "nodo-localnet-1",
                               config::kProtocolVersion,
                               crypto::sha256("fuzz-genesis"), 60, 3, 100, 100);
}

// The challenge fuzz-peer sends to fuzz-local.
inline std::string genuineChallenge() {
  return p2p::PeerHandshakeManager::createChallengeEnvelope(
             handshakeConfig("fuzz-peer"), "fuzz-local", kIssuedNonce,
             kPeerSessionKey, kHandshakeTime)
      .payload();
}

// The hello fuzz-peer sends after fuzz-local challenged it.
inline std::string genuineHello() {
  const crypto::KeyPair identity =
      crypto::KeyPair::createDeterministicEd25519KeyPair("fuzz-peer");
  const p2p::PeerMetadata peer(
      "fuzz-peer", p2p::PeerEndpoint("127.0.0.1", 19001),
      identity.publicKey().fingerprint(), kHandshakeTime, kHandshakeTime, 0,
      false);
  const crypto::Hash256 tip = crypto::sha256("fuzz-tip");
  return p2p::PeerHandshakeManager::createHelloEnvelope(
             handshakeConfig("fuzz-peer"), peer,
             node::ChainStatusMessage("nodo-localnet", "nodo-localnet-1",
                                      config::kProtocolVersion, 10, tip, 10,
                                      tip),
             "fuzz-local", kIssuedNonce, kLocalSessionKey, kPeerSessionKey,
             identity, kHandshakeTime)
      .payload();
}

} // namespace nodo::fuzz

#endif
