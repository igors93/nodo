#ifndef NODO_FUZZ_ENCRYPTED_FRAME_FIXTURE_HPP
#define NODO_FUZZ_ENCRYPTED_FRAME_FIXTURE_HPP

#include "config/ProtocolVersion.hpp"
#include "p2p/EncryptedPeerChannel.hpp"

#include <cstdint>
#include <string>

// One session shared by the encrypted-frame target and its seeds, so a seed
// authenticates and the fuzzer starts from a frame that really opens.
namespace nodo::fuzz {

inline constexpr const char *kAlice = "fuzz-alice";
inline constexpr const char *kBob = "fuzz-bob";
// A public test value: these sessions protect nothing.
inline constexpr const char *kSecret = "nodo-fuzz-public-session-secret";
inline constexpr std::int64_t kSessionTime = 1900000000;

inline p2p::EncryptedPeerSession fuzzSession(const char *local,
                                             const char *remote) {
  return p2p::EncryptedPeerSession(local, remote, kSecret, kSessionTime);
}

// The first frame Alice sends to Bob.
inline p2p::EncryptedPeerChannelFrame
sealedFrame(const std::string &payload) {
  return fuzzSession(kAlice, kBob)
      .sealEnvelope(
          p2p::NetworkEnvelope("nodo-localnet", "nodo-localnet-1",
                               config::kProtocolVersion,
                               p2p::NetworkMessageType::PING, kAlice,
                               kSessionTime, 60, payload),
          kSessionTime);
}

} // namespace nodo::fuzz

#endif
