#ifndef NODO_NODE_V1_NETWORK_ADMISSION_HPP
#define NODO_NODE_V1_NETWORK_ADMISSION_HPP

#include "p2p/PeerHandshakeReplayGuard.hpp"
#include "p2p/PeerRateLimiter.hpp"
#include "serialization/V1SnapshotReader.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace nodo::node {

class V1ValidationContext;

// One inbound session. Only FINALIZED and BLOCK_RANGE_RESPONSE can advance
// the local chain, through the same replay as an import. This receiver never
// signs, announces support, installs a peer's checkpoint or serves requests.
class V1NetworkAdmission {
public:
  using Codec = serialization::V1CanonicalCodec;
  using Bytes = std::vector<unsigned char>;

  explicit V1NetworkAdmission(V1ValidationContext &chain) : m_chain(chain) {}
  V1NetworkAdmission(const V1NetworkAdmission &) = delete;
  V1NetworkAdmission &operator=(const V1NetworkAdmission &) = delete;

  // The transport supplies the pinned keys, the *locally* negotiated
  // directional-key commitment and the remote signer's role. Only the AUTH
  // frame comes from the peer at this step. A local challenge is single-use.
  bool authenticate(p2p::PeerHandshakeReplayGuard &guard,
                    const Codec::PublicKeyBytes &local,
                    const Codec::PublicKeyBytes &peer,
                    const Codec::HandshakeTranscript &negotiated,
                    const Bytes &peerAuthFrame, std::int64_t now);
  bool admit(const Bytes &frame, std::int64_t now);
  // Offline replay of exactly one captured packet. The transcript signing
  // digest and both keys must be supplied independently of the capture.
  static bool replayCapture(V1ValidationContext &chain, const Codec::PublicKeyBytes &local,
                            const Codec::PublicKeyBytes &peer, const Codec::Digest &pin,
                            std::int64_t captureTime, const std::vector<Bytes> &capture);

  // Register local requests, never requests received from the wire. At most
  // one outstanding request of each kind. V1 has no outbound request tag for
  // evidence or snapshot pages (5.3). Keep those expectations local as well.
  bool expectRange(const Codec::BlockRangeRequestMessage &request);
  bool expectTransactions(const Codec::TxRequestMessage &request);
  bool expectEvidence(std::uint64_t id, const std::vector<Codec::Digest> &ids);
  bool expectSnapshot(std::uint64_t id, std::uint64_t height);
  bool expectPong(std::uint64_t nonce);
  bool snapshotComplete() const;

private:
  bool verifySession(const Codec::PublicKeyBytes &local, const Codec::PublicKeyBytes &peer,
                     const Codec::HandshakeTranscript &negotiated,
                     const Bytes &peerAuthFrame, std::int64_t now,
                     std::uint64_t &sequence) const;
  struct BodyRequest {
    std::uint64_t requestId;
    std::vector<Codec::Digest> ids;
  };

  struct SnapshotRequest {
    std::uint64_t requestId;
    std::uint64_t height;
    std::uint32_t leafCount = 0;
    std::uint32_t pageCount = 0;
    std::uint32_t nextPage = 0;
    std::optional<serialization::V1SnapshotReader> reader;
  };

  bool available(std::uint64_t requestId) const;
  bool dispatch(const Codec::NetworkEnvelope &env, std::int64_t now);
  bool manifest(const Codec::SnapshotManifestMessage &message);
  bool chunk(const Codec::SnapshotChunkMessage &message);

  V1ValidationContext &m_chain;
  Codec::PublicKeyBytes m_peer{};
  std::uint64_t m_sequence = 0;
  bool m_authenticated = false;
  bool m_closed = false;
  p2p::PeerRateLimiter m_rate;
  std::optional<BodyRequest> m_transactions;
  std::optional<BodyRequest> m_evidence;
  std::optional<Codec::BlockRangeRequestMessage> m_range;
  std::optional<SnapshotRequest> m_snapshot;
  std::optional<std::uint64_t> m_ping;
};

} // namespace nodo::node

#endif
