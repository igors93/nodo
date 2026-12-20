#include "node/V1NetworkAdmission.hpp"

#include "node/V1ValidationContext.hpp"
#include "consensus/V1GenesisState.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <set>
#include <variant>

namespace nodo::node {
namespace {

using Codec = serialization::V1CanonicalCodec;
using Encoding = serialization::V1EncodingPrimitives;

bool fresh(const Codec::NetworkEnvelope &env, std::int64_t now) {
  // The codec requires positive createdAt. Test elapsed time to avoid
  // overflow when createdAt is near the signed limit.
  return env.createdAt <= now && now - env.createdAt < env.ttlSeconds;
}

template <typename T>
bool sameNetwork(const V1ValidationContext &chain, const T &object) {
  return object.chainId == chain.chainId() &&
         object.genesisHash == chain.genesisHash();
}

bool validRange(const Codec::BlockRangeRequestMessage &r) {
  return r.firstHeight > 0 && r.count >= 1 && r.count <= 4 &&
         r.firstHeight <= std::numeric_limits<std::uint64_t>::max() -
                              (r.count - 1U);
}

bool unique(const std::vector<Codec::Digest> &ids, std::size_t limit) {
  return !ids.empty() && ids.size() <= limit &&
         std::set<Codec::Digest>(ids.begin(), ids.end()).size() == ids.size();
}

template <typename Request, typename Items, typename Hash, typename Check>
bool bodies(std::optional<Request> &request, std::uint64_t id, const Items &items,
            Hash hash, Check check) {
  if (!request || id != request->requestId ||
      items.size() != request->ids.size()) {
    return false;
  }
  std::set<Codec::Digest> missing(request->ids.begin(), request->ids.end());
  for (const auto &item : items) {
    if (missing.erase(hash(item)) != 1 || !check(item)) {
      return false;
    }
  }
  request.reset();
  return true;
}

} // namespace

bool V1NetworkAdmission::verifySession(
    const Codec::PublicKeyBytes &local,
    const Codec::PublicKeyBytes &peer,
    const Codec::HandshakeTranscript &negotiated, const Bytes &peerAuthFrame,
    std::int64_t now, std::uint64_t &sequence) const {
  if (m_authenticated || m_closed || local == peer ||
      !sameNetwork(m_chain, negotiated) || !consensus::V1GenesisState::validKey(peer) ||
      !consensus::V1GenesisState::validKey(local) ||
      negotiated.sessionKeysHash == Codec::Digest{} ||
      negotiated.initiatorHello.size() > Codec::MAX_HANDSHAKE_ENVELOPE_BYTES ||
      negotiated.responderChallenge.size() > Codec::MAX_HANDSHAKE_ENVELOPE_BYTES ||
      (negotiated.role != 1 && negotiated.role != 2)) {
    return false;
  }
  try {
    const auto hello = Codec::decodeNetworkEnvelope(negotiated.initiatorHello);
    const auto reply = Codec::decodeNetworkEnvelope(negotiated.responderChallenge);
    const auto auth = Codec::decodeNetworkFrame(peerAuthFrame);
    const bool initiator = negotiated.role == 1;
    if (hello.type != 1 || reply.type != 2 || auth.type != 3 ||
        !sameNetwork(m_chain, auth) || !fresh(hello, now) ||
        !fresh(reply, now) || !fresh(auth, now) ||
        auth.sequence <= (initiator ? hello.sequence : reply.sequence) ||
        !Codec::verifyNetworkEnvelopeSignature(hello, initiator ? peer : local) ||
        !Codec::verifyNetworkEnvelopeSignature(reply, initiator ? local : peer) ||
        !Codec::verifyNetworkEnvelopeSignature(auth, peer) ||
        !Codec::verifyHandshakeAuth(
            negotiated, std::get<Codec::AuthMessage>(auth.decodedPayload), peer)) {
      return false;
    }
    const auto &a = std::get<Codec::HelloMessage>(hello.decodedPayload);
    const auto &b = std::get<Codec::ChallengeMessage>(reply.decodedPayload);
    sequence = auth.sequence;
    return !(a.nonce == b.nonce || a.ephemeralKey == b.ephemeralKey ||
        a.nonce == Codec::Digest{} || b.nonce == Codec::Digest{} ||
        a.ephemeralKey == Codec::Digest{} || b.ephemeralKey == Codec::Digest{});
  } catch (const std::exception &) {
    return false;
  }
}

bool V1NetworkAdmission::authenticate(
    p2p::PeerHandshakeReplayGuard &guard, const Codec::PublicKeyBytes &local,
    const Codec::PublicKeyBytes &peer,
    const Codec::HandshakeTranscript &negotiated, const Bytes &peerAuthFrame,
    std::int64_t now) {
  std::uint64_t seq = 0;
  if (!verifySession(local, peer, negotiated, peerAuthFrame, now, seq)) {
    return false;
  }
  try {
    const auto hello = Codec::decodeNetworkEnvelope(negotiated.initiatorHello);
    const auto reply = Codec::decodeNetworkEnvelope(negotiated.responderChallenge);
    const auto &a = std::get<Codec::HelloMessage>(hello.decodedPayload);
    const auto &b = std::get<Codec::ChallengeMessage>(reply.decodedPayload);
    const bool initiator = negotiated.role == 1;
    const auto peerId = Encoding::hex(Codec::derivePeerId(peer));
    const auto pending = guard.outstandingChallengeMaterial(peerId, now);
    if (!pending ||
        pending->nonce != Encoding::hex(initiator ? b.nonce : a.nonce) ||
        pending->ephemeralPublicKeyHex !=
            Encoding::hex(initiator ? b.ephemeralKey : a.ephemeralKey) ||
        !guard.consumeChallenge(peerId, pending->nonce, now)) {
      return false;
    }
    m_peer = peer;
    m_sequence = seq;
    m_authenticated = true;
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

bool V1NetworkAdmission::replayCapture(
    V1ValidationContext &chain, const Codec::PublicKeyBytes &local,
    const Codec::PublicKeyBytes &peer, const Codec::Digest &pin,
    std::int64_t captureTime, const std::vector<Bytes> &capture) {
  try {
    if (capture.size() != 3 || Encoding::hash("SIGN/HANDSHAKE", capture[0]) != pin) {
      return false;
    }
    const auto negotiated = Codec::decodeHandshakeTranscript(capture[0]);
    V1NetworkAdmission session(chain);
    if (!session.verifySession(local, peer, negotiated, capture[1], captureTime,
                               session.m_sequence)) {
      return false;
    }
    session.m_peer = peer;
    session.m_authenticated = true;
    return session.admit(capture[2], captureTime);
  } catch (const std::exception &) {
    return false;
  }
}

bool V1NetworkAdmission::available(std::uint64_t id) const {
  return m_authenticated && !m_closed &&
         (!m_transactions || m_transactions->requestId != id) &&
         (!m_evidence || m_evidence->requestId != id) &&
         (!m_range || m_range->requestId != id) &&
         (!m_snapshot || m_snapshot->requestId != id);
}

bool V1NetworkAdmission::expectRange(const Codec::BlockRangeRequestMessage &r) {
  // A different session may already have finalized this requested prefix.
  if (m_range && m_range->firstHeight < m_chain.nextHeight()) {
    m_range.reset();
  }
  if (m_range || !available(r.requestId) || !validRange(r) ||
      r.firstHeight != m_chain.nextHeight()) {
    return false;
  }
  m_range = r;
  return true;
}

bool V1NetworkAdmission::expectTransactions(const Codec::TxRequestMessage &r) {
  if (m_transactions || !available(r.requestId) || !unique(r.ids, 128)) {
    return false;
  }
  m_transactions = BodyRequest{r.requestId, r.ids};
  return true;
}

bool V1NetworkAdmission::expectEvidence(
    std::uint64_t id, const std::vector<Codec::Digest> &ids) {
  if (m_evidence || !available(id) || !unique(ids, 64)) {
    return false;
  }
  m_evidence = BodyRequest{id, ids};
  return true;
}

bool V1NetworkAdmission::expectPong(std::uint64_t nonce) {
  if (!m_authenticated || m_closed || m_ping) {
    return false;
  }
  m_ping = nonce;
  return true;
}

bool V1NetworkAdmission::expectSnapshot(std::uint64_t id, std::uint64_t height) {
  if (!available(id) || (m_snapshot && !snapshotComplete()) ||
      !m_chain.finalizedHeader(height)) {
    return false;
  }
  m_snapshot.emplace(SnapshotRequest{id, height, 0, 0, 0, std::nullopt});
  return true;
}

bool V1NetworkAdmission::snapshotComplete() const {
  return m_snapshot && m_snapshot->reader && m_snapshot->reader->complete() &&
         m_snapshot->nextPage == m_snapshot->pageCount;
}

bool V1NetworkAdmission::manifest(const Codec::SnapshotManifestMessage &m) {
  if (!m_snapshot || m_snapshot->reader ||
      m_snapshot->requestId != m.requestId) {
    return false;
  }
  const auto header = m_chain.finalizedHeader(m_snapshot->height);
  if (!header || *header != m.header) {
    return false;
  }
  m_snapshot->reader.emplace(*header);
  m_snapshot->leafCount = m.leafCount;
  m_snapshot->pageCount = m.pageCount;
  return true;
}

bool V1NetworkAdmission::chunk(const Codec::SnapshotChunkMessage &m) {
  if (!m_snapshot || !m_snapshot->reader ||
      m_snapshot->requestId != m.requestId || m.index != m_snapshot->nextPage ||
      m.index >= m_snapshot->pageCount || m.page.leafCount != m_snapshot->leafCount ||
      !m_chain.verifySnapshot(m.page)) {
    return false;
  }
  // Each remaining page needs at least one leaf. Check the counts before
  // add() advances the reader so a rejected page can be retried.
  const auto end = static_cast<std::uint64_t>(m.page.firstIndex) +
                   m.page.leaves.size();
  const auto pagesLeft = m_snapshot->pageCount - m.index - 1U;
  if (end > m.page.leafCount || m.page.leafCount - end < pagesLeft ||
      (end == m.page.leafCount) != (pagesLeft == 0) ||
      !m_snapshot->reader->add(m.page)) {
    return false;
  }
  ++m_snapshot->nextPage;
  return true;
}

bool V1NetworkAdmission::admit(const Bytes &frame, std::int64_t now) {
  if (!m_authenticated || m_closed ||
      !m_rate.shouldAllow(Encoding::hex(Codec::derivePeerId(m_peer)), now)) {
    return false;
  }
  try {
    const auto env = Codec::decodeNetworkFrame(frame);
    if (!sameNetwork(m_chain, env)) {
      m_closed = true;
      return false;
    }
    if (env.type <= 3 || env.sequence <= m_sequence || !fresh(env, now) ||
        !Codec::verifyNetworkEnvelopeSignature(env, m_peer)) {
      return false;
    }
    // A signed but invalid response cannot be replayed after a new request.
    m_sequence = env.sequence;
    return dispatch(env, now);
  } catch (const std::exception &) {
    // Includes unsupported envelope versions and malformed framing.
    m_closed = true;
    return false;
  }
}

bool V1NetworkAdmission::dispatch(const Codec::NetworkEnvelope &env,
                                  std::int64_t now) {
  const auto &payload = env.decodedPayload;
  switch (env.type) {
  case 4: {
    const auto &status = std::get<Codec::StatusMessage>(payload);
    if (status.protocolVersion != Encoding::kVersion ||
        !std::binary_search(status.supportedVersions.begin(),
                            status.supportedVersions.end(), Encoding::kVersion)) {
      m_closed = true;
      return false;
    }
    return m_chain.verifyStatus(status);
  }
  case 5:
    return unique(std::get<Codec::TxInvMessage>(payload).ids, 128);
  case 6:
    return unique(std::get<Codec::TxRequestMessage>(payload).ids, 128);
  case 7: {
    const auto &m = std::get<Codec::TxBodyMessage>(payload);
    auto request = m_transactions;
    if (!bodies(request, m.requestId, m.transactions, Codec::hashTransaction,
                [](const auto &) { return true; }) ||
        !m_chain.admitTransactions(m.transactions, now)) return false;
    m_transactions.reset();
    return true;
  }
  case 8:
    return m_chain.verifyProposal(env.payloadBytes);
  case 9: {
    const auto &vote = std::get<Codec::VoteMessage>(payload).vote;
    const auto set = m_chain.validatorsAt(vote.height);
    return sameNetwork(m_chain, vote) && set &&
           std::any_of(set->entries.begin(), set->entries.end(),
                       [&](const auto &v) {
                         return v.validatorId == vote.validatorId &&
                                Codec::verifyVoteSignature(vote, v);
                       });
  }
  case 10: {
    const auto &qc = std::get<Codec::QcMessage>(payload).qc;
    const auto set = m_chain.validatorsAt(qc.height);
    return sameNetwork(m_chain, qc) && set &&
           Codec::verifyQuorumCertificate(qc, *set);
  }
  case 11: {
    if (!m_chain.sync({env.payloadBytes})) {
      return false;
    }
    m_range.reset();
    return true;
  }
  case 12:
    return validRange(std::get<Codec::BlockRangeRequestMessage>(payload));
  case 13: {
    const auto &m = std::get<Codec::BlockRangeResponseMessage>(payload);
    if (!m_range || m.requestId != m_range->requestId || m.artifacts.empty() ||
        m.artifacts.size() > m_range->count ||
        m_range->firstHeight != m_chain.nextHeight() ||
        m.artifacts.front().header.height != m_range->firstHeight) {
      return false;
    }
    std::vector<Bytes> artifacts;
    for (const auto &artifact : m.artifacts) {
      artifacts.push_back(Codec::encodeFinalizedArtifact(artifact));
    }
    if (!m_chain.sync(artifacts)) {
      return false;
    }
    m_range.reset();
    return true;
  }
  case 14: {
    const auto &m = std::get<Codec::CheckpointMessage>(payload);
    const auto header = m_chain.finalizedHeader(m.header.height);
    const auto set = m_chain.validatorsAt(m.header.height);
    // The codec already binds the PRECOMMIT tuple to the supplied header.
    // A valid signature under the supplied set alone conveys no authority.
    return header && *header == m.header && set && *set == m.validators &&
           Codec::verifyQuorumCertificate(m.qc, *set);
  }
  case 15:
    return unique(std::get<Codec::EvidenceInvMessage>(payload).ids, 64);
  case 16: {
    const auto &m = std::get<Codec::EvidenceBodyMessage>(payload);
    return bodies(m_evidence, m.requestId, m.evidence, Codec::hashEvidence,
                  [&](const auto &ev) { return m_chain.verifyEvidence(ev); });
  }
  case 17:
    return manifest(std::get<Codec::SnapshotManifestMessage>(payload));
  case 18:
    return chunk(std::get<Codec::SnapshotChunkMessage>(payload));
  case 19: {
    const auto &peers = std::get<Codec::PeerExchangeMessage>(payload).peers;
    return std::all_of(peers.begin(), peers.end(), [&](const auto &record) {
      return sameNetwork(m_chain, record) && record.expiresAt > now &&
             Codec::verifySignedPeerRecord(record);
    });
  }
  case 20:
    return true;
  case 21:
    if (m_ping && *m_ping == std::get<Codec::PongMessage>(payload).nonce) {
      m_ping.reset();
      return true;
    }
    return false;
  default:
    return false;
  }
}

} // namespace nodo::node
