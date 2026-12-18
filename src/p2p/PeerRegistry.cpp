#include "p2p/PeerRegistry.hpp"

#include <algorithm>
#include <sstream>
#include <utility>
#include <vector>

namespace nodo::p2p {

namespace {

std::string canonicalPenaltyReason(std::string reason) {
    if (reason.empty()) {
        return "p2p.temporary-ban";
    }
    if (reason.size() > 160) {
        reason.resize(160);
    }
    for (char& character : reason) {
        const bool allowed =
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_' || character == '-' || character == '.' ||
            character == ':' || character == '/';
        if (!allowed) {
            character = '_';
        }
    }
    return reason;
}

} // namespace

std::string peerRegistryStatusToString(PeerRegistryStatus status) {
    switch (status) {
        case PeerRegistryStatus::REGISTERED: return "REGISTERED";
        case PeerRegistryStatus::UPDATED: return "UPDATED";
        case PeerRegistryStatus::REJECTED: return "REJECTED";
        case PeerRegistryStatus::NOT_FOUND: return "NOT_FOUND";
        default: return "REJECTED";
    }
}

PeerRegistryResult::PeerRegistryResult()
    : m_status(PeerRegistryStatus::REJECTED),
      m_reason("Uninitialized peer registry result.") {}

PeerRegistryResult::PeerRegistryResult(PeerRegistryStatus status, std::string reason)
    : m_status(status),
      m_reason(std::move(reason)) {}

PeerRegistryStatus PeerRegistryResult::status() const { return m_status; }
const std::string& PeerRegistryResult::reason() const { return m_reason; }
bool PeerRegistryResult::success() const {
    return m_status == PeerRegistryStatus::REGISTERED ||
           m_status == PeerRegistryStatus::UPDATED;
}

PeerRegistry::PeerRegistry()
    : m_peersByNodeId(),
      m_nodeIdByIdentityKey() {}

PeerRegistryResult PeerRegistry::registerPeer(PeerMetadata peerMetadata) {
    if (!peerMetadata.isValid()) {
        return PeerRegistryResult(
            PeerRegistryStatus::REJECTED,
            "Peer metadata is invalid."
        );
    }

    const auto existing =
        m_peersByNodeId.find(peerMetadata.nodeId());

    if (existing != m_peersByNodeId.end() &&
        existing->second.identityKey() != peerMetadata.identityKey()) {
        return PeerRegistryResult(
            PeerRegistryStatus::REJECTED,
            "Peer node id is already bound to a different cryptographic identity."
        );
    }

    const auto identityOwner =
        m_nodeIdByIdentityKey.find(peerMetadata.identityKey());
    if (identityOwner != m_nodeIdByIdentityKey.end() &&
        identityOwner->second != peerMetadata.nodeId()) {
        return PeerRegistryResult(
            PeerRegistryStatus::REJECTED,
            "Peer cryptographic identity is already bound to a different node id."
        );
    }

    const PeerRegistryStatus status =
        existing == m_peersByNodeId.end()
            ? PeerRegistryStatus::REGISTERED
            : PeerRegistryStatus::UPDATED;

    // A fresh authenticated handshake may update endpoint and liveness
    // metadata, but never identity or reputation state.
    if (existing != m_peersByNodeId.end()) {
        peerMetadata = PeerMetadata(
            peerMetadata.nodeId(),
            peerMetadata.endpoint(),
            existing->second.publicKeyFingerprint(),
            std::min(
                existing->second.firstSeenAt(),
                peerMetadata.firstSeenAt()
            ),
            std::max(
                existing->second.lastSeenAt(),
                peerMetadata.lastSeenAt()
            ),
            existing->second.score(),
            existing->second.quarantined(),
            existing->second.bannedUntil(),
            existing->second.banReason()
        );
    }

    const std::string nodeId = peerMetadata.nodeId();
    const crypto::Hash256 identityKey = peerMetadata.identityKey();
    m_peersByNodeId[nodeId] = std::move(peerMetadata);
    m_nodeIdByIdentityKey[identityKey] = nodeId;

    return PeerRegistryResult(status, "Peer registry accepted peer metadata.");
}

PeerRegistryResult PeerRegistry::updateHeartbeat(
    const std::string& nodeId,
    std::int64_t seenAt
) {
    const auto found = m_peersByNodeId.find(nodeId);
    if (found == m_peersByNodeId.end()) {
        return PeerRegistryResult(PeerRegistryStatus::NOT_FOUND, "Peer was not found.");
    }

    if (seenAt < found->second.lastSeenAt()) {
        return PeerRegistryResult(PeerRegistryStatus::REJECTED, "Heartbeat timestamp moved backwards.");
    }

    found->second = found->second.withHeartbeat(seenAt);
    return PeerRegistryResult(PeerRegistryStatus::UPDATED, "Peer heartbeat updated.");
}

PeerRegistryResult PeerRegistry::adjustScore(
    const std::string& nodeId,
    std::int32_t delta,
    std::string reason
) {
    const auto found = m_peersByNodeId.find(nodeId);
    if (found == m_peersByNodeId.end()) {
        return PeerRegistryResult(PeerRegistryStatus::NOT_FOUND, "Peer was not found.");
    }

    found->second = found->second.withScoreDelta(delta);
    return PeerRegistryResult(PeerRegistryStatus::UPDATED, std::move(reason));
}

PeerRegistryResult PeerRegistry::quarantinePeer(
    const std::string& nodeId,
    std::string reason
) {
    const auto found = m_peersByNodeId.find(nodeId);
    if (found == m_peersByNodeId.end()) {
        return PeerRegistryResult(PeerRegistryStatus::NOT_FOUND, "Peer was not found.");
    }

    found->second = found->second.quarantinedCopy();
    return PeerRegistryResult(PeerRegistryStatus::UPDATED, std::move(reason));
}

PeerRegistryResult PeerRegistry::banPeer(
    const std::string& nodeId,
    std::int64_t bannedUntil,
    std::string reason
) {
    const auto found = m_peersByNodeId.find(nodeId);
    if (found == m_peersByNodeId.end()) {
        return PeerRegistryResult(PeerRegistryStatus::NOT_FOUND, "Peer was not found.");
    }
    if (bannedUntil <= 0) {
        return PeerRegistryResult(PeerRegistryStatus::REJECTED, "Peer ban is invalid.");
    }

    const std::string canonicalReason = canonicalPenaltyReason(std::move(reason));
    const PeerMetadata banned = found->second.bannedCopy(
        bannedUntil,
        canonicalReason
    );
    if (!banned.isValid()) {
        return PeerRegistryResult(PeerRegistryStatus::REJECTED, "Peer ban produced invalid metadata.");
    }
    found->second = banned;
    return PeerRegistryResult(PeerRegistryStatus::UPDATED, "Peer temporary ban applied.");
}

PeerRegistryResult PeerRegistry::liftPeerPenalty(
    const std::string& nodeId,
    std::int64_t seenAt
) {
    const auto found = m_peersByNodeId.find(nodeId);
    if (found == m_peersByNodeId.end()) {
        return PeerRegistryResult(PeerRegistryStatus::NOT_FOUND, "Peer was not found.");
    }
    if (seenAt <= 0) {
        return PeerRegistryResult(PeerRegistryStatus::REJECTED, "Penalty lift timestamp is invalid.");
    }

    found->second = found->second.penaltyLiftedCopy(seenAt);
    return PeerRegistryResult(PeerRegistryStatus::UPDATED, "Expired peer penalty lifted.");
}

std::size_t PeerRegistry::liftExpiredPeerPenalties(std::int64_t now) {
    if (now <= 0) {
        return 0;
    }
    std::size_t lifted = 0;
    for (auto& [nodeId, peerMetadata] : m_peersByNodeId) {
        (void)nodeId;
        if (peerMetadata.quarantined() &&
            peerMetadata.bannedUntil() > 0 &&
            peerMetadata.bannedUntil() <= now) {
            peerMetadata = peerMetadata.penaltyLiftedCopy(now);
            ++lifted;
        }
    }
    return lifted;
}

bool PeerRegistry::contains(const std::string& nodeId) const {
    return m_peersByNodeId.find(nodeId) != m_peersByNodeId.end();
}

bool PeerRegistry::containsIdentityKey(const crypto::Hash256 &identityKey) const {
    return m_nodeIdByIdentityKey.find(identityKey) !=
           m_nodeIdByIdentityKey.end();
}

const PeerMetadata* PeerRegistry::peer(const std::string& nodeId) const {
    const auto found = m_peersByNodeId.find(nodeId);
    return found == m_peersByNodeId.end() ? nullptr : &found->second;
}

const PeerMetadata* PeerRegistry::peerByIdentityKey(
    const crypto::Hash256 &identityKey
) const {
    const auto identityOwner = m_nodeIdByIdentityKey.find(identityKey);
    if (identityOwner == m_nodeIdByIdentityKey.end()) {
        return nullptr;
    }
    return peer(identityOwner->second);
}

std::vector<PeerMetadata> PeerRegistry::activePeers() const {
    std::vector<PeerMetadata> peers;
    peers.reserve(m_peersByNodeId.size());

    for (const auto& [_, peerMetadata] : m_peersByNodeId) {
        if (!peerMetadata.quarantined() && peerMetadata.bannedUntil() == 0) {
            peers.push_back(peerMetadata);
        }
    }
    return peers;
}

std::vector<PeerMetadata> PeerRegistry::activePeersAt(std::int64_t now) const {
    std::vector<PeerMetadata> peers;
    peers.reserve(m_peersByNodeId.size());

    for (const auto& [_, peerMetadata] : m_peersByNodeId) {
        if (!peerMetadata.quarantined() && !peerMetadata.bannedAt(now)) {
            peers.push_back(peerMetadata);
        }
    }
    return peers;
}

std::vector<PeerMetadata> PeerRegistry::allPeers() const {
    std::vector<PeerMetadata> peers;
    peers.reserve(m_peersByNodeId.size());

    for (const auto& [_, peerMetadata] : m_peersByNodeId) {
        peers.push_back(peerMetadata);
    }
    return peers;
}

std::size_t PeerRegistry::size() const { return m_peersByNodeId.size(); }

bool PeerRegistry::isValid() const {
    if (m_nodeIdByIdentityKey.size() != m_peersByNodeId.size()) {
        return false;
    }
    for (const auto& [nodeId, peerMetadata] : m_peersByNodeId) {
        if (nodeId != peerMetadata.nodeId() || !peerMetadata.isValid()) {
            return false;
        }
        const auto identityOwner =
            m_nodeIdByIdentityKey.find(peerMetadata.identityKey());
        if (identityOwner == m_nodeIdByIdentityKey.end() ||
            identityOwner->second != nodeId) {
            return false;
        }
    }
    return true;
}

std::string PeerRegistry::serialize() const {
    std::ostringstream output;
    output << "PeerRegistry{size=" << m_peersByNodeId.size() << ";peers=[";
    bool first = true;
    for (const auto& [_, peerMetadata] : m_peersByNodeId) {
        if (!first) {
            output << ",";
        }
        output << peerMetadata.serialize();
        first = false;
    }
    output << "]}";
    return output.str();
}

} // namespace nodo::p2p
