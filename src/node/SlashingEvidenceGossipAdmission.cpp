#include "node/SlashingEvidenceGossipAdmission.hpp"

#include "core/ProtocolLimits.hpp"
#include "node/SlashingEvidenceMessages.hpp"
#include "node/VerifiedSlashingEvidenceAdmission.hpp"

#include <cstdlib>
#include <exception>
#include <utility>

namespace nodo::node {

SlashingEvidenceGossipResult::SlashingEvidenceGossipResult(
    SlashingEvidenceGossipStatus status,
    std::string reason,
    std::optional<crypto::Hash256> evidenceId
) : m_status(status),
    m_reason(std::move(reason)),
    m_evidenceId(evidenceId) {}

SlashingEvidenceGossipStatus SlashingEvidenceGossipResult::status() const {
    return m_status;
}

const std::string& SlashingEvidenceGossipResult::reason() const {
    return m_reason;
}

const std::optional<crypto::Hash256>&
SlashingEvidenceGossipResult::evidenceId() const {
    return m_evidenceId;
}

bool SlashingEvidenceGossipResult::accepted() const {
    return m_status == SlashingEvidenceGossipStatus::ACCEPTED;
}

bool SlashingEvidenceGossipResult::duplicate() const {
    return m_status == SlashingEvidenceGossipStatus::DUPLICATE;
}

bool SlashingEvidenceGossipResult::rateLimited() const {
    return m_status == SlashingEvidenceGossipStatus::RATE_LIMITED;
}

SlashingEvidenceGossipResult SlashingEvidenceGossipAdmission::admit(
    const p2p::NetworkEnvelope& envelope,
    const std::string& expectedNetworkId,
    const std::string& expectedChainId,
        const crypto::Hash256& expectedGenesisId,
    std::uint64_t currentConsensusHeight,
    const core::ValidatorSetHistory& validatorSetHistory,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider,
    consensus::EvidencePool& evidencePool,
    std::int64_t now
) {
    using namespace core::ProtocolLimits;

    if (now <= 0 || envelope.messageType() !=
            p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE ||
        !envelope.isStructurallyValid(MAX_NETWORK_PAYLOAD_BYTES) ||
        envelope.networkId() != expectedNetworkId ||
        envelope.chainId() != expectedChainId) {
        return {
            SlashingEvidenceGossipStatus::REJECTED,
            "Slashing evidence envelope is invalid for this chain."
        };
    }

    if (!consumePeerBudget(envelope.senderNodeId(), now)) {
        return {
            SlashingEvidenceGossipStatus::RATE_LIMITED,
            "Peer exceeded the slashing evidence gossip window."
        };
    }

    if (envelope.payload().empty() ||
        envelope.payload().size() > MAX_SLASHING_EVIDENCE_GOSSIP_BYTES) {
        return {
            SlashingEvidenceGossipStatus::REJECTED,
            "Slashing evidence payload exceeds its protocol limit."
        };
    }

    try {
        const SlashingEvidenceAnnouncement announcement =
            SlashingEvidenceAnnouncement::decode(envelope.payload());
        if (announcement.networkId() != expectedNetworkId ||
            announcement.chainId() != expectedChainId ||
            announcement.announcerNodeId() != envelope.senderNodeId() ||
            announcement.announcedAt() != envelope.createdAt() ||
            std::llabs(now - announcement.announcedAt()) >
                MAX_SLASHING_EVIDENCE_CLOCK_SKEW_SECONDS) {
            return {
                SlashingEvidenceGossipStatus::REJECTED,
                "Slashing evidence announcement is stale or not bound to its envelope."
            };
        }

        const crypto::Hash256 evidenceId = announcement.record().evidenceId();
        consensus::SlashingEvidenceValidationResult stored;
        if (announcement.evidenceType() == consensus::SlashingEvidenceType::DOUBLE_VOTE) {
            const consensus::DoubleVoteEvidence& evidence = announcement.evidence();
            if (evidence.detectedAt() > announcement.announcedAt() ||
                evidence.firstVote().blockIndex() == 0 ||
                evidence.firstVote().blockIndex() > currentConsensusHeight) {
                return {
                    SlashingEvidenceGossipStatus::REJECTED,
                    "Slashing evidence has an invalid height or timestamp.",
                    evidenceId
                };
            }
            stored = VerifiedSlashingEvidenceAdmission::admit(
                evidence,
                currentConsensusHeight,
                now,
                validatorSetHistory,
                policy,
                provider,
                evidencePool
            );
        } else if (announcement.evidenceType() == consensus::SlashingEvidenceType::EQUIVOCATION) {
            const consensus::ProposerEquivocationEvidence& evidence =
                announcement.proposerEquivocationEvidence();
            if (evidence.detectedAt() > announcement.announcedAt() ||
                evidence.blockIndex() == 0 ||
                evidence.blockIndex() > currentConsensusHeight) {
                return {
                    SlashingEvidenceGossipStatus::REJECTED,
                    "Slashing evidence has an invalid height or timestamp.",
                    evidenceId
                };
            }
            stored = VerifiedSlashingEvidenceAdmission::admit(
                evidence,
                currentConsensusHeight,
                now,
                validatorSetHistory,
                expectedChainId,
                expectedGenesisId,
                policy,
                provider,
                evidencePool
            );
        } else {
            return {
                SlashingEvidenceGossipStatus::REJECTED,
                "Unsupported slashing evidence announcement type.",
                evidenceId
            };
        }
        if (stored.duplicate()) {
            return {
                SlashingEvidenceGossipStatus::DUPLICATE,
                "Slashing evidence is already known.",
                evidenceId
            };
        }
        if (!stored.accepted()) {
            return {
                SlashingEvidenceGossipStatus::REJECTED,
                stored.reason(),
                evidenceId
            };
        }

        return {
            SlashingEvidenceGossipStatus::ACCEPTED,
            "Verified slashing evidence accepted from gossip.",
            evidenceId
        };
    } catch (const std::exception& error) {
        return {
            SlashingEvidenceGossipStatus::REJECTED,
            std::string("Malformed slashing evidence announcement: ") +
                error.what()
        };
    }
}

std::size_t SlashingEvidenceGossipAdmission::trackedPeerCount() const {
    return m_peerWindows.size();
}

bool SlashingEvidenceGossipAdmission::consumePeerBudget(
    const std::string& peerId,
    std::int64_t now
) {
    using namespace core::ProtocolLimits;
    pruneExpiredPeerWindows(now);

    auto found = m_peerWindows.find(peerId);
    if (found == m_peerWindows.end()) {
        if (m_peerWindows.size() >= MAX_TRACKED_SLASHING_EVIDENCE_PEERS) {
            return false;
        }
        found = m_peerWindows.emplace(
            peerId, PeerWindow{now, 0}
        ).first;
    }

    PeerWindow& window = found->second;
    if (now < window.startedAt ||
        now - window.startedAt >=
            static_cast<std::int64_t>(
                SLASHING_EVIDENCE_PEER_WINDOW_SECONDS)) {
        window = PeerWindow{now, 0};
    }
    if (window.count >= MAX_SLASHING_EVIDENCE_PER_PEER_WINDOW) {
        return false;
    }
    ++window.count;
    return true;
}

void SlashingEvidenceGossipAdmission::pruneExpiredPeerWindows(
    std::int64_t now
) {
    const std::int64_t windowSeconds = static_cast<std::int64_t>(
        core::ProtocolLimits::SLASHING_EVIDENCE_PEER_WINDOW_SECONDS
    );
    for (auto iterator = m_peerWindows.begin();
         iterator != m_peerWindows.end();) {
        if (now < iterator->second.startedAt ||
            now - iterator->second.startedAt >= windowSeconds) {
            iterator = m_peerWindows.erase(iterator);
        } else {
            ++iterator;
        }
    }
}

} // namespace nodo::node
