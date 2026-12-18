#ifndef NODO_NODE_SLASHING_EVIDENCE_MESSAGES_HPP
#define NODO_NODE_SLASHING_EVIDENCE_MESSAGES_HPP

#include "crypto/Hash256.hpp"
#include "consensus/SlashingEvidence.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::node {

class SlashingEvidenceAnnouncement {
public:
    SlashingEvidenceAnnouncement();

    SlashingEvidenceAnnouncement(
        std::string networkId,
        std::string chainId,
        std::string announcerNodeId,
        consensus::DoubleVoteEvidence evidence,
        std::int64_t announcedAt
    );

    SlashingEvidenceAnnouncement(
        std::string networkId,
        std::string chainId,
        std::string announcerNodeId,
        consensus::ProposerEquivocationEvidence evidence,
        std::int64_t announcedAt
    );

    const std::string& networkId() const;
    const std::string& chainId() const;
    const std::string& announcerNodeId() const;
    consensus::SlashingEvidenceType evidenceType() const;
    const consensus::DoubleVoteEvidence& evidence() const;
    const consensus::ProposerEquivocationEvidence& proposerEquivocationEvidence() const;
    consensus::SlashingEvidenceRecord record() const;
    std::int64_t announcedAt() const;

    bool isValid() const;
    std::string encode() const;

    // Throws for anything but the canonical bytes of one valid message.
    static SlashingEvidenceAnnouncement decode(std::string_view bytes);

private:
    std::string m_networkId;
    std::string m_chainId;
    std::string m_announcerNodeId;
    consensus::SlashingEvidenceType m_evidenceType;
    consensus::DoubleVoteEvidence m_evidence;
    consensus::ProposerEquivocationEvidence m_proposerEquivocationEvidence;
    std::int64_t m_announcedAt;
};

class SlashingEvidenceInventory {
public:
    SlashingEvidenceInventory();

    SlashingEvidenceInventory(
        std::string networkId,
        std::string chainId,
        std::string announcerNodeId,
        std::vector<crypto::Hash256> evidenceIds,
        std::int64_t generatedAt
    );

    const std::string& networkId() const;
    const std::string& chainId() const;
    const std::string& announcerNodeId() const;
    const std::vector<crypto::Hash256>& evidenceIds() const;
    std::int64_t generatedAt() const;

    bool isValid() const;
    std::string encode() const;

    // Throws for anything but the canonical bytes of one valid message.
    static SlashingEvidenceInventory decode(std::string_view bytes);

private:
    std::string m_networkId;
    std::string m_chainId;
    std::string m_announcerNodeId;
    std::vector<crypto::Hash256> m_evidenceIds;
    std::int64_t m_generatedAt;
};

class SlashingEvidenceRequest {
public:
    SlashingEvidenceRequest();

    SlashingEvidenceRequest(
        std::string networkId,
        std::string chainId,
        std::string requesterNodeId,
        crypto::Hash256 evidenceId,
        std::int64_t requestedAt
    );

    const std::string& networkId() const;
    const std::string& chainId() const;
    const std::string& requesterNodeId() const;
    const crypto::Hash256& evidenceId() const;
    std::int64_t requestedAt() const;

    bool isValid() const;
    std::string encode() const;

    // Throws for anything but the canonical bytes of one valid message.
    static SlashingEvidenceRequest decode(std::string_view bytes);

private:
    std::string m_networkId;
    std::string m_chainId;
    std::string m_requesterNodeId;
    crypto::Hash256 m_evidenceId;
    std::int64_t m_requestedAt;
};

class SlashingEvidenceResponse {
public:
    SlashingEvidenceResponse();

    SlashingEvidenceResponse(
        std::string networkId,
        std::string chainId,
        std::string responderNodeId,
        consensus::DoubleVoteEvidence evidence,
        std::int64_t respondedAt
    );

    SlashingEvidenceResponse(
        std::string networkId,
        std::string chainId,
        std::string responderNodeId,
        consensus::ProposerEquivocationEvidence evidence,
        std::int64_t respondedAt
    );

    const std::string& networkId() const;
    const std::string& chainId() const;
    const std::string& responderNodeId() const;
    consensus::SlashingEvidenceType evidenceType() const;
    const consensus::DoubleVoteEvidence& evidence() const;
    const consensus::ProposerEquivocationEvidence& proposerEquivocationEvidence() const;
    std::int64_t respondedAt() const;

    bool isValid() const;
    std::string encode() const;

    // Throws for anything but the canonical bytes of one valid message.
    static SlashingEvidenceResponse decode(std::string_view bytes);

private:
    std::string m_networkId;
    std::string m_chainId;
    std::string m_responderNodeId;
    consensus::SlashingEvidenceType m_evidenceType;
    consensus::DoubleVoteEvidence m_evidence;
    consensus::ProposerEquivocationEvidence m_proposerEquivocationEvidence;
    std::int64_t m_respondedAt;
};

} // namespace nodo::node

#endif
