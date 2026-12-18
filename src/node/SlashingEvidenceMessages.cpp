#include "utils/SafeScalar.hpp"
#include "node/SlashingEvidenceMessages.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

bool isSafeScalar(const std::string& value, std::size_t maxSize = 200) {
  return utils::isSafeIdentifier(value, maxSize, "_-.:/");
}

// Both evidence messages: network, chain, sender, time, then the evidence
// object, whose own prefix says which kind it is.
std::string encodeEvidenceMessage(
    serialization::ObjectKind kind,
    const std::string& networkId,
    const std::string& chainId,
    const std::string& senderNodeId,
    std::int64_t sentAt,
    const std::string& evidence
) {
    serialization::CanonicalWriter writer = serialization::beginObject(kind);
    writer.writeString(networkId);
    writer.writeString(chainId);
    writer.writeString(senderNodeId);
    writer.writeInt64(sentAt);
    writer.writeString(evidence);
    return writer.byteString();
}

template <typename Message>
Message decodeEvidenceMessage(
    serialization::ObjectKind kind,
    std::string_view bytes
) {
    serialization::CanonicalReader reader = serialization::openObject(
        kind, bytes,
        core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES + 1024
    );
    std::string networkId = reader.readString();
    std::string chainId = reader.readString();
    std::string senderNodeId = reader.readString();
    const std::int64_t sentAt = reader.readInt64();
    const std::string evidence = reader.readString();
    reader.requireFullyConsumed();
    Message message = [&]() {
        if (serialization::isObject(
                serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE, evidence)) {
            return Message(
                std::move(networkId), std::move(chainId),
                std::move(senderNodeId),
                consensus::DoubleVoteEvidence::decode(evidence), sentAt);
        }
        return Message(
            std::move(networkId), std::move(chainId), std::move(senderNodeId),
            consensus::ProposerEquivocationEvidence::decode(evidence), sentAt);
    }();
    if (!message.isValid()) {
        throw std::invalid_argument("Encoded slashing evidence message is invalid.");
    }
    return message;
}

} // namespace

SlashingEvidenceAnnouncement::SlashingEvidenceAnnouncement()
    : m_networkId(),
      m_chainId(),
      m_announcerNodeId(),
      m_evidenceType(consensus::SlashingEvidenceType::UNKNOWN),
      m_evidence(),
      m_proposerEquivocationEvidence(),
      m_announcedAt(0) {}

SlashingEvidenceAnnouncement::SlashingEvidenceAnnouncement(
    std::string networkId,
    std::string chainId,
    std::string announcerNodeId,
    consensus::DoubleVoteEvidence evidence,
    std::int64_t announcedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_announcerNodeId(std::move(announcerNodeId)),
    m_evidenceType(consensus::SlashingEvidenceType::DOUBLE_VOTE),
    m_evidence(std::move(evidence)),
    m_proposerEquivocationEvidence(),
    m_announcedAt(announcedAt) {}

SlashingEvidenceAnnouncement::SlashingEvidenceAnnouncement(
    std::string networkId,
    std::string chainId,
    std::string announcerNodeId,
    consensus::ProposerEquivocationEvidence evidence,
    std::int64_t announcedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_announcerNodeId(std::move(announcerNodeId)),
    m_evidenceType(consensus::SlashingEvidenceType::EQUIVOCATION),
    m_evidence(),
    m_proposerEquivocationEvidence(std::move(evidence)),
    m_announcedAt(announcedAt) {}

const std::string& SlashingEvidenceAnnouncement::networkId() const {
    return m_networkId;
}

const std::string& SlashingEvidenceAnnouncement::chainId() const {
    return m_chainId;
}

const std::string& SlashingEvidenceAnnouncement::announcerNodeId() const {
    return m_announcerNodeId;
}

consensus::SlashingEvidenceType SlashingEvidenceAnnouncement::evidenceType() const {
    return m_evidenceType;
}

const consensus::DoubleVoteEvidence& SlashingEvidenceAnnouncement::evidence() const {
    return m_evidence;
}

const consensus::ProposerEquivocationEvidence&
SlashingEvidenceAnnouncement::proposerEquivocationEvidence() const {
    return m_proposerEquivocationEvidence;
}

consensus::SlashingEvidenceRecord SlashingEvidenceAnnouncement::record() const {
    if (m_evidenceType == consensus::SlashingEvidenceType::DOUBLE_VOTE) {
        return m_evidence.toRecord();
    }
    if (m_evidenceType == consensus::SlashingEvidenceType::EQUIVOCATION) {
        return m_proposerEquivocationEvidence.toRecord();
    }
    return consensus::SlashingEvidenceRecord();
}

std::int64_t SlashingEvidenceAnnouncement::announcedAt() const {
    return m_announcedAt;
}

bool SlashingEvidenceAnnouncement::isValid() const {
    return isSafeScalar(m_networkId) &&
           isSafeScalar(m_chainId) &&
           isSafeScalar(m_announcerNodeId) &&
           ((m_evidenceType == consensus::SlashingEvidenceType::DOUBLE_VOTE &&
             consensus::SlashingEvidenceVerifier::validateDoubleVoteStructure(
                 m_evidence
             ).accepted()) ||
            (m_evidenceType == consensus::SlashingEvidenceType::EQUIVOCATION &&
             consensus::SlashingEvidenceVerifier::validateProposerEquivocationStructure(
                 m_proposerEquivocationEvidence
             ).accepted())) &&
           m_announcedAt > 0;
}

std::string SlashingEvidenceAnnouncement::encode() const {
    return encodeEvidenceMessage(
        serialization::ObjectKind::EVIDENCE_ANNOUNCEMENT,
        m_networkId, m_chainId, m_announcerNodeId, m_announcedAt,
        m_evidenceType == consensus::SlashingEvidenceType::EQUIVOCATION
            ? m_proposerEquivocationEvidence.encode()
            : m_evidence.encode()
    );
}

SlashingEvidenceAnnouncement SlashingEvidenceAnnouncement::decode(std::string_view bytes) {
    return decodeEvidenceMessage<SlashingEvidenceAnnouncement>(
        serialization::ObjectKind::EVIDENCE_ANNOUNCEMENT, bytes);
}

SlashingEvidenceInventory::SlashingEvidenceInventory()
    : m_networkId(),
      m_chainId(),
      m_announcerNodeId(),
      m_evidenceIds(),
      m_generatedAt(0) {}

SlashingEvidenceInventory::SlashingEvidenceInventory(
    std::string networkId,
    std::string chainId,
    std::string announcerNodeId,
    std::vector<crypto::Hash256> evidenceIds,
    std::int64_t generatedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_announcerNodeId(std::move(announcerNodeId)),
    m_evidenceIds(std::move(evidenceIds)),
    m_generatedAt(generatedAt) {
    std::sort(m_evidenceIds.begin(), m_evidenceIds.end());
    m_evidenceIds.erase(
        std::unique(m_evidenceIds.begin(), m_evidenceIds.end()),
        m_evidenceIds.end()
    );
}

const std::string& SlashingEvidenceInventory::networkId() const {
    return m_networkId;
}

const std::string& SlashingEvidenceInventory::chainId() const {
    return m_chainId;
}

const std::string& SlashingEvidenceInventory::announcerNodeId() const {
    return m_announcerNodeId;
}

const std::vector<crypto::Hash256>& SlashingEvidenceInventory::evidenceIds() const {
    return m_evidenceIds;
}

std::int64_t SlashingEvidenceInventory::generatedAt() const {
    return m_generatedAt;
}

bool SlashingEvidenceInventory::isValid() const {
    if (!isSafeScalar(m_networkId) ||
        !isSafeScalar(m_chainId) ||
        !isSafeScalar(m_announcerNodeId) ||
        m_evidenceIds.empty() ||
        m_evidenceIds.size() >
            core::ProtocolLimits::MAX_SLASHING_EVIDENCE_INVENTORY_IDS ||
        m_generatedAt <= 0) {
        return false;
    }
    for (std::size_t index = 0; index < m_evidenceIds.size(); ++index) {
        if (m_evidenceIds[index].isZero() ||
            (index > 0 && m_evidenceIds[index - 1] >= m_evidenceIds[index])) {
            return false;
        }
    }
    return true;
}

std::string SlashingEvidenceInventory::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::EVIDENCE_INVENTORY);
    writer.writeString(m_networkId);
    writer.writeString(m_chainId);
    writer.writeString(m_announcerNodeId);
    writer.writeInt64(m_generatedAt);
    writer.writeUInt32(static_cast<std::uint32_t>(m_evidenceIds.size()));
    for (const crypto::Hash256& evidenceId : m_evidenceIds) {
        writer.writeHash(evidenceId);
    }
    return writer.byteString();
}

SlashingEvidenceInventory SlashingEvidenceInventory::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::EVIDENCE_INVENTORY, bytes, 4096);
    std::string networkId = reader.readString();
    std::string chainId = reader.readString();
    std::string announcerNodeId = reader.readString();
    const std::int64_t generatedAt = reader.readInt64();
    const std::uint32_t count = reader.readCount(crypto::Hash256::SIZE);
    std::vector<crypto::Hash256> evidenceIds;
    evidenceIds.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        evidenceIds.push_back(reader.readHash());
    }
    reader.requireFullyConsumed();
    SlashingEvidenceInventory inventory(
        std::move(networkId), std::move(chainId), std::move(announcerNodeId),
        std::move(evidenceIds), generatedAt
    );
    // The constructor sorts and deduplicates, so any other list differs here.
    if (!inventory.isValid() || inventory.encode() != bytes) {
        throw std::invalid_argument(
            "Encoded slashing evidence inventory is invalid or non-canonical.");
    }
    return inventory;
}

SlashingEvidenceRequest::SlashingEvidenceRequest()
    : m_networkId(),
      m_chainId(),
      m_requesterNodeId(),
      m_evidenceId(),
      m_requestedAt(0) {}

SlashingEvidenceRequest::SlashingEvidenceRequest(
    std::string networkId,
    std::string chainId,
    std::string requesterNodeId,
    crypto::Hash256 evidenceId,
    std::int64_t requestedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_requesterNodeId(std::move(requesterNodeId)),
    m_evidenceId(evidenceId),
    m_requestedAt(requestedAt) {}

const std::string& SlashingEvidenceRequest::networkId() const {
    return m_networkId;
}

const std::string& SlashingEvidenceRequest::chainId() const {
    return m_chainId;
}

const std::string& SlashingEvidenceRequest::requesterNodeId() const {
    return m_requesterNodeId;
}

const crypto::Hash256& SlashingEvidenceRequest::evidenceId() const {
    return m_evidenceId;
}

std::int64_t SlashingEvidenceRequest::requestedAt() const {
    return m_requestedAt;
}

bool SlashingEvidenceRequest::isValid() const {
    return isSafeScalar(m_networkId) &&
           isSafeScalar(m_chainId) &&
           isSafeScalar(m_requesterNodeId) &&
           !m_evidenceId.isZero() &&
           m_requestedAt > 0;
}

std::string SlashingEvidenceRequest::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::EVIDENCE_REQUEST);
    writer.writeString(m_networkId);
    writer.writeString(m_chainId);
    writer.writeString(m_requesterNodeId);
    writer.writeHash(m_evidenceId);
    writer.writeInt64(m_requestedAt);
    return writer.byteString();
}

SlashingEvidenceRequest SlashingEvidenceRequest::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::EVIDENCE_REQUEST, bytes, 4096);
    std::string networkId = reader.readString();
    std::string chainId = reader.readString();
    std::string requesterNodeId = reader.readString();
    const crypto::Hash256 evidenceId = reader.readHash();
    const std::int64_t requestedAt = reader.readInt64();
    reader.requireFullyConsumed();
    SlashingEvidenceRequest request(
        std::move(networkId), std::move(chainId), std::move(requesterNodeId),
        evidenceId, requestedAt
    );
    if (!request.isValid()) {
        throw std::invalid_argument("Encoded slashing evidence request is invalid.");
    }
    return request;
}

SlashingEvidenceResponse::SlashingEvidenceResponse()
    : m_networkId(),
      m_chainId(),
      m_responderNodeId(),
      m_evidenceType(consensus::SlashingEvidenceType::UNKNOWN),
      m_evidence(),
      m_proposerEquivocationEvidence(),
      m_respondedAt(0) {}

SlashingEvidenceResponse::SlashingEvidenceResponse(
    std::string networkId,
    std::string chainId,
    std::string responderNodeId,
    consensus::DoubleVoteEvidence evidence,
    std::int64_t respondedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_responderNodeId(std::move(responderNodeId)),
    m_evidenceType(consensus::SlashingEvidenceType::DOUBLE_VOTE),
    m_evidence(std::move(evidence)),
    m_proposerEquivocationEvidence(),
    m_respondedAt(respondedAt) {}

SlashingEvidenceResponse::SlashingEvidenceResponse(
    std::string networkId,
    std::string chainId,
    std::string responderNodeId,
    consensus::ProposerEquivocationEvidence evidence,
    std::int64_t respondedAt
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_responderNodeId(std::move(responderNodeId)),
    m_evidenceType(consensus::SlashingEvidenceType::EQUIVOCATION),
    m_evidence(),
    m_proposerEquivocationEvidence(std::move(evidence)),
    m_respondedAt(respondedAt) {}

const std::string& SlashingEvidenceResponse::networkId() const {
    return m_networkId;
}

const std::string& SlashingEvidenceResponse::chainId() const {
    return m_chainId;
}

const std::string& SlashingEvidenceResponse::responderNodeId() const {
    return m_responderNodeId;
}

consensus::SlashingEvidenceType SlashingEvidenceResponse::evidenceType() const {
    return m_evidenceType;
}

const consensus::DoubleVoteEvidence& SlashingEvidenceResponse::evidence() const {
    return m_evidence;
}

const consensus::ProposerEquivocationEvidence&
SlashingEvidenceResponse::proposerEquivocationEvidence() const {
    return m_proposerEquivocationEvidence;
}

std::int64_t SlashingEvidenceResponse::respondedAt() const {
    return m_respondedAt;
}

bool SlashingEvidenceResponse::isValid() const {
    return isSafeScalar(m_networkId) &&
           isSafeScalar(m_chainId) &&
           isSafeScalar(m_responderNodeId) &&
           ((m_evidenceType == consensus::SlashingEvidenceType::DOUBLE_VOTE &&
             consensus::SlashingEvidenceVerifier::validateDoubleVoteStructure(
                 m_evidence
             ).accepted()) ||
            (m_evidenceType == consensus::SlashingEvidenceType::EQUIVOCATION &&
             consensus::SlashingEvidenceVerifier::validateProposerEquivocationStructure(
                 m_proposerEquivocationEvidence
             ).accepted())) &&
           m_respondedAt > 0;
}

std::string SlashingEvidenceResponse::encode() const {
    return encodeEvidenceMessage(
        serialization::ObjectKind::EVIDENCE_RESPONSE,
        m_networkId, m_chainId, m_responderNodeId, m_respondedAt,
        m_evidenceType == consensus::SlashingEvidenceType::EQUIVOCATION
            ? m_proposerEquivocationEvidence.encode()
            : m_evidence.encode()
    );
}

SlashingEvidenceResponse SlashingEvidenceResponse::decode(std::string_view bytes) {
    return decodeEvidenceMessage<SlashingEvidenceResponse>(
        serialization::ObjectKind::EVIDENCE_RESPONSE, bytes);
}

} // namespace nodo::node
