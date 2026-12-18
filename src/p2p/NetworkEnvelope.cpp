#include "utils/SafeScalar.hpp"
#include "p2p/NetworkEnvelope.hpp"

#include "serialization/ObjectCodec.hpp"

#include <utility>

namespace nodo::p2p {

namespace {

bool isSafeScalar(const std::string& value) {
  return utils::isSafeIdentifier(value, 160, "_-.:/");
}

} // namespace

std::string networkMessageTypeToString(NetworkMessageType type) {
    switch (type) {
        case NetworkMessageType::PING:                        return "PING";
        case NetworkMessageType::PONG:                        return "PONG";
        case NetworkMessageType::PEER_CHALLENGE:              return "PEER_CHALLENGE";
        case NetworkMessageType::PEER_HELLO:                  return "PEER_HELLO";
        case NetworkMessageType::PEER_STATUS:                 return "PEER_STATUS";
        case NetworkMessageType::PEER_EXCHANGE:               return "PEER_EXCHANGE";
        case NetworkMessageType::TRANSACTION_ANNOUNCE:        return "TRANSACTION_ANNOUNCE";
        case NetworkMessageType::TRANSACTION_REQUEST:         return "TRANSACTION_REQUEST";
        case NetworkMessageType::TRANSACTION_RESPONSE:        return "TRANSACTION_RESPONSE";
        case NetworkMessageType::TRANSACTION_GOSSIP:          return "TRANSACTION_GOSSIP";
        case NetworkMessageType::BLOCK_ANNOUNCE:              return "BLOCK_ANNOUNCE";
        case NetworkMessageType::BLOCK_REQUEST:               return "BLOCK_REQUEST";
        case NetworkMessageType::BLOCK_RESPONSE:              return "BLOCK_RESPONSE";
        case NetworkMessageType::BLOCK_PROPOSAL:              return "BLOCK_PROPOSAL";
        case NetworkMessageType::VOTE_ANNOUNCE:               return "VOTE_ANNOUNCE";
        case NetworkMessageType::VALIDATOR_VOTE:              return "VALIDATOR_VOTE";
        case NetworkMessageType::QUORUM_CERTIFICATE_ANNOUNCE: return "QUORUM_CERTIFICATE_ANNOUNCE";
        case NetworkMessageType::QUORUM_CERTIFICATE:          return "QUORUM_CERTIFICATE";
        case NetworkMessageType::FINALIZED_BLOCK_ARTIFACT:    return "FINALIZED_BLOCK_ARTIFACT";
        case NetworkMessageType::CHAIN_STATUS:                return "CHAIN_STATUS";
        case NetworkMessageType::BLOCK_SYNC_REQUEST:          return "BLOCK_SYNC_REQUEST";
        case NetworkMessageType::BLOCK_SYNC_RESPONSE:         return "BLOCK_SYNC_RESPONSE";
        case NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE:  return "SLASHING_EVIDENCE_ANNOUNCE";
        case NetworkMessageType::SLASHING_EVIDENCE_INVENTORY: return "SLASHING_EVIDENCE_INVENTORY";
        case NetworkMessageType::SLASHING_EVIDENCE_REQUEST:   return "SLASHING_EVIDENCE_REQUEST";
        case NetworkMessageType::SLASHING_EVIDENCE_RESPONSE:  return "SLASHING_EVIDENCE_RESPONSE";
        case NetworkMessageType::UNKNOWN:
        default: return "UNKNOWN";
    }
}

NetworkMessageType networkMessageTypeFromString(const std::string& value) {
    if (value == "PING")                        return NetworkMessageType::PING;
    if (value == "PONG")                        return NetworkMessageType::PONG;
    if (value == "PEER_CHALLENGE")              return NetworkMessageType::PEER_CHALLENGE;
    if (value == "PEER_HELLO")                  return NetworkMessageType::PEER_HELLO;
    if (value == "PEER_STATUS")                 return NetworkMessageType::PEER_STATUS;
    if (value == "PEER_EXCHANGE")               return NetworkMessageType::PEER_EXCHANGE;
    if (value == "TRANSACTION_ANNOUNCE")        return NetworkMessageType::TRANSACTION_ANNOUNCE;
    if (value == "TRANSACTION_REQUEST")         return NetworkMessageType::TRANSACTION_REQUEST;
    if (value == "TRANSACTION_RESPONSE")        return NetworkMessageType::TRANSACTION_RESPONSE;
    if (value == "TRANSACTION_GOSSIP")          return NetworkMessageType::TRANSACTION_GOSSIP;
    if (value == "BLOCK_ANNOUNCE")              return NetworkMessageType::BLOCK_ANNOUNCE;
    if (value == "BLOCK_REQUEST")               return NetworkMessageType::BLOCK_REQUEST;
    if (value == "BLOCK_RESPONSE")              return NetworkMessageType::BLOCK_RESPONSE;
    if (value == "BLOCK_PROPOSAL")              return NetworkMessageType::BLOCK_PROPOSAL;
    if (value == "VOTE_ANNOUNCE")               return NetworkMessageType::VOTE_ANNOUNCE;
    if (value == "VALIDATOR_VOTE")              return NetworkMessageType::VALIDATOR_VOTE;
    if (value == "QUORUM_CERTIFICATE_ANNOUNCE") return NetworkMessageType::QUORUM_CERTIFICATE_ANNOUNCE;
    if (value == "QUORUM_CERTIFICATE")          return NetworkMessageType::QUORUM_CERTIFICATE;
    if (value == "FINALIZED_BLOCK_ARTIFACT")    return NetworkMessageType::FINALIZED_BLOCK_ARTIFACT;
    if (value == "CHAIN_STATUS")                return NetworkMessageType::CHAIN_STATUS;
    if (value == "BLOCK_SYNC_REQUEST")          return NetworkMessageType::BLOCK_SYNC_REQUEST;
    if (value == "BLOCK_SYNC_RESPONSE")         return NetworkMessageType::BLOCK_SYNC_RESPONSE;
    if (value == "SLASHING_EVIDENCE_ANNOUNCE")  return NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE;
    if (value == "SLASHING_EVIDENCE_INVENTORY") return NetworkMessageType::SLASHING_EVIDENCE_INVENTORY;
    if (value == "SLASHING_EVIDENCE_REQUEST")   return NetworkMessageType::SLASHING_EVIDENCE_REQUEST;
    if (value == "SLASHING_EVIDENCE_RESPONSE")  return NetworkMessageType::SLASHING_EVIDENCE_RESPONSE;
    return NetworkMessageType::UNKNOWN;
}

NetworkEnvelope::NetworkEnvelope()
    : m_networkId(""),
      m_chainId(""),
      m_protocolVersion(""),
      m_messageType(NetworkMessageType::UNKNOWN),
      m_messageId(),
      m_senderNodeId(""),
      m_createdAt(0),
      m_ttlSeconds(0),
      m_payload(""),
      m_payloadHash() {}

NetworkEnvelope::NetworkEnvelope(
    std::string networkId,
    std::string chainId,
    std::string protocolVersion,
    NetworkMessageType messageType,
    std::string senderNodeId,
    std::int64_t createdAt,
    std::uint32_t ttlSeconds,
    std::string payload
) : m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_protocolVersion(std::move(protocolVersion)),
    m_messageType(messageType),
    m_messageId(),
    m_senderNodeId(std::move(senderNodeId)),
    m_createdAt(createdAt),
    m_ttlSeconds(ttlSeconds),
    m_payload(std::move(payload)),
    m_payloadHash(hashPayload(m_payload)) {
    m_messageId = computeMessageId(*this);
}

const std::string& NetworkEnvelope::networkId() const { return m_networkId; }
const std::string& NetworkEnvelope::chainId() const { return m_chainId; }
const std::string& NetworkEnvelope::protocolVersion() const { return m_protocolVersion; }
NetworkMessageType NetworkEnvelope::messageType() const { return m_messageType; }
const crypto::Hash256& NetworkEnvelope::messageId() const { return m_messageId; }
const std::string& NetworkEnvelope::senderNodeId() const { return m_senderNodeId; }
std::int64_t NetworkEnvelope::createdAt() const { return m_createdAt; }
std::uint32_t NetworkEnvelope::ttlSeconds() const { return m_ttlSeconds; }
const std::string& NetworkEnvelope::payload() const { return m_payload; }
const crypto::Hash256& NetworkEnvelope::payloadHash() const { return m_payloadHash; }

bool NetworkEnvelope::expiredAt(std::int64_t now) const {
    if (now <= 0 || m_createdAt <= 0) {
        return true;
    }

    return now > m_createdAt &&
           static_cast<std::uint64_t>(now - m_createdAt) > m_ttlSeconds;
}

bool NetworkEnvelope::payloadHashMatches() const {
    return m_payloadHash == hashPayload(m_payload);
}

bool NetworkEnvelope::isStructurallyValid(std::size_t maxPayloadBytes) const {
    return isSafeScalar(m_networkId) &&
           isSafeScalar(m_chainId) &&
           isSafeScalar(m_protocolVersion) &&
           isSafeScalar(m_senderNodeId) &&
           m_messageType != NetworkMessageType::UNKNOWN &&
           m_messageId == computeMessageId(*this) &&
           m_createdAt > 0 &&
           m_ttlSeconds > 0 &&
           m_payload.size() <= maxPayloadBytes &&
           payloadHashMatches();
}

namespace {
void writeHeader(serialization::CanonicalWriter& writer,
                 const NetworkEnvelope& envelope) {
    writer.writeString(envelope.networkId());
    writer.writeString(envelope.chainId());
    writer.writeString(envelope.protocolVersion());
    writer.writeUInt8(static_cast<std::uint8_t>(envelope.messageType()));
    writer.writeString(envelope.senderNodeId());
    writer.writeInt64(envelope.createdAt());
    writer.writeUInt32(envelope.ttlSeconds());
}
} // namespace

std::string NetworkEnvelope::signingPayload() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::NETWORK_ENVELOPE);
    writeHeader(writer, *this);
    writer.writeHash(m_payloadHash);
    return writer.byteString();
}

std::string NetworkEnvelope::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::NETWORK_ENVELOPE);
    writeHeader(writer, *this);
    writer.writeString(m_payload);
    return writer.byteString();
}

NetworkEnvelope NetworkEnvelope::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::NETWORK_ENVELOPE, bytes);
    std::string networkId = reader.readString();
    std::string chainId = reader.readString();
    std::string protocolVersion = reader.readString();
    const NetworkMessageType messageType = serialization::readEnum(
        reader, NetworkMessageType::SLASHING_EVIDENCE_RESPONSE);
    std::string senderNodeId = reader.readString();
    const std::int64_t createdAt = reader.readInt64();
    const std::uint32_t ttlSeconds = reader.readUInt32();
    std::string payload = reader.readString();
    reader.requireFullyConsumed();
    return NetworkEnvelope(
        std::move(networkId), std::move(chainId), std::move(protocolVersion),
        messageType, std::move(senderNodeId), createdAt, ttlSeconds,
        std::move(payload)
    );
}

crypto::Hash256 NetworkEnvelope::hashPayload(const std::string& payload) {
    return crypto::taggedHash("NET-PAYLOAD", payload);
}

crypto::Hash256 NetworkEnvelope::computeMessageId(
    const NetworkEnvelope& envelope
) {
    return crypto::taggedHash("NET-MESSAGE", envelope.signingPayload());
}

} // namespace nodo::p2p
