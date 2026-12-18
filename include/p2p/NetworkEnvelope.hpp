#ifndef NODO_P2P_NETWORK_ENVELOPE_HPP
#define NODO_P2P_NETWORK_ENVELOPE_HPP

#include "crypto/Hash256.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace nodo::p2p {

enum class NetworkMessageType {
  UNKNOWN,
  PING,
  PONG,
  PEER_CHALLENGE,
  PEER_HELLO,
  PEER_STATUS,
  PEER_EXCHANGE,
  TRANSACTION_ANNOUNCE,
  TRANSACTION_REQUEST,
  TRANSACTION_RESPONSE,
  TRANSACTION_GOSSIP,
  BLOCK_ANNOUNCE,
  BLOCK_REQUEST,
  BLOCK_RESPONSE,
  BLOCK_PROPOSAL,
  VOTE_ANNOUNCE,
  VALIDATOR_VOTE,
  QUORUM_CERTIFICATE_ANNOUNCE,
  QUORUM_CERTIFICATE,
  FINALIZED_BLOCK_ARTIFACT,
  CHAIN_STATUS,
  BLOCK_SYNC_REQUEST,
  BLOCK_SYNC_RESPONSE,
  SLASHING_EVIDENCE_ANNOUNCE,
  SLASHING_EVIDENCE_INVENTORY,
  SLASHING_EVIDENCE_REQUEST,
  SLASHING_EVIDENCE_RESPONSE
};

std::string networkMessageTypeToString(NetworkMessageType type);
NetworkMessageType networkMessageTypeFromString(const std::string &value);

class NetworkEnvelope {
public:
  NetworkEnvelope();

  NetworkEnvelope(std::string networkId, std::string chainId,
                  std::string protocolVersion, NetworkMessageType messageType,
                  std::string senderNodeId, std::int64_t createdAt,
                  std::uint32_t ttlSeconds, std::string payload);

  const std::string &networkId() const;
  const std::string &chainId() const;
  const std::string &protocolVersion() const;
  NetworkMessageType messageType() const;
  // H("NET-MESSAGE", signingPayload()).
  const crypto::Hash256 &messageId() const;
  const std::string &senderNodeId() const;
  std::int64_t createdAt() const;
  std::uint32_t ttlSeconds() const;
  const std::string &payload() const;
  // H("NET-PAYLOAD", payload).
  const crypto::Hash256 &payloadHash() const;

  bool expiredAt(std::int64_t now) const;
  bool payloadHashMatches() const;
  bool isStructurallyValid(std::size_t maxPayloadBytes) const;

  // Canonical bytes of the header fields and the payload hash.
  std::string signingPayload() const;
  // Canonical wire bytes. The payload hash and message ID are derived, so
  // they are not part of them.
  std::string encode() const;
  // Throws for anything but the canonical bytes of one envelope.
  static NetworkEnvelope decode(std::string_view bytes);

  static crypto::Hash256 hashPayload(const std::string &payload);
  static crypto::Hash256 computeMessageId(const NetworkEnvelope &envelope);

private:
  std::string m_networkId;
  std::string m_chainId;
  std::string m_protocolVersion;
  NetworkMessageType m_messageType;
  crypto::Hash256 m_messageId;
  std::string m_senderNodeId;
  std::int64_t m_createdAt;
  std::uint32_t m_ttlSeconds;
  std::string m_payload;
  crypto::Hash256 m_payloadHash;
};

} // namespace nodo::p2p

#endif
