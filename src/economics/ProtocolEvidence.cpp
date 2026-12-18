#include "economics/ProtocolEvidence.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::economics {

namespace {

bool isSerializationSafeValue(const std::string &value) {
  if (value.empty()) {
    return false;
  }

  for (const char c : value) {
    if (c == ';' || c == '{' || c == '}' || c == '[' || c == ']' || c == '\n' ||
        c == '\r' || c == '\t') {
      return false;
    }
  }

  return true;
}


} // namespace

std::string protocolEvidenceTypeToString(ProtocolEvidenceType type) {
  switch (type) {
  case ProtocolEvidenceType::P2P_INVALID_MESSAGE:
    return "P2P_INVALID_MESSAGE";
  case ProtocolEvidenceType::P2P_RATE_LIMIT_EXCEEDED:
    return "P2P_RATE_LIMIT_EXCEEDED";
  case ProtocolEvidenceType::P2P_PEER_QUARANTINED:
    return "P2P_PEER_QUARANTINED";
  case ProtocolEvidenceType::P2P_PEER_BANNED:
    return "P2P_PEER_BANNED";
  case ProtocolEvidenceType::DATA_AVAILABILITY_FAILURE:
    return "DATA_AVAILABILITY_FAILURE";
  case ProtocolEvidenceType::DOUBLE_SIGN:
    return "DOUBLE_SIGN";
  case ProtocolEvidenceType::INVALID_BLOCK_VOTE:
    return "INVALID_BLOCK_VOTE";
  default:
    return "UNKNOWN";
  }
}

bool protocolEvidenceTypeFromString(const std::string &s,
                                    ProtocolEvidenceType &out) {
  if (s == "P2P_INVALID_MESSAGE") {
    out = ProtocolEvidenceType::P2P_INVALID_MESSAGE;
    return true;
  }
  if (s == "P2P_RATE_LIMIT_EXCEEDED") {
    out = ProtocolEvidenceType::P2P_RATE_LIMIT_EXCEEDED;
    return true;
  }
  if (s == "P2P_PEER_QUARANTINED") {
    out = ProtocolEvidenceType::P2P_PEER_QUARANTINED;
    return true;
  }
  if (s == "P2P_PEER_BANNED") {
    out = ProtocolEvidenceType::P2P_PEER_BANNED;
    return true;
  }
  if (s == "DATA_AVAILABILITY_FAILURE") {
    out = ProtocolEvidenceType::DATA_AVAILABILITY_FAILURE;
    return true;
  }
  if (s == "DOUBLE_SIGN") {
    out = ProtocolEvidenceType::DOUBLE_SIGN;
    return true;
  }
  if (s == "INVALID_BLOCK_VOTE") {
    out = ProtocolEvidenceType::INVALID_BLOCK_VOTE;
    return true;
  }
  return false;
}

ProtocolEvidence::ProtocolEvidence()
    : m_evidenceType(ProtocolEvidenceType::P2P_INVALID_MESSAGE),
      m_blockHeight(0), m_epoch(0), m_createdAt(0), m_valid(false),
      m_rejectionReason("ProtocolEvidence: default-constructed.") {}

ProtocolEvidence::ProtocolEvidence(crypto::Hash256 evidenceId,
                                   ProtocolEvidenceType evidenceType,
                                   std::string subjectId, std::string sourceId,
                                   std::uint64_t blockHeight,
                                   std::uint64_t epoch, std::string ruleId,
                                   crypto::Hash256 payloadDigest,
                                   std::string reason, std::int64_t createdAt)
    : m_evidenceId(std::move(evidenceId)), m_evidenceType(evidenceType),
      m_subjectId(std::move(subjectId)), m_sourceId(std::move(sourceId)),
      m_blockHeight(blockHeight), m_epoch(epoch), m_ruleId(std::move(ruleId)),
      m_payloadDigest(std::move(payloadDigest)), m_reason(std::move(reason)),
      m_createdAt(createdAt), m_valid(false), m_rejectionReason("") {
  constexpr std::size_t kMaxIdLen = 128;
  constexpr std::size_t kMaxReasonLen = 512;

  if (m_evidenceId.isZero()) {
    m_rejectionReason = "ProtocolEvidence: evidenceId must not be empty.";
    return;
  }
  if (m_subjectId.empty()) {
    m_rejectionReason = "ProtocolEvidence: subjectId must not be empty.";
    return;
  }
  if (m_subjectId.size() > kMaxIdLen) {
    m_rejectionReason = "ProtocolEvidence: subjectId exceeds maximum length.";
    return;
  }
  if (!isSerializationSafeValue(m_subjectId)) {
    m_rejectionReason =
        "ProtocolEvidence: subjectId contains unsafe serialization characters.";
    return;
  }
  if (m_sourceId.empty()) {
    m_rejectionReason = "ProtocolEvidence: sourceId must not be empty.";
    return;
  }
  if (m_sourceId.size() > kMaxIdLen) {
    m_rejectionReason = "ProtocolEvidence: sourceId exceeds maximum length.";
    return;
  }
  if (!isSerializationSafeValue(m_sourceId)) {
    m_rejectionReason =
        "ProtocolEvidence: sourceId contains unsafe serialization characters.";
    return;
  }
  if (m_ruleId.empty()) {
    m_rejectionReason = "ProtocolEvidence: ruleId must not be empty.";
    return;
  }
  if (m_ruleId.size() > kMaxIdLen) {
    m_rejectionReason = "ProtocolEvidence: ruleId exceeds maximum length.";
    return;
  }
  if (!isSerializationSafeValue(m_ruleId)) {
    m_rejectionReason =
        "ProtocolEvidence: ruleId contains unsafe serialization characters.";
    return;
  }
  if (m_payloadDigest.isZero()) {
    m_rejectionReason = "ProtocolEvidence: payloadDigest must not be empty.";
    return;
  }
  if (m_reason.empty()) {
    m_rejectionReason = "ProtocolEvidence: reason must not be empty.";
    return;
  }
  if (m_reason.size() > kMaxReasonLen) {
    m_rejectionReason = "ProtocolEvidence: reason exceeds maximum length.";
    return;
  }
  if (!isSerializationSafeValue(m_reason)) {
    m_rejectionReason =
        "ProtocolEvidence: reason contains unsafe serialization characters.";
    return;
  }
  m_valid = true;
}

const crypto::Hash256 &ProtocolEvidence::evidenceId() const { return m_evidenceId; }
ProtocolEvidenceType ProtocolEvidence::evidenceType() const {
  return m_evidenceType;
}
const std::string &ProtocolEvidence::subjectId() const { return m_subjectId; }
const std::string &ProtocolEvidence::sourceId() const { return m_sourceId; }
std::uint64_t ProtocolEvidence::blockHeight() const { return m_blockHeight; }
std::uint64_t ProtocolEvidence::epoch() const { return m_epoch; }
const std::string &ProtocolEvidence::ruleId() const { return m_ruleId; }
const crypto::Hash256 &ProtocolEvidence::payloadDigest() const {
  return m_payloadDigest;
}
const std::string &ProtocolEvidence::reason() const { return m_reason; }
std::int64_t ProtocolEvidence::createdAt() const { return m_createdAt; }
bool ProtocolEvidence::isValid() const { return m_valid; }
const std::string &ProtocolEvidence::rejectionReason() const {
  return m_rejectionReason;
}

std::string ProtocolEvidence::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::PROTOCOL_EVIDENCE);
  writer.writeHash(m_evidenceId);
  writer.writeUInt8(static_cast<std::uint8_t>(m_evidenceType));
  serialization::writeAccount(writer, m_subjectId);
  serialization::writeAccount(writer, m_sourceId);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_epoch);
  writer.writeString(m_ruleId);
  writer.writeHash(m_payloadDigest);
  writer.writeString(m_reason);
  writer.writeInt64(m_createdAt);
  return writer.byteString();
}

ProtocolEvidence ProtocolEvidence::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::PROTOCOL_EVIDENCE, bytes);
  const crypto::Hash256 evidenceId = reader.readHash();
  const ProtocolEvidenceType evidenceType =
      serialization::readEnum(reader, ProtocolEvidenceType::INVALID_BLOCK_VOTE);
  std::string subjectId = serialization::readAccount(reader);
  std::string sourceId = serialization::readAccount(reader);
  const std::uint64_t blockHeight = reader.readUInt64();
  const std::uint64_t epoch = reader.readUInt64();
  std::string ruleId = reader.readString();
  const crypto::Hash256 payloadDigest = reader.readHash();
  std::string reason = reader.readString();
  const std::int64_t createdAt = reader.readInt64();
  reader.requireFullyConsumed();
  ProtocolEvidence value(evidenceId, evidenceType, std::move(subjectId), std::move(sourceId), blockHeight, epoch, std::move(ruleId), payloadDigest, std::move(reason), createdAt);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ProtocolEvidence is invalid.");
  }
  return value;
}

} // namespace nodo::economics
