#include "economics/ValidatorScoreRecord.hpp"

#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

std::string validatorScoreReasonToString(ValidatorScoreReason reason) {
  switch (reason) {
  case ValidatorScoreReason::INITIAL_REGISTRATION:
    return "INITIAL_REGISTRATION";

  case ValidatorScoreReason::CONSISTENT_VALIDATION:
    return "CONSISTENT_VALIDATION";

  case ValidatorScoreReason::SUCCESSFUL_CHALLENGE_RESPONSE:
    return "SUCCESSFUL_CHALLENGE_RESPONSE";

  case ValidatorScoreReason::USEFUL_STORAGE_SERVICE:
    return "USEFUL_STORAGE_SERVICE";

  case ValidatorScoreReason::NETWORK_CLUSTER_PENALTY:
    return "NETWORK_CLUSTER_PENALTY";

  case ValidatorScoreReason::MISSED_CHALLENGE:
    return "MISSED_CHALLENGE";

  case ValidatorScoreReason::INVALID_WORK:
    return "INVALID_WORK";

  case ValidatorScoreReason::CONFLICTING_SIGNATURE:
    return "CONFLICTING_SIGNATURE";


  default:
    return "UNKNOWN";
  }
}

ValidatorScoreReason validatorScoreReasonFromString(const std::string &value) {
  if (value == "INITIAL_REGISTRATION")
    return ValidatorScoreReason::INITIAL_REGISTRATION;
  if (value == "CONSISTENT_VALIDATION")
    return ValidatorScoreReason::CONSISTENT_VALIDATION;
  if (value == "SUCCESSFUL_CHALLENGE_RESPONSE")
    return ValidatorScoreReason::SUCCESSFUL_CHALLENGE_RESPONSE;
  if (value == "USEFUL_STORAGE_SERVICE")
    return ValidatorScoreReason::USEFUL_STORAGE_SERVICE;
  if (value == "NETWORK_CLUSTER_PENALTY")
    return ValidatorScoreReason::NETWORK_CLUSTER_PENALTY;
  if (value == "MISSED_CHALLENGE")
    return ValidatorScoreReason::MISSED_CHALLENGE;
  if (value == "INVALID_WORK")
    return ValidatorScoreReason::INVALID_WORK;
  if (value == "CONFLICTING_SIGNATURE")
    return ValidatorScoreReason::CONFLICTING_SIGNATURE;
  throw std::invalid_argument("Unknown ValidatorScoreReason: " + value);
}

ValidatorScoreRecord::ValidatorScoreRecord()
    : m_validatorAddress(""), m_epoch(0), m_previousScore(0), m_newScore(0),
      m_reason(ValidatorScoreReason::UNKNOWN), m_evidenceHash(),
      m_timestamp(0) {}

ValidatorScoreRecord::ValidatorScoreRecord(std::string validatorAddress,
                                           std::uint64_t epoch,
                                           std::int32_t previousScore,
                                           std::int32_t newScore,
                                           ValidatorScoreReason reason,
                                           crypto::Hash256 evidenceHash,
                                           std::int64_t timestamp)
    : m_validatorAddress(std::move(validatorAddress)), m_epoch(epoch),
      m_previousScore(previousScore), m_newScore(newScore), m_reason(reason),
      m_evidenceHash(std::move(evidenceHash)), m_timestamp(timestamp) {}

const std::string &ValidatorScoreRecord::validatorAddress() const {
  return m_validatorAddress;
}

std::uint64_t ValidatorScoreRecord::epoch() const { return m_epoch; }

std::int32_t ValidatorScoreRecord::previousScore() const {
  return m_previousScore;
}

std::int32_t ValidatorScoreRecord::newScore() const { return m_newScore; }

ValidatorScoreReason ValidatorScoreRecord::reason() const { return m_reason; }

const crypto::Hash256&ValidatorScoreRecord::evidenceHash() const {
  return m_evidenceHash;
}

std::int64_t ValidatorScoreRecord::timestamp() const { return m_timestamp; }

std::int32_t ValidatorScoreRecord::scoreDelta() const {
  return m_newScore - m_previousScore;
}

std::uint32_t ValidatorScoreRecord::trustFactorBasisPoints() const {
  if (!isScoreInRange(m_newScore)) {
    return 0;
  }

  return static_cast<std::uint32_t>(m_newScore * 100);
}

bool ValidatorScoreRecord::increased() const {
  return m_newScore > m_previousScore;
}

bool ValidatorScoreRecord::decreased() const {
  return m_newScore < m_previousScore;
}

bool ValidatorScoreRecord::isValid() const {
  if (m_validatorAddress.empty()) {
    return false;
  }

  if (m_epoch == 0) {
    return false;
  }

  if (!isScoreInRange(m_previousScore)) {
    return false;
  }

  if (!isScoreInRange(m_newScore)) {
    return false;
  }

  switch (m_reason) {
  case ValidatorScoreReason::INITIAL_REGISTRATION:
  case ValidatorScoreReason::CONSISTENT_VALIDATION:
  case ValidatorScoreReason::SUCCESSFUL_CHALLENGE_RESPONSE:
  case ValidatorScoreReason::USEFUL_STORAGE_SERVICE:
  case ValidatorScoreReason::NETWORK_CLUSTER_PENALTY:
  case ValidatorScoreReason::MISSED_CHALLENGE:
  case ValidatorScoreReason::INVALID_WORK:
  case ValidatorScoreReason::CONFLICTING_SIGNATURE:
    break;
  default:
    return false;
  }

  if (m_evidenceHash.isZero()) {
    return false;
  }

  if (m_timestamp <= 0) {
    return false;
  }

  return true;
}

std::string ValidatorScoreRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::VALIDATOR_SCORE);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeUInt64(m_epoch);
  writer.writeInt64(m_previousScore);
  writer.writeInt64(m_newScore);
  writer.writeUInt8(static_cast<std::uint8_t>(m_reason));
  writer.writeHash(m_evidenceHash);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

ValidatorScoreRecord ValidatorScoreRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_SCORE, bytes);
  std::string validatorAddress = serialization::readAccount(reader);
  const std::uint64_t epoch = reader.readUInt64();
  const std::int32_t previousScore = serialization::readInt32(reader);
  const std::int32_t newScore = serialization::readInt32(reader);
  const ValidatorScoreReason reason =
      serialization::readEnum(reader, ValidatorScoreReason::CONFLICTING_SIGNATURE);
  const crypto::Hash256 evidenceHash = reader.readHash();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  ValidatorScoreRecord value(std::move(validatorAddress), epoch, previousScore, newScore, reason, evidenceHash, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ValidatorScoreRecord is invalid.");
  }
  return value;
}

crypto::Hash256 ValidatorScoreRecord::deterministicId() const {
  return crypto::taggedHash("VALIDATOR-SCORE", encode());
}

bool ValidatorScoreRecord::isScoreInRange(std::int32_t score) {
  return score >= MIN_SCORE && score <= MAX_SCORE;
}

} // namespace nodo::economics
