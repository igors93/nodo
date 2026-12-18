#include "economics/ValidationWorkRecord.hpp"

#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

std::string validationWorkTypeToString(ValidationWorkType type) {
  switch (type) {
  case ValidationWorkType::VALIDATE_TRANSACTION:
    return "VALIDATE_TRANSACTION";

  case ValidationWorkType::VERIFY_COIN_EXISTENCE:
    return "VERIFY_COIN_EXISTENCE";

  case ValidationWorkType::VERIFY_SIGNATURE:
    return "VERIFY_SIGNATURE";

  case ValidationWorkType::VALIDATE_BLOCK:
    return "VALIDATE_BLOCK";

  case ValidationWorkType::RESPOND_INTEGRITY_CHALLENGE:
    return "RESPOND_INTEGRITY_CHALLENGE";

  case ValidationWorkType::SERVE_HISTORICAL_BLOCK:
    return "SERVE_HISTORICAL_BLOCK";

  case ValidationWorkType::CONSENSUS_VOTE:
    return "CONSENSUS_VOTE";

  default:
    return "UNKNOWN";
  }
}

ValidationWorkType validationWorkTypeFromString(const std::string &value) {
  if (value == "VALIDATE_TRANSACTION")
    return ValidationWorkType::VALIDATE_TRANSACTION;
  if (value == "VERIFY_COIN_EXISTENCE")
    return ValidationWorkType::VERIFY_COIN_EXISTENCE;
  if (value == "VERIFY_SIGNATURE")
    return ValidationWorkType::VERIFY_SIGNATURE;
  if (value == "VALIDATE_BLOCK")
    return ValidationWorkType::VALIDATE_BLOCK;
  if (value == "RESPOND_INTEGRITY_CHALLENGE")
    return ValidationWorkType::RESPOND_INTEGRITY_CHALLENGE;
  if (value == "SERVE_HISTORICAL_BLOCK")
    return ValidationWorkType::SERVE_HISTORICAL_BLOCK;
  if (value == "CONSENSUS_VOTE")
    return ValidationWorkType::CONSENSUS_VOTE;
  throw std::invalid_argument("Unknown ValidationWorkType: " + value);
}

std::string validationWorkResultToString(ValidationWorkResult result) {
  switch (result) {
  case ValidationWorkResult::ACCEPTED:
    return "ACCEPTED";

  case ValidationWorkResult::REJECTED:
    return "REJECTED";

  default:
    return "UNKNOWN";
  }
}

ValidationWorkResult validationWorkResultFromString(const std::string &value) {
  if (value == "ACCEPTED")
    return ValidationWorkResult::ACCEPTED;
  if (value == "REJECTED")
    return ValidationWorkResult::REJECTED;
  throw std::invalid_argument("Unknown ValidationWorkResult: " + value);
}

ValidationWorkRecord::ValidationWorkRecord()
    : m_validatorAddress(""), m_epoch(0),
      m_workType(ValidationWorkType::UNKNOWN),
      m_result(ValidationWorkResult::UNKNOWN), m_targetHash(),
      m_evidenceHash(), m_workWeight(0), m_timestamp(0) {}

ValidationWorkRecord::ValidationWorkRecord(
    std::string validatorAddress, std::uint64_t epoch,
    ValidationWorkType workType, ValidationWorkResult result,
    crypto::Hash256 targetHash, crypto::Hash256 evidenceHash, std::uint32_t workWeight,
    std::int64_t timestamp)
    : m_validatorAddress(std::move(validatorAddress)), m_epoch(epoch),
      m_workType(workType), m_result(result),
      m_targetHash(std::move(targetHash)),
      m_evidenceHash(std::move(evidenceHash)), m_workWeight(workWeight),
      m_timestamp(timestamp) {}

const std::string &ValidationWorkRecord::validatorAddress() const {
  return m_validatorAddress;
}

std::uint64_t ValidationWorkRecord::epoch() const { return m_epoch; }

ValidationWorkType ValidationWorkRecord::workType() const { return m_workType; }

ValidationWorkResult ValidationWorkRecord::result() const { return m_result; }

const crypto::Hash256&ValidationWorkRecord::targetHash() const {
  return m_targetHash;
}

const crypto::Hash256&ValidationWorkRecord::evidenceHash() const {
  return m_evidenceHash;
}

std::uint32_t ValidationWorkRecord::workWeight() const { return m_workWeight; }

std::int64_t ValidationWorkRecord::timestamp() const { return m_timestamp; }

bool ValidationWorkRecord::isAccepted() const {
  return m_result == ValidationWorkResult::ACCEPTED;
}

bool ValidationWorkRecord::isRejected() const {
  return m_result == ValidationWorkResult::REJECTED;
}

bool ValidationWorkRecord::contributesToReward() const {
  return isValid() && isAccepted();
}

bool ValidationWorkRecord::isValid() const {
  if (m_validatorAddress.empty()) {
    return false;
  }

  if (m_epoch == 0) {
    return false;
  }

  if (m_workType == ValidationWorkType::UNKNOWN) {
    return false;
  }

  if (m_result == ValidationWorkResult::UNKNOWN) {
    return false;
  }

  if (m_targetHash.isZero()) {
    return false;
  }

  if (m_evidenceHash.isZero()) {
    return false;
  }

  if (m_workWeight == 0) {
    return false;
  }

  if (m_timestamp <= 0) {
    return false;
  }

  return true;
}

std::string ValidationWorkRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::VALIDATION_WORK);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeUInt64(m_epoch);
  writer.writeUInt8(static_cast<std::uint8_t>(m_workType));
  writer.writeUInt8(static_cast<std::uint8_t>(m_result));
  writer.writeHash(m_targetHash);
  writer.writeHash(m_evidenceHash);
  writer.writeUInt32(m_workWeight);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

ValidationWorkRecord ValidationWorkRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATION_WORK, bytes);
  std::string validatorAddress = serialization::readAccount(reader);
  const std::uint64_t epoch = reader.readUInt64();
  const ValidationWorkType workType =
      serialization::readEnum(reader, ValidationWorkType::CONSENSUS_VOTE);
  const ValidationWorkResult result =
      serialization::readEnum(reader, ValidationWorkResult::REJECTED);
  const crypto::Hash256 targetHash = reader.readHash();
  const crypto::Hash256 evidenceHash = reader.readHash();
  const std::uint32_t workWeight = reader.readUInt32();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  ValidationWorkRecord value(std::move(validatorAddress), epoch, workType, result, targetHash, evidenceHash, workWeight, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ValidationWorkRecord is invalid.");
  }
  return value;
}

crypto::Hash256 ValidationWorkRecord::deterministicId() const {
  return crypto::taggedHash("VALIDATION-WORK", encode());
}

} // namespace nodo::economics
