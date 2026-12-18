#include "economics/ValidatorPenaltyRecord.hpp"

#include "core/ValidatorProposalRegistry.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

namespace {



bool isSafeText(const std::string &value) {
  if (value.empty()) {
    return false;
  }

  for (const char character : value) {
    if (character == ';' || character == '{' || character == '}' ||
        character == '\n' || character == '\r' || character == '\t') {
      return false;
    }
  }

  return true;
}

} // namespace

std::string validatorPenaltyReasonToString(ValidatorPenaltyReason reason) {
  switch (reason) {
  case ValidatorPenaltyReason::DOUBLE_SIGN:
    return "DOUBLE_SIGN";
  default:
    return "UNKNOWN";
  }
}

ValidatorPenaltyReason
validatorPenaltyReasonFromString(const std::string &value) {
  if (value == "DOUBLE_SIGN") {
    return ValidatorPenaltyReason::DOUBLE_SIGN;
  }

  throw std::invalid_argument("Unknown ValidatorPenaltyReason: " + value);
}

std::string validatorPenaltyActionToString(ValidatorPenaltyAction action) {
  switch (action) {
  case ValidatorPenaltyAction::SCORE_REDUCTION:
    return "SCORE_REDUCTION";
  default:
    return "UNKNOWN";
  }
}

ValidatorPenaltyAction
validatorPenaltyActionFromString(const std::string &value) {
  if (value == "SCORE_REDUCTION") {
    return ValidatorPenaltyAction::SCORE_REDUCTION;
  }

  throw std::invalid_argument("Unknown ValidatorPenaltyAction: " + value);
}

ValidatorPenaltyRecord::ValidatorPenaltyRecord()
    : m_validatorAddress(""), m_epoch(0), m_blockIndex(0), m_previousScore(0),
      m_newScore(0), m_reason(ValidatorPenaltyReason::UNKNOWN),
      m_action(ValidatorPenaltyAction::UNKNOWN), m_evidenceHash(),
      m_firstBlockHash(), m_conflictingBlockHash(),
      m_firstSignatureDigest(), m_conflictingSignatureDigest(),
      m_timestamp(0) {}

ValidatorPenaltyRecord::ValidatorPenaltyRecord(
    std::string validatorAddress, std::uint64_t epoch, std::uint64_t blockIndex,
    std::int32_t previousScore, std::int32_t newScore,
    ValidatorPenaltyReason reason, ValidatorPenaltyAction action,
    crypto::Hash256 evidenceHash, crypto::Hash256 firstBlockHash,
    crypto::Hash256 conflictingBlockHash, crypto::Hash256 firstSignatureDigest,
    crypto::Hash256 conflictingSignatureDigest, std::int64_t timestamp)
    : m_validatorAddress(std::move(validatorAddress)), m_epoch(epoch),
      m_blockIndex(blockIndex), m_previousScore(previousScore),
      m_newScore(newScore), m_reason(reason), m_action(action),
      m_evidenceHash(std::move(evidenceHash)),
      m_firstBlockHash(firstBlockHash),
      m_conflictingBlockHash(conflictingBlockHash),
      m_firstSignatureDigest(std::move(firstSignatureDigest)),
      m_conflictingSignatureDigest(std::move(conflictingSignatureDigest)),
      m_timestamp(timestamp) {}

const std::string &ValidatorPenaltyRecord::validatorAddress() const {
  return m_validatorAddress;
}

std::uint64_t ValidatorPenaltyRecord::epoch() const { return m_epoch; }

std::uint64_t ValidatorPenaltyRecord::blockIndex() const {
  return m_blockIndex;
}

std::int32_t ValidatorPenaltyRecord::previousScore() const {
  return m_previousScore;
}

std::int32_t ValidatorPenaltyRecord::newScore() const { return m_newScore; }

ValidatorPenaltyReason ValidatorPenaltyRecord::reason() const {
  return m_reason;
}

ValidatorPenaltyAction ValidatorPenaltyRecord::action() const {
  return m_action;
}

const crypto::Hash256&ValidatorPenaltyRecord::evidenceHash() const {
  return m_evidenceHash;
}

const crypto::Hash256 &ValidatorPenaltyRecord::firstBlockHash() const {
  return m_firstBlockHash;
}

const crypto::Hash256 &ValidatorPenaltyRecord::conflictingBlockHash() const {
  return m_conflictingBlockHash;
}

const crypto::Hash256&ValidatorPenaltyRecord::firstSignatureDigest() const {
  return m_firstSignatureDigest;
}

const crypto::Hash256&ValidatorPenaltyRecord::conflictingSignatureDigest() const {
  return m_conflictingSignatureDigest;
}

std::int64_t ValidatorPenaltyRecord::timestamp() const { return m_timestamp; }

std::int32_t ValidatorPenaltyRecord::scorePenalty() const {
  return m_previousScore - m_newScore;
}

bool ValidatorPenaltyRecord::isValid() const {
  if (!isSafeText(m_validatorAddress)) {
    return false;
  }

  if (m_epoch == 0) {
    return false;
  }

  if (!isScoreInRange(m_previousScore) || !isScoreInRange(m_newScore)) {
    return false;
  }

  if (m_reason != ValidatorPenaltyReason::DOUBLE_SIGN ||
      m_action != ValidatorPenaltyAction::SCORE_REDUCTION) {
    return false;
  }

  if (m_evidenceHash.isZero() || m_firstBlockHash.isZero() ||
      m_conflictingBlockHash.isZero() ||
      m_firstSignatureDigest.isZero() ||
      m_conflictingSignatureDigest.isZero()) {
    return false;
  }

  if (m_firstBlockHash == m_conflictingBlockHash) {
    return false;
  }

  if (m_newScore >= m_previousScore) {
    return false;
  }

  if (m_timestamp <= 0) {
    return false;
  }

  return true;
}

ValidatorScoreRecord ValidatorPenaltyRecord::createScoreRecord() const {
  if (!isValid()) {
    throw std::logic_error(
        "Invalid ValidatorPenaltyRecord cannot create score record.");
  }

  ValidatorScoreRecord scoreRecord(m_validatorAddress, m_epoch, m_previousScore,
                                   m_newScore,
                                   ValidatorScoreReason::CONFLICTING_SIGNATURE,
                                   deterministicId(), m_timestamp);

  if (!scoreRecord.isValid()) {
    throw std::logic_error(
        "ValidatorPenaltyRecord created invalid ValidatorScoreRecord.");
  }

  return scoreRecord;
}

std::string ValidatorPenaltyRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::VALIDATOR_PENALTY);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeUInt64(m_epoch);
  writer.writeUInt64(m_blockIndex);
  writer.writeInt64(m_previousScore);
  writer.writeInt64(m_newScore);
  writer.writeUInt8(static_cast<std::uint8_t>(m_reason));
  writer.writeUInt8(static_cast<std::uint8_t>(m_action));
  writer.writeHash(m_evidenceHash);
  writer.writeHash(m_firstBlockHash);
  writer.writeHash(m_conflictingBlockHash);
  writer.writeHash(m_firstSignatureDigest);
  writer.writeHash(m_conflictingSignatureDigest);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

ValidatorPenaltyRecord ValidatorPenaltyRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_PENALTY, bytes);
  std::string validatorAddress = serialization::readAccount(reader);
  const std::uint64_t epoch = reader.readUInt64();
  const std::uint64_t blockIndex = reader.readUInt64();
  const std::int32_t previousScore = serialization::readInt32(reader);
  const std::int32_t newScore = serialization::readInt32(reader);
  const ValidatorPenaltyReason reason =
      serialization::readEnum(reader, ValidatorPenaltyReason::DOUBLE_SIGN);
  const ValidatorPenaltyAction action =
      serialization::readEnum(reader, ValidatorPenaltyAction::SCORE_REDUCTION);
  const crypto::Hash256 evidenceHash = reader.readHash();
  const crypto::Hash256 firstBlockHash = reader.readHash();
  const crypto::Hash256 conflictingBlockHash = reader.readHash();
  const crypto::Hash256 firstSignatureDigest = reader.readHash();
  const crypto::Hash256 conflictingSignatureDigest = reader.readHash();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  ValidatorPenaltyRecord value(std::move(validatorAddress), epoch, blockIndex, previousScore, newScore, reason, action, evidenceHash, firstBlockHash, conflictingBlockHash, firstSignatureDigest, conflictingSignatureDigest, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ValidatorPenaltyRecord is invalid.");
  }
  return value;
}

crypto::Hash256 ValidatorPenaltyRecord::deterministicId() const {
  return crypto::taggedHash("VALIDATOR-PENALTY", encode());
}

bool ValidatorPenaltyRecord::isScoreInRange(std::int32_t score) {
  return score >= ValidatorScoreRecord::MIN_SCORE &&
         score <= ValidatorScoreRecord::MAX_SCORE;
}

ValidatorPenaltyPolicy ValidatorPenaltyPolicy::conservativeDefaultPolicy() {
  return ValidatorPenaltyPolicy(40);
}

ValidatorPenaltyPolicy::ValidatorPenaltyPolicy(
    std::int32_t doubleSignScorePenalty)
    : m_doubleSignScorePenalty(doubleSignScorePenalty) {}

std::int32_t ValidatorPenaltyPolicy::doubleSignScorePenalty() const {
  return m_doubleSignScorePenalty;
}

bool ValidatorPenaltyPolicy::isValid() const {
  return m_doubleSignScorePenalty > 0 &&
         m_doubleSignScorePenalty <= ValidatorScoreRecord::MAX_SCORE;
}

std::int32_t ValidatorPenaltyPolicy::applyDoubleSignPenalty(
    std::int32_t previousScore) const {
  if (!isValid()) {
    throw std::logic_error("Invalid ValidatorPenaltyPolicy.");
  }

  if (previousScore < ValidatorScoreRecord::MIN_SCORE ||
      previousScore > ValidatorScoreRecord::MAX_SCORE) {
    throw std::invalid_argument("Previous validator score is out of range.");
  }

  return std::max(ValidatorScoreRecord::MIN_SCORE,
                  previousScore - m_doubleSignScorePenalty);
}

ValidatorPenaltyRecord ValidatorPenaltyPolicy::createDoubleSignPenaltyRecord(
    const core::ValidatorDoubleSignEvidence &evidence, std::uint64_t epoch,
    std::int32_t previousScore, std::int64_t timestamp) const {
  if (!isValid()) {
    throw std::logic_error("Invalid ValidatorPenaltyPolicy.");
  }

  if (!evidence.isValid()) {
    throw std::invalid_argument(
        "Invalid double-sign evidence rejected by penalty policy.");
  }

  if (epoch == 0) {
    throw std::invalid_argument("Penalty epoch must be positive.");
  }

  if (timestamp <= 0) {
    throw std::invalid_argument("Penalty timestamp must be positive.");
  }

  const std::int32_t newScore = applyDoubleSignPenalty(previousScore);

  ValidatorPenaltyRecord record(
      evidence.validatorAddress(), epoch, evidence.blockIndex(), previousScore,
      newScore, ValidatorPenaltyReason::DOUBLE_SIGN,
      ValidatorPenaltyAction::SCORE_REDUCTION,
      evidence.deterministicId(),
      evidence.firstProposal().blockHash(),
      evidence.conflictingProposal().blockHash(),
      evidence.firstProposal().signatureDigest(),
      evidence.conflictingProposal().signatureDigest(), timestamp);

  if (!record.isValid()) {
    throw std::logic_error(
        "Penalty policy produced invalid ValidatorPenaltyRecord.");
  }

  return record;
}

std::string ValidatorPenaltyPolicy::serialize() const {
  std::ostringstream oss;

  oss << "ValidatorPenaltyPolicy{"
      << "doubleSignScorePenalty=" << m_doubleSignScorePenalty << "}";

  return oss.str();
}

} // namespace nodo::economics
