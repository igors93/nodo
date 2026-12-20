#include "core/TransactionPayload.hpp"

#include "crypto/AddressDerivation.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "serialization/ObjectCodec.hpp"

#include <array>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::core {

namespace {
constexpr std::size_t MAX_GOVERNANCE_TITLE_BYTES = 120;
constexpr std::size_t MAX_GOVERNANCE_DESCRIPTION_BYTES = 1024;
constexpr std::size_t MAX_GOVERNANCE_SCALAR_BYTES = 256;
constexpr std::uint64_t MAX_GOVERNANCE_VOTING_DELAY_BLOCKS = 1000000;
constexpr std::uint64_t MAX_GOVERNANCE_VOTING_PERIOD_BLOCKS = 1000000;

bool safeScalar(const std::string &value, std::size_t limit = 256) {
  if (value.empty() || value.size() > limit)
    return false;
  for (char c : value) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                    c == '.' || c == ':';
    if (!ok)
      return false;
  }
  return true;
}

bool safeText(const std::string &value, std::size_t limit) {
  if (value.empty() || value.size() > limit)
    return false;
  for (char c : value) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20)
      return false;
  }
  return true;
}

bool validRatio(std::uint64_t numerator, std::uint64_t denominator) {
  return denominator > 0 && numerator > 0 && numerator <= denominator;
}
} // namespace

ValidatorRegistrationPayload::ValidatorRegistrationPayload() = default;

ValidatorRegistrationPayload::ValidatorRegistrationPayload(
    crypto::PublicKey validatorPublicKey, ValidatorMetadataId metadataId,
    std::string proofOfPossession)
    : m_validatorPublicKey(std::move(validatorPublicKey)),
      m_metadataId(std::move(metadataId)),
      m_proofOfPossession(std::move(proofOfPossession)) {}

const crypto::PublicKey &
ValidatorRegistrationPayload::validatorPublicKey() const {
  return m_validatorPublicKey;
}
const ValidatorMetadataId &ValidatorRegistrationPayload::metadataId() const {
  return m_metadataId;
}
const std::string &ValidatorRegistrationPayload::proofOfPossession() const {
  return m_proofOfPossession;
}
bool ValidatorRegistrationPayload::isValid() const {
  return m_validatorPublicKey.isValid() &&
         crypto::isValidatorAlgorithm(m_validatorPublicKey.algorithm()) &&
         safeScalar(m_metadataId.wire) &&
         crypto::Bls12381SignatureProvider::verifyProofOfPossession(
             m_validatorPublicKey, m_proofOfPossession);
}

std::string ValidatorRegistrationPayload::encode() const {
  if (!isValid())
    throw std::invalid_argument("Invalid ValidatorRegistrationPayload.");
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::VALIDATOR_REGISTER_DATA);
  serialization::writePublicKey(writer, m_validatorPublicKey);
  writer.writeString(m_metadataId.wire);
  serialization::writeHexBytes(writer, m_proofOfPossession);
  return writer.byteString();
}

ValidatorRegistrationPayload ValidatorRegistrationPayload::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_REGISTER_DATA, bytes, 4096);
  crypto::PublicKey key = serialization::readPublicKey(reader);
  ValidatorMetadataId metadataId{reader.readString()};
  std::string proof = serialization::readHexBytes(reader, 4096);
  ValidatorRegistrationPayload payload(std::move(key), std::move(metadataId),
                                       std::move(proof));
  reader.requireFullyConsumed();
  if (!payload.isValid()) {
    throw std::invalid_argument("Encoded ValidatorRegistrationPayload is invalid.");
  }
  return payload;
}

ValidatorKeyRotationPayload::ValidatorKeyRotationPayload()
    : m_oldValidatorAddress(""), m_newValidatorPublicKey(), m_metadataId(),
      m_activationEpoch(0), m_rotationReasonId(), m_proofOfPossession("") {}

ValidatorKeyRotationPayload::ValidatorKeyRotationPayload(
    std::string oldValidatorAddress, crypto::PublicKey newValidatorPublicKey,
    ValidatorMetadataId metadataId, std::uint64_t activationEpoch,
    RotationReasonId rotationReasonId, std::string proofOfPossession)
    : m_oldValidatorAddress(std::move(oldValidatorAddress)),
      m_newValidatorPublicKey(std::move(newValidatorPublicKey)),
      m_metadataId(std::move(metadataId)),
      m_activationEpoch(activationEpoch), m_rotationReasonId(std::move(rotationReasonId)),
      m_proofOfPossession(std::move(proofOfPossession)) {}

const std::string &ValidatorKeyRotationPayload::oldValidatorAddress() const {
  return m_oldValidatorAddress;
}

const crypto::PublicKey &
ValidatorKeyRotationPayload::newValidatorPublicKey() const {
  return m_newValidatorPublicKey;
}

const ValidatorMetadataId &ValidatorKeyRotationPayload::metadataId() const {
  return m_metadataId;
}

std::uint64_t ValidatorKeyRotationPayload::activationEpoch() const {
  return m_activationEpoch;
}

const RotationReasonId &ValidatorKeyRotationPayload::rotationReasonId() const {
  return m_rotationReasonId;
}
const std::string &ValidatorKeyRotationPayload::proofOfPossession() const {
  return m_proofOfPossession;
}

std::string ValidatorKeyRotationPayload::newValidatorAddress() const {
  if (!m_newValidatorPublicKey.isValid()) {
    return "";
  }
  return crypto::AddressDerivation::deriveFromPublicKey(m_newValidatorPublicKey)
      .value();
}

bool ValidatorKeyRotationPayload::isValid() const {
  return safeScalar(m_oldValidatorAddress) &&
         m_newValidatorPublicKey.isValid() &&
         crypto::isValidatorAlgorithm(m_newValidatorPublicKey.algorithm()) &&
         crypto::Bls12381SignatureProvider::verifyProofOfPossession(
             m_newValidatorPublicKey, m_proofOfPossession) &&
         safeScalar(m_metadataId.wire) && safeScalar(m_rotationReasonId.wire) &&
         m_activationEpoch > 0 && !newValidatorAddress().empty() &&
         newValidatorAddress() != m_oldValidatorAddress;
}

std::string ValidatorKeyRotationPayload::encode() const {
  if (!isValid())
    throw std::invalid_argument("Invalid ValidatorKeyRotationPayload.");
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::VALIDATOR_KEY_ROTATE_DATA);
  serialization::writeAccount(writer, m_oldValidatorAddress);
  serialization::writePublicKey(writer, m_newValidatorPublicKey);
  writer.writeString(m_metadataId.wire);
  writer.writeUInt64(m_activationEpoch);
  writer.writeString(m_rotationReasonId.wire);
  serialization::writeHexBytes(writer, m_proofOfPossession);
  return writer.byteString();
}

ValidatorKeyRotationPayload ValidatorKeyRotationPayload::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::VALIDATOR_KEY_ROTATE_DATA, bytes, 4096);
  std::string oldAddress = serialization::readAccount(reader);
  crypto::PublicKey newKey = serialization::readPublicKey(reader);
  ValidatorMetadataId metadataId{reader.readString()};
  const std::uint64_t activationEpoch = reader.readUInt64();
  RotationReasonId rotationReasonId{reader.readString()};
  std::string proof = serialization::readHexBytes(reader, 4096);
  ValidatorKeyRotationPayload payload(
      std::move(oldAddress), std::move(newKey), std::move(metadataId),
      activationEpoch, std::move(rotationReasonId), std::move(proof));
  reader.requireFullyConsumed();
  if (!payload.isValid()) {
    throw std::invalid_argument("Encoded ValidatorKeyRotationPayload is invalid.");
  }
  return payload;
}

std::string governanceProposalTypeToString(GovernanceProposalType type) {
  switch (type) {
  case GovernanceProposalType::PARAMETER_CHANGE:
    return "PARAMETER_CHANGE";
  case GovernanceProposalType::TREASURY_SPEND:
    return "TREASURY_SPEND";
  case GovernanceProposalType::TEXT:
    return "TEXT";
  }
  return "TEXT";
}

GovernanceProposalType
governanceProposalTypeFromString(const std::string &value) {
  if (value == "PARAMETER_CHANGE")
    return GovernanceProposalType::PARAMETER_CHANGE;
  if (value == "TREASURY_SPEND")
    return GovernanceProposalType::TREASURY_SPEND;
  if (value == "TEXT")
    return GovernanceProposalType::TEXT;
  throw std::invalid_argument("Unknown governance proposal type.");
}

namespace {
constexpr std::array<std::string_view, 8> kParameterKeys = {
    "EPOCH_DURATION_SECONDS", "MINIMUM_VALIDATOR_COUNT",
    "QUORUM_THRESHOLD_NUMERATOR", "QUORUM_THRESHOLD_DENOMINATOR",
    "MAX_TRANSACTIONS_PER_BLOCK", "MINIMUM_FEE_RAW",
    "TREASURY_ALLOCATION_BASIS_POINTS", "VALIDATOR_REWARD_BASIS_POINTS"};
} // namespace

GovernanceParameterTarget parseParameterKey(std::string_view name) {
  for (std::size_t index = 0; index < kParameterKeys.size(); ++index) {
    if (name == kParameterKeys[index]) {
      return static_cast<GovernanceParameterTarget>(index);
    }
  }
  return GovernanceParameterTarget::UNKNOWN;
}

std::string_view parameterKey(GovernanceParameterTarget target) {
  return kParameterKeys.at(static_cast<std::size_t>(target));
}

std::uint64_t parseParameterNumber(std::string_view value) {
  if (value.empty() || (value.size() > 1 && value.front() == '0')) {
    throw std::invalid_argument("Noncanonical parameter value.");
  }
  std::uint64_t result = 0;
  const auto *end = value.data() + value.size();
  const auto parsed = std::from_chars(value.data(), end, result);
  if (parsed.ec != std::errc{} || parsed.ptr != end) {
    throw std::invalid_argument("Invalid parameter value.");
  }
  return result;
}

GovernanceProposalPayload::GovernanceProposalPayload()
    : GovernanceProposalPayload(GovernanceProposalType::TEXT, 0, 0, 0, 0, 0, 0) {}

GovernanceProposalPayload::GovernanceProposalPayload(
    GovernanceProposalType type, std::uint64_t delay, std::uint64_t period,
    std::uint64_t quorumN, std::uint64_t quorumD,
    std::uint64_t approvalN, std::uint64_t approvalD)
    : m_type(type), m_votingStartDelayBlocks(delay), m_votingPeriodBlocks(period),
      m_quorumNumerator(quorumN), m_quorumDenominator(quorumD),
      m_approvalNumerator(approvalN), m_approvalDenominator(approvalD),
      m_parameterEffectiveHeight(0) {}

GovernanceProposalPayload GovernanceProposalPayload::parameterChange(
    GovernanceParameterTarget target, std::uint64_t value, std::uint64_t effectiveHeight,
    std::uint64_t votingStartDelayBlocks, std::uint64_t votingPeriodBlocks,
    std::uint64_t quorumNumerator, std::uint64_t quorumDenominator,
    std::uint64_t approvalNumerator, std::uint64_t approvalDenominator) {
  GovernanceProposalPayload result(GovernanceProposalType::PARAMETER_CHANGE,
      votingStartDelayBlocks, votingPeriodBlocks, quorumNumerator,
      quorumDenominator, approvalNumerator, approvalDenominator);
  result.m_target = target;
  result.m_value = value;
  result.m_parameterEffectiveHeight = effectiveHeight;
  return result;
}

GovernanceProposalPayload GovernanceProposalPayload::treasurySpend(
    std::string recipient,
    std::uint64_t amountRaw, std::uint64_t votingStartDelayBlocks,
    std::uint64_t votingPeriodBlocks, std::uint64_t quorumNumerator,
    std::uint64_t quorumDenominator, std::uint64_t approvalNumerator,
    std::uint64_t approvalDenominator) {
  GovernanceProposalPayload result(GovernanceProposalType::TREASURY_SPEND,
      votingStartDelayBlocks, votingPeriodBlocks, quorumNumerator,
      quorumDenominator, approvalNumerator, approvalDenominator);
  result.m_treasuryRecipient = std::move(recipient);
  result.m_treasuryAmount = utils::Amount::fromRawUnits(amountRaw);
  return result;
}

GovernanceProposalPayload GovernanceProposalPayload::motion(
    crypto::Hash256 commitment, std::uint64_t delay, std::uint64_t period,
    std::uint64_t quorumN, std::uint64_t quorumD,
    std::uint64_t approvalN, std::uint64_t approvalD) {
  GovernanceProposalPayload result(GovernanceProposalType::TEXT, delay, period,
                                   quorumN, quorumD, approvalN, approvalD);
  result.m_motionId = commitment;
  return result;
}

GovernanceProposalPayload GovernanceProposalPayload::typed() const {
  auto result = *this;
  result.m_historicalBytes.clear();
  result.m_historicalPurpose.clear();
  return result;
}

const std::string &GovernanceProposalPayload::treasuryPurpose() const {
  static const std::string purpose = "TREASURY_SPEND";
  return isHistorical() ? m_historicalPurpose : purpose;
}

GovernanceProposalType GovernanceProposalPayload::type() const {
  return m_type;
}
std::uint64_t GovernanceProposalPayload::votingStartDelayBlocks() const {
  return m_votingStartDelayBlocks;
}
std::uint64_t GovernanceProposalPayload::votingPeriodBlocks() const {
  return m_votingPeriodBlocks;
}
std::uint64_t GovernanceProposalPayload::quorumNumerator() const {
  return m_quorumNumerator;
}
std::uint64_t GovernanceProposalPayload::quorumDenominator() const {
  return m_quorumDenominator;
}
std::uint64_t GovernanceProposalPayload::approvalNumerator() const {
  return m_approvalNumerator;
}
std::uint64_t GovernanceProposalPayload::approvalDenominator() const {
  return m_approvalDenominator;
}
std::string GovernanceProposalPayload::parameterTarget() const {
  return m_target == GovernanceParameterTarget::UNKNOWN ? "" : std::string(parameterKey(m_target));
}
std::string GovernanceProposalPayload::parameterValue() const {
  return m_target == GovernanceParameterTarget::UNKNOWN ? "" : std::to_string(m_value);
}
std::uint64_t GovernanceProposalPayload::parameterEffectiveHeight() const {
  return m_parameterEffectiveHeight;
}
const std::string &GovernanceProposalPayload::treasuryRecipient() const {
  return m_treasuryRecipient;
}
std::uint64_t GovernanceProposalPayload::treasuryAmountRaw() const {
  return m_treasuryAmount.rawUnits();
}

bool GovernanceProposalPayload::isValid() const {
  if (m_votingStartDelayBlocks > MAX_GOVERNANCE_VOTING_DELAY_BLOCKS ||
      m_votingPeriodBlocks == 0 ||
      m_votingPeriodBlocks > MAX_GOVERNANCE_VOTING_PERIOD_BLOCKS ||
      !validRatio(m_quorumNumerator, m_quorumDenominator) ||
      !validRatio(m_approvalNumerator, m_approvalDenominator)) {
    return false;
  }
  switch (m_type) {
  case GovernanceProposalType::PARAMETER_CHANGE:
    return m_target < GovernanceParameterTarget::UNKNOWN && m_parameterEffectiveHeight > 0;
  case GovernanceProposalType::TREASURY_SPEND:
    return safeScalar(m_treasuryRecipient, MAX_GOVERNANCE_SCALAR_BYTES) && m_treasuryAmount.isPositive();
  case GovernanceProposalType::TEXT:
    return !m_motionId.isZero();
  }
  return false;
}

std::string GovernanceProposalPayload::encode() const {
  if (!isValid()) {
    throw std::invalid_argument("Invalid GovernanceProposalPayload.");
  }
  if (isHistorical()) {
    return m_historicalBytes;
  }
  auto writer = serialization::beginObject(serialization::ObjectKind::TYPED_GOVERNANCE_PROPOSE_DATA);
  writer.writeUInt8(static_cast<std::uint8_t>(m_type));
  writer.writeUInt64(m_votingStartDelayBlocks);
  writer.writeUInt64(m_votingPeriodBlocks);
  writer.writeUInt64(m_quorumNumerator);
  writer.writeUInt64(m_quorumDenominator);
  writer.writeUInt64(m_approvalNumerator);
  writer.writeUInt64(m_approvalDenominator);
  switch (m_type) {
  case GovernanceProposalType::PARAMETER_CHANGE:
    writer.writeUInt8(static_cast<std::uint8_t>(m_target));
    writer.writeUInt64(m_value);
    writer.writeUInt64(m_parameterEffectiveHeight);
    break;
  case GovernanceProposalType::TREASURY_SPEND:
    serialization::writeAccount(writer, m_treasuryRecipient);
    writer.writeAmount(m_treasuryAmount);
    break;
  case GovernanceProposalType::TEXT:
    writer.writeHash(m_motionId);
    break;
  }
  return writer.byteString();
}

GovernanceProposalPayload GovernanceProposalPayload::decode(std::string_view bytes) {
  return read(bytes, false);
}

GovernanceProposalPayload GovernanceProposalPayload::decodeHistorical(std::string_view bytes) {
  return read(bytes, true);
}

GovernanceProposalPayload GovernanceProposalPayload::read(std::string_view bytes, bool historical) {
  using Kind = serialization::ObjectKind;
  auto reader = serialization::openObject(historical ? Kind::GOVERNANCE_PROPOSE_DATA
                                                    : Kind::TYPED_GOVERNANCE_PROPOSE_DATA,
                                          bytes, 4096);
  GovernanceProposalPayload value;
  value.m_type = serialization::readEnum(reader, GovernanceProposalType::TEXT);
  if (historical) {
    const auto title = reader.readString();
    const auto body = reader.readString();
    if (!safeText(title, MAX_GOVERNANCE_TITLE_BYTES) ||
        !safeText(body, MAX_GOVERNANCE_DESCRIPTION_BYTES)) {
      throw std::invalid_argument("Invalid historical proposal metadata.");
    }
    if (value.m_type == GovernanceProposalType::TEXT) {
      value.m_motionId = crypto::taggedHash("GOVERNANCE-MOTION", body);
    }
    value.m_historicalPurpose = title;
  }
  value.m_votingStartDelayBlocks = reader.readUInt64();
  value.m_votingPeriodBlocks = reader.readUInt64();
  value.m_quorumNumerator = reader.readUInt64();
  value.m_quorumDenominator = reader.readUInt64();
  value.m_approvalNumerator = reader.readUInt64();
  value.m_approvalDenominator = reader.readUInt64();
  if (historical) {
    const auto target = reader.readString();
    const auto number = reader.readString();
    value.m_parameterEffectiveHeight = reader.readUInt64();
    value.m_treasuryRecipient = serialization::readAccount(reader);
    value.m_treasuryAmount = reader.readAmount();
    if (value.m_type == GovernanceProposalType::PARAMETER_CHANGE) {
      value.m_target = parseParameterKey(target);
      value.m_value = parseParameterNumber(number);
    } else if (!target.empty() || !number.empty() || value.m_parameterEffectiveHeight) {
      throw std::invalid_argument("Unexpected historical parameter fields.");
    }
    if (value.m_type != GovernanceProposalType::TREASURY_SPEND &&
        (!value.m_treasuryRecipient.empty() || value.m_treasuryAmount.isPositive())) {
      throw std::invalid_argument("Unexpected historical treasury fields.");
    }
    value.m_historicalBytes.assign(bytes);
  } else {
    switch (value.m_type) {
    case GovernanceProposalType::PARAMETER_CHANGE:
      value.m_target = serialization::readEnum(reader, GovernanceParameterTarget::VALIDATOR_REWARD_BASIS_POINTS);
      value.m_value = reader.readUInt64();
      value.m_parameterEffectiveHeight = reader.readUInt64();
      break;
    case GovernanceProposalType::TREASURY_SPEND:
      value.m_treasuryRecipient = serialization::readAccount(reader);
      value.m_treasuryAmount = reader.readAmount();
      break;
    case GovernanceProposalType::TEXT:
      value.m_motionId = reader.readHash();
      break;
    }
  }
  reader.requireFullyConsumed();
  if (!value.isValid() || value.encode() != bytes) {
    throw std::invalid_argument("Encoded GovernanceProposalPayload is invalid.");
  }
  return value;
}

std::string governanceVoteChoiceToString(GovernanceVoteChoice choice) {
  switch (choice) {
  case GovernanceVoteChoice::YES:
    return "YES";
  case GovernanceVoteChoice::NO:
    return "NO";
  case GovernanceVoteChoice::ABSTAIN:
    return "ABSTAIN";
  }
  return "ABSTAIN";
}

GovernanceVoteChoice governanceVoteChoiceFromString(const std::string &value) {
  if (value == "YES")
    return GovernanceVoteChoice::YES;
  if (value == "NO")
    return GovernanceVoteChoice::NO;
  if (value == "ABSTAIN")
    return GovernanceVoteChoice::ABSTAIN;
  throw std::invalid_argument("Unknown governance vote choice.");
}

GovernanceVotePayload::GovernanceVotePayload()
    : m_choice(GovernanceVoteChoice::NO) {}

GovernanceVotePayload::GovernanceVotePayload(crypto::Hash256 proposalId,
                                             std::string validatorAddress,
                                             GovernanceVoteChoice choice)
    : m_proposalId(proposalId),
      m_validatorAddress(std::move(validatorAddress)), m_choice(choice) {}

const crypto::Hash256 &GovernanceVotePayload::proposalId() const {
  return m_proposalId;
}
const std::string &GovernanceVotePayload::validatorAddress() const {
  return m_validatorAddress;
}
GovernanceVoteChoice GovernanceVotePayload::choice() const { return m_choice; }
bool GovernanceVotePayload::isValid() const {
  return !m_proposalId.isZero() && safeScalar(m_validatorAddress);
}

std::string GovernanceVotePayload::encode() const {
  if (!isValid())
    throw std::invalid_argument("Invalid GovernanceVotePayload.");
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::GOVERNANCE_VOTE_DATA);
  writer.writeHash(m_proposalId);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeUInt8(static_cast<std::uint8_t>(m_choice));
  return writer.byteString();
}

GovernanceVotePayload GovernanceVotePayload::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::GOVERNANCE_VOTE_DATA, bytes, 4096);
  const crypto::Hash256 proposalId = reader.readHash();
  std::string validatorAddress = serialization::readAccount(reader);
  const GovernanceVoteChoice choice =
      serialization::readEnum(reader, GovernanceVoteChoice::ABSTAIN);
  GovernanceVotePayload payload(proposalId, std::move(validatorAddress),
                                choice);
  reader.requireFullyConsumed();
  if (!payload.isValid()) {
    throw std::invalid_argument("Encoded GovernanceVotePayload is invalid.");
  }
  return payload;
}

} // namespace nodo::core
