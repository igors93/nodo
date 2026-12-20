#ifndef NODO_CORE_TRANSACTION_PAYLOAD_HPP
#define NODO_CORE_TRANSACTION_PAYLOAD_HPP

#include "crypto/Hash256.hpp"
#include "crypto/PublicKey.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nodo::core {

// Validator metadata and rotation reasons are caller-supplied identifiers.
// Neither denotes a fixed-width digest. Their scalar spelling is part of the
// signed transaction, independently of any localized description.
struct ValidatorMetadataId {
  std::string wire;
};

struct RotationReasonId {
  std::string wire;
};

class ValidatorRegistrationPayload {
public:
  ValidatorRegistrationPayload();
  ValidatorRegistrationPayload(crypto::PublicKey validatorPublicKey,
                               ValidatorMetadataId metadataId,
                               std::string proofOfPossession);

  const crypto::PublicKey &validatorPublicKey() const;
  const ValidatorMetadataId &metadataId() const;
  const std::string &proofOfPossession() const;
  bool isValid() const;
  // Transaction data bytes. decode() throws for anything but the canonical
  // bytes of one valid payload.
  std::string encode() const;
  static ValidatorRegistrationPayload decode(std::string_view bytes);

private:
  crypto::PublicKey m_validatorPublicKey;
  ValidatorMetadataId m_metadataId;
  std::string m_proofOfPossession;
};

class ValidatorKeyRotationPayload {
public:
  ValidatorKeyRotationPayload();
  ValidatorKeyRotationPayload(std::string oldValidatorAddress,
                              crypto::PublicKey newValidatorPublicKey,
                              ValidatorMetadataId metadataId,
                              std::uint64_t activationEpoch,
                              RotationReasonId rotationReasonId,
                              std::string proofOfPossession);

  const std::string &oldValidatorAddress() const;
  const crypto::PublicKey &newValidatorPublicKey() const;
  const ValidatorMetadataId &metadataId() const;
  std::uint64_t activationEpoch() const;
  const RotationReasonId &rotationReasonId() const;
  const std::string &proofOfPossession() const;

  std::string newValidatorAddress() const;
  bool isValid() const;
  // Transaction data bytes. decode() throws for anything but the canonical
  // bytes of one valid payload.
  std::string encode() const;
  static ValidatorKeyRotationPayload decode(std::string_view bytes);

private:
  std::string m_oldValidatorAddress;
  crypto::PublicKey m_newValidatorPublicKey;
  ValidatorMetadataId m_metadataId;
  std::uint64_t m_activationEpoch;
  RotationReasonId m_rotationReasonId;
  std::string m_proofOfPossession;
};

enum class GovernanceProposalType : std::uint8_t {
  PARAMETER_CHANGE = 0, TREASURY_SPEND = 1, TEXT = 2
};

enum class GovernanceParameterTarget : std::uint8_t {
  EPOCH_DURATION_SECONDS = 0,
  MINIMUM_VALIDATOR_COUNT = 1,
  QUORUM_THRESHOLD_NUMERATOR = 2,
  QUORUM_THRESHOLD_DENOMINATOR = 3,
  MAX_TRANSACTIONS_PER_BLOCK = 4,
  MINIMUM_FEE_RAW = 5,
  TREASURY_ALLOCATION_BASIS_POINTS = 6,
  VALIDATOR_REWARD_BASIS_POINTS = 7,
  UNKNOWN = 8
};
GovernanceParameterTarget parseParameterKey(std::string_view name);
std::string_view parameterKey(GovernanceParameterTarget target);
std::uint64_t parseParameterNumber(std::string_view value);

std::string governanceProposalTypeToString(GovernanceProposalType type);
GovernanceProposalType
governanceProposalTypeFromString(const std::string &value);

class GovernanceProposalPayload {
public:
  GovernanceProposalPayload();

  static GovernanceProposalPayload motion(
      crypto::Hash256 commitment, std::uint64_t delay = 1, std::uint64_t period = 3,
      std::uint64_t quorumN = 1, std::uint64_t quorumD = 2,
      std::uint64_t approvalN = 2, std::uint64_t approvalD = 3);

  static GovernanceProposalPayload parameterChange(
      GovernanceParameterTarget target, std::uint64_t value, std::uint64_t effectiveHeight,
      std::uint64_t votingStartDelayBlocks = 1,
      std::uint64_t votingPeriodBlocks = 3, std::uint64_t quorumNumerator = 1,
      std::uint64_t quorumDenominator = 2, std::uint64_t approvalNumerator = 2,
      std::uint64_t approvalDenominator = 3);

  static GovernanceProposalPayload treasurySpend(
      std::string recipient,
      std::uint64_t amountRaw, std::uint64_t votingStartDelayBlocks = 1,
      std::uint64_t votingPeriodBlocks = 3, std::uint64_t quorumNumerator = 1,
      std::uint64_t quorumDenominator = 2, std::uint64_t approvalNumerator = 2,
      std::uint64_t approvalDenominator = 3);

  GovernanceProposalType type() const;
  const crypto::Hash256 &motionId() const { return m_motionId; }
  bool isHistorical() const { return !m_historicalBytes.empty(); }
  GovernanceProposalPayload typed() const;
  const std::string &treasuryPurpose() const;
  std::uint64_t votingStartDelayBlocks() const;
  std::uint64_t votingPeriodBlocks() const;
  std::uint64_t quorumNumerator() const;
  std::uint64_t quorumDenominator() const;
  std::uint64_t approvalNumerator() const;
  std::uint64_t approvalDenominator() const;
  GovernanceParameterTarget target() const { return m_target; }
  std::uint64_t value() const { return m_value; }
  std::string parameterTarget() const;
  std::string parameterValue() const;
  std::uint64_t parameterEffectiveHeight() const;
  const std::string &treasuryRecipient() const;
  std::uint64_t treasuryAmountRaw() const;

  bool isValid() const;
  // Transaction data bytes. decode() throws for anything but the canonical
  // bytes of one valid payload.
  std::string encode() const;
  static GovernanceProposalPayload decode(std::string_view bytes);
  static GovernanceProposalPayload decodeHistorical(std::string_view bytes);

private:
  GovernanceProposalPayload(GovernanceProposalType type, std::uint64_t delay,
      std::uint64_t period, std::uint64_t quorumN, std::uint64_t quorumD,
      std::uint64_t approvalN, std::uint64_t approvalD);
  static GovernanceProposalPayload read(std::string_view bytes, bool historical);
  GovernanceProposalType m_type;
  crypto::Hash256 m_motionId{};
  std::string m_historicalBytes;
  std::string m_historicalPurpose;
  std::uint64_t m_votingStartDelayBlocks;
  std::uint64_t m_votingPeriodBlocks;
  std::uint64_t m_quorumNumerator;
  std::uint64_t m_quorumDenominator;
  std::uint64_t m_approvalNumerator;
  std::uint64_t m_approvalDenominator;
  GovernanceParameterTarget m_target = GovernanceParameterTarget::UNKNOWN;
  std::uint64_t m_value = 0;
  std::uint64_t m_parameterEffectiveHeight;
  std::string m_treasuryRecipient;
  utils::Amount m_treasuryAmount;
};

enum class GovernanceVoteChoice { YES, NO, ABSTAIN };

std::string governanceVoteChoiceToString(GovernanceVoteChoice choice);
GovernanceVoteChoice governanceVoteChoiceFromString(const std::string &value);

class GovernanceVotePayload {
public:
  GovernanceVotePayload();
  GovernanceVotePayload(crypto::Hash256 proposalId,
                        std::string validatorAddress,
                        GovernanceVoteChoice choice);

  const crypto::Hash256 &proposalId() const;
  const std::string &validatorAddress() const;
  GovernanceVoteChoice choice() const;
  bool isValid() const;
  // Transaction data bytes. decode() throws for anything but the canonical
  // bytes of one valid payload.
  std::string encode() const;
  static GovernanceVotePayload decode(std::string_view bytes);

private:
  crypto::Hash256 m_proposalId;
  std::string m_validatorAddress;
  GovernanceVoteChoice m_choice;
};

} // namespace nodo::core

#endif
