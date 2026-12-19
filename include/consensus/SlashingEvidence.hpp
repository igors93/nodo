#ifndef NODO_CONSENSUS_SLASHING_EVIDENCE_HPP
#define NODO_CONSENSUS_SLASHING_EVIDENCE_HPP

#include "consensus/SignedProposalHeader.hpp"

#include "consensus/ValidatorVoteRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::consensus {

enum class SlashingEvidenceType {
  UNKNOWN,
  DOUBLE_VOTE,
  INVALID_SIGNATURE,
  EQUIVOCATION
};

std::string slashingEvidenceTypeToString(SlashingEvidenceType type);
SlashingEvidenceType slashingEvidenceTypeFromString(const std::string &value);

enum class SlashingEvidenceSeverity { UNKNOWN, WARNING, SLASHABLE };

std::string slashingEvidenceSeverityToString(SlashingEvidenceSeverity severity);
SlashingEvidenceSeverity
slashingEvidenceSeverityFromString(const std::string &value);

enum class SlashingEvidenceValidationStatus { ACCEPTED, DUPLICATE, REJECTED };

std::string slashingEvidenceValidationStatusToString(
    SlashingEvidenceValidationStatus status);

class SlashingEvidenceRecord {
public:
  SlashingEvidenceRecord();

  SlashingEvidenceRecord(crypto::Hash256 evidenceId, SlashingEvidenceType type,
                         std::string validatorAddress,
                         crypto::Hash256 payloadHash,
                         SlashingEvidenceSeverity severity,
                         std::int64_t createdAt);

  const crypto::Hash256 &evidenceId() const;
  SlashingEvidenceType type() const;
  const std::string &validatorAddress() const;
  const crypto::Hash256 &payloadHash() const;
  SlashingEvidenceSeverity severity() const;
  std::int64_t createdAt() const;

  bool isValid() const;
  std::string encode() const;

  static SlashingEvidenceRecord decode(std::string_view bytes);

private:
  crypto::Hash256 m_evidenceId;
  SlashingEvidenceType m_type;
  std::string m_validatorAddress;
  crypto::Hash256 m_payloadHash;
  SlashingEvidenceSeverity m_severity;
  std::int64_t m_createdAt;
};

class DoubleVoteEvidence {
public:
  DoubleVoteEvidence();

  DoubleVoteEvidence(ValidatorVoteRecord firstVote,
                     ValidatorVoteRecord secondVote, std::int64_t detectedAt);

  const ValidatorVoteRecord &firstVote() const;
  const ValidatorVoteRecord &secondVote() const;
  std::int64_t detectedAt() const;

  bool isConflictPair(VoteProfile rule = VoteProfile::CURRENT) const;
  std::string validatorAddress() const;
  // Canonical bytes of the conflicting pair. The detection time is a local
  // observation, so it is not part of the payload or of the evidence ID.
  std::string payload() const;
  // H("EVIDENCE-PAYLOAD", payload()).
  crypto::Hash256 payloadHash() const;
  // H("EVIDENCE", payload()).
  crypto::Hash256 evidenceId() const;

  SlashingEvidenceRecord toRecord() const;
  std::string encode() const;

  // Throws for anything but the canonical bytes of one conflicting pair in
  // canonical order.
  static DoubleVoteEvidence decode(std::string_view bytes);

private:
  ValidatorVoteRecord m_firstVote;
  ValidatorVoteRecord m_secondVote;
  std::int64_t m_detectedAt;
};

class ProposerEquivocationEvidence {
public:
  static constexpr std::size_t kEncodedBytes =
      8 + 2 * SignedProposalHeader::kEncodedBytes + 8;

  ProposerEquivocationEvidence();

  ProposerEquivocationEvidence(SignedProposalHeader firstHeader,
                               SignedProposalHeader secondHeader,
                               std::int64_t detectedAt);

  const SignedProposalHeader &firstHeader() const;
  const SignedProposalHeader &secondHeader() const;
  const std::string &proposerAddress() const;
  std::uint64_t blockIndex() const;
  std::uint64_t round() const;
  crypto::Hash256 firstBlockHash() const;
  crypto::Hash256 secondBlockHash() const;
  std::int64_t detectedAt() const;

  bool isConflictPair() const;
  // Canonical bytes of the conflicting pair. The detection time is a local
  // observation, so it is not part of the payload or of the evidence ID.
  std::string payload() const;
  // H("EVIDENCE-PAYLOAD", payload()).
  crypto::Hash256 payloadHash() const;
  // H("EVIDENCE", payload()).
  crypto::Hash256 evidenceId() const;

  SlashingEvidenceRecord toRecord() const;
  std::string encode() const;

  static ProposerEquivocationEvidence decode(std::string_view bytes);

private:
  SignedProposalHeader m_firstHeader;
  SignedProposalHeader m_secondHeader;
  std::int64_t m_detectedAt = 0;
};

class SlashingEvidenceValidationResult {
public:
  SlashingEvidenceValidationResult();

  SlashingEvidenceValidationResult(SlashingEvidenceValidationStatus status,
                                   std::string reason,
                                   SlashingEvidenceRecord record);

  SlashingEvidenceValidationStatus status() const;
  const std::string &reason() const;
  const SlashingEvidenceRecord &record() const;

  bool accepted() const;
  bool duplicate() const;
  bool rejected() const;
  std::string serialize() const;

private:
  SlashingEvidenceValidationStatus m_status;
  std::string m_reason;
  SlashingEvidenceRecord m_record;
};

class SlashingEvidenceVerifier {
public:
  static SlashingEvidenceValidationResult
  verifyDoubleVoteEvidence(const DoubleVoteEvidence &evidence,
                           const crypto::CryptoPolicy &policy,
                           const crypto::SignatureProvider &provider,
                           VoteProfile rule = VoteProfile::CURRENT);

  static SlashingEvidenceValidationResult
  validateDoubleVoteStructure(const DoubleVoteEvidence &evidence,
                              VoteProfile rule = VoteProfile::CURRENT);

  static SlashingEvidenceValidationResult validateProposerEquivocationStructure(
      const ProposerEquivocationEvidence &evidence);

  static SlashingEvidenceValidationResult verifyDoubleVoteEvidenceForHistory(
      const DoubleVoteEvidence &evidence, std::uint64_t maximumOffenseHeight,
      const core::ValidatorSetHistory &validatorSetHistory,
      const crypto::CryptoPolicy &policy,
      const crypto::SignatureProvider &provider,
      VoteProfile rule = VoteProfile::CURRENT);

  static SlashingEvidenceValidationResult verifyProposerEquivocationForHistory(
      const ProposerEquivocationEvidence &evidence,
      std::uint64_t maximumOffenseHeight,
      const core::ValidatorSetHistory &validatorSetHistory,
      const std::string &chainId, const crypto::Hash256 &genesisId,
      const crypto::CryptoPolicy &policy,
      const crypto::SignatureProvider &provider);

private:
  static bool bothVotesVerify(const DoubleVoteEvidence &evidence,
                              const crypto::CryptoPolicy &policy,
                              const crypto::SignatureProvider &provider,
                              VoteProfile profile);
};

} // namespace nodo::consensus

#endif
