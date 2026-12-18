#include "node/SlashingEvidence.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <map>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

const ValidatorNetworkPolicy *
findNetworkPolicy(const std::vector<ValidatorNetworkPolicy> &policies,
                  const std::string &validatorAddress) {
  for (const ValidatorNetworkPolicy &policy : policies) {
    if (policy.validatorAddress() == validatorAddress) {
      return &policy;
    }
  }

  return nullptr;
}

const ProtectionWorkRecord *
findWorkRecord(const std::vector<ProtectionWorkRecord> &records,
               const std::string &validatorAddress) {
  for (const ProtectionWorkRecord &record : records) {
    if (record.validatorAddress() == validatorAddress) {
      return &record;
    }
  }

  return nullptr;
}

utils::Amount
lockedStakeForValidator(const std::vector<LockedStakePosition> &positions,
                        const std::string &validatorAddress) {
  utils::Amount total;

  for (const LockedStakePosition &position : positions) {
    if (position.ownerAddress() == validatorAddress) {
      total = total + position.amount();
    }
  }

  return total;
}

std::uint16_t severityForRiskLevel(const std::string &riskLevel) {
  if (riskLevel == "HIGH") {
    return 900;
  }

  if (riskLevel == "ELEVATED") {
    return 650;
  }

  if (riskLevel == "MODERATE") {
    return 350;
  }

  if (riskLevel == "LOW") {
    return 0;
  }

  return 250;
}

bool shouldRecordRiskEvidence(const ValidatorRiskAssessment &risk,
                              const ValidatorNetworkPolicy *policy,
                              const ProtectionWorkRecord *work) {
  if (risk.riskLevel() == "HIGH" || risk.riskLevel() == "ELEVATED") {
    return true;
  }

  if (policy != nullptr && policy->requiresManualReview()) {
    return true;
  }

  if (work != nullptr && work->totalWorkScore() < 500) {
    return true;
  }

  return false;
}

std::string evidenceTypeFor(const ValidatorRiskAssessment &risk,
                            const ValidatorNetworkPolicy *policy) {
  if (policy != nullptr && policy->requiresManualReview()) {
    return "RISK_CONTAINMENT_SIGNAL";
  }

  if (risk.riskLevel() == "HIGH") {
    return "HIGH_RISK_SIGNAL";
  }

  if (risk.riskLevel() == "ELEVATED") {
    return "ELEVATED_RISK_SIGNAL";
  }

  return "SECURITY_REVIEW_SIGNAL";
}

crypto::Hash256 evidenceDigest(const ValidatorRiskAssessment &risk,
                               const ValidatorNetworkPolicy *policy,
                               const ProtectionWorkRecord *work) {
  serialization::CanonicalWriter writer;
  writer.writeString(risk.encode());
  writer.writeString(policy == nullptr ? std::string() : policy->encode());
  writer.writeString(work == nullptr ? std::string() : work->encode());
  return crypto::taggedHash("AUDIT/RISK-EVIDENCE-SOURCE", writer.bytes());
}

// The summary commits the preparations, or the raw evidence when none was
// prepared. Two empty lists have a digest of their own.
crypto::Hash256
preparationDigest(const std::vector<ValidatorRiskEvidenceRecord> &evidence,
                  const std::vector<SlashingPreparationRecord> &preparations) {
  return preparations.empty()
             ? serialization::listDigest("AUDIT/RISK-EVIDENCE", evidence)
             : serialization::listDigest("AUDIT/PREPARATIONS", preparations);
}

std::string preparationActionForSeverity(std::uint16_t maxSeverityScore,
                                         std::uint64_t slashableEvidenceCount) {
  if (slashableEvidenceCount > 0 && maxSeverityScore >= 850) {
    return "PREPARE_SLASHING_REVIEW";
  }

  if (maxSeverityScore >= 850) {
    return "PREPARE_MANUAL_SECURITY_REVIEW";
  }

  if (maxSeverityScore >= 650) {
    return "PREPARE_RESTRICTIVE_REVIEW";
  }

  if (maxSeverityScore > 0) {
    return "PREPARE_OBSERVATION_REVIEW";
  }

  return "NO_ACTION";
}

utils::Amount preparedPenalty(utils::Amount lockedStake,
                              std::uint16_t maxSeverityScore,
                              std::uint64_t slashableEvidenceCount) {
  if (lockedStake.isNegative() || lockedStake.isZero() ||
      slashableEvidenceCount == 0 || maxSeverityScore < 850) {
    return utils::Amount();
  }

  return utils::Amount::fromRawUnits(lockedStake.rawUnits() / 10);
}

} // namespace

ValidatorRiskEvidenceRecord::ValidatorRiskEvidenceRecord()
    : m_validatorAddress(""), m_blockHeight(0), m_evidenceType(""),
      m_severityScore(0), m_slashable(false), m_recommendedAction(""),
      m_reason(""), m_sourceSecurityDigest() {}

ValidatorRiskEvidenceRecord::ValidatorRiskEvidenceRecord(
    std::string validatorAddress, std::uint64_t blockHeight,
    std::string evidenceType, std::uint16_t severityScore, bool slashable,
    std::string recommendedAction, std::string reason,
    crypto::Hash256 sourceSecurityDigest)
    : m_validatorAddress(std::move(validatorAddress)),
      m_blockHeight(blockHeight), m_evidenceType(std::move(evidenceType)),
      m_severityScore(severityScore), m_slashable(slashable),
      m_recommendedAction(std::move(recommendedAction)),
      m_reason(std::move(reason)),
      m_sourceSecurityDigest(std::move(sourceSecurityDigest)) {}

const std::string &ValidatorRiskEvidenceRecord::validatorAddress() const {
  return m_validatorAddress;
}

std::uint64_t ValidatorRiskEvidenceRecord::blockHeight() const {
  return m_blockHeight;
}

const std::string &ValidatorRiskEvidenceRecord::evidenceType() const {
  return m_evidenceType;
}

std::uint16_t ValidatorRiskEvidenceRecord::severityScore() const {
  return m_severityScore;
}

bool ValidatorRiskEvidenceRecord::slashable() const { return m_slashable; }

const std::string &ValidatorRiskEvidenceRecord::recommendedAction() const {
  return m_recommendedAction;
}

const std::string &ValidatorRiskEvidenceRecord::reason() const { return m_reason; }

const crypto::Hash256&ValidatorRiskEvidenceRecord::sourceSecurityDigest() const {
  return m_sourceSecurityDigest;
}

bool ValidatorRiskEvidenceRecord::isValid() const {
  return !m_validatorAddress.empty() && m_blockHeight > 0 &&
         !m_evidenceType.empty() && m_severityScore > 0 &&
         m_severityScore <= 1000 && !m_recommendedAction.empty() &&
         m_reason == SlashingEvidence::RISK_CONTAINMENT_EVIDENCE_REASON &&
         !m_sourceSecurityDigest.isZero();
}

std::string ValidatorRiskEvidenceRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_validatorAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeString(m_evidenceType);
  writer.writeUInt16(m_severityScore);
  writer.writeBool(m_slashable);
  writer.writeString(m_recommendedAction);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceSecurityDigest);
  return writer.byteString();
}

crypto::Hash256 ValidatorRiskEvidenceRecord::digest() const {
  return crypto::taggedHash("AUDIT/ValidatorRiskEvidenceRecord", encode());
}

SlashingPreparationRecord::SlashingPreparationRecord()
    : m_validatorAddress(""), m_blockHeight(0), m_evidenceCount(0),
      m_slashableEvidenceCount(0), m_maxSeverityScore(0),
      m_preparedPenaltyAmount(), m_enforcementAction(""), m_reason(""),
      m_sourceEvidenceDigest() {}

SlashingPreparationRecord::SlashingPreparationRecord(
    std::string validatorAddress, std::uint64_t blockHeight,
    std::uint64_t evidenceCount, std::uint64_t slashableEvidenceCount,
    std::uint16_t maxSeverityScore, utils::Amount preparedPenaltyAmount,
    std::string enforcementAction, std::string reason,
    crypto::Hash256 sourceEvidenceDigest)
    : m_validatorAddress(std::move(validatorAddress)),
      m_blockHeight(blockHeight), m_evidenceCount(evidenceCount),
      m_slashableEvidenceCount(slashableEvidenceCount),
      m_maxSeverityScore(maxSeverityScore),
      m_preparedPenaltyAmount(preparedPenaltyAmount),
      m_enforcementAction(std::move(enforcementAction)),
      m_reason(std::move(reason)),
      m_sourceEvidenceDigest(std::move(sourceEvidenceDigest)) {}

const std::string &SlashingPreparationRecord::validatorAddress() const {
  return m_validatorAddress;
}
std::uint64_t SlashingPreparationRecord::blockHeight() const {
  return m_blockHeight;
}
std::uint64_t SlashingPreparationRecord::evidenceCount() const {
  return m_evidenceCount;
}
std::uint64_t SlashingPreparationRecord::slashableEvidenceCount() const {
  return m_slashableEvidenceCount;
}
std::uint16_t SlashingPreparationRecord::maxSeverityScore() const {
  return m_maxSeverityScore;
}
utils::Amount SlashingPreparationRecord::preparedPenaltyAmount() const {
  return m_preparedPenaltyAmount;
}
const std::string &SlashingPreparationRecord::enforcementAction() const {
  return m_enforcementAction;
}
const std::string &SlashingPreparationRecord::reason() const {
  return m_reason;
}
const crypto::Hash256&SlashingPreparationRecord::sourceEvidenceDigest() const {
  return m_sourceEvidenceDigest;
}

bool SlashingPreparationRecord::isValid() const {
  if (m_validatorAddress.empty() || m_blockHeight == 0 ||
      m_evidenceCount == 0 || m_slashableEvidenceCount > m_evidenceCount ||
      m_maxSeverityScore == 0 || m_maxSeverityScore > 1000 ||
      m_preparedPenaltyAmount.isNegative() || m_enforcementAction.empty() ||
      m_reason != SlashingEvidence::SLASHING_PREPARATION_REASON ||
      m_sourceEvidenceDigest.isZero()) {
    return false;
  }

  if (m_slashableEvidenceCount == 0 && !m_preparedPenaltyAmount.isZero()) {
    return false;
  }

  return true;
}

std::string SlashingPreparationRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_validatorAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_evidenceCount);
  writer.writeUInt64(m_slashableEvidenceCount);
  writer.writeUInt16(m_maxSeverityScore);
  writer.writeInt64(m_preparedPenaltyAmount.rawUnits());
  writer.writeString(m_enforcementAction);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceEvidenceDigest);
  return writer.byteString();
}

crypto::Hash256 SlashingPreparationRecord::digest() const {
  return crypto::taggedHash("AUDIT/SlashingPreparationRecord", encode());
}

SlashingEvidenceSummary::SlashingEvidenceSummary()
    : m_status("NOT_EVALUATED"), m_blockHeight(0), m_evidenceCount(0),
      m_slashableEvidenceCount(0), m_maxSeverityScore(0),
      m_preparedPenaltyTotal(),
      m_reason(SlashingEvidence::NOT_EVALUATED_REASON),
      m_sourcePreparationDigest() {}

SlashingEvidenceSummary::SlashingEvidenceSummary(
    std::string status, std::uint64_t blockHeight, std::uint64_t evidenceCount,
    std::uint64_t slashableEvidenceCount, std::uint16_t maxSeverityScore,
    utils::Amount preparedPenaltyTotal, std::string reason,
    crypto::Hash256 sourcePreparationDigest)
    : m_status(std::move(status)), m_blockHeight(blockHeight),
      m_evidenceCount(evidenceCount),
      m_slashableEvidenceCount(slashableEvidenceCount),
      m_maxSeverityScore(maxSeverityScore),
      m_preparedPenaltyTotal(preparedPenaltyTotal), m_reason(std::move(reason)),
      m_sourcePreparationDigest(std::move(sourcePreparationDigest)) {}

SlashingEvidenceSummary SlashingEvidenceSummary::notEvaluated() {
  return SlashingEvidenceSummary();
}

const std::string &SlashingEvidenceSummary::status() const { return m_status; }
std::uint64_t SlashingEvidenceSummary::blockHeight() const {
  return m_blockHeight;
}
std::uint64_t SlashingEvidenceSummary::evidenceCount() const {
  return m_evidenceCount;
}
std::uint64_t SlashingEvidenceSummary::slashableEvidenceCount() const {
  return m_slashableEvidenceCount;
}
std::uint16_t SlashingEvidenceSummary::maxSeverityScore() const {
  return m_maxSeverityScore;
}
utils::Amount SlashingEvidenceSummary::preparedPenaltyTotal() const {
  return m_preparedPenaltyTotal;
}
const std::string &SlashingEvidenceSummary::reason() const { return m_reason; }
const crypto::Hash256&SlashingEvidenceSummary::sourcePreparationDigest() const {
  return m_sourcePreparationDigest;
}

bool SlashingEvidenceSummary::active() const {
  return m_status == "ACTIVE" && isValid();
}

bool SlashingEvidenceSummary::isValid() const {
  if (m_status == "NOT_EVALUATED") {
    return m_blockHeight == 0 && m_evidenceCount == 0 &&
           m_slashableEvidenceCount == 0 && m_maxSeverityScore == 0 &&
           m_preparedPenaltyTotal.isZero() &&
           m_reason == SlashingEvidence::NOT_EVALUATED_REASON;
  }

  if (m_status != "ACTIVE" || m_blockHeight == 0 ||
      m_slashableEvidenceCount > m_evidenceCount || m_maxSeverityScore > 1000 ||
      m_preparedPenaltyTotal.isNegative() ||
      m_reason != SlashingEvidence::SLASHING_SUMMARY_REASON) {
    return false;
  }

  if (m_evidenceCount == 0) {
    return m_slashableEvidenceCount == 0 && m_maxSeverityScore == 0 &&
           m_preparedPenaltyTotal.isZero() &&
           m_sourcePreparationDigest == preparationDigest({}, {});
  }

  return !m_sourcePreparationDigest.isZero();
}

std::string SlashingEvidenceSummary::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_evidenceCount);
  writer.writeUInt64(m_slashableEvidenceCount);
  writer.writeUInt16(m_maxSeverityScore);
  writer.writeInt64(m_preparedPenaltyTotal.rawUnits());
  writer.writeString(m_reason);
  writer.writeHash(m_sourcePreparationDigest);
  return writer.byteString();
}

crypto::Hash256 SlashingEvidenceSummary::digest() const {
  return crypto::taggedHash("AUDIT/SlashingEvidenceSummary", encode());
}

std::vector<ValidatorRiskEvidenceRecord> SlashingEvidence::buildEvidenceRecords(
    const std::vector<ValidatorRiskAssessment> &riskAssessments,
    const std::vector<ValidatorNetworkPolicy> &networkPolicies,
    const std::vector<ProtectionWorkRecord> &protectionWorkRecords) {
  std::vector<ValidatorRiskEvidenceRecord> records;

  for (const ValidatorRiskAssessment &risk : riskAssessments) {
    if (!risk.isValid()) {
      throw std::invalid_argument(
          "Cannot build slashing evidence from invalid risk assessment.");
    }

    const ValidatorNetworkPolicy *policy =
        findNetworkPolicy(networkPolicies, risk.validatorAddress());
    const ProtectionWorkRecord *work =
        findWorkRecord(protectionWorkRecords, risk.validatorAddress());

    if (!shouldRecordRiskEvidence(risk, policy, work)) {
      continue;
    }

    const std::uint16_t severity =
        std::max(severityForRiskLevel(risk.riskLevel()),
                 work != nullptr && work->totalWorkScore() < 500
                     ? static_cast<std::uint16_t>(500 - work->totalWorkScore())
                     : static_cast<std::uint16_t>(0));

    records.emplace_back(
        risk.validatorAddress(), risk.blockHeight(),
        evidenceTypeFor(risk, policy),
        severity == 0 ? static_cast<std::uint16_t>(1) : severity, false,
        risk.recommendedAction(), RISK_CONTAINMENT_EVIDENCE_REASON,
        evidenceDigest(risk, policy, work));
  }

  return records;
}

std::vector<SlashingPreparationRecord>
SlashingEvidence::buildPreparationRecords(
    const std::vector<ValidatorRiskEvidenceRecord> &evidenceRecords,
    const std::vector<LockedStakePosition> &lockedStakePositions) {
  std::map<std::string, std::vector<ValidatorRiskEvidenceRecord>> byValidator;

  for (const ValidatorRiskEvidenceRecord &record : evidenceRecords) {
    if (!record.isValid()) {
      throw std::invalid_argument(
          "Cannot prepare slashing review from invalid evidence record.");
    }
    byValidator[record.validatorAddress()].push_back(record);
  }

  std::vector<SlashingPreparationRecord> preparations;

  for (const auto &entry : byValidator) {
    const std::string &validatorAddress = entry.first;
    const std::vector<ValidatorRiskEvidenceRecord> &records = entry.second;
    std::uint64_t slashableCount = 0;
    std::uint16_t maxSeverity = 0;
    std::uint64_t blockHeight = 0;
    for (const ValidatorRiskEvidenceRecord &record : records) {
      if (record.slashable()) {
        ++slashableCount;
      }
      maxSeverity = std::max(maxSeverity, record.severityScore());
      blockHeight = std::max(blockHeight, record.blockHeight());
    }

    const utils::Amount penalty = preparedPenalty(
        lockedStakeForValidator(lockedStakePositions, validatorAddress),
        maxSeverity, slashableCount);

    preparations.emplace_back(
        validatorAddress, blockHeight,
        static_cast<std::uint64_t>(records.size()), slashableCount, maxSeverity,
        penalty, preparationActionForSeverity(maxSeverity, slashableCount),
        SLASHING_PREPARATION_REASON,
        serialization::listDigest("AUDIT/RISK-EVIDENCE", records));
  }

  return preparations;
}

SlashingEvidenceSummary SlashingEvidence::buildSummary(
    std::uint64_t blockHeight,
    const std::vector<ValidatorRiskEvidenceRecord> &evidenceRecords,
    const std::vector<SlashingPreparationRecord> &preparationRecords) {
  if (blockHeight == 0) {
    throw std::invalid_argument(
        "Cannot build slashing evidence summary at genesis height.");
  }

  std::uint64_t slashableCount = 0;
  std::uint16_t maxSeverity = 0;

  for (const ValidatorRiskEvidenceRecord &record : evidenceRecords) {
    if (!record.isValid()) {
      throw std::invalid_argument(
          "Cannot summarize invalid slashing evidence record.");
    }
    if (record.slashable()) {
      ++slashableCount;
    }
    maxSeverity = std::max(maxSeverity, record.severityScore());
  }

  utils::Amount preparedPenaltyTotal;
  for (const SlashingPreparationRecord &record : preparationRecords) {
    if (!record.isValid()) {
      throw std::invalid_argument(
          "Cannot summarize invalid slashing preparation record.");
    }
    preparedPenaltyTotal =
        preparedPenaltyTotal + record.preparedPenaltyAmount();
  }

  return SlashingEvidenceSummary(
      "ACTIVE", blockHeight, static_cast<std::uint64_t>(evidenceRecords.size()),
      slashableCount, maxSeverity, preparedPenaltyTotal,
      SLASHING_SUMMARY_REASON,
      preparationDigest(evidenceRecords, preparationRecords));
}

bool SlashingEvidence::sameEvidenceRecords(
    const std::vector<ValidatorRiskEvidenceRecord> &left,
    const std::vector<ValidatorRiskEvidenceRecord> &right) {
  if (left.size() != right.size()) {
    return false;
  }

  for (std::size_t index = 0; index < left.size(); ++index) {
    if (left[index].encode() != right[index].encode()) {
      return false;
    }
  }

  return true;
}

bool SlashingEvidence::samePreparationRecords(
    const std::vector<SlashingPreparationRecord> &left,
    const std::vector<SlashingPreparationRecord> &right) {
  if (left.size() != right.size()) {
    return false;
  }

  for (std::size_t index = 0; index < left.size(); ++index) {
    if (left[index].encode() != right[index].encode()) {
      return false;
    }
  }

  return true;
}

bool SlashingEvidence::sameSummary(const SlashingEvidenceSummary &left,
                                   const SlashingEvidenceSummary &right) {
  return left.encode() == right.encode();
}

} // namespace nodo::node
