#include "node/CryptographicSlashing.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <map>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

bool votesConflict(
    const consensus::ValidatorVoteRecord& left,
    const consensus::ValidatorVoteRecord& right
) {
    return left.validatorAddress() == right.validatorAddress() &&
           left.blockIndex() == right.blockIndex() &&
           left.round() == right.round() &&
           (left.blockHash() != right.blockHash() ||
            left.previousHash() != right.previousHash() ||
            left.decision() != right.decision());
}

crypto::Hash256 conflictDigest(
    const crypto::Hash256& first,
    const crypto::Hash256& second
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(first);
    writer.writeHash(second);
    return crypto::taggedHash("AUDIT/VOTE-CONFLICT", writer.bytes());
}

// As for risk evidence: the penalties, or the evidence when none applies.
crypto::Hash256 penaltyDigest(
    const std::vector<CryptographicSlashingEvidenceRecord>& evidence,
    const std::vector<StakePenaltyRecord>& penalties
) {
    return penalties.empty()
        ? serialization::listDigest("AUDIT/CRYPTOGRAPHIC-EVIDENCE", evidence)
        : serialization::listDigest("AUDIT/STAKE-PENALTIES", penalties);
}

utils::Amount lockedStakeForValidator(
    const std::vector<LockedStakePosition>& positions,
    const std::string& validatorAddress
) {
    utils::Amount total;

    for (const LockedStakePosition& position : positions) {
        if (position.ownerAddress() == validatorAddress &&
            position.slashable()) {
            total = total + position.amount();
        }
    }

    return total;
}

utils::Amount applyBasisPoints(
    utils::Amount amount,
    std::uint32_t basisPoints
) {
    if (amount.isNegative()) {
        throw std::invalid_argument("Cannot apply penalty to negative stake.");
    }

    if (amount.isZero() || basisPoints == 0) {
        return utils::Amount();
    }

    return utils::Amount::fromRawUnits(
        (amount.rawUnits() / 10000) * static_cast<std::int64_t>(basisPoints) +
        ((amount.rawUnits() % 10000) * static_cast<std::int64_t>(basisPoints)) / 10000
    );
}

std::vector<CryptographicSlashingEvidenceRecord> buildEvidenceRecordsInternal(
    const std::vector<consensus::ValidatorVoteRecord>& votes,
    const crypto::CryptoPolicy* policy,
    const crypto::SignatureProvider* provider
) {
    std::vector<CryptographicSlashingEvidenceRecord> records;

    for (std::size_t leftIndex = 0; leftIndex < votes.size(); ++leftIndex) {
        const consensus::ValidatorVoteRecord& left = votes[leftIndex];

        if (policy != nullptr && provider != nullptr &&
            !left.verify(*policy, *provider)) {
            continue;
        }

        for (std::size_t rightIndex = leftIndex + 1; rightIndex < votes.size(); ++rightIndex) {
            const consensus::ValidatorVoteRecord& right = votes[rightIndex];

            if (policy != nullptr && provider != nullptr &&
                !right.verify(*policy, *provider)) {
                continue;
            }

            if (!votesConflict(left, right)) {
                continue;
            }

            crypto::Hash256 firstDigest = left.deterministicId();
            crypto::Hash256 secondDigest = right.deterministicId();
            if (secondDigest < firstDigest) {
                std::swap(firstDigest, secondDigest);
            }

            records.emplace_back(
                left.validatorAddress(),
                left.blockIndex(),
                left.round(),
                CryptographicSlashing::DOUBLE_VOTE_EVIDENCE_TYPE,
                CryptographicSlashing::DOUBLE_VOTE_SEVERITY_SCORE,
                CryptographicSlashing::DOUBLE_VOTE_PENALTY_BASIS_POINTS,
                firstDigest,
                secondDigest,
                CryptographicSlashing::DOUBLE_VOTE_REASON,
                conflictDigest(firstDigest, secondDigest)
            );
        }
    }

    return records;
}

} // namespace

CryptographicSlashingEvidenceRecord::CryptographicSlashingEvidenceRecord()
    : m_validatorAddress(""),
      m_blockHeight(0),
      m_round(0),
      m_evidenceType(""),
      m_severityScore(0),
      m_penaltyBasisPoints(0),
      m_firstVoteDigest(),
      m_secondVoteDigest(),
      m_reason(""),
      m_sourceEvidenceDigest() {}

CryptographicSlashingEvidenceRecord::CryptographicSlashingEvidenceRecord(
    std::string validatorAddress,
    std::uint64_t blockHeight,
    std::uint64_t round,
    std::string evidenceType,
    std::uint16_t severityScore,
    std::uint32_t penaltyBasisPoints,
    crypto::Hash256 firstVoteDigest,
    crypto::Hash256 secondVoteDigest,
    std::string reason,
    crypto::Hash256 sourceEvidenceDigest
)
    : m_validatorAddress(std::move(validatorAddress)),
      m_blockHeight(blockHeight),
      m_round(round),
      m_evidenceType(std::move(evidenceType)),
      m_severityScore(severityScore),
      m_penaltyBasisPoints(penaltyBasisPoints),
      m_firstVoteDigest(std::move(firstVoteDigest)),
      m_secondVoteDigest(std::move(secondVoteDigest)),
      m_reason(std::move(reason)),
      m_sourceEvidenceDigest(std::move(sourceEvidenceDigest)) {}

const std::string& CryptographicSlashingEvidenceRecord::validatorAddress() const { return m_validatorAddress; }
std::uint64_t CryptographicSlashingEvidenceRecord::blockHeight() const { return m_blockHeight; }
std::uint64_t CryptographicSlashingEvidenceRecord::round() const { return m_round; }
const std::string& CryptographicSlashingEvidenceRecord::evidenceType() const { return m_evidenceType; }
std::uint16_t CryptographicSlashingEvidenceRecord::severityScore() const { return m_severityScore; }
std::uint32_t CryptographicSlashingEvidenceRecord::penaltyBasisPoints() const { return m_penaltyBasisPoints; }
const crypto::Hash256& CryptographicSlashingEvidenceRecord::firstVoteDigest() const { return m_firstVoteDigest; }
const crypto::Hash256& CryptographicSlashingEvidenceRecord::secondVoteDigest() const { return m_secondVoteDigest; }
const std::string& CryptographicSlashingEvidenceRecord::reason() const { return m_reason; }
const crypto::Hash256& CryptographicSlashingEvidenceRecord::sourceEvidenceDigest() const { return m_sourceEvidenceDigest; }

bool CryptographicSlashingEvidenceRecord::isValid() const {
    return !m_validatorAddress.empty() &&
           m_blockHeight > 0 &&
           m_round > 0 &&
           m_evidenceType == CryptographicSlashing::DOUBLE_VOTE_EVIDENCE_TYPE &&
           m_severityScore > 0 &&
           m_severityScore <= 1000 &&
           m_penaltyBasisPoints > 0 &&
           m_penaltyBasisPoints <= 10000 &&
           !m_firstVoteDigest.isZero() &&
           !m_secondVoteDigest.isZero() &&
           m_firstVoteDigest != m_secondVoteDigest &&
           m_reason == CryptographicSlashing::DOUBLE_VOTE_REASON &&
           !m_sourceEvidenceDigest.isZero();
}

std::string CryptographicSlashingEvidenceRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_validatorAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_round);
  writer.writeString(m_evidenceType);
  writer.writeUInt16(m_severityScore);
  writer.writeUInt32(m_penaltyBasisPoints);
  writer.writeHash(m_firstVoteDigest);
  writer.writeHash(m_secondVoteDigest);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceEvidenceDigest);
  return writer.byteString();
}

crypto::Hash256 CryptographicSlashingEvidenceRecord::digest() const {
  return crypto::taggedHash("AUDIT/CryptographicSlashingEvidenceRecord", encode());
}

StakePenaltyRecord::StakePenaltyRecord()
    : m_validatorAddress(""),
      m_blockHeight(0),
      m_lockedStakeBefore(),
      m_penaltyAmount(),
      m_lockedStakeAfter(),
      m_evidenceCount(0),
      m_reason(""),
      m_sourceEvidenceDigest() {}

StakePenaltyRecord::StakePenaltyRecord(
    std::string validatorAddress,
    std::uint64_t blockHeight,
    utils::Amount lockedStakeBefore,
    utils::Amount penaltyAmount,
    utils::Amount lockedStakeAfter,
    std::uint64_t evidenceCount,
    std::string reason,
    crypto::Hash256 sourceEvidenceDigest
)
    : m_validatorAddress(std::move(validatorAddress)),
      m_blockHeight(blockHeight),
      m_lockedStakeBefore(lockedStakeBefore),
      m_penaltyAmount(penaltyAmount),
      m_lockedStakeAfter(lockedStakeAfter),
      m_evidenceCount(evidenceCount),
      m_reason(std::move(reason)),
      m_sourceEvidenceDigest(std::move(sourceEvidenceDigest)) {}

const std::string& StakePenaltyRecord::validatorAddress() const { return m_validatorAddress; }
std::uint64_t StakePenaltyRecord::blockHeight() const { return m_blockHeight; }
utils::Amount StakePenaltyRecord::lockedStakeBefore() const { return m_lockedStakeBefore; }
utils::Amount StakePenaltyRecord::penaltyAmount() const { return m_penaltyAmount; }
utils::Amount StakePenaltyRecord::lockedStakeAfter() const { return m_lockedStakeAfter; }
std::uint64_t StakePenaltyRecord::evidenceCount() const { return m_evidenceCount; }
const std::string& StakePenaltyRecord::reason() const { return m_reason; }
const crypto::Hash256& StakePenaltyRecord::sourceEvidenceDigest() const { return m_sourceEvidenceDigest; }

bool StakePenaltyRecord::isValid() const {
    return !m_validatorAddress.empty() &&
           m_blockHeight > 0 &&
           !m_lockedStakeBefore.isNegative() &&
           !m_penaltyAmount.isNegative() &&
           !m_lockedStakeAfter.isNegative() &&
           m_penaltyAmount <= m_lockedStakeBefore &&
           m_lockedStakeAfter == m_lockedStakeBefore - m_penaltyAmount &&
           m_evidenceCount > 0 &&
           m_reason == CryptographicSlashing::STAKE_PENALTY_REASON &&
           !m_sourceEvidenceDigest.isZero();
}

std::string StakePenaltyRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_validatorAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeInt64(m_lockedStakeBefore.rawUnits());
  writer.writeInt64(m_penaltyAmount.rawUnits());
  writer.writeInt64(m_lockedStakeAfter.rawUnits());
  writer.writeUInt64(m_evidenceCount);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceEvidenceDigest);
  return writer.byteString();
}

crypto::Hash256 StakePenaltyRecord::digest() const {
  return crypto::taggedHash("AUDIT/StakePenaltyRecord", encode());
}

CryptographicSlashingSummary::CryptographicSlashingSummary()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_evidenceCount(0),
      m_slashableEvidenceCount(0),
      m_maxSeverityScore(0),
      m_penaltyTotal(),
      m_reason(CryptographicSlashing::NOT_EVALUATED_REASON),
      m_sourcePenaltyDigest() {}

CryptographicSlashingSummary::CryptographicSlashingSummary(
    std::string status,
    std::uint64_t blockHeight,
    std::uint64_t evidenceCount,
    std::uint64_t slashableEvidenceCount,
    std::uint16_t maxSeverityScore,
    utils::Amount penaltyTotal,
    std::string reason,
    crypto::Hash256 sourcePenaltyDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_evidenceCount(evidenceCount),
      m_slashableEvidenceCount(slashableEvidenceCount),
      m_maxSeverityScore(maxSeverityScore),
      m_penaltyTotal(penaltyTotal),
      m_reason(std::move(reason)),
      m_sourcePenaltyDigest(std::move(sourcePenaltyDigest)) {}

CryptographicSlashingSummary CryptographicSlashingSummary::notEvaluated() {
    return CryptographicSlashingSummary();
}

const std::string& CryptographicSlashingSummary::status() const { return m_status; }
std::uint64_t CryptographicSlashingSummary::blockHeight() const { return m_blockHeight; }
std::uint64_t CryptographicSlashingSummary::evidenceCount() const { return m_evidenceCount; }
std::uint64_t CryptographicSlashingSummary::slashableEvidenceCount() const { return m_slashableEvidenceCount; }
std::uint16_t CryptographicSlashingSummary::maxSeverityScore() const { return m_maxSeverityScore; }
utils::Amount CryptographicSlashingSummary::penaltyTotal() const { return m_penaltyTotal; }
const std::string& CryptographicSlashingSummary::reason() const { return m_reason; }
const crypto::Hash256& CryptographicSlashingSummary::sourcePenaltyDigest() const { return m_sourcePenaltyDigest; }

bool CryptographicSlashingSummary::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool CryptographicSlashingSummary::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_blockHeight == 0 &&
               m_evidenceCount == 0 &&
               m_slashableEvidenceCount == 0 &&
               m_maxSeverityScore == 0 &&
               m_penaltyTotal.isZero() &&
               m_reason == CryptographicSlashing::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" ||
        m_blockHeight == 0 ||
        m_slashableEvidenceCount > m_evidenceCount ||
        m_maxSeverityScore > 1000 ||
        m_penaltyTotal.isNegative() ||
        m_reason != CryptographicSlashing::SLASHING_SUMMARY_REASON) {
        return false;
    }

    if (m_evidenceCount == 0) {
        return m_slashableEvidenceCount == 0 &&
            m_maxSeverityScore == 0 &&
            m_penaltyTotal.isZero() &&
            m_sourcePenaltyDigest == penaltyDigest({}, {});
    }

    return !m_sourcePenaltyDigest.isZero();
}

std::string CryptographicSlashingSummary::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_evidenceCount);
  writer.writeUInt64(m_slashableEvidenceCount);
  writer.writeUInt16(m_maxSeverityScore);
  writer.writeInt64(m_penaltyTotal.rawUnits());
  writer.writeString(m_reason);
  writer.writeHash(m_sourcePenaltyDigest);
  return writer.byteString();
}

crypto::Hash256 CryptographicSlashingSummary::digest() const {
  return crypto::taggedHash("AUDIT/CryptographicSlashingSummary", encode());
}

std::vector<CryptographicSlashingEvidenceRecord> CryptographicSlashing::buildEvidenceRecords(
    const std::vector<consensus::ValidatorVoteRecord>& votes,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) {
    return buildEvidenceRecordsInternal(
        votes,
        &policy,
        &provider
    );
}

std::vector<CryptographicSlashingEvidenceRecord> CryptographicSlashing::buildEvidenceRecordsFromCertifiedVotes(
    const std::vector<consensus::ValidatorVoteRecord>& votes
) {
    return buildEvidenceRecordsInternal(
        votes,
        nullptr,
        nullptr
    );
}

std::vector<StakePenaltyRecord> CryptographicSlashing::buildStakePenaltyRecords(
    const std::vector<CryptographicSlashingEvidenceRecord>& evidenceRecords,
    const std::vector<LockedStakePosition>& lockedStakePositions
) {
    std::map<std::string, std::vector<CryptographicSlashingEvidenceRecord>> byValidator;

    for (const CryptographicSlashingEvidenceRecord& record : evidenceRecords) {
        if (!record.isValid()) {
            throw std::invalid_argument("Cannot build stake penalty from invalid cryptographic evidence.");
        }
        byValidator[record.validatorAddress()].push_back(record);
    }

    std::vector<StakePenaltyRecord> penalties;

    for (const auto& entry : byValidator) {
        const std::string& validatorAddress = entry.first;
        const std::vector<CryptographicSlashingEvidenceRecord>& records = entry.second;

        std::uint64_t blockHeight = 0;
        std::uint32_t maxPenaltyBasisPoints = 0;

        for (const CryptographicSlashingEvidenceRecord& record : records) {
            blockHeight = std::max(blockHeight, record.blockHeight());
            maxPenaltyBasisPoints = std::max(maxPenaltyBasisPoints, record.penaltyBasisPoints());
        }

        const utils::Amount lockedStake =
            lockedStakeForValidator(
                lockedStakePositions,
                validatorAddress
            );

        const utils::Amount penalty =
            applyBasisPoints(
                lockedStake,
                maxPenaltyBasisPoints
            );

        if (penalty.isZero()) {
            continue;
        }

        penalties.emplace_back(
            validatorAddress,
            blockHeight,
            lockedStake,
            penalty,
            lockedStake - penalty,
            static_cast<std::uint64_t>(records.size()),
            STAKE_PENALTY_REASON,
            serialization::listDigest("AUDIT/CRYPTOGRAPHIC-EVIDENCE", records)
        );
    }

    return penalties;
}

CryptographicSlashingSummary CryptographicSlashing::buildSummary(
    std::uint64_t blockHeight,
    const std::vector<CryptographicSlashingEvidenceRecord>& evidenceRecords,
    const std::vector<StakePenaltyRecord>& penaltyRecords
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Cannot build cryptographic slashing summary at genesis height.");
    }

    std::uint64_t slashableCount = 0;
    std::uint16_t maxSeverity = 0;

    for (const CryptographicSlashingEvidenceRecord& record : evidenceRecords) {
        if (!record.isValid()) {
            throw std::invalid_argument("Cannot summarize invalid cryptographic slashing evidence.");
        }
        ++slashableCount;
        maxSeverity = std::max(maxSeverity, record.severityScore());
    }

    utils::Amount penaltyTotal;

    for (const StakePenaltyRecord& penalty : penaltyRecords) {
        if (!penalty.isValid()) {
            throw std::invalid_argument("Cannot summarize invalid stake penalty record.");
        }
        penaltyTotal = penaltyTotal + penalty.penaltyAmount();
    }

    return CryptographicSlashingSummary(
        "ACTIVE",
        blockHeight,
        static_cast<std::uint64_t>(evidenceRecords.size()),
        slashableCount,
        maxSeverity,
        penaltyTotal,
        SLASHING_SUMMARY_REASON,
        penaltyDigest(evidenceRecords, penaltyRecords)
    );
}

bool CryptographicSlashing::sameEvidenceRecords(
    const std::vector<CryptographicSlashingEvidenceRecord>& left,
    const std::vector<CryptographicSlashingEvidenceRecord>& right
) {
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

bool CryptographicSlashing::sameStakePenaltyRecords(
    const std::vector<StakePenaltyRecord>& left,
    const std::vector<StakePenaltyRecord>& right
) {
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

bool CryptographicSlashing::sameSummary(
    const CryptographicSlashingSummary& left,
    const CryptographicSlashingSummary& right
) {
    return left.encode() == right.encode();
}

} // namespace nodo::node
