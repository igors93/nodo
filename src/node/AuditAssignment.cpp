#include "node/AuditAssignment.hpp"

#include "serialization/ObjectCodec.hpp"

#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

std::string auditAssignmentTargetTypeToString(AuditAssignmentTargetType type) {
    switch (type) {
        case AuditAssignmentTargetType::BLOCK_ARTIFACT:        return "BLOCK_ARTIFACT";
        case AuditAssignmentTargetType::TREASURY_SECTION:      return "TREASURY_SECTION";
        case AuditAssignmentTargetType::GOVERNANCE_LIFECYCLE:  return "GOVERNANCE_LIFECYCLE";
        case AuditAssignmentTargetType::VALIDATOR_STATE:       return "VALIDATOR_STATE";
        default:                                                return "UNKNOWN";
    }
}

AuditAssignment::AuditAssignment()
    : m_blockHeight(0),
      m_epoch(0),
      m_targetType(AuditAssignmentTargetType::BLOCK_ARTIFACT),
      m_valid(false),
      m_rejectionReason("AuditAssignment: default-constructed.") {}

AuditAssignment::AuditAssignment(
    std::uint64_t blockHeight,
    std::uint64_t epoch,
    AuditAssignmentTargetType targetType,
    crypto::Hash256 targetId,
    std::string validatorAddress,
    crypto::Hash256 sourceSeedDigest,
    crypto::Hash256 assignmentProof
)
    : m_blockHeight(blockHeight),
      m_epoch(epoch),
      m_targetType(targetType),
      m_targetId(targetId),
      m_validatorAddress(std::move(validatorAddress)),
      m_sourceSeedDigest(sourceSeedDigest),
      m_assignmentProof(assignmentProof),
      m_valid(false),
      m_rejectionReason("")
{
    if (m_targetId.isZero()) {
        m_rejectionReason = "AuditAssignment: targetId must not be empty.";
        return;
    }
    if (m_validatorAddress.empty()) {
        m_rejectionReason = "AuditAssignment: validatorAddress must not be empty.";
        return;
    }
    if (m_sourceSeedDigest.isZero()) {
        m_rejectionReason = "AuditAssignment: sourceSeedDigest must not be empty.";
        return;
    }
    if (m_assignmentProof.isZero()) {
        m_rejectionReason = "AuditAssignment: assignmentProof must not be empty.";
        return;
    }

    const crypto::Hash256 expectedProof = AuditAssignmentCalculator::buildAssignmentProof(
        m_sourceSeedDigest,
        m_blockHeight,
        m_epoch,
        m_targetType,
        m_targetId,
        m_validatorAddress
    );
    if (m_assignmentProof != expectedProof) {
        m_rejectionReason = "AuditAssignment: assignmentProof does not match fields.";
        return;
    }

    m_valid = true;
}

std::uint64_t AuditAssignment::blockHeight() const { return m_blockHeight; }
std::uint64_t AuditAssignment::epoch() const { return m_epoch; }
AuditAssignmentTargetType AuditAssignment::targetType() const { return m_targetType; }
const crypto::Hash256 &AuditAssignment::targetId() const { return m_targetId; }
const std::string& AuditAssignment::validatorAddress() const { return m_validatorAddress; }
const crypto::Hash256 &AuditAssignment::sourceSeedDigest() const { return m_sourceSeedDigest; }
const crypto::Hash256 &AuditAssignment::assignmentProof() const { return m_assignmentProof; }
bool AuditAssignment::isValid() const { return m_valid; }
const std::string& AuditAssignment::rejectionReason() const { return m_rejectionReason; }

std::string AuditAssignment::serialize() const {
    std::ostringstream oss;
    oss << "AuditAssignment{"
        << "blockHeight=" << m_blockHeight
        << ";epoch=" << m_epoch
        << ";targetType=" << auditAssignmentTargetTypeToString(m_targetType)
        << ";targetId=" << m_targetId.toHex()
        << ";validatorAddress=" << m_validatorAddress
        << ";sourceSeedDigest=" << m_sourceSeedDigest.toHex()
        << ";assignmentProof=" << m_assignmentProof.toHex()
        << "}";
    return oss.str();
}

crypto::Hash256 AuditAssignmentCalculator::buildAssignmentProof(
    const crypto::Hash256& sourceSeedDigest,
    std::uint64_t blockHeight,
    std::uint64_t epoch,
    AuditAssignmentTargetType targetType,
    const crypto::Hash256& targetId,
    const std::string& validatorAddress
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(sourceSeedDigest);
    writer.writeUInt64(blockHeight);
    writer.writeUInt64(epoch);
    writer.writeUInt8(static_cast<std::uint8_t>(targetType));
    writer.writeHash(targetId);
    serialization::writeAccount(writer, validatorAddress);
    return crypto::taggedHash("AUDIT-ASSIGNMENT", writer.byteString());
}

std::string AuditAssignmentCalculator::selectValidator(
    const crypto::Hash256& sourceSeedDigest,
    const crypto::Hash256& targetId,
    const std::vector<std::string>& validatorAddresses
) {
    if (validatorAddresses.empty()) {
        return "";
    }
    // The lowest H("AUDIT-TICKET", seed || target || validator) is selected, so
    // every node picks the same validator whatever its platform or list order.
    std::optional<crypto::Hash256> lowest;
    std::string selected;
    for (const std::string& address : validatorAddresses) {
        serialization::CanonicalWriter writer;
        writer.writeHash(sourceSeedDigest);
        writer.writeHash(targetId);
        serialization::writeAccount(writer, address);
        const crypto::Hash256 ticket =
            crypto::taggedHash("AUDIT-TICKET", writer.byteString());
        if (!lowest.has_value() || ticket < *lowest) {
            lowest = ticket;
            selected = address;
        }
    }
    return selected;
}

AuditAssignment AuditAssignmentCalculator::buildAssignment(
    std::uint64_t blockHeight,
    std::uint64_t epoch,
    AuditAssignmentTargetType targetType,
    const crypto::Hash256& targetId,
    const crypto::Hash256& sourceSeedDigest,
    const std::vector<std::string>& validatorAddresses
) {
    if (validatorAddresses.empty()) {
        // Return a default-constructed (invalid) assignment rather than throwing,
        // so callers can detect the failure without exception handling.
        return AuditAssignment();
    }

    const std::string validatorAddress = selectValidator(
        sourceSeedDigest, targetId, validatorAddresses
    );

    return AuditAssignment(
        blockHeight,
        epoch,
        targetType,
        targetId,
        validatorAddress,
        sourceSeedDigest,
        buildAssignmentProof(
            sourceSeedDigest, blockHeight, epoch, targetType, targetId,
            validatorAddress
        )
    );
}

} // namespace nodo::node
