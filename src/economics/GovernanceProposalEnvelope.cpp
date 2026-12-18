#include "economics/GovernanceProposalEnvelope.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <utility>

namespace nodo::economics {

GovernanceProposalEnvelope::GovernanceProposalEnvelope()
    : m_submittedAtBlock(0),
      m_valid(false),
      m_rejectionReason("GovernanceProposalEnvelope: default-constructed.") {}

GovernanceProposalEnvelope::GovernanceProposalEnvelope(
    crypto::Hash256 governanceProposalId,
    std::string proposalType,
    TreasuryProposal treasuryProposal,
    std::uint64_t submittedAtBlock,
    std::string submittedBy,
    std::string governancePolicyVersion,
    crypto::Hash256 summaryHash
)
    : m_governanceProposalId(std::move(governanceProposalId)),
      m_proposalType(std::move(proposalType)),
      m_treasuryProposal(std::move(treasuryProposal)),
      m_submittedAtBlock(submittedAtBlock),
      m_submittedBy(std::move(submittedBy)),
      m_governancePolicyVersion(std::move(governancePolicyVersion)),
      m_summaryHash(std::move(summaryHash)),
      m_valid(false),
      m_rejectionReason("")
{
    if (m_governanceProposalId.isZero()) {
        m_rejectionReason = "GovernanceProposalEnvelope: governanceProposalId must not be empty.";
        return;
    }
    if (m_proposalType.empty()) {
        m_rejectionReason = "GovernanceProposalEnvelope: proposalType must not be empty.";
        return;
    }
    if (!m_treasuryProposal.isValid()) {
        m_rejectionReason = "GovernanceProposalEnvelope: treasuryProposal is invalid: " +
                            m_treasuryProposal.rejectionReason();
        return;
    }
    if (m_submittedBy.empty()) {
        m_rejectionReason = "GovernanceProposalEnvelope: submittedBy must not be empty.";
        return;
    }
    if (m_governancePolicyVersion.empty()) {
        m_rejectionReason = "GovernanceProposalEnvelope: governancePolicyVersion must not be empty.";
        return;
    }
    if (m_summaryHash.isZero()) {
        m_rejectionReason = "GovernanceProposalEnvelope: summaryHash must not be empty.";
        return;
    }
    m_valid = true;
}

const crypto::Hash256& GovernanceProposalEnvelope::governanceProposalId() const {
    return m_governanceProposalId;
}
const std::string& GovernanceProposalEnvelope::proposalType() const { return m_proposalType; }
const TreasuryProposal& GovernanceProposalEnvelope::treasuryProposal() const {
    return m_treasuryProposal;
}
std::uint64_t GovernanceProposalEnvelope::submittedAtBlock() const { return m_submittedAtBlock; }
const std::string& GovernanceProposalEnvelope::submittedBy() const { return m_submittedBy; }
const std::string& GovernanceProposalEnvelope::governancePolicyVersion() const {
    return m_governancePolicyVersion;
}
const crypto::Hash256& GovernanceProposalEnvelope::summaryHash() const { return m_summaryHash; }
bool GovernanceProposalEnvelope::isValid() const { return m_valid; }
const std::string& GovernanceProposalEnvelope::rejectionReason() const {
    return m_rejectionReason;
}

std::string GovernanceProposalEnvelope::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_governanceProposalId);
  writer.writeString(m_proposalType);
  writer.writeString(m_treasuryProposal.encode());
  writer.writeUInt64(m_submittedAtBlock);
  writer.writeString(m_submittedBy);
  writer.writeString(m_governancePolicyVersion);
  writer.writeHash(m_summaryHash);
  return writer.byteString();
}

crypto::Hash256 GovernanceProposalEnvelope::digest() const {
  return crypto::taggedHash("ECONOMICS/GovernanceProposalEnvelope", encode());
}

} // namespace nodo::economics
