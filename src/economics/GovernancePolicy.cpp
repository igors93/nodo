#include "economics/GovernancePolicy.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <utility>

namespace nodo::economics {

GovernancePolicy::GovernancePolicy()
    : m_reviewPeriodBlocks(0),
      m_decisionTimelockBlocks(0),
      m_requireDecisionProof(false),
      m_allowEmergencyApproval(false),
      m_valid(false),
      m_rejectionReason("GovernancePolicy: default-constructed.") {}

GovernancePolicy::GovernancePolicy(
    std::string policyVersion,
    std::uint64_t reviewPeriodBlocks,
    std::uint64_t decisionTimelockBlocks,
    bool requireDecisionProof,
    bool allowEmergencyApproval
)
    : m_policyVersion(std::move(policyVersion)),
      m_reviewPeriodBlocks(reviewPeriodBlocks),
      m_decisionTimelockBlocks(decisionTimelockBlocks),
      m_requireDecisionProof(requireDecisionProof),
      m_allowEmergencyApproval(allowEmergencyApproval),
      m_valid(false),
      m_rejectionReason("")
{
    if (m_policyVersion.empty()) {
        m_rejectionReason = "GovernancePolicy: policyVersion must not be empty.";
        return;
    }
    m_valid = true;
}

const std::string& GovernancePolicy::policyVersion() const { return m_policyVersion; }
std::uint64_t GovernancePolicy::reviewPeriodBlocks() const { return m_reviewPeriodBlocks; }
std::uint64_t GovernancePolicy::decisionTimelockBlocks() const { return m_decisionTimelockBlocks; }
bool GovernancePolicy::requireDecisionProof() const { return m_requireDecisionProof; }
bool GovernancePolicy::allowEmergencyApproval() const { return m_allowEmergencyApproval; }
bool GovernancePolicy::isValid() const { return m_valid; }
const std::string& GovernancePolicy::rejectionReason() const { return m_rejectionReason; }

std::string GovernancePolicy::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_policyVersion);
  writer.writeUInt64(m_reviewPeriodBlocks);
  writer.writeUInt64(m_decisionTimelockBlocks);
  writer.writeBool(m_requireDecisionProof);
  writer.writeBool(m_allowEmergencyApproval);
  return writer.byteString();
}

crypto::Hash256 GovernancePolicy::digest() const {
  return crypto::taggedHash("ECONOMICS/GovernancePolicy", encode());
}

} // namespace nodo::economics
