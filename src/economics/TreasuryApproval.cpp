#include "economics/TreasuryApproval.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <utility>

namespace nodo::economics {

TreasuryApproval::TreasuryApproval()
    : m_approvedAtBlock(0), m_valid(false),
      m_rejectionReason("TreasuryApproval: default-constructed.") {}

TreasuryApproval::TreasuryApproval(crypto::Hash256 approvalId,
                                   crypto::Hash256 proposalId,
                                   std::uint64_t approvedAtBlock,
                                   std::string approver,
                                   crypto::Hash256 approvalProof)
    : m_approvalId(std::move(approvalId)), m_proposalId(std::move(proposalId)),
      m_approvedAtBlock(approvedAtBlock), m_approver(std::move(approver)),
      m_approvalProof(std::move(approvalProof)), m_valid(false),
      m_rejectionReason("") {
  if (m_approvalId.isZero()) {
    m_rejectionReason = "TreasuryApproval: approvalId must not be empty.";
    return;
  }
  if (m_proposalId.isZero()) {
    m_rejectionReason = "TreasuryApproval: proposalId must not be empty.";
    return;
  }
  if (m_approver.empty()) {
    m_rejectionReason = "TreasuryApproval: approver must not be empty.";
    return;
  }
  if (m_approvalProof.isZero()) {
    m_rejectionReason = "TreasuryApproval: approvalProof must not be empty.";
    return;
  }
  m_valid = true;
}

const crypto::Hash256&TreasuryApproval::approvalId() const { return m_approvalId; }
const crypto::Hash256&TreasuryApproval::proposalId() const { return m_proposalId; }
std::uint64_t TreasuryApproval::approvedAtBlock() const {
  return m_approvedAtBlock;
}
const std::string &TreasuryApproval::approver() const { return m_approver; }
const crypto::Hash256&TreasuryApproval::approvalProof() const {
  return m_approvalProof;
}
bool TreasuryApproval::isValid() const { return m_valid; }
const std::string &TreasuryApproval::rejectionReason() const {
  return m_rejectionReason;
}

std::string TreasuryApproval::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_approvalId);
  writer.writeHash(m_proposalId);
  writer.writeUInt64(m_approvedAtBlock);
  writer.writeString(m_approver);
  writer.writeHash(m_approvalProof);
  return writer.byteString();
}

crypto::Hash256 TreasuryApproval::digest() const {
  return crypto::taggedHash("ECONOMICS/TreasuryApproval", encode());
}

} // namespace nodo::economics
