#include "economics/TreasuryApprovalProof.hpp"
#include "serialization/CanonicalWriter.hpp"

namespace nodo::economics {

crypto::Hash256 TreasuryApprovalProof::build(
    const crypto::Hash256 &governanceProposalId,
    const crypto::Hash256 &treasuryProposalId, const crypto::Hash256 &decisionId,
    const std::string &policyVersion, std::uint64_t decidedAtBlock) {
  serialization::CanonicalWriter writer;
  writer.writeHash(governanceProposalId);
  writer.writeHash(treasuryProposalId);
  writer.writeHash(decisionId);
  writer.writeString(policyVersion);
  writer.writeUInt64(decidedAtBlock);
  return crypto::taggedHash("TREASURY/APPROVAL-PROOF", writer.bytes());
}

} // namespace nodo::economics
