#ifndef NODO_ECONOMICS_TREASURY_APPROVAL_PROOF_HPP
#define NODO_ECONOMICS_TREASURY_APPROVAL_PROOF_HPP

#include "crypto/Hash256.hpp"
#include <cstdint>
#include <string>

namespace nodo::economics {

/*
 * TreasuryApprovalProof produces a deterministic proof from
 * the governance approval context: governance proposal ID, treasury proposal
 * ID, decision ID, policy version, and the block at which the decision
 * was made.
 *
 * Security principle:
 * The proof is computed deterministically from verifiable inputs. Any node
 * holding the same governance context can reproduce the proof and compare
 * it against the stored TreasuryApproval.approvalProof. A mismatch means
 * the approval was not produced by GovernanceApprovalBridge.
 *
 * Proof: H("TREASURY/APPROVAL-PROOF", governance proposal ID || treasury
 * proposal ID || decision ID || policy version || decision block).
 */
class TreasuryApprovalProof {
public:
    static crypto::Hash256 build(
        const crypto::Hash256& governanceProposalId,
        const crypto::Hash256& treasuryProposalId,
        const crypto::Hash256& decisionId,
        const std::string& policyVersion,
        std::uint64_t decidedAtBlock
    );
};

} // namespace nodo::economics

#endif
