#ifndef NODO_ECONOMICS_GOVERNANCE_VOTE_EVIDENCE_HPP
#define NODO_ECONOMICS_GOVERNANCE_VOTE_EVIDENCE_HPP

#include "crypto/Hash256.hpp"
#include "economics/GovernanceProposalEnvelope.hpp"
#include "economics/GovernanceVoteProof.hpp"
#include "economics/GovernanceVoteRecord.hpp"
#include "economics/GovernanceVotingPolicy.hpp"

#include <string>

namespace nodo::economics {

class GovernanceVoteEvidence {
public:
    GovernanceVoteEvidence();

    GovernanceVoteEvidence(
        crypto::Hash256 evidenceId,
        GovernanceProposalEnvelope proposalEnvelope,
        GovernanceVotingPolicy votingPolicy,
        GovernanceVoteRecord voteRecord
    );

    const crypto::Hash256& evidenceId() const;
    const GovernanceProposalEnvelope& proposalEnvelope() const;
    const GovernanceVotingPolicy& votingPolicy() const;
    const GovernanceVoteRecord& voteRecord() const;

    bool isValid() const;
    std::string rejectionReason() const;

    // Canonical bytes of every field, in declaration order.
    std::string encode() const;
    // H("ECONOMICS/GovernanceVoteEvidence", encode()).
    crypto::Hash256 digest() const;

private:
    crypto::Hash256 m_evidenceId;
    GovernanceProposalEnvelope m_proposalEnvelope;
    GovernanceVotingPolicy m_votingPolicy;
    GovernanceVoteRecord m_voteRecord;
};

} // namespace nodo::economics

#endif
