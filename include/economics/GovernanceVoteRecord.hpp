#ifndef NODO_ECONOMICS_GOVERNANCE_VOTE_RECORD_HPP
#define NODO_ECONOMICS_GOVERNANCE_VOTE_RECORD_HPP

#include "crypto/Hash256.hpp"
#include "economics/GovernanceVotingPolicy.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>

namespace nodo::economics {

enum class GovernanceVoteChoice {
    YES,
    NO,
    ABSTAIN
};

std::string governanceVoteChoiceToString(GovernanceVoteChoice choice);
bool governanceVoteChoiceFromString(
    const std::string& value,
    GovernanceVoteChoice& out
);

class GovernanceVoteRecord {
public:
    GovernanceVoteRecord();

    GovernanceVoteRecord(
        crypto::Hash256 voteId,
        crypto::Hash256 governanceProposalId,
        std::string voterId,
        GovernanceVoteChoice voteChoice,
        utils::Amount votingPower,
        std::uint64_t castAtBlock,
        std::string votingPowerSource,
        crypto::Hash256 voteProof,
        std::string policyVersion
    );

    const crypto::Hash256& voteId() const;
    const crypto::Hash256& governanceProposalId() const;
    const std::string& voterId() const;
    GovernanceVoteChoice voteChoice() const;
    utils::Amount votingPower() const;
    std::uint64_t castAtBlock() const;
    const std::string& votingPowerSource() const;
    const crypto::Hash256& voteProof() const;
    const std::string& policyVersion() const;

    bool isValid() const;
    std::string rejectionReason() const;

    bool isValidUnderPolicy(const GovernanceVotingPolicy& policy) const;
    std::string policyRejectionReason(const GovernanceVotingPolicy& policy) const;

    // Canonical bytes of every field, in declaration order.
    std::string encode() const;
    // H("ECONOMICS/GovernanceVoteRecord", encode()).
    crypto::Hash256 digest() const;

private:
    crypto::Hash256 m_voteId;
    crypto::Hash256 m_governanceProposalId;
    std::string m_voterId;
    GovernanceVoteChoice m_voteChoice;
    utils::Amount m_votingPower;
    std::uint64_t m_castAtBlock;
    std::string m_votingPowerSource;
    crypto::Hash256 m_voteProof;
    std::string m_policyVersion;
};

} // namespace nodo::economics

#endif
