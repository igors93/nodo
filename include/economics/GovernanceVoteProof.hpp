#ifndef NODO_ECONOMICS_GOVERNANCE_VOTE_PROOF_HPP
#define NODO_ECONOMICS_GOVERNANCE_VOTE_PROOF_HPP

#include "crypto/Hash256.hpp"
#include "economics/GovernanceVoteRecord.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>

namespace nodo::economics {

class GovernanceVoteProof {
public:
    // H("GOVERNANCE/VOTE-PROOF", proposal ID || voter || choice || power ||
    // block || policy version).
    static crypto::Hash256 build(
        const crypto::Hash256& proposalId,
        const std::string& voterId,
        GovernanceVoteChoice choice,
        utils::Amount votingPower,
        std::uint64_t castAtBlock,
        const std::string& policyVersion
    );

    static crypto::Hash256 buildFromRecord(const GovernanceVoteRecord& record);
    static crypto::Hash256 build(const GovernanceVoteRecord& record);
    static bool verify(const GovernanceVoteRecord& record);
};

} // namespace nodo::economics

#endif
