#include "economics/GovernanceTransitionProof.hpp"

#include "serialization/CanonicalWriter.hpp"

namespace nodo::economics {

crypto::Hash256 GovernanceTransitionProof::build(
    const crypto::Hash256& governanceProposalId,
    const crypto::Hash256& transitionId,
    GovernanceLifecycleState fromState,
    GovernanceLifecycleState toState,
    std::uint64_t transitionBlock,
    const std::string& actorId,
    const std::string& policyVersion
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(governanceProposalId);
    writer.writeHash(transitionId);
    writer.writeUInt8(static_cast<std::uint8_t>(fromState));
    writer.writeUInt8(static_cast<std::uint8_t>(toState));
    writer.writeUInt64(transitionBlock);
    writer.writeString(actorId);
    writer.writeString(policyVersion);
    return crypto::taggedHash("GOVERNANCE/TRANSITION-PROOF", writer.bytes());
}

bool GovernanceTransitionProof::verify(
    const crypto::Hash256& governanceProposalId,
    const crypto::Hash256& transitionId,
    GovernanceLifecycleState fromState,
    GovernanceLifecycleState toState,
    std::uint64_t transitionBlock,
    const std::string& actorId,
    const std::string& policyVersion,
    const crypto::Hash256& proof
) {
    return proof == build(
        governanceProposalId,
        transitionId,
        fromState,
        toState,
        transitionBlock,
        actorId,
        policyVersion
    );
}

} // namespace nodo::economics
