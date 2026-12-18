#ifndef NODO_ECONOMICS_GOVERNANCE_TRANSITION_PROOF_HPP
#define NODO_ECONOMICS_GOVERNANCE_TRANSITION_PROOF_HPP

#include "crypto/Hash256.hpp"
#include "economics/GovernanceLifecycleState.hpp"

#include <cstdint>
#include <string>

namespace nodo::economics {

/*
 * GovernanceTransitionProof produces and verifies deterministic proofs for
 * governance lifecycle state transitions.
 *
 * Security principle:
 * Proof: H("GOVERNANCE/TRANSITION-PROOF", proposal ID || transition ID || from
 * state || to state || block || actor || policy version).
 * The same inputs always produce the same proof. Changing any input field
 * changes the proof. No randomness is used.
 */
class GovernanceTransitionProof {
public:
    static crypto::Hash256 build(
        const crypto::Hash256& governanceProposalId,
        const crypto::Hash256& transitionId,
        GovernanceLifecycleState fromState,
        GovernanceLifecycleState toState,
        std::uint64_t transitionBlock,
        const std::string& actorId,
        const std::string& policyVersion
    );

    static bool verify(
        const crypto::Hash256& governanceProposalId,
        const crypto::Hash256& transitionId,
        GovernanceLifecycleState fromState,
        GovernanceLifecycleState toState,
        std::uint64_t transitionBlock,
        const std::string& actorId,
        const std::string& policyVersion,
        const crypto::Hash256& proof
    );
};

} // namespace nodo::economics

#endif
