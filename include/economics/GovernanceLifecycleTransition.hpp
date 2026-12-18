#ifndef NODO_ECONOMICS_GOVERNANCE_LIFECYCLE_TRANSITION_HPP
#define NODO_ECONOMICS_GOVERNANCE_LIFECYCLE_TRANSITION_HPP

#include "crypto/Hash256.hpp"
#include "economics/GovernanceLifecycleState.hpp"

#include <cstdint>
#include <string>

namespace nodo::economics {

/*
 * GovernanceLifecycleTransition records a single verified state transition in
 * a governance lifecycle. The transitionProof binds all fields deterministically
 * so that any node can verify the transition without trusting stored state.
 */
class GovernanceLifecycleTransition {
public:
    GovernanceLifecycleTransition();

    GovernanceLifecycleTransition(
        crypto::Hash256 transitionId,
        crypto::Hash256 governanceProposalId,
        GovernanceLifecycleState fromState,
        GovernanceLifecycleState toState,
        std::uint64_t transitionBlock,
        std::string actorId,
        std::string reason,
        crypto::Hash256 transitionProof,
        std::string policyVersion
    );

    const crypto::Hash256& transitionId() const;
    const crypto::Hash256& governanceProposalId() const;
    GovernanceLifecycleState fromState() const;
    GovernanceLifecycleState toState() const;
    std::uint64_t transitionBlock() const;
    const std::string& actorId() const;
    const std::string& reason() const;
    const crypto::Hash256& transitionProof() const;
    const std::string& policyVersion() const;

    bool isValid() const;
    const std::string& rejectionReason() const;

  // Canonical bytes of every field, in declaration order.
  std::string encode() const;
  // H("ECONOMICS/GovernanceLifecycleTransition", encode()).
  crypto::Hash256 digest() const;

private:
    crypto::Hash256 m_transitionId;
    crypto::Hash256 m_governanceProposalId;
    GovernanceLifecycleState m_fromState;
    GovernanceLifecycleState m_toState;
    std::uint64_t m_transitionBlock;
    std::string m_actorId;
    std::string m_reason;
    crypto::Hash256 m_transitionProof;
    std::string m_policyVersion;
    bool m_valid;
    std::string m_rejectionReason;
};

} // namespace nodo::economics

#endif
