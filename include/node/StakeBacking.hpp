#pragma once

#include "node/ProtocolTransactionDomainExecutor.hpp"

namespace nodo::node {

// The economic registry is a projection. Only funded, unspent principal
// can be assigned to it. Consensus snapshots retain their epoch identities.
class StakeBacking {
public:
  static StakingRegistry initial(const config::GenesisConfig &genesis,
                                 const core::ValidatorRegistry &validators);

  static void verify(const core::AccountStateView &accounts,
                     const ProtocolExecutionState &state, std::uint64_t height,
                     const config::GenesisConfig *genesis = nullptr);
  static void verifySelection(const ProtocolExecutionState &state,
                              const core::ValidatorRegistry &selection,
                              std::uint64_t votingHeight);

  static void verifyWindow(const ProtocolExecutionState &state,
                           const core::ValidatorSetHistory &history,
                           const config::GenesisConfig &genesis);
  static bool hasVoted(const StakingRegistry &staking, const GovernanceExecutor &governance,
                       const crypto::Hash256 &proposal, const std::string &key);
  static void verifyGovernance(const ProtocolExecutionState &state);

  static void requireWithdrawalCoverage(const StakingRegistry &staking,
                                         const core::ValidatorSetHistory &history,
                                         const std::string &validator,
                                         utils::Amount amount, std::uint64_t height);
};

} // namespace nodo::node
