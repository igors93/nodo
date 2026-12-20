#ifndef NODO_NODE_PROTOCOL_TRANSACTION_DOMAIN_EXECUTOR_HPP
#define NODO_NODE_PROTOCOL_TRANSACTION_DOMAIN_EXECUTOR_HPP

#include "config/NetworkParameters.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"
#include "core/StateDomains.hpp"
#include "core/TransactionExecutionContext.hpp"
#include "core/ValidatorRegistry.hpp"
#include "economics/BurnHistory.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/StakingRegistry.hpp"
#include "node/MonetaryLots.hpp"
#include "utils/Amount.hpp"

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace nodo::node {

struct EncodedProtocolState;

// Copies share their contents, so each one is an overlay that stores only
// the entries it changes.
struct ProtocolExecutionState {
  GovernanceExecutor governance;
  core::ValidatorRegistry validators;
  consensus::ValidatorPenaltyLedger penaltyLedger;
  StakingRegistry staking;
  utils::Amount supply;
  economics::BurnHistory burns;
  // The last version that was encoded. Domains that still share their
  // storage with it keep their bytes and hash. See encodeChangedDomains().
  std::shared_ptr<const EncodedProtocolState> encoded;
  MonetaryLots lots{};

  // Uses the already encoded version only while its governance roots match.
  crypto::Hash256 governanceDigest() const;
};

core::TransactionDomainExecutorFactory makeProtocolDomainExecutorFactory(
    ProtocolExecutionState initialState,
    core::ValidatorSetHistory validatorSetHistory,
    config::NetworkParameters networkParameters,
    crypto::Hash256 genesisId,
    std::shared_ptr<ProtocolExecutionState> resultTracker);

std::map<std::string, std::string>
protocolExecutionDomains(const ProtocolExecutionState &state);

// The same commitment input. Encodes and hashes only the domains that differ
// from state.encoded, then records this version there.
const core::StateDomains &encodeChangedDomains(ProtocolExecutionState &state);

using DomainTrees = std::map<std::string, core::DomainTree>;
const DomainTrees &executionTrees(ProtocolExecutionState &state);
ProtocolExecutionState restoreExecutionTrees(
    const core::AccountStateView &accounts, const DomainTrees &trees,
    const std::map<std::string, std::string> &summaries);

} // namespace nodo::node

#endif
