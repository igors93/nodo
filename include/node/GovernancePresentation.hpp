#ifndef NODO_NODE_GOVERNANCE_PRESENTATION_HPP
#define NODO_NODE_GOVERNANCE_PRESENTATION_HPP

#include "node/GovernanceExecutor.hpp"

#include <string>
#include <string_view>

namespace nodo::node {

// CLI and RPC views over an immutable snapshot. None is an encoding.
class GovernancePresentation {
public:
  using Snapshot = GovernanceExecutor::GovernanceProposalSnapshot;

  // Only a local translation may override the title. Network data is rendered
  // from the structured action and cannot supply a label.
  static std::string proposal(const Snapshot &snapshot, std::string_view localTitle = {});
  static std::string votes(const Snapshot &snapshot);
  static std::string execution(const Snapshot &snapshot);
  static std::string outcome(const Snapshot &snapshot);
};

} // namespace nodo::node

#endif
