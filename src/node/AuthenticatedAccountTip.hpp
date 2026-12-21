#pragma once

#include "FinalizationTransaction.hpp"
#include "storage/PersistedTipState.hpp"

namespace nodo::node {

// Only a successful protocol transition or an authenticated restart may
// authorize a projection. A public store write cannot confer this authority.
class AuthenticatedAccountTip final {
  friend class RuntimeStateLoader;
  friend class RuntimeAccountStateBuilder;
  friend FinalizedBlockStoreResult finalization::publish(
      const NodeDataDirectoryConfig &, NodeRuntime &, const NodeRuntimeManifest &,
      std::int64_t, const std::vector<std::string> &, const finalization::AlarmResolution *);

  static void bind(NodeRuntime &runtime, const storage::PersistedTipState &state);
  static std::optional<core::AccountStateView> read(const config::GenesisConfig &genesis,
                                                     const core::Blockchain &chain);
};

} // namespace nodo::node
