#ifndef NODO_NODE_AUTHENTICATED_REPLAY_BASE_HPP
#define NODO_NODE_AUTHENTICATED_REPLAY_BASE_HPP

#include "node/history/CheckpointBootstrap.hpp"

#include <memory>

namespace nodo::node {

class NodeDataDirectoryConfig;
class NodeRuntimeManifest;
class NodeRuntimeConfig;

// Only the checkpoint verifier can supply the state from which a partial
// chain is replayed. Runtime copies share this immutable starting version.
class AuthenticatedReplayBase final
    : public std::enable_shared_from_this<AuthenticatedReplayBase> {
public:
  using Ptr = std::shared_ptr<const AuthenticatedReplayBase>;

  static Ptr verify(const config::GenesisConfig &genesis,
                    const TrustedCheckpointAnchor &anchor,
                    const FinalizedStateCheckpoint &checkpoint,
                    const std::vector<unsigned char> &snapshot,
                    std::int64_t now);

  // Install into an initialized genesis directory under the history lock.
  // The caller supplies the out-of-band pin and the local acceptance time.
  static NodeRuntime install(const NodeDataDirectoryConfig &directory,
                             const NodeRuntimeConfig &config,
                             const TrustedCheckpointAnchor &anchor,
                             const FinalizedStateCheckpoint &checkpoint,
                             const std::vector<unsigned char> &snapshot,
                             std::int64_t now);
  static Ptr load(const NodeDataDirectoryConfig &directory,
                  const config::GenesisConfig &genesis,
                  const NodeRuntimeManifest &manifest);
  NodeRuntime start(const NodeRuntimeConfig &config) const;
  void bind(const config::GenesisConfig &genesis, core::Blockchain &chain) const;
  void requireMatch(const config::GenesisConfig &genesis,
                    const core::Block &base) const;

  const FinalizedStateCheckpoint &checkpoint() const { return m_checkpoint; }
  const ProtocolReplayState &state() const { return m_state; }
  std::int64_t acceptedAt() const { return m_acceptedAt; }

private:
  AuthenticatedReplayBase(const FinalizedStateCheckpoint &checkpoint,
                          ProtocolReplayState state, std::int64_t acceptedAt);
  const FinalizedStateCheckpoint m_checkpoint;
  const ProtocolReplayState m_state;
  const std::int64_t m_acceptedAt;
};

} // namespace nodo::node

#endif
