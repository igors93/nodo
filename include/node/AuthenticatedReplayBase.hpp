#ifndef NODO_NODE_AUTHENTICATED_REPLAY_BASE_HPP
#define NODO_NODE_AUTHENTICATED_REPLAY_BASE_HPP

#include "core/AuthenticatedCheckpointHeader.hpp"
#include "node/history/CheckpointBootstrap.hpp"

#include <memory>
#include <span>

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
                    std::int64_t now, const core::BlockHeader &blockHeader);

  // Reproduce the local confirmed tip from this pin, reading one body
  // and finality record at a time. Does not change retention or storage.
  static Ptr verifyRecovery(const NodeRuntime &runtime,
                            const TrustedCheckpointAnchor &anchor,
                            const FinalizedStateCheckpoint &checkpoint,
                            const std::vector<unsigned char> &snapshot,
                            std::int64_t now);
  const EpochCheckpoint &epoch() const { return *m_epoch; }
  const ArchiveFrontier &archive() const { return m_archive; }

  // Install into an initialized genesis directory under the history lock.
  // The caller supplies the out-of-band pin and the local acceptance time.
  static NodeRuntime install(const NodeDataDirectoryConfig &directory,
                             const NodeRuntimeConfig &config,
                             const TrustedCheckpointAnchor &anchor,
                             const FinalizedStateCheckpoint &checkpoint,
                             const std::vector<unsigned char> &snapshot,
                             std::int64_t now, const core::BlockHeader &blockHeader,
                             std::span<const BootstrapFinalizedBlock> suffix = {});
  static Ptr load(const NodeDataDirectoryConfig &directory,
                  const config::GenesisConfig &genesis,
                  const NodeRuntimeManifest &manifest);
  NodeRuntime start(const NodeRuntimeConfig &config) const;
  core::AuthenticatedCheckpointHeader header() const;
  void requireMatch(const config::GenesisConfig &genesis,
                    const core::Blockchain &chain) const;

  const crypto::Hash256 &checkpointId() const { return m_checkpointId; }
  // The public checkpoint ID deliberately excludes the signer subset.
  // Pin the exact local proof too, since its vote times determine BFT time.
  const crypto::Hash256 &proofHash() const { return m_proofHash; }
  const core::BlockHeader &blockHeader() const { return m_blockHeader; }
  const FinalizedStateCheckpoint &checkpoint() const { return m_checkpoint; }
  const ProtocolReplayState &state() const { return m_state; }
  std::int64_t acceptedAt() const { return m_acceptedAt; }

private:
  AuthenticatedReplayBase(const FinalizedStateCheckpoint &checkpoint,
                          ProtocolReplayState state, std::shared_ptr<const EpochCheckpoint> epoch,
                          ArchiveFrontier archive, std::int64_t acceptedAt,
                          const core::BlockHeader &blockHeader);
  const crypto::Hash256 m_checkpointId;
  const crypto::Hash256 m_proofHash;
  const core::BlockHeader m_blockHeader;
  const FinalizedStateCheckpoint m_checkpoint;
  const ProtocolReplayState m_state;
  const std::shared_ptr<const EpochCheckpoint> m_epoch;
  const ArchiveFrontier m_archive;
  const std::int64_t m_acceptedAt;
};

} // namespace nodo::node

#endif
