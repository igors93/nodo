#ifndef NODO_NODE_NODE_PRUNING_MANIFEST_HPP
#define NODO_NODE_NODE_PRUNING_MANIFEST_HPP

#include "node/NodeDataDirectory.hpp"
#include "node/NodePruningConfig.hpp"

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace nodo::node {

/*
 * Durable pruning boundary for a node data directory.
 *
 * The manifest is intentionally small and canonical.  It records what this
 * node is allowed to have removed from disk and the snapshot boundary that
 * makes that removal auditable.  Archive mode is the default and never prunes
 * canonical finalized artifacts.
 */
class NodePruningManifest {
public:
  static constexpr const char *SCHEMA_VERSION = "NODO_PRUNING_MANIFEST_V1";

  NodePruningManifest();

  NodePruningManifest(NodePruningConfig config, std::string chainId,
                      crypto::Hash256 genesisConfigId, std::uint64_t latestHeight,
                      crypto::Hash256 latestBlockHash,
                      crypto::Hash256 latestStateRoot,
                      std::uint64_t retainFromHeight,
                      std::uint64_t snapshotBoundaryHeight,
                      std::optional<crypto::Hash256> snapshotBoundaryDigest,
                      std::uint64_t prunedBlockArtifactCount,
                      std::uint64_t prunedSnapshotCount,
                      std::int64_t updatedAt);

  const NodePruningConfig &config() const;
  const std::string &chainId() const;
  const crypto::Hash256&genesisConfigId() const;
  std::uint64_t latestHeight() const;
  const crypto::Hash256 &latestBlockHash() const;
  const crypto::Hash256 &latestStateRoot() const;
  std::uint64_t retainFromHeight() const;
  std::uint64_t snapshotBoundaryHeight() const;
  // Absent in archive mode; the file format writes "NONE" for absence.
  const std::optional<crypto::Hash256> &snapshotBoundaryDigest() const;
  std::uint64_t prunedBlockArtifactCount() const;
  std::uint64_t prunedSnapshotCount() const;
  std::int64_t updatedAt() const;

  bool isArchive() const;
  bool isPruned() const;
  bool isValid() const;

  std::string serialize() const;
  std::string toFileContents() const;
  static NodePruningManifest fromFileContents(const std::string &contents);

  static NodePruningManifest archive(const NodeRuntimeManifest &runtimeManifest,
                                     std::int64_t updatedAt);

private:
  NodePruningConfig m_config;
  std::string m_chainId;
  crypto::Hash256 m_genesisConfigId;
  std::uint64_t m_latestHeight;
  crypto::Hash256 m_latestBlockHash;
  crypto::Hash256 m_latestStateRoot;
  std::uint64_t m_retainFromHeight;
  std::uint64_t m_snapshotBoundaryHeight;
  std::optional<crypto::Hash256> m_snapshotBoundaryDigest;
  std::uint64_t m_prunedBlockArtifactCount;
  std::uint64_t m_prunedSnapshotCount;
  std::int64_t m_updatedAt;
};

} // namespace nodo::node

#endif
