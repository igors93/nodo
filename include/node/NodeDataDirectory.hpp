#ifndef NODO_NODE_NODE_DATA_DIRECTORY_HPP
#define NODO_NODE_NODE_DATA_DIRECTORY_HPP

#include "crypto/Hash256.hpp"
#include "config/NetworkParameters.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "p2p/PeerMessage.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace nodo::node {

/*
 * NodeDataDirectoryConfig describes where a local node stores its durable
 * runtime files.
 *
 * Security principle:
 * Persistence code must never guess network identity from an arbitrary folder.
 * The manifest stores the genesis id and network parameters so operators can
 * inspect what a node was initialized for.
 */
class NodeDataDirectoryConfig {
public:
  NodeDataDirectoryConfig();

  explicit NodeDataDirectoryConfig(std::filesystem::path rootPath);

  const std::filesystem::path &rootPath() const;

  std::filesystem::path manifestPath() const;
  std::filesystem::path storageSchemaVersionPath() const;
  std::filesystem::path genesisConfigPath() const;
  std::filesystem::path localPeerPath() const;
  std::filesystem::path runtimeSnapshotPath() const;
  std::filesystem::path epochSnapshotManifestPath() const;
  std::filesystem::path fastSyncSnapshotsDirectoryPath() const;
  std::filesystem::path pruningManifestPath() const;
  std::filesystem::path prunedBlocksDirectoryPath() const;
  std::filesystem::path consensusRecoveryPath() const;
  std::filesystem::path pendingSlashingEvidenceDirectoryPath() const;
  std::filesystem::path blocksDirectoryPath() const;
  std::filesystem::path chainStoreDirectoryPath() const;
  std::filesystem::path checkpointDirectoryPath(const crypto::Hash256 &id) const;
  std::filesystem::path keysDirectoryPath() const;
  std::filesystem::path peersDirectoryPath() const;
  std::filesystem::path mempoolDirectoryPath() const;
  std::filesystem::path runtimeDirectoryPath() const;
  // Default double-sign guard of the local validator key (roadmap 4.3).
  // Instances that share a key must share one guard file.
  std::filesystem::path signingGuardPath() const;
  std::filesystem::path governanceLifecycleDirectoryPath() const;
  std::filesystem::path
  governanceLifecyclePath(const std::string &lifecycleId) const;
  std::filesystem::path epochMonetaryReportPath() const;
  std::filesystem::path epochTreasuryReportPath() const;
  std::filesystem::path runtimeSafetyStatePath() const;

  // Bounded-history layout (storage schema v2, ADR 0014). Every file name
  // below these directories is derived from a height or segment index, never
  // from peer- or operator-supplied text.
  std::filesystem::path historyDirectoryPath() const;
  std::filesystem::path checkpointsDirectoryPath() const;
  std::filesystem::path checkpointConflictsDirectoryPath() const;
  std::filesystem::path checkpointSnapshotsDirectoryPath() const;
  std::filesystem::path archiveDirectoryPath() const;
  std::filesystem::path archiveCommitmentsDirectoryPath() const;
  std::filesystem::path archiveLedgerPath() const;
  std::filesystem::path historyPruningDirectoryPath() const;
  std::filesystem::path historyPruningManifestPath() const;
  std::filesystem::path pruningJournalPath() const;

  bool isValid() const;

  std::string serialize() const;

private:
  std::filesystem::path m_rootPath;
};

/*
 * NodeRuntimeManifest is the durable summary of a local node directory.
 *
 * It intentionally stores only auditable summary fields. Full block persistence
 * can be added later without changing the manifest identity model.
 */
class NodeRuntimeManifest {
public:
  NodeRuntimeManifest();

  NodeRuntimeManifest(std::string chainId, std::string networkName,
                      std::string protocolVersion, crypto::Hash256 genesisConfigId,
                      std::uint64_t latestBlockHeight,
                      crypto::Hash256 latestBlockHash, crypto::Hash256 latestStateRoot,
                      std::size_t validatorCount, std::size_t peerCount,
                      std::int64_t createdAt, std::int64_t updatedAt);

  const std::string &chainId() const;
  const std::string &networkName() const;
  const std::string &protocolVersion() const;
  const crypto::Hash256&genesisConfigId() const;
  std::uint64_t latestBlockHeight() const;
  const crypto::Hash256 &latestBlockHash() const;
  const crypto::Hash256 &latestStateRoot() const;
  std::size_t validatorCount() const;
  std::size_t peerCount() const;
  std::int64_t createdAt() const;
  std::int64_t updatedAt() const;
  std::uint64_t checkpointHeight() const { return m_checkpointHeight; }
  const crypto::Hash256 &checkpointId() const { return m_checkpointId; }
  const crypto::Hash256 &checkpointProofHash() const { return m_checkpointProofHash; }
  std::int64_t checkpointAcceptedAt() const { return m_checkpointAcceptedAt; }

  bool isValid() const;

  std::string serialize() const;
  std::string toFileContents() const;

  static NodeRuntimeManifest fromFileContents(const std::string &contents);

  static NodeRuntimeManifest fromRuntime(const NodeRuntime &runtime,
                                         std::int64_t createdAt,
                                         std::int64_t updatedAt);

private:
  std::string m_chainId;
  std::string m_networkName;
  std::string m_protocolVersion;
  crypto::Hash256 m_genesisConfigId;
  std::uint64_t m_latestBlockHeight;
  crypto::Hash256 m_latestBlockHash;
  crypto::Hash256 m_latestStateRoot;
  std::size_t m_validatorCount;
  std::size_t m_peerCount;
  std::int64_t m_createdAt;
  std::int64_t m_updatedAt;
  std::uint64_t m_checkpointHeight = 0;
  crypto::Hash256 m_checkpointId;
  crypto::Hash256 m_checkpointProofHash;
  std::int64_t m_checkpointAcceptedAt = 0;
};

enum class NodeDataDirectoryInitStatus {
  INITIALIZED,
  ALREADY_INITIALIZED,
  INVALID_CONFIG,
  INVALID_GENESIS_CONFIG,
  INVALID_LOCAL_PEER,
  GENESIS_BUILD_FAILED,
  EXISTS_WITH_DIFFERENT_GENESIS,
  IO_ERROR
};

std::string
nodeDataDirectoryInitStatusToString(NodeDataDirectoryInitStatus status);

class NodeDataDirectoryInitResult {
public:
  NodeDataDirectoryInitResult();

  static NodeDataDirectoryInitResult initialized(NodeRuntimeManifest manifest);

  static NodeDataDirectoryInitResult
  alreadyInitialized(NodeRuntimeManifest manifest);

  static NodeDataDirectoryInitResult
  rejected(NodeDataDirectoryInitStatus status, std::string reason);

  NodeDataDirectoryInitStatus status() const;
  const std::string &reason() const;
  const NodeRuntimeManifest &manifest() const;

  bool success() const;
  bool initialized() const;
  bool alreadyInitialized() const;

  std::string serialize() const;

private:
  NodeDataDirectoryInitStatus m_status;
  std::string m_reason;
  NodeRuntimeManifest m_manifest;
};

enum class NodeDataDirectoryReadStatus {
  LOADED,
  INVALID_CONFIG,
  NOT_INITIALIZED,
  INVALID_MANIFEST,
  IO_ERROR
};

std::string
nodeDataDirectoryReadStatusToString(NodeDataDirectoryReadStatus status);

class NodeDataDirectoryReadResult {
public:
  NodeDataDirectoryReadResult();

  static NodeDataDirectoryReadResult loaded(NodeRuntimeManifest manifest);

  static NodeDataDirectoryReadResult
  rejected(NodeDataDirectoryReadStatus status, std::string reason);

  NodeDataDirectoryReadStatus status() const;
  const std::string &reason() const;
  const NodeRuntimeManifest &manifest() const;

  bool loaded() const;
  std::string serialize() const;

private:
  NodeDataDirectoryReadStatus m_status;
  std::string m_reason;
  NodeRuntimeManifest m_manifest;
};

class NodeDataDirectory {
public:
  static NodeDataDirectoryInitResult
  initialize(const NodeDataDirectoryConfig &directoryConfig,
             const config::GenesisConfig &genesisConfig,
             const p2p::PeerInfo &localPeer, std::int64_t createdAt);

  static NodeDataDirectoryReadResult
  loadManifest(const NodeDataDirectoryConfig &directoryConfig);

  static bool isInitialized(const NodeDataDirectoryConfig &directoryConfig);

  static std::optional<PersistentSnapshotSyncManifest>
  loadEpochSnapshotManifest(const NodeDataDirectoryConfig &directoryConfig);

  // Creates the storage schema v2 history directories. Idempotent.
  static void
  ensureHistoryDirectoryTree(const NodeDataDirectoryConfig &directoryConfig);

private:
  friend class AuthenticatedReplayBase;
  // This path switches to a separate checkpoint store at genesis.
  // Ordinary finalized blocks must use the append journal.
  static NodeDataDirectoryReadResult
  writeRuntimeSnapshot(const NodeDataDirectoryConfig &directoryConfig,
                       const NodeRuntime &runtime, std::int64_t updatedAt);

  // Flush the staged history once, then publish its manifest. Discard the
  // staged runtime on failure. The caller retains the last published version.
  static NodeDataDirectoryReadResult
  publishStagedRuntime(const NodeDataDirectoryConfig &directoryConfig,
                       NodeRuntime &staged, std::int64_t updatedAt,
                       const crypto::Hash256 &tipArtifactFileHash = {});

  static void
  ensureDirectoryTree(const NodeDataDirectoryConfig &directoryConfig);

  static void writeTextFile(const std::filesystem::path &path,
                            const std::string &contents);

  static std::string readTextFile(const std::filesystem::path &path);
};

} // namespace nodo::node

#endif
