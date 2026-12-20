#ifndef NODO_NODE_FINALIZED_BLOCK_STORE_HPP
#define NODO_NODE_FINALIZED_BLOCK_STORE_HPP

#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeBlockPipeline.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace nodo::node {

class V1ValidationContext;

enum class FinalizedBlockStoreStatus {
  STORED,
  ALREADY_STORED,
  INVALID_CONFIG,
  INVALID_RUNTIME,
  INVALID_PIPELINE_RESULT,
  NOT_INITIALIZED,
  CONFLICTING_BLOCK_FILE,
  RECOVERY_REQUIRED,
  IO_ERROR
};

std::string finalizedBlockStoreStatusToString(FinalizedBlockStoreStatus status);

class FinalizedBlockStoreResult {
public:
  FinalizedBlockStoreResult();

  static FinalizedBlockStoreResult stored(NodeRuntimeManifest manifest,
                                          std::filesystem::path blockPath,
                                          std::string warning = {});

  static FinalizedBlockStoreResult
  alreadyStored(NodeRuntimeManifest manifest, std::filesystem::path blockPath);

  // A visible replacement with a failed durability barrier cannot authorize
  // signing or a success response. Keep its in-memory view halted until reload.
  static FinalizedBlockStoreResult uncertain(NodeRuntimeManifest visible, std::string reason);
  bool publicationVisible() const { return m_manifest.isValid(); }

  static FinalizedBlockStoreResult rejected(FinalizedBlockStoreStatus status,
                                            std::string reason);

  FinalizedBlockStoreStatus status() const;
  const std::string &reason() const;
  const NodeRuntimeManifest &manifest() const;
  const std::filesystem::path &blockPath() const;

  bool stored() const;
  bool alreadyStored() const;
  bool success() const;
  bool maintenancePending() const { return stored() && !m_reason.empty(); }
  bool recoveryRequired() const {
    return m_status == FinalizedBlockStoreStatus::RECOVERY_REQUIRED ||
           maintenancePending();
  }

  std::string serialize() const;

private:
  FinalizedBlockStoreStatus m_status;
  std::string m_reason;
  NodeRuntimeManifest m_manifest;
  std::filesystem::path m_blockPath;
};

// All writers use one append transaction. The manifest selects the old
// or new version. A published result can carry pending maintenance, and
// must never be retried as a new block.
class FinalizedBlockStore {
public:
  enum class V1ReloadMode { Recover, VerifyMigration };
  static void reload(V1ValidationContext &chain, const std::filesystem::path &directory,
                     V1ReloadMode mode = V1ReloadMode::Recover);
  static bool persist(V1ValidationContext &chain, const std::vector<unsigned char> &artifact);

  /* Completes or rolls back cleanup for a commit interrupted by a crash. */
  static void
  recoverInterruptedCommit(const NodeDataDirectoryConfig &directoryConfig);

  static FinalizedBlockStoreResult
  persist(const NodeDataDirectoryConfig &directoryConfig,
          const NodeRuntime &runtime,
          const RuntimeBlockPipelineResult &pipelineResult,
          std::int64_t updatedAt);

  static FinalizedBlockStoreResult
  persistStaged(const NodeDataDirectoryConfig &directoryConfig,
                NodeRuntime &staged, const RuntimeBlockPipelineResult &pipelineResult,
                std::int64_t updatedAt);

  static FinalizedBlockStoreResult
  persistBatch(const NodeDataDirectoryConfig &directoryConfig,
               NodeRuntime &finalRuntime,
               const std::vector<RuntimeBlockPipelineResult> &results,
               std::int64_t updatedAt);

  static std::filesystem::path
  blockFilePath(const NodeDataDirectoryConfig &directoryConfig,
                std::uint64_t blockIndex);

  static std::string
  finalizedBlockFileContents(const RuntimeBlockPipelineResult &pipelineResult);

  static std::filesystem::path
  commitJournalPath(const NodeDataDirectoryConfig &directoryConfig);

private:
  friend class RuntimeStateLoader;
  static void recoverUnderLock(const NodeDataDirectoryConfig &directoryConfig);
};

} // namespace nodo::node

#endif
