#ifndef NODO_NODE_HISTORY_HISTORY_PRUNING_ENGINE_HPP
#define NODO_NODE_HISTORY_HISTORY_PRUNING_ENGINE_HPP

#include "config/NetworkParameters.hpp"
#include "crypto/Hash256.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/history/HistoryRetentionPolicy.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace nodo::node {

/*
 * Durable pruning boundary (history/pruning/manifest.nodo). It only ever
 * moves forward after the files a run removes are gone, so a restart never
 * believes an interrupted run completed.
 */
struct PruningManifestV2 {
  static constexpr const char *SCHEMA = "NODO_PRUNING_MANIFEST_V3";
  static constexpr const char *LEGACY_SCHEMA = "NODO_PRUNING_MANIFEST_V2";

  NodeStorageMode mode = NodeStorageMode::ARCHIVE;
  std::string chainId;
  crypto::Hash256 genesisConfigId;
  std::uint64_t lastFinalizedHeight = 0;
  std::uint64_t lastCheckpointHeight = 0;
  std::optional<crypto::Hash256> lastCheckpointId;
  // Block bodies below this height were removed; 0 means none ever were.
  std::uint64_t lastPrunedHeight = 0;
  std::uint64_t retentionBlocks = 0;
  std::uint32_t retainedCheckpointSnapshots = 0;
  std::uint64_t prunedBlockBodies = 0;
  std::uint64_t prunedCheckpointSnapshots = 0;
  std::uint64_t prunedLegacySnapshots = 0;
  std::optional<crypto::Hash256> lastPlanId;
  std::int64_t updatedAt = 0;

  // V3 binds a publication to its finalized tip and predecessor. Exact
  // snapshot removals are compressed as inclusive runs at the network
  // checkpoint cadence. V2 only stored a count, so its gaps remain unknown.
  crypto::Hash256 tipHash;
  std::optional<crypto::Hash256> previousPublication;
  std::uint64_t checkpointInterval = 0;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> snapshotRanges;
  bool legacy = false;

  bool includesPrunedSnapshot(std::uint64_t height) const;

  bool isValid() const;
  std::vector<std::pair<std::string, std::string>> fields() const;
  static PruningManifestV2
  fromFields(const std::map<std::string, std::string> &fields,
             const std::string &prefix);
  std::string toFileContents() const;
  static PruningManifestV2 fromFileContents(const std::string &contents);
  std::string serializeJson() const;
};

// Pure journal codec. Targets are relative names checked lexically. Only the
// pruning engine can resolve a validated plan against the data directory.
struct PruningJournal {
  crypto::Hash256 planId;
  std::vector<std::filesystem::path> targets;
  PruningManifestV2 manifest;

  static crypto::Hash256
  planIdFor(const std::vector<std::filesystem::path> &targets,
            const PruningManifestV2 &manifest);
  static PruningJournal fromFileContents(const std::string &contents);
  std::string toFileContents() const;
};

// Test-only crash simulation points for the two-phase protocol.
enum class PruningCrashPoint {
  NONE,
  AFTER_PREPARE,
  AFTER_FIRST_DELETE,
  BEFORE_COMMIT,
  AFTER_COMMIT,
  AFTER_JOURNAL_REMOVAL
};

struct PruningOptions {
  NodeStorageMode mode = NodeStorageMode::NORMAL;
  std::uint64_t retentionBlocks = 0;
  std::uint32_t retainedCheckpointSnapshots = 0;
  bool dryRun = false;
  PruningCrashPoint crashPoint = PruningCrashPoint::NONE;
};

enum class PruningRunStatus { APPLIED, NOOP, DRY_RUN, REJECTED };

std::string pruningRunStatusToString(PruningRunStatus status);

struct PruningRunResult {
  PruningRunStatus status = PruningRunStatus::REJECTED;
  std::string reason;
  RetentionPlan plan;
  std::optional<PruningManifestV2> manifest;
  std::vector<std::string> removedTargets;
  bool recoveredInterruptedRun = false;

  bool success() const { return status != PruningRunStatus::REJECTED; }
};

enum class PruningRecoveryStatus { NOTHING_TO_RECOVER, RECOVERED, QUARANTINED };

struct PruningRecoveryResult {
  PruningRecoveryStatus status = PruningRecoveryStatus::NOTHING_TO_RECOVER;
  std::string reason;
  std::size_t completedDeletes = 0;
};

/*
 * HistoryPruningEngine applies HistoryRetentionPolicy to a data directory
 * with a crash-safe two-phase protocol:
 *
 *   PREPARE  write journal.nodo: plan id, every target, the manifest to commit
 *   DELETE   remove each target (idempotent)
 *   COMMIT   atomically write the manifest, then remove the journal
 *
 * Recovery validates the journal against the network, finalized tip,
 * previous policy, surviving proofs and recomputed release set before any
 * unlink. A corrupt journal is quarantined. I/O errors leave it retryable.
 * No journal schema authorizes removal of a block or an index file.
 */
class HistoryPruningEngine {
public:
  static PruningRunResult run(const NodeDataDirectoryConfig &directory,
                              const config::GenesisConfig &genesisConfig,
                              const PruningOptions &options, std::int64_t now);

  static PruningRecoveryResult recover(const NodeDataDirectoryConfig &directory);
  static PruningRecoveryResult recover(const NodeDataDirectoryConfig &directory,
                                       const config::GenesisConfig &genesisConfig);

  // RuntimeStateLoader and finalization maintenance already own the
  // cross-process history write lock.
  static PruningRunResult runUnderLock(const NodeDataDirectoryConfig &directory,
                                       const config::GenesisConfig &genesisConfig,
                                       const PruningOptions &options, std::int64_t now);
  static PruningRecoveryResult recoverUnderLock(
      const NodeDataDirectoryConfig &directory, const config::GenesisConfig &genesisConfig);

  // For missing snapshot files only. An unpublished journal is transient.
  static bool snapshotPruned(const NodeDataDirectoryConfig &directory,
                             std::uint64_t height);

  // Plans without touching anything (status and dry runs).
  static PruningRunResult plan(const NodeDataDirectoryConfig &directory,
                               const config::GenesisConfig &genesisConfig,
                               const PruningOptions &options);

  // nullopt when absent; throws on a corrupt manifest.
  static std::optional<PruningManifestV2>
  loadManifest(const NodeDataDirectoryConfig &directory);

  // Automatic pruning runs once per checkpoint, when the newest checkpoint
  // passes the confirmation depth.
  static bool shouldRunAutomatically(const config::HistoryParameters &parameters,
                                     std::uint64_t tipHeight);

  // Only these relative paths may ever be removed.
  static bool isAllowedTarget(const std::filesystem::path &relative);
};

} // namespace nodo::node

#endif
