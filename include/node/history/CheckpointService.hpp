#ifndef NODO_NODE_HISTORY_CHECKPOINT_SERVICE_HPP
#define NODO_NODE_HISTORY_CHECKPOINT_SERVICE_HPP

#include "archive/ArchiveSegment.hpp"
#include "config/HistoryParameters.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/history/FinalizedStateCheckpoint.hpp"
#include "node/history/HistoryStore.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace nodo::node {

class NodeRuntime;
class AuthenticatedReplayBase;
class VerifiedArchivePrefix;

enum class CheckpointCreationStatus {
  CREATED,
  ALREADY_PRESENT,
  NOT_DUE,
  SKIPPED,
  CONFLICT,
  FAILED
};

std::string checkpointCreationStatusToString(CheckpointCreationStatus status);

struct CheckpointCreationResult {
  CheckpointCreationStatus status = CheckpointCreationStatus::FAILED;
  std::string reason;
  std::optional<FinalizedStateCheckpoint> checkpoint;
  // A process-local proof of successful publication. No file decoder can
  // issue this capability or reuse it for a different data directory.
  std::shared_ptr<const VerifiedArchivePrefix> verifiedArchive;
};

// Only build() can bind a verified checkpoint to its canonical snapshot.
// Keep both immutable through publication, including idempotent retries.
class CheckpointArtifacts {
public:
  const FinalizedStateCheckpoint checkpoint;
  const std::vector<unsigned char> snapshotBytes;
  const std::vector<archive::ArchiveSegmentCommitment> newSegments;
  const std::shared_ptr<const VerifiedArchivePrefix> prefix;

private:
  friend class CheckpointService;
  CheckpointArtifacts(FinalizedStateCheckpoint verified,
                      std::vector<unsigned char> bytes,
                      std::vector<archive::ArchiveSegmentCommitment> segments,
                      std::shared_ptr<const VerifiedArchivePrefix> predecessor);
};

struct CheckpointBackfillResult {
  bool success = false;
  std::uint64_t replayedHeight = 0;
  std::uint64_t createdCheckpoints = 0;
  std::uint64_t existingCheckpoints = 0;
  std::string reason;
};

/*
 * CheckpointService creates finalized state checkpoints from state the node
 * already validated (ADR 0014). It never invents a checkpoint: the height
 * must be final, the QC is the block's own finalization certificate, the
 * snapshot must reproduce the header state root, and every artifact is
 * re-verified before it is written. There is no administrator path that
 * creates a checkpoint from operator input.
 */
class CheckpointService {
public:
  // Caller holds the history lock after publishing a range. Replaying
  // just the interior of a batch keeps the same checkpoint cadence as
  // single-block finalization. The tip is handled by onBlockFinalized.
  static void persistIntermediateCheckpoints(const NodeDataDirectoryConfig &directory,
                                             const NodeRuntime &runtime,
                                             std::uint64_t previousHeight);

  // Builds and self-verifies the checkpoint, its snapshot and any newly
  // sealed archive segment commitments. Throws on any inconsistency.
  static CheckpointArtifacts
  build(const config::GenesisConfig &genesisConfig,
        const config::HistoryParameters &parameters, std::uint64_t height,
        const crypto::Hash256 &blockHash,
        const crypto::Hash256 &previousBlockHash,
        std::int64_t blockTimestamp, const ProtocolReplayState &replayState,
        const consensus::QuorumCertificate &quorumCertificate,
        const EpochCheckpoint &epoch,
        const HistoryStore &store,
        const archive::ArchivedBlockSource &blockSource,
        const AuthenticatedReplayBase *base = nullptr,
        ArchiveFrontier *cursor = nullptr,
        std::shared_ptr<const VerifiedArchivePrefix> prefix = {});

  // Publish after the segments and snapshot, then check the actual files
  // against the verified build, including the certificate retained on disk.
  static CheckpointCreationResult persist(const HistoryStore &store,
                                          const config::GenesisConfig &genesisConfig,
                                          const CheckpointArtifacts &artifacts);

  // Called after a finalized block is durably stored. Never throws; a
  // failure here never invalidates the already final block.
  static CheckpointCreationResult
  onBlockFinalized(const NodeDataDirectoryConfig &directory,
                   const NodeRuntime &runtime);

  // Replay from genesis or the pinned checkpoint and its archive frontier.
  static CheckpointBackfillResult
  backfill(const NodeDataDirectoryConfig &directory,
           const config::GenesisConfig &genesisConfig);

  // Read-only replay checks every retained checkpoint and its own QC.
  // A recorded snapshot removal requires rebuilding its digest in memory.
  // This cannot supply a snapshot for bootstrap or for pruning another file.
  static CheckpointBackfillResult
  auditRetained(const NodeDataDirectoryConfig &directory,
                const config::GenesisConfig &genesisConfig);

  // Re-verifies a stored checkpoint: identity, snapshot, QC signatures
  // against the committed set, link to the previous stored checkpoint and,
  // when all segment commitments are local, the archive index root.
  static CheckpointVerificationResult
  verifyStored(const NodeDataDirectoryConfig &directory,
               const config::GenesisConfig &genesisConfig,
               std::uint64_t height);

  static archive::ArchivedBlockSource
  runtimeBlockSource(const NodeRuntime &runtime);
  static archive::ArchivedBlockSource
  blockFileSource(const NodeDataDirectoryConfig &directory);

private:
  static std::shared_ptr<const VerifiedArchivePrefix>
  archivePredecessor(const HistoryStore &store, const NodeRuntime &runtime,
                     std::uint64_t previousHeight);
  enum class ReplayAction { VERIFY, BACKFILL };
  static CheckpointBackfillResult replayCheckpoints(
      const NodeDataDirectoryConfig &directory,
      const config::GenesisConfig &genesisConfig, ReplayAction action);
};

} // namespace nodo::node

#endif
