#include "app/CommandLineInterface.hpp"

#include "archive/ArchivalChallenge.hpp"
#include "archive/ArchivalProof.hpp"
#include "archive/ArchiveProvider.hpp"
#include "archive/ArchiveSegment.hpp"
#include "config/HistoryParameters.hpp"
#include "crypto/KeyPair.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ChainAuditor.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeStartupService.hpp"
#include "node/history/CheckpointBootstrap.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/HistorySyncMessages.hpp"
#include "node/history/StorageMigration.hpp"
#include "node/history/StorageStatus.hpp"
#include "storage/AtomicFile.hpp"
#include "utils/JsonText.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace nodo::app {

namespace {

using utils::jsonString;

struct DirectoryContext {
  node::NodeDataDirectoryConfig directory;
  node::NodeRuntimeManifest manifest;
  config::GenesisConfig genesis;
  config::HistoryParameters parameters;
};

CommandLineResult failure(const std::string &message) {
  return CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED,
                                    message + "\n");
}

// Resolves the data directory, its manifest, its pinned genesis and the
// network's history parameters. Never trusts the directory blindly: the
// genesis must match the manifest.
std::optional<DirectoryContext> openDirectory(const CommandLineOptions &options,
                                              std::string &error) {
  const node::NodeDataDirectoryConfig directory(options.dataDirectory);
  const node::NodeDataDirectoryReadResult manifest =
      node::NodeDataDirectory::loadManifest(directory);
  if (!manifest.loaded()) {
    error = manifest.reason();
    return std::nullopt;
  }
  const config::GenesisLookupResult genesis =
      node::RuntimeStartupService::resolveGenesis(
          manifest.manifest().networkName(), options.dataDirectory,
          options.genesisFile);
  if (!genesis.found()) {
    error = "Cannot resolve genesis: " + genesis.reason();
    return std::nullopt;
  }
  if (genesis.genesis().deterministicId() !=
      manifest.manifest().genesisConfigId()) {
    error = "Data directory genesis does not match the resolved genesis.";
    return std::nullopt;
  }
  try {
    return DirectoryContext{directory, manifest.manifest(), genesis.genesis(),
                            config::HistoryParameters::forNetwork(
                                manifest.manifest().networkName())};
  } catch (const std::exception &exception) {
    error = exception.what();
    return std::nullopt;
  }
}

std::optional<node::NodeStorageMode> modeFromOptions(const CommandLineOptions &options) {
  return node::nodeStorageModeFromString(options.pruningMode);
}

node::PruningOptions pruningOptions(const CommandLineOptions &options,
                                    node::NodeStorageMode mode) {
  node::PruningOptions pruning;
  pruning.mode = mode;
  pruning.retentionBlocks = options.retainBlocks;
  pruning.retainedCheckpointSnapshots = options.retainSnapshots;
  pruning.dryRun = options.dryRun;
  return pruning;
}

std::string describePlan(const node::PruningRunResult &run) {
  const node::RetentionPlan &plan = run.plan;
  std::ostringstream out;
  out << "Mode: " << node::nodeStorageModeToString(plan.mode) << "\n"
      << "Tip height: " << plan.tipHeight << "\n"
      << "Verified checkpoint base: "
      << (plan.baseCheckpointHeight ? std::to_string(*plan.baseCheckpointHeight)
                                    : std::string("NONE"))
      << "\n"
      << "Candidate boundary (no deletion authority): " << plan.blockBodyCandidateBelowHeight << "\n"
      << "Block bodies safe below height: " << plan.blockBodySafeBelowHeight
      << "\n"
      << "Block body pruning: "
      << (plan.blockBodyPruningAllowed ? "ALLOWED" : "BLOCKED") << "\n";
  for (const std::string &blocker : plan.blockBodyBlockers) {
    out << "  blocked: " << blocker << "\n";
  }
  out << "Checkpoint snapshots to remove: " << plan.checkpointSnapshotsToPrune.size()
      << "\n"
      << "Legacy fast-sync snapshots to remove: "
      << plan.legacySnapshotsToPrune.size() << "\n"
      << "Retention rules:\n";
  for (const node::RetentionRule &rule : plan.rules) {
    out << "  " << node::retentionCategoryToString(rule.category) << ": "
        << (rule.permanent ? "permanent" : "prune below " +
                                               std::to_string(rule.pruneBelowHeight))
        << " - " << rule.rule << "\n";
  }
  return out.str();
}

CommandLineResult checkpointStatus(const CommandLineOptions &options,
                                   const DirectoryContext &context) {
  const node::StorageStatusReport report =
      node::StorageStatusReport::collect(context.directory);
  if (options.outputJson) {
    return CommandLineResult::success(report.serializeJson() + "\n");
  }
  std::ostringstream out;
  out << "Checkpoint interval: " << context.parameters.checkpointIntervalBlocks()
      << " blocks\n"
      << "Checkpoints: " << report.checkpointCount << "\n"
      << "Latest checkpoint height: " << report.latestCheckpointHeight << "\n"
      << "Latest checkpoint id: "
      << (report.latestCheckpointId.empty() ? "NONE" : report.latestCheckpointId)
      << "\n"
      << "Checkpoint age: " << report.checkpointAgeBlocks << " blocks\n"
      << "Next checkpoint height: " << report.nextCheckpointHeight << "\n"
      << "Conflicting checkpoints preserved: " << report.checkpointConflicts
      << "\n";
  return CommandLineResult::success(out.str());
}

std::vector<std::uint64_t> checkpointHeights(const DirectoryContext &context) {
  auto heights = node::HistoryStore(context.directory).checkpointHeights();
  const auto pin = context.manifest.checkpointHeight();
  if (pin) {
    const auto at = std::lower_bound(heights.begin(), heights.end(), pin);
    if (at == heights.end() || *at != pin) {
      heights.insert(at, pin);
    }
  }
  return heights;
}

node::HistoryStore checkpointStore(const DirectoryContext &context, std::uint64_t height) {
  if (height && height == context.manifest.checkpointHeight()) {
    return node::HistoryStore(node::NodeDataDirectoryConfig(
        context.directory.checkpointDirectoryPath(context.manifest.checkpointId())));
  }
  return node::HistoryStore(context.directory);
}

CommandLineResult checkpointList(const CommandLineOptions &options,
                                 const DirectoryContext &context) {
  const node::HistoryStore store(context.directory);
  const std::vector<std::uint64_t> snapshots = store.snapshotHeights();
  const auto retention = node::HistoryPruningEngine::loadManifest(context.directory);
  const bool pending = std::filesystem::exists(context.directory.pruningJournalPath());
  std::ostringstream out;
  if (options.outputJson) {
    out << "{\"checkpoints\":[";
  }
  bool first = true;
  for (const auto height : checkpointHeights(context)) {
    std::string id = "CORRUPT";
    std::string stateRoot;
    try {
      if (const auto checkpoint = checkpointStore(context, height).loadCheckpoint(height)) {
        id = checkpoint->checkpointId().toHex();
        stateRoot = checkpoint->fields().stateRoot.toHex();
      }
    } catch (const std::exception &) {
    }
    const bool hasSnapshot = height == context.manifest.checkpointHeight()
        ? std::filesystem::is_regular_file(checkpointStore(context, height).snapshotPath(height))
        : std::binary_search(snapshots.begin(), snapshots.end(), height);
    const bool pruned = !hasSnapshot && height != context.manifest.checkpointHeight() &&
                        !pending && retention && retention->includesPrunedSnapshot(height);
    const std::string availability = hasSnapshot ? "AVAILABLE" : pruned ? "PRUNED" : "UNAVAILABLE";
    if (options.outputJson) {
      out << (first ? "" : ",") << "{\"height\":" << height
          << ",\"checkpointId\":" << jsonString(id)
          << ",\"stateRoot\":" << jsonString(stateRoot)
          << ",\"snapshot\":" << (hasSnapshot ? "true" : "false")
          << ",\"snapshotStatus\":" << jsonString(availability) << "}";
    } else {
      out << height << " " << id << " snapshot=" << (hasSnapshot ? "yes" : pruned ? "pruned" : "unavailable")
          << "\n";
    }
    first = false;
  }
  if (options.outputJson) {
    out << "]}\n";
  } else if (first) {
    out << "No checkpoints yet.\n";
  }
  return CommandLineResult::success(out.str());
}

CommandLineResult checkpointShow(const CommandLineOptions &options,
                                 const DirectoryContext &context) {
  std::uint64_t height = options.height;
  if (!options.heightProvided) {
    const auto heights = checkpointHeights(context);
    if (heights.empty()) {
      return failure("No checkpoints yet.");
    }
    height = heights.back();
  }
  const auto checkpoint = checkpointStore(context, height).loadCheckpoint(height);
  if (!checkpoint) {
    return failure("No checkpoint at height " + std::to_string(height) + ".");
  }
  return CommandLineResult::success(checkpoint->serializeJson() + "\n");
}

CommandLineResult checkpointVerify(const CommandLineOptions &options,
                                   const DirectoryContext &context) {
  auto heights = checkpointHeights(context);
  if (options.heightProvided) {
    heights = {options.height};
  }
  if (heights.empty()) {
    return failure("No checkpoints to verify.");
  }
  std::ostringstream out;
  bool allAccepted = true;
  bool replayVerified = false;
  const auto policy = node::HistoryPruningEngine::loadManifest(context.directory);
  const node::HistoryStore history(context.directory);
  for (const std::uint64_t height : heights) {
    if (height && height == context.manifest.checkpointHeight()) {
      try {
        node::AuthenticatedReplayBase::load(context.directory, context.genesis, context.manifest);
        out << "Verified pinned checkpoint at height " << height << "\n";
      } catch (const std::exception &error) {
        return failure(error.what());
      }
      continue;
    }
    if (policy && height > context.manifest.checkpointHeight() &&
        height <= context.manifest.latestBlockHeight() &&
        policy->includesPrunedSnapshot(height) &&
        !std::filesystem::exists(std::filesystem::symlink_status(history.snapshotPath(height)))) {
      if (!replayVerified) {
        const auto audit = node::CheckpointService::auditRetained(context.directory, context.genesis);
        if (!audit.success) return failure("Checkpoint audit failed: " + audit.reason);
        replayVerified = true;
      }
      out << "Checkpoint " << height << ": VERIFIED_BY_REPLAY (snapshot PRUNED)\n";
      continue;
    }
    const node::CheckpointVerificationResult result =
        node::CheckpointService::verifyStored(context.directory, context.genesis,
                                              height);
    out << "Checkpoint " << height << ": "
        << node::checkpointVerificationStatusToString(result.status());
    if (!result.isAccepted()) {
      out << " (" << result.reason() << ")";
      allAccepted = false;
    }
    out << "\n";
  }
  return allAccepted ? CommandLineResult::success(out.str())
                     : failure(out.str() + "Checkpoint verification failed.");
}

CommandLineResult checkpointBackfill(const DirectoryContext &context) {
  const node::CheckpointBackfillResult result =
      node::CheckpointService::backfill(context.directory, context.genesis);
  if (!result.success) {
    return failure("Checkpoint backfill failed: " + result.reason);
  }
  std::ostringstream out;
  out << "Replayed finalized blocks: " << result.replayedHeight << "\n"
      << "Created checkpoints: " << result.createdCheckpoints << "\n"
      << "Already present: " << result.existingCheckpoints << "\n";
  return CommandLineResult::success(out.str());
}

// Verifies a checkpoint, snapshot and later blocks served by another data
// directory, exactly as a new node verifies an untrusted peer.
CommandLineResult checkpointVerifyBootstrap(const CommandLineOptions &options) {
  if (options.sourceDataDirectory.empty() || options.trustedCheckpoint.empty()) {
    return CommandLineResult::failure(
        CommandLineStatus::INVALID_ARGUMENTS,
        "checkpoint verify-bootstrap requires --source-dir and "
        "--trusted-checkpoint HEIGHT:CHECKPOINT_ID.\n");
  }
  const auto anchor =
      node::TrustedCheckpointAnchor::parse(options.trustedCheckpoint);
  if (!anchor) {
    return CommandLineResult::failure(
        CommandLineStatus::INVALID_ARGUMENTS,
        "--trusted-checkpoint must be HEIGHT:CHECKPOINT_ID (64 hex).\n");
  }
  // The verifying node's own genesis is trusted; the source is not.
  const config::GenesisLookupResult genesis =
      node::RuntimeStartupService::resolveGenesis(
          options.networkName, options.dataDirectory, options.genesisFile);
  if (!genesis.found()) {
    return failure("Cannot resolve the local genesis: " + genesis.reason());
  }
  const config::HistoryParameters parameters =
      config::HistoryParameters::forNetwork(
          genesis.genesis().networkParameters().networkName());
  const node::NodeDataDirectoryConfig source(options.sourceDataDirectory);
  const node::HistoryStore store(source);
  try {
    const auto checkpoint = store.loadCheckpoint(anchor->height);
    const auto snapshot =
        store.loadSnapshotBytes(anchor->height, parameters.maxSnapshotBytes());
    if (!checkpoint || !snapshot) {
      return failure("Source does not serve the anchored checkpoint and "
                     "snapshot.");
    }
    const auto readBlock = [&](std::uint64_t height)
        -> std::optional<node::BootstrapFinalizedBlock> {
      const auto path = node::FinalizedBlockStore::blockFilePath(source, height);
      const auto status = std::filesystem::symlink_status(path);
      if (!std::filesystem::exists(status)) return std::nullopt;
      if (!std::filesystem::is_regular_file(status))
        throw std::runtime_error("Unsafe source artifact at height " + std::to_string(height));
      const auto artifact = node::FinalizedBlockArtifactCodec::readBlockArtifactFile(path);
      return node::BootstrapFinalizedBlock{artifact.block(), artifact.finalizedRecord()};
    };
    const auto result = node::CheckpointBootstrapVerifier::verifyStream(
        genesis.genesis(), parameters, *anchor, *checkpoint, *snapshot, readBlock, options.timestamp);
    if (!result.verified) {
      return failure("Bootstrap rejected (" +
                     node::checkpointVerificationStatusToString(result.status) +
                     "): " + result.reason);
    }
    std::ostringstream out;
    out << "Bootstrap verified from checkpoint " << anchor->height << "\n"
        << "Replayed later blocks: " << result.replayedBlocks << "\n"
        << "Verified tip height: " << result.verifiedHeight << "\n"
        << "Verified tip hash: " << result.verifiedBlockHash.toHex() << "\n"
        << "Verified state root: "
        << core::optionalRootToText(result.verifiedStateRoot) << "\n";
    return CommandLineResult::success(out.str());
  } catch (const std::exception &error) {
    return failure(std::string("Bootstrap rejected: ") + error.what());
  }
}

CommandLineResult storageStatus(const CommandLineOptions &options,
                                const DirectoryContext &context) {
  const node::StorageStatusReport report =
      node::StorageStatusReport::collect(context.directory);
  return CommandLineResult::success(
      (options.outputJson ? report.serializeJson() : report.serializeText()) +
      (options.outputJson ? "\n" : ""));
}

CommandLineResult storageMigrate(const CommandLineOptions &options) {
  using Migration = node::StorageMigration;
  const node::NodeDataDirectoryConfig directory(options.dataDirectory);
  node::StorageMigrationResult result;
  if (options.migrationGenesis.empty()) {
    result = Migration::migrate(directory);
  } else {
    const auto genesis = crypto::Hash256::parseHex(options.migrationGenesis);
    const auto tip = crypto::Hash256::parseHex(options.migrationTip);
    result = options.command == "storage verify-migration"
        ? Migration::verifyHistorical(directory, genesis, tip, options.archiveOnly)
        : Migration::migrateHistorical(directory, genesis, tip, options.archiveOnly);
  }
  if (!result.success) {
    return failure("Storage migration failed: " + result.reason);
  }
  std::ostringstream out;
  if (options.outputJson) {
    out << "{\"fromVersion\":" << result.fromVersion << ",\"toVersion\":" << result.toVersion
        << ",\"changed\":" << (result.actions.empty() ? "false" : "true")
        << ",\"reason\":" << jsonString(result.reason);
    if (result.height) {
      out << ",\"height\":" << result.height << ",\"inputRoot\":" << jsonString(result.inputRoot.toHex())
          << ",\"outputRoot\":" << jsonString(result.outputRoot.toHex())
          << ",\"sourceRules\":" << jsonString(result.sourceRules.toHex())
          << ",\"targetRules\":" << jsonString(result.targetRules.toHex())
          << ",\"supplyRaw\":" << result.supplyRaw;
    }
    return CommandLineResult::success(out.str() + "}\n");
  }
  if (result.height) {
    out << "Offline migration height=" << result.height << " supply=" << result.supplyRaw
        << " input_root=" << result.inputRoot.toHex() << " output_root=" << result.outputRoot.toHex()
        << "\n" << result.reason << "\n";
  }
  out << "Storage schema: " << result.fromVersion << " -> " << result.toVersion
      << "\n";
  for (const std::string &action : result.actions) {
    out << "  " << action << "\n";
  }
  if (!result.height && result.actions.empty()) {
    out << "  " << result.reason << "\n";
  }
  return CommandLineResult::success(out.str());
}

CommandLineResult pruning(const CommandLineOptions &options,
                          const DirectoryContext &context, bool run) {
  std::optional<node::NodeStorageMode> mode = modeFromOptions(options);
  std::optional<node::PruningManifestV2> configured;
  if (!options.pruningModeProvided) {
    try {
      configured = node::HistoryPruningEngine::loadManifest(context.directory);
      if (configured) {
        mode = configured->mode;
      }
    } catch (const std::exception &error) {
      return failure(std::string("Pruning manifest is corrupt: ") + error.what());
    }
  }
  if (!mode) {
    return CommandLineResult::failure(CommandLineStatus::INVALID_ARGUMENTS,
                                      "Unknown storage mode.\n");
  }
  node::PruningOptions pruning = pruningOptions(options, *mode);
  if (configured) {
    if (!options.retainBlocks) pruning.retentionBlocks = configured->retentionBlocks;
    if (!options.retainSnapshots)
      pruning.retainedCheckpointSnapshots = configured->retainedCheckpointSnapshots;
  }
  const node::PruningRunResult result =
      run && !options.dryRun
          ? node::HistoryPruningEngine::run(context.directory, context.genesis,
                                            pruning, options.timestamp)
          : node::HistoryPruningEngine::plan(context.directory, context.genesis,
                                             pruning);
  if (!result.success()) {
    return failure("Pruning rejected: " + result.reason);
  }
  std::ostringstream out;
  out << "Pruning: " << node::pruningRunStatusToString(result.status) << "\n";
  if (!result.reason.empty()) {
    out << "Message: " << result.reason << "\n";
  }
  if (result.recoveredInterruptedRun) {
    out << "Recovered an interrupted pruning run first.\n";
  }
  out << describePlan(result);
  for (const std::string &target : result.removedTargets) {
    out << (result.status == node::PruningRunStatus::APPLIED ? "  removed: "
                                                             : "  would remove: ")
        << target << "\n";
  }
  if (result.manifest) {
    out << "Manifest: " << result.manifest->serializeJson() << "\n";
  }
  return CommandLineResult::success(out.str());
}

CommandLineResult archiveStatus(const CommandLineOptions &options,
                                const DirectoryContext &context) {
  const node::StorageStatusReport report =
      node::StorageStatusReport::collect(context.directory);
  if (options.outputJson) {
    return CommandLineResult::success(report.serializeJson() + "\n");
  }
  std::ostringstream out;
  out << "Storage mode: " << report.mode << "\n"
      << "Archive segment size: " << context.parameters.archiveSegmentBlocks()
      << " blocks\n"
      << "Sealed segments: " << report.archiveSegmentsSealed << "\n"
      << "Archive inventory: " << (report.archiveInventoryReadable ? "readable" : "unavailable") << "\n"
      << "First local segment index: " << report.archiveFirstLocalIndex << "\n"
      << "Committed segments: " << report.archiveSegments << " ("
      << report.archiveBytes << " bytes of history)\n"
      << "Replication target: " << context.parameters.archiveReplicationTarget()
      << " distinct operators\n"
      << "Archival self-audit: " << report.selfAudit.passed << "/"
      << report.selfAudit.challenges << " passed\n"
      << "Network Proof of Archival: not active (ADR 0014 activation pending; "
         "replication is not yet measured on chain)\n";
  return CommandLineResult::success(out.str());
}

CommandLineResult archiveSegments(const CommandLineOptions &options,
                                  const DirectoryContext &context) {
  const node::HistoryStore store(context.directory);
  std::ostringstream out;
  if (options.outputJson) {
    out << "{\"segments\":[";
  }
  bool first = true;
  const auto range = store.localArchive(context.manifest, [&](const auto &c) {
    if (options.outputJson) {
      out << (first ? "" : ",") << "{\"segment\":" << c.segmentIndex()
          << ",\"firstHeight\":" << c.firstHeight()
          << ",\"lastHeight\":" << c.lastHeight()
          << ",\"bytes\":" << c.totalBytes() << ",\"pieces\":" << c.pieceCount()
          << ",\"pieceRoot\":" << jsonString(c.pieceRoot().toHex())
          << ",\"segmentId\":" << jsonString(c.segmentId().toHex()) << "}";
    } else {
      out << c.segmentIndex() << " heights " << c.firstHeight() << "-"
          << c.lastHeight() << " bytes=" << c.totalBytes()
          << " pieces=" << c.pieceCount() << " id=" << c.segmentId().toHex()
          << "\n";
    }
    first = false;
  });
  if (!range) return failure("Archive segment commitments are inconsistent.");
  if (options.outputJson) {
    out << "]}\n";
  } else if (!range->count) {
    out << "No locally committed archive segments yet.\n";
  }
  return CommandLineResult::success(out.str());
}

// Challenges this node's own copy of a sealed segment with the exact
// Proof-of-Archival protocol: derive, prove from local block files, verify.
CommandLineResult archiveSelfAudit(const CommandLineOptions &options,
                                   const DirectoryContext &context) {
  const config::HistoryParameters &parameters = context.parameters;
  const node::HistoryStore store(context.directory);
  const auto range = store.localArchive(context.manifest);
  if (!range) return failure("Archive segment commitments are inconsistent.");
  if (!range->count) {
    return failure("No sealed archive segment is committed yet.");
  }
  const std::uint64_t segmentIndex =
      options.segmentProvided ? options.segmentIndex : range->firstIndex + range->count - 1;
  if (segmentIndex < range->firstIndex || segmentIndex - range->firstIndex >= range->count) {
    return failure("Segment " + std::to_string(segmentIndex) +
                   " is outside the locally committed archive range.");
  }
  const auto commitment = store.loadSegmentCommitment(segmentIndex);
  if (!commitment) {
    return failure("Segment " + std::to_string(segmentIndex) +
                   " has no stored commitment.");
  }
  const std::uint64_t tip = context.manifest.latestBlockHeight();
  const std::uint64_t round = tip / parameters.archiveChallengeIntervalBlocks();
  if (parameters.challengeSeedHeight(round) < commitment->lastHeight()) {
    return failure("Segment is not sealed before the latest challenge round.");
  }
  const archive::ArchivedBlockSource source =
      node::CheckpointService::blockFileSource(context.directory);
  const auto seedBlock = source(parameters.challengeSeedHeight(round));
  if (!seedBlock) {
    return failure("The challenge seed block is not stored locally.");
  }

  node::ArchivalSelfAuditCounters counters;
  try {
    if (const auto stored =
            node::ArchivalSelfAuditCounters::load(context.directory)) {
      counters = *stored;
    }
  } catch (const std::exception &) {
  }
  ++counters.challenges;
  counters.lastSegment = segmentIndex;
  counters.updatedAt = options.timestamp;

  std::ostringstream out;
  bool passed = false;
  try {
    const archive::ArchiveSegmentIndex local = archive::ArchiveSegmentBuilder::build(
        parameters, context.manifest.chainId(), segmentIndex, source);
    if (local.commitment().encode() != commitment->encode()) {
      throw std::runtime_error(
          "local block files no longer match the committed segment");
    }
    // A local audit identity: same protocol as a network provider, no stake.
    const crypto::KeyPair key = crypto::KeyPair::createDeterministicEd25519KeyPair(
        "nodo-archive-self-audit:" + context.genesis.deterministicId().toHex());
    archive::ArchiveProviderRegistry registry(context.manifest.chainId());
    archive::ArchiveProviderRegistrationFields fields;
    fields.chainId = context.manifest.chainId();
    fields.operatorId = "local-self-audit";
    fields.bondRawUnits = parameters.archiveMinBondPerSlotRawUnits();
    fields.declaredCapacityBytes = commitment->totalBytes();
    // The local exercise starts with the first real block after the base.
    // Activation and challenge each need the hash at their own height.
    fields.registeredHeight = context.manifest.checkpointHeight() + 1;
    if (registry.registerProvider(archive::ArchiveProviderRegistration::sign(fields, key),
                                  parameters) != archive::ArchiveRegistrationStatus::REGISTERED)
      throw std::runtime_error("cannot register the local audit identity");
    const auto activation = fields.registeredHeight + parameters.archiveProviderActivationDelayBlocks();
    if (activation > parameters.challengeSeedHeight(round))
      throw std::runtime_error("the local audit identity is not active at the seed height");
    const auto activationBlock = source(activation);
    if (!activationBlock || registry.activateAt(activation, activationBlock->blockHash) != 1)
      throw std::runtime_error("the local activation block is unavailable");

    const archive::ArchivalChallenge challenge = archive::ArchivalChallenge::derive(
        parameters, key.address().value(), *commitment, round,
        seedBlock->blockHash);
    const archive::ArchivalProof proof = archive::ArchivalProof::build(
        challenge, local, source, challenge.fields().issueHeight, key);
    const archive::ArchivalProofVerdict verdict =
        archive::ArchivalProofVerifier::verify(parameters, challenge, *commitment,
                                               registry, proof,
                                               archive::ArchivalReplayGuard(),
                                               proof.submittedHeight());
    passed = verdict.accepted();
    out << "Segment " << segmentIndex << " (heights " << commitment->firstHeight()
        << "-" << commitment->lastHeight() << ", " << commitment->totalBytes()
        << " bytes, " << commitment->pieceCount() << " pieces)\n"
        << "Challenge round: " << round << "\n"
        << "Sampled pieces: " << challenge.fields().sampleIndices.size() << "\n"
        << "Proof size: " << proof.encode().size() << " bytes\n"
        << "Verdict: " << archive::archivalProofStatusToString(verdict.status)
        << (verdict.reason.empty() ? "" : " (" + verdict.reason + ")") << "\n";
  } catch (const std::exception &error) {
    out << "Self-audit could not produce a proof: " << error.what() << "\n";
  }
  if (passed) {
    ++counters.passed;
  } else {
    ++counters.failed;
  }
  try {
    counters.save(context.directory);
  } catch (const std::exception &) {
  }
  return passed ? CommandLineResult::success(out.str() + "Self-audit PASSED\n")
                : failure(out.str() + "Self-audit FAILED");
}

} // namespace

bool CommandLineInterface::isHistoryCommand(const std::string &command) {
  return command.rfind("checkpoint ", 0) == 0 ||
         command.rfind("storage ", 0) == 0 ||
         command.rfind("pruning ", 0) == 0 || command.rfind("archive ", 0) == 0;
}

CommandLineResult
CommandLineInterface::executeHistoryCommand(const CommandLineOptions &options) {
  const std::string &command = options.command;
  if (command == "checkpoint verify-bootstrap") {
    return checkpointVerifyBootstrap(options);
  }
  if (command == "storage migrate" || command == "storage verify-migration") {
    return storageMigrate(options);
  }
  std::string error;
  const std::optional<DirectoryContext> context = openDirectory(options, error);
  if (!context) {
    return failure(error);
  }
  if (command == "checkpoint install" || command == "checkpoint audit-suffix") {
    const auto &network = context->genesis.networkParameters();
    const p2p::PeerInfo peer(options.peerId, options.endpoint,
                             network.protocolVersion(), 0, options.timestamp);
    if (command == "checkpoint audit-suffix") {
      const auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(
          context->directory, context->genesis, peer, true);
      const auto audit = node::ChainAuditor::auditCheckpointSuffix(loaded);
      return audit.passed() ? CommandLineResult::success(audit.toHumanReadableString())
                            : failure(audit.reason());
    }
    const auto anchor = node::TrustedCheckpointAnchor::parse(options.trustedCheckpoint);
    if (!anchor || options.sourceDataDirectory.empty()) {
      return failure("Installation requires --source-dir and an independently trusted "
                     "--trusted-checkpoint HEIGHT:CHECKPOINT_ID.");
    }
    try {
      const node::HistoryStore source(node::NodeDataDirectoryConfig(options.sourceDataDirectory));
      const auto checkpoint = source.loadCheckpoint(anchor->height);
      const auto bytes = source.loadSnapshotBytes(anchor->height, context->parameters.maxSnapshotBytes());
      if (!checkpoint || !bytes) {
        return failure("Source is missing the selected checkpoint or snapshot.");
      }
      const node::NodeRuntimeConfig config(context->genesis, peer, network.maxPeerCount());
      const auto artifact = node::FinalizedBlockArtifactCodec::readBlockArtifactFile(
          node::FinalizedBlockStore::blockFilePath(source.directory(), anchor->height));
      const auto tip = options.heightProvided ? options.height : anchor->height;
      if (tip < anchor->height || tip - anchor->height > node::HistorySyncLimits::kMaxRangeBlocks)
        return failure("Installation height must be the checkpoint or one of its next four blocks.");
      std::vector<node::BootstrapFinalizedBlock> suffix;
      for (auto height = anchor->height; height < tip;) {
        const auto path = node::FinalizedBlockStore::blockFilePath(source.directory(), ++height);
        if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)))
          return failure("Missing or unsafe checkpoint successor at height " + std::to_string(height));
        const auto successor = node::FinalizedBlockArtifactCodec::readBlockArtifactFile(path);
        suffix.push_back({successor.block(), successor.finalizedRecord()});
      }
      const auto runtime = node::AuthenticatedReplayBase::install(
          context->directory, config, *anchor, *checkpoint, *bytes, options.timestamp,
          artifact.block().header(), suffix);
      return CommandLineResult::success("Installed authenticated checkpoint at height " +
          std::to_string(runtime.blockchain().baseHeight()) + "\nFinalized tip height: " +
          std::to_string(runtime.blockchain().tipHeight()) + "\n");
    } catch (const std::exception &error) {
      return failure(error.what());
    }
  }
  if (command == "checkpoint status") {
    return checkpointStatus(options, *context);
  }
  if (command == "checkpoint list") {
    return checkpointList(options, *context);
  }
  if (command == "checkpoint show") {
    return checkpointShow(options, *context);
  }
  if (command == "checkpoint verify") {
    return checkpointVerify(options, *context);
  }
  if (command == "checkpoint backfill") {
    return checkpointBackfill(*context);
  }
  if (command == "storage status") {
    return storageStatus(options, *context);
  }
  if (command == "pruning status") {
    return pruning(options, *context, false);
  }
  if (command == "pruning run") {
    return pruning(options, *context, true);
  }
  if (command == "archive status") {
    return archiveStatus(options, *context);
  }
  if (command == "archive segments") {
    return archiveSegments(options, *context);
  }
  if (command == "archive enable") {
    node::PruningOptions archiveOnly;
    archiveOnly.mode = node::NodeStorageMode::ARCHIVE;
    if (options.dryRun) {
      const auto plan = node::HistoryPruningEngine::plan(
          context->directory, context->genesis, archiveOnly);
      return plan.success()
                 ? CommandLineResult::success("Pruning: DRY_RUN\n" + describePlan(plan))
                 : failure("Cannot plan archive mode: " + plan.reason);
    }
    const node::PruningRunResult result = node::HistoryPruningEngine::run(
        context->directory, context->genesis, archiveOnly, options.timestamp);
    return result.success()
               ? CommandLineResult::success(
                     "Archive mode enabled: every finalized block, checkpoint "
                     "and snapshot is kept.\n")
               : failure("Cannot enable archive mode: " + result.reason);
  }
  if (command == "archive self-audit") {
    return archiveSelfAudit(options, *context);
  }
  return CommandLineResult::failure(CommandLineStatus::INVALID_ARGUMENTS,
                                    "Unknown command: " + command + "\n\n" +
                                        helpText());
}

} // namespace nodo::app
