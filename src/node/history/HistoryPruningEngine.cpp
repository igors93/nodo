#include "node/history/HistoryPruningEngine.hpp"

#include "serialization/ObjectCodec.hpp"
#include "crypto/Hash256.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/NodePruningManifest.hpp"
#include "node/RuntimeStartupService.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/DeferredCheckpoints.hpp"
#include "../FinalizationWorker.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/StorageMigration.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "utils/JsonText.hpp"
#include "utils/SafeScalar.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <set>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace nodo::node {

namespace {

constexpr const char *kJournalSchema = "NODO_PRUNING_JOURNAL_V2";
constexpr const char *kLegacyJournalSchema = "NODO_PRUNING_JOURNAL_V1";
constexpr const char *kNone = "NONE";
constexpr std::size_t kMaxJournalTargets = 1'000'000;

std::string orNone(const std::optional<crypto::Hash256> &value) {
  return serialization::KeyValueFileCodec::optionalHashText(value);
}

std::optional<crypto::Hash256> fromNone(const std::string &value,
                                        const std::string &key) {
  return value == kNone ? std::nullopt
                        : std::optional<crypto::Hash256>(
                              crypto::Hash256::parseHex(value, key));
}

std::uint64_t parseU64(const std::map<std::string, std::string> &fields,
                       const std::string &key) {
  const auto found = fields.find(key);
  if (found == fields.end() || found->second.empty() ||
      found->second.size() > 20 ||
      found->second.find_first_not_of("0123456789") != std::string::npos ||
      (found->second.size() > 1 && found->second.front() == '0')) {
    throw std::invalid_argument("Malformed pruning numeric field: " + key);
  }
  return std::stoull(found->second);
}

std::int64_t parseI64(const std::map<std::string, std::string> &fields,
                      const std::string &key) {
  const std::uint64_t value = parseU64(fields, key);
  if (value > static_cast<std::uint64_t>(
                  std::numeric_limits<std::int64_t>::max())) {
    throw std::invalid_argument("Pruning timestamp is out of range: " + key);
  }
  return static_cast<std::int64_t>(value);
}

std::string requireField(const std::map<std::string, std::string> &fields,
                         const std::string &key) {
  const auto found = fields.find(key);
  if (found == fields.end()) {
    throw std::invalid_argument("Missing pruning field: " + key);
  }
  return found->second;
}

namespace fs = std::filesystem;
using Atomic = storage::AtomicFile;

void checkPath(const fs::path &path, bool directory) {
  const auto status = fs::symlink_status(path);
  if (!fs::exists(status)) return;
  if (directory ? !fs::is_directory(status) : !fs::is_regular_file(status))
    throw std::runtime_error("Unsafe pruning path: " + path.string());
#ifdef _WIN32
  const auto attrs = ::GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
    throw std::runtime_error("Unsafe pruning path: " + path.string());
#endif
}

void checkPruningPaths(const NodeDataDirectoryConfig &dir) {
  checkPath(dir.historyDirectoryPath(), true);
  checkPath(dir.historyPruningDirectoryPath(), true);
  checkPath(dir.historyPruningManifestPath(), false);
  checkPath(dir.pruningJournalPath(), false);
}

// A process can stop between AtomicFile's Windows retirement rename
// and unlink. Sweep only the exact retired names from the verified plan.
// Never treat an arbitrary file containing ".tmp." as a pruning target.
void clearRetiredNames(const fs::path &directory, const std::set<std::string> &names) {
  for (const auto &path : Atomic::listTemporaryWriteFiles(directory)) {
    const auto name = path.filename().string();
    auto pos = name.find(".tmp.");
    if (pos == std::string::npos || !names.contains(name.substr(0, pos))) continue;
    do {
      pos += 5;
      for (unsigned part = 0; part < 3; ++part) {
        const auto next = name.find_first_not_of("0123456789", pos);
        if (next == pos || pos >= name.size() || (part < 2 &&
            (next == std::string::npos || name[next] != '.'))) {
          pos = std::string::npos;
          break;
        }
        pos = next == std::string::npos ? name.size() : next + (part < 2 ? 1 : 0);
      }
    } while (pos < name.size() && name.compare(pos, 5, ".tmp.") == 0);
    if (pos != name.size()) continue;
    checkPath(path, false);
    Atomic::removeDurable(path);
  }
}

void clearPruningTemps(const NodeDataDirectoryConfig &dir) {
  clearRetiredNames(dir.historyPruningDirectoryPath(),
                    {dir.historyPruningManifestPath().filename().string(),
                     dir.pruningJournalPath().filename().string()});
}

void checkSnapshotPaths(const NodeDataDirectoryConfig &dir) {
  checkPath(dir.checkpointSnapshotsDirectoryPath(), true);
  checkPath(dir.checkpointsDirectoryPath(), true);
  checkPath(dir.runtimeDirectoryPath(), true);
  const auto cache = dir.fastSyncSnapshotsDirectoryPath();
  const auto generation = cache.parent_path().parent_path();
  if (generation != dir.rootPath()) {
    checkPath(generation.parent_path(), true);
    checkPath(generation, true);
    checkPath(cache.parent_path(), true);
  }
  checkPath(cache, true);
}

std::uint64_t checkedCount(std::uint64_t previous, std::size_t count) {
  if (count > UINT64_MAX - previous)
    throw std::overflow_error("Pruning counter overflow.");
  return previous + count;
}

void mergeSnapshotHeights(PruningManifestV2 &manifest,
                          const std::vector<std::uint64_t> &heights) {
  auto &ranges = manifest.snapshotRanges;
  for (const auto h : heights) ranges.emplace_back(h, h);
  std::sort(ranges.begin(), ranges.end());
  std::size_t used = 0;
  for (const auto &[first, last] : ranges) {
    if (used > 0 && (first <= ranges[used - 1].second ||
        first - ranges[used - 1].second == manifest.checkpointInterval)) {
      ranges[used - 1].second = std::max(ranges[used - 1].second, last);
    } else {
      ranges[used++] = {first, last};
    }
  }
  ranges.resize(used);
}

std::vector<std::uint64_t>
legacySnapshotHeights(const NodeDataDirectoryConfig &directory) {
  std::vector<std::uint64_t> heights;
  const auto path = directory.fastSyncSnapshotsDirectoryPath();
  if (!std::filesystem::is_directory(path)) {
    return heights;
  }
  for (const auto &entry : std::filesystem::directory_iterator(path)) {
    const auto height =
        HistoryStore::parseNumberedFileName(entry.path(), ".fastsnap");
    if (height) {
      checkPath(entry.path(), false);
      heights.push_back(*height);
    }
  }
  std::sort(heights.begin(), heights.end());
  return heights;
}

std::filesystem::path relativeSnapshot(std::uint64_t height) {
  return std::filesystem::path("history") / "snapshots" /
         (std::to_string(height) + ".snapshot");
}

std::filesystem::path relativeLegacySnapshot(std::uint64_t height) {
  return std::filesystem::path("runtime") / "fast_sync_snapshots" /
         (std::to_string(height) + ".fastsnap");
}

} // namespace

// The plan ID covers every target and every manifest field except the plan ID
// itself, in their binary form.
crypto::Hash256 PruningJournal::planIdFor(
    const std::vector<std::filesystem::path> &targets,
    const PruningManifestV2 &manifest) {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(targets.size()));
  for (const auto &target : targets) {
    writer.writeString(target.generic_string());
  }
  writer.writeUInt8(static_cast<std::uint8_t>(manifest.mode));
  writer.writeString(manifest.chainId);
  writer.writeHash(manifest.genesisConfigId);
  writer.writeUInt64(manifest.lastFinalizedHeight);
  writer.writeUInt64(manifest.lastCheckpointHeight);
  serialization::writeOptionalHash(writer, manifest.lastCheckpointId);
  writer.writeUInt64(manifest.lastPrunedHeight);
  writer.writeUInt64(manifest.retentionBlocks);
  writer.writeUInt32(manifest.retainedCheckpointSnapshots);
  writer.writeUInt64(manifest.prunedBlockBodies);
  writer.writeUInt64(manifest.prunedCheckpointSnapshots);
  writer.writeUInt64(manifest.prunedLegacySnapshots);
  writer.writeInt64(manifest.updatedAt);
  if (!manifest.legacy) {
    writer.writeHash(manifest.tipHash);
    serialization::writeOptionalHash(writer, manifest.previousPublication);
    writer.writeUInt64(manifest.checkpointInterval);
    writer.writeUInt64(manifest.snapshotRanges.size());
    for (const auto &[first, last] : manifest.snapshotRanges) {
      writer.writeUInt64(first);
      writer.writeUInt64(last);
    }
  }
  return crypto::taggedHash("HISTORY/PRUNING-PLAN", writer.bytes());
}

std::string PruningJournal::toFileContents() const {
  std::vector<std::pair<std::string, std::string>> fields;
  fields.emplace_back("planId", planId.toHex());
  fields.emplace_back("targetCount", std::to_string(targets.size()));
  for (std::size_t index = 0; index < targets.size(); ++index) {
    fields.emplace_back("target." + std::to_string(index),
                        targets[index].generic_string());
  }
  for (const auto &[key, value] : manifest.fields()) {
    fields.emplace_back("manifest." + key, value);
  }
  return serialization::KeyValueFileCodec::serialize(
      manifest.legacy ? kLegacyJournalSchema : kJournalSchema, fields);
}

PruningJournal PruningJournal::fromFileContents(const std::string &contents) {
  const serialization::KeyValueFileDocument document =
      serialization::KeyValueFileCodec::parse(
          contents, contents.starts_with(kLegacyJournalSchema) ? kLegacyJournalSchema
                                                              : kJournalSchema);
  const std::map<std::string, std::string> &fields = document.fields();
  PruningJournal journal;
  journal.planId = document.requireHash("planId");
  const std::uint64_t count = parseU64(fields, "targetCount");
  if (count > kMaxJournalTargets) {
    throw std::invalid_argument("Pruning journal has too many targets.");
  }
  std::set<std::string> allowed = {"planId", "targetCount"};
  for (std::uint64_t index = 0; index < count; ++index) {
    const std::string key = "target." + std::to_string(index);
    allowed.insert(key);
    const std::filesystem::path target(requireField(fields, key));
    if (!HistoryPruningEngine::isAllowedTarget(target)) {
      throw std::invalid_argument("Pruning journal names a forbidden path.");
    }
    if (!journal.targets.empty() && !(journal.targets.back() < target))
      throw std::invalid_argument("Unordered or duplicate pruning target.");
    journal.targets.push_back(target);
  }
  journal.manifest = PruningManifestV2::fromFields(fields, "manifest.");
  for (const auto &[key, value] : journal.manifest.fields()) {
    (void)value;
    allowed.insert("manifest." + key);
  }
  document.requireOnlyFields(allowed);
  if (journal.manifest.lastPlanId != journal.planId ||
      planIdFor(journal.targets, journal.manifest) != journal.planId ||
      journal.toFileContents() != contents) {
    throw std::invalid_argument("Pruning journal is not self-consistent.");
  }
  return journal;
}

namespace {

// Removes one allow-listed target. Missing files are already done.
fs::path removeTarget(const NodeDataDirectoryConfig &directory,
                      const std::filesystem::path &relative) {
  if (!HistoryPruningEngine::isAllowedTarget(relative)) {
    throw std::runtime_error("Refusing to remove a non-allow-listed path.");
  }
  // Journal paths are logical and allow only numbered snapshot names.
  // Resolve the cache inside the published generation under the history
  // lock. Never follow a generation chosen by the journal itself.
  const auto path = relative.extension() == ".fastsnap"
      ? directory.fastSyncSnapshotsDirectoryPath() / relative.filename()
      : directory.checkpointSnapshotsDirectoryPath() / relative.filename();
  checkPath(path.parent_path().parent_path(), true);
  checkPath(path.parent_path(), true);
  checkPath(path, false);
  // On POSIX the process may have died after unlink but before the
  // directory barrier. An absent name still requires that barrier.
  if (!Atomic::removeDurable(path)) Atomic::syncParent(path);
  return path;
}

void commitManifest(const NodeDataDirectoryConfig &directory,
                    const PruningManifestV2 &manifest) {
  storage::AtomicFile::writeTextFile(directory.historyPruningManifestPath(),
                                     manifest.toFileContents());
}

PruningRunResult rejectedRun(std::string reason) {
  PruningRunResult result;
  result.status = PruningRunStatus::REJECTED;
  result.reason = std::move(reason);
  return result;
}

struct PlannedRun {
  PruningRunResult result;
  std::vector<std::filesystem::path> targets;
  PruningManifestV2 manifest;
};

PlannedRun planRun(const NodeDataDirectoryConfig &directory,
                   const config::GenesisConfig &genesisConfig,
                   const PruningOptions &options, std::int64_t now,
                   const PruningJournal *prepared = nullptr) {
  PlannedRun planned;
  checkPruningPaths(directory);
  checkSnapshotPaths(directory);
  if (!StorageMigration::supportsHistoryLayout(directory)) {
    planned.result = rejectedRun("storage schema is missing or unsupported");
    return planned;
  }
  const NodeDataDirectoryReadResult runtime =
      NodeDataDirectory::loadManifest(directory);
  const auto &network = genesisConfig.networkParameters();
  if (!runtime.loaded() || !genesisConfig.isValid() ||
      runtime.manifest().chainId() != network.chainId() ||
      runtime.manifest().networkName() != network.networkName() ||
      runtime.manifest().protocolVersion() != network.protocolVersion() ||
      runtime.manifest().genesisConfigId() != genesisConfig.deterministicId()) {
    planned.result =
        rejectedRun("data directory manifest is missing or for another genesis");
    return planned;
  }
  const config::HistoryParameters parameters =
      config::HistoryParameters::forNetwork(
          genesisConfig.networkParameters().networkName());
  const HistoryStore store(directory);
  const std::uint64_t tip = runtime.manifest().latestBlockHeight();

  RetentionInputs inputs;
  inputs.mode = options.mode;
  inputs.tipHeight = tip;
  inputs.retentionBlocks = options.retentionBlocks;
  inputs.retainedCheckpointSnapshots = options.retainedCheckpointSnapshots;
  inputs.checkpointSnapshotHeights = store.snapshotHeights();
  inputs.legacyFastSyncSnapshotHeights = legacySnapshotHeights(directory);

  inputs.installedCheckpointHeight = runtime.manifest().checkpointHeight();
  if (fs::exists(directory.pruningManifestPath())) {
    const auto legacy = NodePruningManifest::fromFileContents(
        Atomic::readTextFile(directory.pruningManifestPath()));
    inputs.protectedLegacySnapshot = legacy.snapshotBoundaryHeight();
  }
  // Restore the original inventory for interrupted unlinks. No target
  // grants permission by itself. Recompute the release set from the
  // complete inventory and the verified material still on disk.
  if (prepared) {
    if (DeferredCheckpoints::pending(directory))
      throw std::runtime_error("Cannot resume snapshot removal during checkpoint backfill.");
    for (const auto &target : prepared->targets) {
      if (const auto h = HistoryStore::parseNumberedFileName(target, ".snapshot"))
        inputs.checkpointSnapshotHeights.push_back(*h);
      else
        inputs.legacyFastSyncSnapshotHeights.push_back(
            HistoryStore::parseNumberedFileName(target, ".fastsnap").value());
    }
    for (auto *values : {&inputs.checkpointSnapshotHeights,
                         &inputs.legacyFastSyncSnapshotHeights}) {
      std::sort(values->begin(), values->end());
      values->erase(std::unique(values->begin(), values->end()), values->end());
    }
  }
  if (store.conflictCount())
    throw std::runtime_error("Pruning requires a conflict-free checkpoint history.");
  for (auto it = inputs.checkpointSnapshotHeights.rbegin();
       it != inputs.checkpointSnapshotHeights.rend(); ++it) {
    if (*it > tip || tip - *it < parameters.checkpointConfirmationBlocks()) continue;
    if (CheckpointService::verifyStored(directory, genesisConfig, *it).isAccepted()) {
      inputs.verifiedCheckpointHeights.push_back(*it);
      break;
    }
  }

  // Only a reverified snapshot may describe holds. Later openings cannot
  // precede that checkpoint and a subsequently closed proposal is safe to
  // retain conservatively. A missing snapshot must never imply no holds.
  if (!inputs.verifiedCheckpointHeights.empty()) {
    const auto snapshot = store.loadSnapshot(inputs.verifiedCheckpointHeights.front(),
                                              parameters.maxSnapshotBytes());
    if (!snapshot) throw std::runtime_error("Verified pruning snapshot disappeared.");
    const auto execution = snapshot->state().verifiedExecutionState(&genesisConfig);
    if (!execution) throw std::runtime_error("Invalid governance retention snapshot.");
    inputs.holdGovernance(execution->governance);
  }

  planned.result.plan = HistoryRetentionPolicy::plan(parameters, inputs);
  const RetentionPlan &plan = planned.result.plan;
  for (const std::uint64_t height : plan.checkpointSnapshotsToPrune) {
    planned.targets.push_back(relativeSnapshot(height));
  }
  for (const std::uint64_t height : plan.legacySnapshotsToPrune) {
    planned.targets.push_back(relativeLegacySnapshot(height));
  }
  // The V1 snapshot journal has no record for body or index removal.
  // A read-only archival rehearsal has no path into this transaction.
  if (plan.blockBodyPruningAllowed || plan.blockBodySafeBelowHeight ||
      planned.targets.size() > kMaxJournalTargets)
    throw std::runtime_error("Unsupported pruning plan.");
  std::sort(planned.targets.begin(), planned.targets.end());
  AuthenticatedReplayBase::Ptr installed;
  if (!planned.targets.empty() && inputs.installedCheckpointHeight)
    installed = AuthenticatedReplayBase::load(directory, genesisConfig, runtime.manifest());
  if (!plan.checkpointSnapshotsToPrune.empty()) {
    if (!plan.baseCheckpointHeight)
      throw std::runtime_error("Snapshot pruning requires a confirmed checkpoint.");
    for (const auto height : inputs.checkpointSnapshotHeights) {
      if (height > tip || !parameters.isCheckpointHeight(height) ||
          !store.loadCheckpoint(height))
        throw std::runtime_error("Snapshot lacks a scheduled finalized checkpoint.");
      const bool released = std::binary_search(plan.checkpointSnapshotsToPrune.begin(),
                                              plan.checkpointSnapshotsToPrune.end(), height);
      if (released && prepared && !fs::exists(fs::symlink_status(store.snapshotPath(height))))
        continue;
      const auto verified = CheckpointService::verifyStored(directory, genesisConfig, height);
      if (!verified.isAccepted())
        throw std::runtime_error("Checkpoint needed for pruning failed verification: " +
                                 verified.reason());
      if (height <= inputs.installedCheckpointHeight) continue;
      const auto block = FinalizedBlockArtifactCodec::readBlockFile(
          FinalizedBlockStore::blockFilePath(directory, height));
      const auto checkpoint = store.loadCheckpoint(height);
      if (!checkpoint || block.index() != height || block.hash() != checkpoint->fields().blockHash ||
          block.stateRoot() != checkpoint->fields().stateRoot)
        throw std::runtime_error("Checkpoint does not match its local finalized block.");
    }
  }
  if (!plan.legacySnapshotsToPrune.empty()) {
    const FastSyncSnapshotStore cache(directory.fastSyncSnapshotsDirectoryPath());
    const auto newest = cache.loadLatest();
    if (!newest || newest->blockHeight() != inputs.legacyFastSyncSnapshotHeights.back() ||
        newest->blockHeight() > tip || newest->blockHeight() < inputs.installedCheckpointHeight ||
        newest->genesisConfigId() != genesisConfig.deterministicId() ||
        newest->chainId() != network.chainId() || newest->networkName() != network.networkName() ||
        !newest->verifiesProtocolStateRoot(&genesisConfig))
      throw std::runtime_error("Refusing to remove snapshots without a valid fast-sync cache.");
    // Internal consistency alone cannot tie the cache to this finalized
    // history. At the installed height there is no local block body.
    const auto height = newest->blockHeight();
    const auto matches = [&](const auto &hash, const auto &root) {
      return newest->blockHash() == hash && newest->stateRoot() == root;
    };
    if (height == tip) {
      if (!matches(runtime.manifest().latestBlockHash(), runtime.manifest().latestStateRoot()))
        throw std::runtime_error("Fast-sync cache differs from the finalized tip.");
    } else if (installed && height == inputs.installedCheckpointHeight) {
      const auto &fields = installed->checkpoint().fields();
      if (!matches(fields.blockHash, fields.stateRoot))
        throw std::runtime_error("Fast-sync cache differs from the installed checkpoint.");
    } else {
      const auto block = FinalizedBlockArtifactCodec::readBlockFile(
          FinalizedBlockStore::blockFilePath(directory, height));
      if (block.index() != height || !matches(block.hash(), block.stateRoot()))
        throw std::runtime_error("Fast-sync cache differs from its finalized block.");
    }
  }

  const auto previous = HistoryPruningEngine::loadManifest(directory);
  PruningManifestV2 &manifest = planned.manifest;
  manifest.mode = options.mode;
  manifest.chainId = runtime.manifest().chainId();
  manifest.genesisConfigId = runtime.manifest().genesisConfigId();
  manifest.lastFinalizedHeight = tip;
  if (const auto latest = store.latestCheckpoint()) {
    manifest.lastCheckpointHeight = latest->height();
    manifest.lastCheckpointId = latest->checkpointId();
  }
  manifest.retentionBlocks =
      std::max(options.retentionBlocks, parameters.minimumPruningRetentionBlocks());
  manifest.retainedCheckpointSnapshots =
      std::max(options.retainedCheckpointSnapshots,
               parameters.minimumRetainedCheckpointSnapshots());
  manifest.prunedCheckpointSnapshots = checkedCount(
      previous ? previous->prunedCheckpointSnapshots : 0, plan.checkpointSnapshotsToPrune.size());
  manifest.prunedLegacySnapshots = checkedCount(
      previous ? previous->prunedLegacySnapshots : 0, plan.legacySnapshotsToPrune.size());
  manifest.legacy = prepared && prepared->manifest.legacy;
  if (!manifest.legacy) {
    manifest.tipHash = runtime.manifest().latestBlockHash();
    manifest.checkpointInterval = parameters.checkpointIntervalBlocks();
    if (previous) {
      manifest.previousPublication = crypto::sha256(previous->toFileContents());
      manifest.snapshotRanges = previous->snapshotRanges;
    }
    mergeSnapshotHeights(manifest, plan.checkpointSnapshotsToPrune);
  }
  manifest.updatedAt = now;
  manifest.lastPlanId = PruningJournal::planIdFor(planned.targets, manifest);
  if (!manifest.isValid()) throw std::runtime_error("Proposed retention manifest is invalid.");
  planned.result.status = PruningRunStatus::DRY_RUN;
  planned.result.manifest = manifest;
  for (const auto &target : planned.targets) {
    planned.result.removedTargets.push_back(target.generic_string());
  }
  return planned;
}

} // namespace

bool PruningManifestV2::includesPrunedSnapshot(std::uint64_t height) const {
  if (!checkpointInterval || !height || height % checkpointInterval) return false;
  const auto it = std::lower_bound(snapshotRanges.begin(), snapshotRanges.end(), height,
      [](const auto &range, auto key) { return range.second < key; });
  return it != snapshotRanges.end() && it->first <= height;
}

bool PruningManifestV2::isValid() const {
  const bool archiveDefault = legacy && mode == NodeStorageMode::ARCHIVE &&
      !retentionBlocks && !retainedCheckpointSnapshots && !prunedCheckpointSnapshots &&
      !prunedLegacySnapshots && !lastPlanId && !lastCheckpointHeight;
  if (!utils::isSafeIdentifier(chainId, 128, "_-.:") || genesisConfigId.isZero() ||
      mode > NodeStorageMode::LIGHT || updatedAt <= 0 ||
      lastFinalizedHeight == UINT64_MAX || lastCheckpointHeight > lastFinalizedHeight ||
      (lastCheckpointHeight != 0) != lastCheckpointId.has_value() ||
      (lastCheckpointId && lastCheckpointId->isZero()) ||
      lastPrunedHeight || prunedBlockBodies ||
      (!archiveDefault && (!lastPlanId || lastPlanId->isZero() || !retentionBlocks ||
       retainedCheckpointSnapshots < config::HistoryParameters::kMinRetainedCheckpointSnapshots)))
    return false;
  if (legacy)
    return !checkpointInterval && snapshotRanges.empty() &&
           tipHash.isZero() && !previousPublication;
  if (!checkpointInterval || lastCheckpointHeight % checkpointInterval ||
      tipHash.isZero() || (previousPublication && previousPublication->isZero()) ||
      snapshotRanges.size() > kMaxJournalTargets) return false;
  std::uint64_t previous = 0;
  auto remaining = prunedCheckpointSnapshots;
  for (const auto &[first, last] : snapshotRanges) {
    if (!first || first > last || last > lastCheckpointHeight ||
        first % checkpointInterval || last % checkpointInterval ||
        (previous && (first <= previous || first - previous <= checkpointInterval)))
      return false;
    const auto count = 1 + (last - first) / checkpointInterval;
    if (count > remaining) return false;
    remaining -= count;
    previous = last;
  }
  return true;
}

std::vector<std::pair<std::string, std::string>>
PruningManifestV2::fields() const {
  std::vector<std::pair<std::string, std::string>> result{
      {"mode", nodeStorageModeToString(mode)},
      {"chainId", chainId},
      {"genesisConfigId", genesisConfigId.toHex()},
      {"lastFinalizedHeight", std::to_string(lastFinalizedHeight)},
      {"lastCheckpointHeight", std::to_string(lastCheckpointHeight)},
      {"lastCheckpointId", orNone(lastCheckpointId)},
      {"lastPrunedHeight", std::to_string(lastPrunedHeight)},
      {"retentionBlocks", std::to_string(retentionBlocks)},
      {"retainedCheckpointSnapshots",
       std::to_string(retainedCheckpointSnapshots)},
      {"prunedBlockBodies", std::to_string(prunedBlockBodies)},
      {"prunedCheckpointSnapshots", std::to_string(prunedCheckpointSnapshots)},
      {"prunedLegacySnapshots", std::to_string(prunedLegacySnapshots)},
      {"lastPlanId", orNone(lastPlanId)},
      {"updatedAt", std::to_string(updatedAt)},
  };
  if (!legacy) {
    result.emplace_back("tipHash", tipHash.toHex());
    result.emplace_back("previousPublication", orNone(previousPublication));
    result.emplace_back("checkpointInterval", std::to_string(checkpointInterval));
    result.emplace_back("snapshotRuns", std::to_string(snapshotRanges.size()));
    std::size_t index = 0;
    for (const auto &[first, last] : snapshotRanges) {
      const auto prefix = "run." + std::to_string(index++);
      result.emplace_back(prefix + ".first", std::to_string(first));
      result.emplace_back(prefix + ".last", std::to_string(last));
    }
    const auto body = serialization::KeyValueFileCodec::serialize(SCHEMA, result);
    result.emplace_back("checksum", crypto::taggedHash("HISTORY/RETENTION", body).toHex());
  }
  return result;
}

PruningManifestV2
PruningManifestV2::fromFields(const std::map<std::string, std::string> &fields,
                              const std::string &prefix) {
  const auto field = [&](const std::string &key) {
    return requireField(fields, prefix + key);
  };
  PruningManifestV2 manifest;
  const auto mode = nodeStorageModeFromString(field("mode"));
  if (!mode || field("mode") != nodeStorageModeToString(*mode)) {
    throw std::invalid_argument("Unknown pruning manifest mode.");
  }
  manifest.mode = *mode;
  manifest.chainId = field("chainId");
  manifest.genesisConfigId =
      crypto::Hash256::parseHex(field("genesisConfigId"), "genesisConfigId");
  manifest.lastFinalizedHeight = parseU64(fields, prefix + "lastFinalizedHeight");
  manifest.lastCheckpointHeight =
      parseU64(fields, prefix + "lastCheckpointHeight");
  manifest.lastCheckpointId =
      fromNone(field("lastCheckpointId"), "lastCheckpointId");
  manifest.lastPrunedHeight = parseU64(fields, prefix + "lastPrunedHeight");
  manifest.retentionBlocks = parseU64(fields, prefix + "retentionBlocks");
  const std::uint64_t snapshots =
      parseU64(fields, prefix + "retainedCheckpointSnapshots");
  if (snapshots > std::numeric_limits<std::uint32_t>::max()) {
    throw std::invalid_argument("Retained snapshot count is out of range.");
  }
  manifest.retainedCheckpointSnapshots = static_cast<std::uint32_t>(snapshots);
  manifest.prunedBlockBodies = parseU64(fields, prefix + "prunedBlockBodies");
  manifest.prunedCheckpointSnapshots =
      parseU64(fields, prefix + "prunedCheckpointSnapshots");
  manifest.prunedLegacySnapshots =
      parseU64(fields, prefix + "prunedLegacySnapshots");
  manifest.lastPlanId = fromNone(field("lastPlanId"), "lastPlanId");
  manifest.updatedAt = parseI64(fields, prefix + "updatedAt");
  manifest.legacy = !fields.contains(prefix + "tipHash");
  if (!manifest.legacy) {
    manifest.tipHash = crypto::Hash256::parseHex(field("tipHash"), "tipHash");
    manifest.previousPublication = fromNone(field("previousPublication"), "previousPublication");
    manifest.checkpointInterval = parseU64(fields, prefix + "checkpointInterval");
    const auto count = parseU64(fields, prefix + "snapshotRuns");
    if (count > kMaxJournalTargets || count > fields.size() / 2)
      throw std::invalid_argument("Too many pruning ranges.");
    for (std::uint64_t i = 0; i < count; ++i) {
      const auto key = prefix + "run." + std::to_string(i);
      manifest.snapshotRanges.emplace_back(parseU64(fields, key + ".first"),
                                           parseU64(fields, key + ".last"));
    }
    if (field("checksum") != manifest.fields().back().second)
      throw std::invalid_argument("Pruning manifest checksum mismatch.");
  }
  if (!manifest.isValid()) {
    throw std::invalid_argument("Pruning manifest is inconsistent.");
  }
  return manifest;
}

std::string PruningManifestV2::toFileContents() const {
  if (!isValid()) {
    throw std::logic_error("Refusing to write an invalid pruning manifest.");
  }
  return serialization::KeyValueFileCodec::serialize(legacy ? LEGACY_SCHEMA : SCHEMA, fields());
}

PruningManifestV2
PruningManifestV2::fromFileContents(const std::string &contents) {
  const serialization::KeyValueFileDocument document =
      serialization::KeyValueFileCodec::parse(
          contents, contents.starts_with(LEGACY_SCHEMA) ? LEGACY_SCHEMA : SCHEMA);
  std::set<std::string> allowed;
  PruningManifestV2 manifest = fromFields(document.fields(), "");
  for (const auto &[key, value] : manifest.fields()) {
    (void)value;
    allowed.insert(key);
  }
  document.requireOnlyFields(allowed);
  if (manifest.toFileContents() != contents) {
    throw std::invalid_argument("Pruning manifest is not canonical.");
  }
  return manifest;
}

std::string PruningManifestV2::serializeJson() const {
  using utils::jsonString;
  std::ostringstream oss;
  oss << "{\"mode\":" << jsonString(nodeStorageModeToString(mode))
      << ",\"chainId\":" << jsonString(chainId)
      << ",\"lastFinalizedHeight\":" << lastFinalizedHeight
      << ",\"lastCheckpointHeight\":" << lastCheckpointHeight
      << ",\"lastCheckpointId\":"
      << jsonString(lastCheckpointId ? lastCheckpointId->toHex() : "")
      << ",\"lastPrunedHeight\":" << lastPrunedHeight
      << ",\"retentionBlocks\":" << retentionBlocks
      << ",\"retainedCheckpointSnapshots\":" << retainedCheckpointSnapshots
      << ",\"prunedBlockBodies\":" << prunedBlockBodies
      << ",\"prunedCheckpointSnapshots\":" << prunedCheckpointSnapshots
      << ",\"prunedLegacySnapshots\":" << prunedLegacySnapshots
      << ",\"lastPlanId\":"
      << jsonString(lastPlanId ? lastPlanId->toHex() : "")
      << ",\"updatedAt\":" << updatedAt << "}";
  return oss.str();
}

std::string pruningRunStatusToString(PruningRunStatus status) {
  switch (status) {
  case PruningRunStatus::APPLIED:
    return "APPLIED";
  case PruningRunStatus::NOOP:
    return "NOOP";
  case PruningRunStatus::DRY_RUN:
    return "DRY_RUN";
  case PruningRunStatus::REJECTED:
    return "REJECTED";
  }
  return "REJECTED";
}

bool HistoryPruningEngine::isAllowedTarget(const std::filesystem::path &relative) {
  if (relative.empty() || relative.is_absolute() || relative.has_root_name() ||
      relative.has_root_directory()) {
    return false;
  }
  std::vector<std::string> parts;
  for (const auto &part : relative) {
    const std::string text = part.string();
    if (text.empty() || text == "." || text == "..") {
      return false;
    }
    parts.push_back(text);
  }
  if (parts.size() != 3) return false;
  if (parts[0] == "history" && parts[1] == "snapshots")
    return HistoryStore::parseNumberedFileName(relative, ".snapshot").value_or(0) > 0;
  if (parts[0] == "runtime" && parts[1] == "fast_sync_snapshots")
    return HistoryStore::parseNumberedFileName(relative, ".fastsnap").value_or(0) > 0;
  return false;
}

std::optional<PruningManifestV2>
HistoryPruningEngine::loadManifest(const NodeDataDirectoryConfig &directory) {
  checkPruningPaths(directory);
  const auto path = directory.historyPruningManifestPath();
  if (!fs::exists(path)) return std::nullopt;
  const auto manifest = PruningManifestV2::fromFileContents(Atomic::readTextFile(path));
  const auto runtime = NodeDataDirectory::loadManifest(directory);
  if (!runtime.loaded()) throw std::runtime_error("Cannot validate pruning manifest identity.");
  const auto &tip = runtime.manifest();
  const auto network = config::HistoryParameters::forNetwork(tip.networkName());
  if (manifest.chainId != tip.chainId() || manifest.genesisConfigId != tip.genesisConfigId() ||
      manifest.lastFinalizedHeight > tip.latestBlockHeight() ||
      (!manifest.legacy && manifest.lastFinalizedHeight == tip.latestBlockHeight() &&
       manifest.tipHash != tip.latestBlockHash()) ||
      (!(manifest.legacy && !manifest.lastPlanId) &&
       (manifest.retentionBlocks < network.minimumPruningRetentionBlocks() ||
        manifest.retainedCheckpointSnapshots < network.minimumRetainedCheckpointSnapshots())) ||
      (!manifest.legacy && manifest.checkpointInterval != network.checkpointIntervalBlocks()) ||
      (manifest.lastCheckpointHeight &&
       !network.isCheckpointHeight(manifest.lastCheckpointHeight)))
    throw std::runtime_error("Pruning manifest disagrees with the local chain or retention floors.");
  return manifest;
}

bool HistoryPruningEngine::snapshotPruned(const NodeDataDirectoryConfig &directory,
                                          std::uint64_t height) {
  const auto pending = directory.pruningJournalPath();
  const auto manifest = loadManifest(directory);
  if (fs::exists(pending)) {
    const auto journal = PruningJournal::fromFileContents(Atomic::readTextFile(pending));
    if (!manifest || manifest->lastPlanId != journal.planId)
      throw std::runtime_error("Pending pruning recovery.");
  }
  return manifest && manifest->includesPrunedSnapshot(height) &&
         !fs::exists(fs::symlink_status(HistoryStore(directory).snapshotPath(height)));
}

bool HistoryPruningEngine::shouldRunAutomatically(
    const config::HistoryParameters &parameters, std::uint64_t tipHeight) {
  if (!parameters.isValid() ||
      tipHeight < parameters.checkpointConfirmationBlocks()) {
    return false;
  }
  return parameters.isCheckpointHeight(tipHeight -
                                       parameters.checkpointConfirmationBlocks());
}

namespace {

void requireSettledFinalization(const NodeDataDirectoryConfig &dir) {
  if (finalization::Worker::pending(dir))
    throw std::runtime_error("Finish queued maintenance before changing retention.");
  if (fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(dir))))
    throw std::runtime_error("Recover pending finalization before changing retention.");
}

PruningRecoveryResult quarantine(const fs::path &path, const std::string &bytes,
                                  const std::string &reason) {
  const auto suffix = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  Atomic::writeTextFile(path.parent_path() / ("journal.quarantined." + std::to_string(suffix)),
                        bytes);
  Atomic::removeDurable(path);
  return {PruningRecoveryStatus::QUARANTINED, "pruning journal rejected: " + reason, 0};
}

} // namespace

PruningRecoveryResult
HistoryPruningEngine::recover(const NodeDataDirectoryConfig &directory) {
  const storage::HistoryWriteLock lock(directory.rootPath());
  requireSettledFinalization(directory);
  checkPruningPaths(directory);
  if (!fs::exists(directory.pruningJournalPath())) {
    clearPruningTemps(directory);
    HistoryStore(directory).recoverSnapshotPages(false, true);
    return {};
  }
  const auto runtime = NodeDataDirectory::loadManifest(directory);
  if (!runtime.loaded()) throw std::runtime_error("Missing runtime manifest for pruning.");
  const auto genesis = RuntimeStartupService::resolveGenesis(
      runtime.manifest().networkName(), directory.rootPath(), {});
  if (!genesis.found()) throw std::runtime_error(genesis.reason());
  return recoverUnderLock(directory, genesis.genesis());
}

PruningRecoveryResult HistoryPruningEngine::recover(
    const NodeDataDirectoryConfig &directory, const config::GenesisConfig &genesisConfig) {
  const storage::HistoryWriteLock lock(directory.rootPath());
  requireSettledFinalization(directory);
  const auto result = recoverUnderLock(directory, genesisConfig);
  if (result.status == PruningRecoveryStatus::NOTHING_TO_RECOVER)
    HistoryStore(directory).recoverSnapshotPages(false, true);
  return result;
}

PruningRecoveryResult HistoryPruningEngine::recoverUnderLock(
    const NodeDataDirectoryConfig &directory, const config::GenesisConfig &genesisConfig) {
  checkPruningPaths(directory);
  const auto path = directory.pruningJournalPath();
  if (!fs::exists(path)) {
    clearPruningTemps(directory);
    HistoryStore(directory).recoverSnapshotPages();
    return {};
  }
  const auto runtime = NodeDataDirectory::loadManifest(directory);
  if (!runtime.loaded() || !genesisConfig.isValid() ||
      runtime.manifest().genesisConfigId() != genesisConfig.deterministicId())
    throw std::runtime_error("Pruning recovery needs a matching local genesis.");

  // A blocked read, a missing proof or a failed durability barrier can be
  // retried. Only malformed bytes or a proven conflict warrant quarantine.
  const auto bytes = Atomic::readTextFile(path);
  PruningJournal journal;
  try {
    journal = PruningJournal::fromFileContents(bytes);
  } catch (const std::logic_error &error) {
    return quarantine(path, bytes, error.what());
  }
  const auto &m = journal.manifest;
  const auto &tip = runtime.manifest();
  if (tip.chainId() != m.chainId || m.genesisConfigId != tip.genesisConfigId() ||
      m.lastFinalizedHeight != tip.latestBlockHeight() ||
      (!m.legacy && m.tipHash != tip.latestBlockHash()))
    return quarantine(path, bytes, "chain identity or finalized tip changed");
  const auto previous = loadManifest(directory);
  if (previous && previous->toFileContents() == m.toFileContents()) {
    // The publication rename succeeded. Never repeat a deletion on a file
    // restored since that publication.
    Atomic::syncParent(directory.historyPruningManifestPath());
    clearPruningTemps(directory);
    Atomic::removeDurable(path);
    return {PruningRecoveryStatus::RECOVERED, "retired committed pruning journal", 0};
  }
  std::optional<crypto::Hash256> predecessor;
  if (previous) predecessor = crypto::sha256(previous->toFileContents());
  if ((!m.legacy && predecessor != m.previousPublication) ||
      (m.legacy && previous && !previous->legacy))
    return quarantine(path, bytes, "stale pruning publication");

  PruningOptions options;
  options.mode = m.mode;
  options.retentionBlocks = m.retentionBlocks;
  options.retainedCheckpointSnapshots = m.retainedCheckpointSnapshots;
  const auto recomputed = planRun(directory, genesisConfig, options, m.updatedAt, &journal);
  if (!recomputed.result.success()) throw std::runtime_error(recomputed.result.reason);
  if (recomputed.targets != journal.targets || recomputed.manifest.toFileContents() != m.toFileContents())
    return quarantine(path, bytes, "release set disagrees with verified checkpoint policy");

  // A previous writer may have stopped between publishing PREPARE and
  // syncing its directory. A second crash must not lose the record of
  // any removal we are about to repeat.
  Atomic::syncParent(path);
  std::map<fs::path, std::set<std::string>> retired;
  for (const auto &target : journal.targets) {
    const auto removed = removeTarget(directory, target);
    retired[removed.parent_path()].insert(removed.filename().string());
  }
  for (const auto &[folder, names] : retired) clearRetiredNames(folder, names);
  if (!recomputed.result.plan.checkpointSnapshotsToPrune.empty())
    HistoryStore(directory).recoverSnapshotPages(true);
  clearPruningTemps(directory);
  commitManifest(directory, m);
  Atomic::removeDurable(path);
  return {PruningRecoveryStatus::RECOVERED, "recovered pruning plan " + journal.planId.toHex(),
          journal.targets.size()};
}

PruningRunResult
HistoryPruningEngine::plan(const NodeDataDirectoryConfig &directory,
                           const config::GenesisConfig &genesisConfig,
                           const PruningOptions &options) {
  try {
    const std::int64_t now =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count();
    return planRun(directory, genesisConfig, options, now).result;
  } catch (const std::exception &error) {
    return rejectedRun(error.what());
  }
}

PruningRunResult HistoryPruningEngine::run(const NodeDataDirectoryConfig &directory,
                                           const config::GenesisConfig &genesisConfig,
                                           const PruningOptions &options,
                                           std::int64_t now) {
  try {
    if (options.dryRun) return planRun(directory, genesisConfig, options, now).result;
    const storage::HistoryWriteLock lock(directory.rootPath());
    CertifiedBlockAlarm::requireClear(directory);
    requireSettledFinalization(directory);
    return runUnderLock(directory, genesisConfig, options, now);
  } catch (const std::exception &error) {
    return rejectedRun(error.what());
  }
}

PruningRunResult HistoryPruningEngine::runUnderLock(
    const NodeDataDirectoryConfig &directory, const config::GenesisConfig &genesisConfig,
    const PruningOptions &options, std::int64_t now) {
  if (now <= 0) {
    return rejectedRun("pruning timestamp must be positive");
  }
  bool recovered = false;
  try {
    if (options.dryRun) return planRun(directory, genesisConfig, options, now).result;
    if (DeferredCheckpoints::pending(directory))
      return rejectedRun("Recover deferred checkpoints before changing retention.");
    const auto recovery = recoverUnderLock(directory, genesisConfig);
    if (recovery.status == PruningRecoveryStatus::QUARANTINED) {
      return rejectedRun(recovery.reason);
    }
    recovered = recovery.status == PruningRecoveryStatus::RECOVERED;

    PlannedRun planned = planRun(directory, genesisConfig, options, now);
    planned.result.recoveredInterruptedRun = recovered;
    if (!planned.result.success()) return planned.result;
    // Maintenance can be retried after recovery has already published
    // this exact run. Do not replace the committed plan or double-count.
    if (planned.targets.empty()) {
      const auto current = loadManifest(directory);
      const auto &next = planned.manifest;
      if (current && !current->legacy && current->tipHash == next.tipHash &&
          current->lastFinalizedHeight == next.lastFinalizedHeight &&
          current->lastCheckpointId == next.lastCheckpointId &&
          current->mode == next.mode && current->retentionBlocks == next.retentionBlocks &&
          current->retainedCheckpointSnapshots == next.retainedCheckpointSnapshots) {
        planned.result.manifest = current;
        planned.result.status = PruningRunStatus::NOOP;
        planned.result.reason = "retention policy already published";
        return planned.result;
      }
    }
    // A mode-only change publishes a new lookup range even when no
    // snapshot files are released. It follows the same recovery protocol.
    // PREPARE
    const PruningJournal journal{*planned.manifest.lastPlanId, planned.targets,
                                  planned.manifest};
    const auto prepared = journal.toFileContents();
    (void)PruningJournal::fromFileContents(prepared);
    Atomic::writeTextFile(directory.pruningJournalPath(), prepared);
    if (options.crashPoint == PruningCrashPoint::AFTER_PREPARE) {
      throw std::runtime_error("simulated crash after PREPARE");
    }
    // DELETE
    bool first = true;
    for (const auto &target : planned.targets) {
      removeTarget(directory, target);
      if (first && options.crashPoint == PruningCrashPoint::AFTER_FIRST_DELETE) {
        throw std::runtime_error("simulated crash after the first DELETE");
      }
      first = false;
    }
    // Release pages only after their snapshot names have been durably
    // removed. An interrupted sweep is retried under this same journal.
    if (!planned.result.plan.checkpointSnapshotsToPrune.empty())
      HistoryStore(directory).recoverSnapshotPages(true);
    if (options.crashPoint == PruningCrashPoint::BEFORE_COMMIT) {
      throw std::runtime_error("simulated crash before COMMIT");
    }
    // COMMIT
    commitManifest(directory, planned.manifest);
    if (options.crashPoint == PruningCrashPoint::AFTER_COMMIT)
      throw std::runtime_error("simulated crash after COMMIT");
    Atomic::removeDurable(directory.pruningJournalPath());
    if (options.crashPoint == PruningCrashPoint::AFTER_JOURNAL_REMOVAL)
      throw std::runtime_error("simulated crash after journal removal");
    if (planned.targets.empty()) {
      planned.result.status = PruningRunStatus::NOOP;
      planned.result.reason = "pruning policy recorded; nothing is eligible";
      return planned.result;
    }
    planned.result.status = PruningRunStatus::APPLIED;
    planned.result.reason = "removed " +
                            std::to_string(planned.targets.size()) +
                            " file(s) released by every retention rule";
    return planned.result;
  } catch (const std::exception &error) {
    PruningRunResult result = rejectedRun(error.what());
    result.recoveredInterruptedRun = recovered;
    return result;
  }
}

} // namespace nodo::node
