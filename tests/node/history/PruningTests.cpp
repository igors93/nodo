#include "../../common/HashTestSupport.hpp"
#include "../../common/HistoryChainFixture.hpp"
#include "../../common/TestFramework.hpp"

#include "config/HistoryParameters.hpp"
#include "node/NodePruningManifest.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/NodePruningService.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryRetentionPolicy.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/PruningRehearsal.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/history/StorageMigration.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include <algorithm>
#include <iostream>
#include <map>
#include <set>
#include <cstdlib>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#endif

using nodo::test::HistoryChainFixture;
using nodo::test::require;
using namespace nodo;
using namespace nodo::node;

namespace {

const config::HistoryParameters &parameters() {
  static const config::HistoryParameters params =
      config::HistoryParameters::developmentLocal();
  return params;
}

std::size_t blockFileCount(const NodeDataDirectoryConfig &directory) {
  std::size_t count = 0;
  for (const auto &entry :
       std::filesystem::directory_iterator(directory.blocksDirectoryPath())) {
    if (entry.path().extension() == ".nodo") {
      ++count;
    }
  }
  return count;
}

// Independent copy of a prepared chain directory for destructive scenarios.
class DirectoryCopy {
public:
  DirectoryCopy(const HistoryChainFixture &source, const std::string &name)
      : m_path(std::filesystem::temp_directory_path() /
               ("nodo-history-copy-" + name)) {
    std::error_code ec;
    std::filesystem::remove_all(m_path, ec);
    std::filesystem::copy(source.path(), m_path,
                          std::filesystem::copy_options::recursive);
  }
  ~DirectoryCopy() {
    std::error_code ec;
    std::filesystem::remove_all(m_path, ec);
  }
  NodeDataDirectoryConfig directory() const {
    return NodeDataDirectoryConfig(m_path);
  }
  const std::filesystem::path &path() const { return m_path; }

private:
  std::filesystem::path m_path;
};

PruningOptions normalOptions() {
  PruningOptions options;
  options.mode = NodeStorageMode::NORMAL;
  options.retentionBlocks = parameters().minimumPruningRetentionBlocks();
  options.retainedCheckpointSnapshots = 2;
  return options;
}

void testRetentionCategories() {
  RetentionInputs inputs;
  inputs.mode = NodeStorageMode::ARCHIVE;
  inputs.tipHeight = 100000;
  inputs.verifiedCheckpointHeights = {99984, 99992};
  inputs.checkpointSnapshotHeights = {99976, 99984, 99992};
  inputs.legacyFastSyncSnapshotHeights = {99998, 99999, 100000};
  inputs.retentionBlocks = 16;
  inputs.retainedCheckpointSnapshots = 2;

  RetentionPlan archive = HistoryRetentionPolicy::plan(parameters(), inputs);
  require(!archive.blockBodyPruningAllowed &&
              archive.checkpointSnapshotsToPrune.empty() &&
              archive.legacySnapshotsToPrune.empty(),
          "archive mode never prunes");

  inputs.mode = NodeStorageMode::NORMAL;
  RetentionPlan normal = HistoryRetentionPolicy::plan(parameters(), inputs);
  require(normal.baseCheckpointHeight == 99992,
          "the newest confirmed checkpoint with a snapshot is the base");
  // Window floor 99985, replay floor 99993, but the pending epoch-1..3
  // reward settlement still needs every block of epoch 3 (86401..).
  require(normal.blockBodyCandidateBelowHeight == 86401,
          "reward settlement holds the whole current epoch");
  require(!normal.blockBodyPruningAllowed &&
              std::any_of(normal.blockBodyBlockers.begin(),
                          normal.blockBodyBlockers.end(),
                          [](const std::string &b) {
                            return b.find("3.17") != std::string::npos;
                          }),
          "V1 has no finalized archive evidence for body pruning");
  require(normal.checkpointSnapshotsToPrune ==
              std::vector<std::uint64_t>({99976}),
          "keep the newest two checkpoint snapshots");
  require(normal.legacySnapshotsToPrune ==
              std::vector<std::uint64_t>({99998, 99999}),
          "keep only the newest legacy snapshot");
  for (const RetentionRule &rule : normal.rules) {
    if (rule.category == RetentionCategory::GENESIS_AND_IDENTITY ||
        rule.category == RetentionCategory::CHECKPOINT_COMMITMENTS ||
        rule.category == RetentionCategory::HEADERS_AND_QCS) {
      require(rule.permanent, retentionCategoryToString(rule.category) +
                                  " is permanent");
    }
  }

  require(normal.blockBodySafeBelowHeight == 0,
          "A prospective floor cannot authorize block removal.");

  inputs.earliestOpenGovernanceHeight = 50000;
  require(HistoryRetentionPolicy::plan(parameters(), inputs)
                  .blockBodyCandidateBelowHeight == 50000,
          "an open proposal holds its blocks");
  inputs.earliestOpenGovernanceHeight.reset();
  inputs.earliestTimelockedTreasuryHeight = 40000;
  require(HistoryRetentionPolicy::plan(parameters(), inputs)
                  .blockBodyCandidateBelowHeight == 40000,
          "a queued treasury action holds its blocks");
  inputs.earliestTimelockedTreasuryHeight.reset();

  config::HistoryParameterValues strict = parameters().values();
  strict.archiveMinProvenReplicasBeforePrune = 2;
  const config::HistoryParameters strictParameters(strict);
  require(strictParameters.isValid(), strictParameters.validationError());
  const auto unproven = HistoryRetentionPolicy::plan(strictParameters, inputs);
  require(unproven.blockBodySafeBelowHeight == 0 && !unproven.blockBodyPruningAllowed,
          "No operator observations are available on V1.");
  auto boundary = inputs;
  const auto epoch = NODO_VALIDATOR_EPOCH_BLOCKS;
  boundary.tipHeight = 2 * epoch;
  boundary.verifiedCheckpointHeights = {boundary.tipHeight - 8};
  boundary.checkpointSnapshotHeights = boundary.verifiedCheckpointHeights;
  require(HistoryRetentionPolicy::plan(parameters(), boundary).blockBodyCandidateBelowHeight == epoch + 1,
          "The final block of an epoch does not yet settle that epoch.");
  ++boundary.tipHeight;
  require(HistoryRetentionPolicy::plan(parameters(), boundary).blockBodyCandidateBelowHeight ==
              boundary.tipHeight - boundary.retentionBlocks + 1,
          "The next finalized block completes settlement and advances the floor.");

  inputs.verifiedCheckpointHeights = {99990};
  inputs.checkpointSnapshotHeights = {99990};
  require(!HistoryRetentionPolicy::plan(parameters(), inputs).baseCheckpointHeight,
          "A non-scheduled height cannot be a base.");
  inputs.verifiedCheckpointHeights = {99999};
  inputs.checkpointSnapshotHeights = {99999};
  require(!HistoryRetentionPolicy::plan(parameters(), inputs)
               .baseCheckpointHeight.has_value(),
          "a checkpoint inside the confirmation depth is not a base");

  require(nodeStorageModeFromString("full") == NodeStorageMode::NORMAL &&
              nodeStorageModeFromString("ARCHIVE") == NodeStorageMode::ARCHIVE &&
              !nodeStorageModeFromString("prune-everything").has_value(),
          "storage mode names");
}

void testIsolatedRehearsal(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "signed-retention");
  const HistoryStore store(copy.directory());
  const auto genesis = chain.genesis();
  const auto &network = genesis.networkParameters();
  const p2p::PeerInfo peer(chain.peerId(), "127.0.0.1:9911", network.protocolVersion(),
                           0, chain.kBaseTimestamp);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(copy.directory(), genesis, peer);
  require(loaded.loaded(), loaded.reason());
  const auto &runtime = loaded.runtime();
  const auto checkpoint = store.loadCheckpoint(16).value();
  TrustedCheckpointAnchor pin{16, checkpoint.checkpointId()};
  const auto now = chain.timestampFor(24) + 1;
  const auto commitments = store.loadSegmentCommitments(checkpoint.fields().archiveSealedSegmentCount);
  require(commitments.has_value(), "Missing fixture segments.");
  const auto blocks = blockFileCount(copy.directory());
  const auto source = [&](std::uint64_t height) -> std::optional<archive::ArchivedBlock> {
    const auto block = runtime.blockchain().blockByHeight(height);
    if (!block) return std::nullopt;
    return archive::ArchivedBlock{block->hash(), block->encode()};
  };
  RehearsalInputs trial;
  trial.membership = [&](std::uint64_t index) { return archive::ArchiveIndex::prove(*commitments, index); };
  std::map<std::string, crypto::KeyPair> keys;
  auto registerProvider = [&](std::string keyName, std::string operatorId, std::uint64_t slots) {
    auto key = crypto::KeyPair::createDeterministicEd25519KeyPair(keyName);
    archive::ArchiveProviderRegistrationFields fields;
    fields.chainId = network.chainId();
    fields.operatorId = std::move(operatorId);
    fields.registeredHeight = 1;
    fields.declaredCapacityBytes = 1ULL << 32;
    fields.bondRawUnits = parameters().archiveMinBondPerSlotRawUnits() * slots;
    auto registration = archive::ArchiveProviderRegistration::sign(fields, key);
    keys.emplace(registration.fields().providerId, key);
    return registration;
  };
  for (int i = 0; i < 3; ++i)
    trial.registrations.push_back(registerProvider("replica-" + std::to_string(i),
                                                   "operator-" + std::to_string(i), 4));
  auto respond = [&](const archive::ArchivalChallenge &challenge) {
    const auto &fields = challenge.fields();
    const auto segment = archive::ArchiveSegmentBuilder::build(
        parameters(), network.chainId(), fields.segmentIndex, source);
    return RehearsalResponse{archive::ArchivalProof::build(
        challenge, segment, source, fields.issueHeight, keys.at(fields.providerId)), fields.issueHeight};
  };
  trial.response = respond;
  const auto inspect = [&](const RehearsalInputs &input) {
    return PruningRehearsal::evaluate(store, runtime, pin, now, input);
  };
  const auto standard = inspect(trial);
  require(standard.candidateBelowHeight == 1 && !standard.coveredBelowHeight,
          "The actual 43,200-block epoch must remain intact. " + standard.reason);
  // Only this non-publishable experiment shortens the epoch. All blocks,
  // checkpoint proofs, activation hashes and signed answers use real bytes.
  trial.experimentalEpochBlocks = 8;
  const auto measured = inspect(trial);
  require(measured.candidateBelowHeight == 9 && measured.coveredBelowHeight == 9 &&
              measured.verifiedSegments == 2 && measured.verifiedResponses == 6,
          "Expected six signed responses from three operators for blocks 1..8. " + measured.reason);
  auto blocked = [&](const RehearsalInputs &input, const std::string &why) {
    const auto result = inspect(input);
    require(result.coveredBelowHeight == 0 && !result.reason.empty(), why);
  };
  auto unsafe = trial;
  unsafe.mode = NodeStorageMode::ARCHIVE;
  blocked(unsafe, "Archive mode yielded bodies.");
  unsafe = trial;
  unsafe.retentionBlocks = 24;
  blocked(unsafe, "A local retention floor was ignored.");
  unsafe = trial;
  unsafe.retainedSnapshots = 4;
  blocked(unsafe, "Missing recovery snapshots were ignored.");
  unsafe = trial;
  unsafe.registrations.back() = registerProvider("other-key", "operator-0", 4);
  blocked(unsafe, "Two keys from one operator counted as independent replicas.");
  unsafe = trial;
  unsafe.registrations.back() = registerProvider("low-bond", "operator-2", 1);
  blocked(unsafe, "An exhausted provider bond was reused on the second segment.");
  unsafe = trial;
  unsafe.response = {};
  blocked(unsafe, "Registrations alone proved data availability.");
  unsafe = trial;
  unsafe.response = [&](const auto &challenge) {
    auto response = respond(challenge);
    response.observedHeight = challenge.fields().deadlineHeight + 1;
    return response;
  };
  blocked(unsafe, "Signed submission height replaced the observation height.");
  unsafe = trial;
  unsafe.membership = [&](std::uint64_t index) {
    return archive::ArchiveIndex::prove(*commitments, index + 1);
  };
  blocked(unsafe, "An archive path for another segment was accepted.");
  unsafe = trial;
  std::optional<RehearsalResponse> repeated;
  unsafe.response = [&](const auto &challenge) {
    if (!repeated) repeated = respond(challenge);
    return repeated;
  };
  blocked(unsafe, "An answer to another challenge was reused.");
  require(!PruningRehearsal::evaluate(store, runtime, pin,
              now + static_cast<std::int64_t>(parameters().weakSubjectivitySeconds()), trial)
               .coveredBelowHeight,
          "An expired recovery anchor authorized the trial.");
  const auto old = store.loadCheckpoint(8).value();
  require(!PruningRehearsal::evaluate(store, runtime, {8, old.checkpointId()}, now, trial)
               .coveredBelowHeight &&
              !PruningRehearsal::evaluate(store, runtime, {16, old.checkpointId()}, now, trial)
               .coveredBelowHeight,
          "An older checkpoint or a pin for another height became the recovery base.");
  const auto live = HistoryPruningEngine::plan(copy.directory(), genesis, normalOptions());
  require(live.success() && !live.plan.blockBodyPruningAllowed &&
              !live.plan.blockBodySafeBelowHeight && blockFileCount(copy.directory()) == blocks &&
              !std::filesystem::exists(copy.directory().pruningJournalPath()) &&
              store.snapshotHeights() == std::vector<std::uint64_t>({8, 16, 24}),
          "An isolated trial changed the real storage policy or files.");
  using Atomic = storage::AtomicFile;
  const auto directory = copy.directory();
  const auto manifest = NodeDataDirectory::loadManifest(directory).manifest();
  const NodeRuntimeManifest wrongRoot(
      manifest.chainId(), manifest.networkName(), manifest.protocolVersion(), manifest.genesisConfigId(),
      manifest.latestBlockHeight(), manifest.latestBlockHash(), crypto::sha256("wrong rehearsal root"),
      manifest.validatorCount(), manifest.peerCount(), manifest.createdAt(), manifest.updatedAt());
  Atomic::writeTextFile(directory.manifestPath(), wrongRoot.toFileContents());
  require(NodeDataDirectory::loadManifest(directory).loaded(), "Fixture needs a readable manifest.");
  blocked(trial, "The tip hash alone accepted a mismatched state root.");
  Atomic::writeTextFile(directory.manifestPath(), manifest.toFileContents());

  // Change the isolated store only when the last valid answer is ready.
  // A failed callback must not masquerade as a successful regression test.
  const auto changeDuringProofs = [&](auto change, const std::string &expected) {
    auto interrupted = trial;
    std::uint64_t answers = 0;
    interrupted.response = [&](const auto &challenge) {
      auto response = respond(challenge);
      if (++answers == measured.verifiedResponses) change();
      return response;
    };
    const auto result = inspect(interrupted);
    require(!result.coveredBelowHeight && result.verifiedResponses == measured.verifiedResponses &&
                result.reason.find(expected) != std::string::npos,
            "Expected the completed responses to be discarded for " + expected + ". " + result.reason);
  };
  for (const auto &marker : {directory.pruningJournalPath(),
                             directory.rootPath() / "finalization.maintenance.pending",
                             directory.historyDirectoryPath() / "checkpoint.deferred"}) {
    changeDuringProofs([&] { Atomic::writeTextFile(marker, "pending"); }, "pending");
    blocked(trial, "Pruning rehearsal started during pending recovery.");
    require(Atomic::removeDurable(marker), "Pending marker disappeared during rehearsal.");
  }
  for (const auto &path : {store.snapshotPath(24), store.snapshotPath(16), store.checkpointPath(16)}) {
    const auto original = Atomic::readTextFile(path);
    changeDuringProofs([&] { Atomic::removeDurable(path); }, "retained recovery snapshot");
    Atomic::writeTextFile(path, original);
  }
  changeDuringProofs([&] { pin.checkpointId = old.checkpointId(); }, "Trusted checkpoint changed");
  pin.checkpointId = checkpoint.checkpointId();
  const auto updated = NodeRuntimeManifest::fromRuntime(
      runtime, manifest.createdAt(), manifest.updatedAt() + 1);
  changeDuringProofs([&] {
    Atomic::writeTextFile(directory.manifestPath(), updated.toFileContents());
  }, "Published history changed");
  Atomic::writeTextFile(directory.manifestPath(), manifest.toFileContents());

  // A real policy publication can finish and retire its journal without
  // changing the finalized block or any of the retained recovery files.
  changeDuringProofs([&] {
    auto options = normalOptions();
    options.mode = NodeStorageMode::ARCHIVE;
    options.retainedCheckpointSnapshots = 3;
    const auto published = HistoryPruningEngine::run(directory, genesis, options, now);
    require(published.status == PruningRunStatus::NOOP && published.removedTargets.empty(),
            "Expected a policy-only publication. " + published.reason);
  }, "Published history changed");
  require(inspect(trial).coveredBelowHeight == measured.coveredBelowHeight &&
              blockFileCount(directory) == blocks && !std::filesystem::exists(directory.pruningJournalPath()),
          "A fresh rehearsal did not recover after a completed policy publication.");
}

void testAllowList() {
  const std::string hash(64, 'a');
  for (const std::string &ok :
       {std::string("history/snapshots/8.snapshot"),
        std::string("runtime/fast_sync_snapshots/12.fastsnap")}) {
    require(HistoryPruningEngine::isAllowedTarget(ok), "allowed: " + ok);
  }
  for (const std::string &bad :
       {std::string("../manifest.nodo"), std::string("/etc/passwd"),
        std::string("history/snapshots/../../manifest.nodo"),
        std::string("history/snapshots/08.snapshot"),
        std::string("history/snapshots/0.snapshot"),
        std::string("history/snapshots/18446744073709551616.snapshot"),
        std::string("chain_store/blocks.hashidx"),
        "blocks/block_3_" + hash + ".nodo",
        std::string("history/checkpoints/8.checkpoint"),
        std::string("genesis.nodo"), std::string("history/snapshots/8.snapshot/x"),
        "blocks/block_3_" + std::string(63, 'a') + ".nodo",
        std::string("blocks/../genesis.nodo"), std::string("")}) {
    require(!HistoryPruningEngine::isAllowedTarget(bad), "forbidden: " + bad);
  }
}

void testSafetyKeepsEveryBlock(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "safety");
  const std::size_t blocks = blockFileCount(copy.directory());
  const PruningRunResult run = HistoryPruningEngine::run(
      copy.directory(), HistoryChainFixture::genesis(), normalOptions(),
      HistoryChainFixture::kBaseTimestamp + 10000);
  require(run.status == PruningRunStatus::APPLIED,
          "pruning must apply: " + run.reason);
  require(run.plan.baseCheckpointHeight == 16,
          "checkpoint 24 is inside the confirmation depth; 16 is the base");
  const HistoryStore store(copy.directory());
  require(store.snapshotHeights() == std::vector<std::uint64_t>({16, 24}),
          "only checkpoint snapshot 8 is removed");
  require(store.checkpointHeights() == std::vector<std::uint64_t>({8, 16, 24}),
          "checkpoint records are permanent");
  require(blockFileCount(copy.directory()) == blocks,
          "no finalized block file is ever removed");
  const auto manifest = HistoryPruningEngine::loadManifest(copy.directory());
  require(manifest && manifest->prunedCheckpointSnapshots == 1 &&
              manifest->lastPrunedHeight == 0 &&
              manifest->lastFinalizedHeight == 24 &&
              manifest->lastCheckpointHeight == 24,
          "the committed manifest records exactly what happened");
  require(CheckpointService::verifyStored(copy.directory(),
                                          HistoryChainFixture::genesis(), 16)
              .isAccepted(),
          "the base checkpoint still verifies");

  const app::CommandLineResult reload = chain.cli(
      {"node", "reload", "--data-dir", copy.path().string(), "--peer-id",
       HistoryChainFixture::peerId(), "--endpoint", "127.0.0.1:9911"});
  require(reload.success(), "reload after pruning: " + reload.message());

  const PruningRunResult again = HistoryPruningEngine::run(
      copy.directory(), HistoryChainFixture::genesis(), normalOptions(),
      HistoryChainFixture::kBaseTimestamp + 10001);
  require(again.status == PruningRunStatus::NOOP && again.manifest &&
              again.manifest->toFileContents() == manifest->toFileContents(),
          "Maintenance retry must keep the same pruning publication");
}

void testCrashRecovery(const HistoryChainFixture &chain) {
  for (const PruningCrashPoint crash :
       {PruningCrashPoint::AFTER_PREPARE, PruningCrashPoint::AFTER_FIRST_DELETE,
        PruningCrashPoint::BEFORE_COMMIT, PruningCrashPoint::AFTER_COMMIT,
        PruningCrashPoint::AFTER_JOURNAL_REMOVAL}) {
    const DirectoryCopy copy(chain, "crash-" + std::to_string(
                                                  static_cast<int>(crash)));
    PruningOptions options = normalOptions();
    options.crashPoint = crash;
    const PruningRunResult crashed = HistoryPruningEngine::run(
        copy.directory(), HistoryChainFixture::genesis(), options,
        HistoryChainFixture::kBaseTimestamp + 20000);
    require(!crashed.success() &&
                crashed.reason.find("simulated crash") != std::string::npos,
            "the crash must interrupt the run");
    const bool retired = crash == PruningCrashPoint::AFTER_JOURNAL_REMOVAL;
    const bool published = retired || crash == PruningCrashPoint::AFTER_COMMIT;
    require(std::filesystem::exists(copy.directory().pruningJournalPath()) != retired,
            "The journal must remain active until publication");
    const auto beforeRecovery = HistoryPruningEngine::loadManifest(copy.directory());
    require((beforeRecovery && beforeRecovery->prunedCheckpointSnapshots == 1) == published,
            "The policy and advertised snapshot removals must publish together");

    // Restart: the runtime loader rolls the run forward.
    const app::CommandLineResult reload = chain.cli(
        {"node", "reload", "--data-dir", copy.path().string(), "--peer-id",
         HistoryChainFixture::peerId(), "--endpoint", "127.0.0.1:9911"});
    require(reload.success(), "reload after a crash: " + reload.message());
    require(!std::filesystem::exists(copy.directory().pruningJournalPath()),
            "recovery removes the journal");
    const auto manifest = HistoryPruningEngine::loadManifest(copy.directory());
    require(manifest && manifest->prunedCheckpointSnapshots == 1,
            "recovery commits the planned manifest");
    require(HistoryStore(copy.directory()).snapshotHeights() ==
                std::vector<std::uint64_t>({16, 24}),
            "recovery finishes every planned removal");
  }
}

#ifdef _WIN32
void testLockedPruningJournal(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "locked-journal");
  const auto &dir = copy.directory();
  const auto journal = dir.pruningJournalPath();
  auto options = normalOptions();
  options.crashPoint = PruningCrashPoint::AFTER_PREPARE;
  const auto interrupted = HistoryPruningEngine::run(
      dir, HistoryChainFixture::genesis(), options,
      HistoryChainFixture::kBaseTimestamp + 25000);
  require(!interrupted.success(), "Pruning must leave an active journal");
  const auto original = storage::AtomicFile::readTextFile(journal);

  // First deny reads, then allow replay but deny retirement. Neither
  // failure can justify discarding or quarantining a valid journal.
  for (const DWORD share : {DWORD{0}, DWORD{FILE_SHARE_READ}}) {
    const HANDLE reader = ::CreateFileW(journal.c_str(), GENERIC_READ, share,
                                        nullptr, OPEN_EXISTING, 0, nullptr);
    require(reader != INVALID_HANDLE_VALUE, "Cannot lock pruning journal");
    bool refused = false;
    try {
      (void)HistoryPruningEngine::recover(dir);
    } catch (const std::filesystem::filesystem_error &) {
      refused = true;
    }
    ::CloseHandle(reader);
    require(refused && storage::AtomicFile::readTextFile(journal) == original,
            "Blocked recovery must preserve the pruning journal");
  }
  require(HistoryPruningEngine::recover(dir).status == PruningRecoveryStatus::RECOVERED &&
              !std::filesystem::exists(journal) &&
              HistoryStore(dir).snapshotHeights() == std::vector<std::uint64_t>({16, 24}),
          "Unlocking must allow an idempotent retry");
}
#endif

void testTamperedJournalIsQuarantined(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "journal");
  PruningOptions options = normalOptions();
  options.crashPoint = PruningCrashPoint::AFTER_PREPARE;
  (void)HistoryPruningEngine::run(copy.directory(),
                                  HistoryChainFixture::genesis(), options,
                                  HistoryChainFixture::kBaseTimestamp + 30000);
  const auto journalPath = copy.directory().pruningJournalPath();
  std::string journal = storage::AtomicFile::readTextFile(journalPath);
  const std::string target = "history/snapshots/8.snapshot";
  const std::size_t at = journal.find(target);
  require(at != std::string::npos, "journal names the planned target");
  journal.replace(at, target.size(), "genesis.nodo");
  storage::AtomicFile::writeTextFile(journalPath, journal);

  const app::CommandLineResult reload = chain.cli(
      {"node", "reload", "--data-dir", copy.path().string(), "--peer-id",
       HistoryChainFixture::peerId(), "--endpoint", "127.0.0.1:9911"});
  require(!reload.success() &&
              reload.message().find("pruning journal rejected") !=
                  std::string::npos,
          "startup fails closed when a pruning journal is quarantined");
  require(std::filesystem::exists(copy.directory().genesisConfigPath()) &&
              HistoryStore(copy.directory()).snapshotHeights().size() == 3,
          "nothing is deleted from a quarantined journal");
  require(!std::filesystem::exists(journalPath),
          "the quarantined journal is moved aside");
}

void testLegacyLightPolicyIsNeutralized(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "legacy");
  const NodeDataDirectoryReadResult runtime =
      NodeDataDirectory::loadManifest(copy.directory());
  require(runtime.loaded(), "manifest");
  const NodePruningManifest legacy(
      NodePruningConfig::lightMode(), runtime.manifest().chainId(),
      runtime.manifest().genesisConfigId(),
      runtime.manifest().latestBlockHeight(),
      runtime.manifest().latestBlockHash(),
      runtime.manifest().latestStateRoot(), 24, 24, nodo::test::repeatedHash('d'), 0, 0,
      HistoryChainFixture::kBaseTimestamp);
  storage::AtomicFile::writeTextFile(copy.directory().pruningManifestPath(),
                                     legacy.toFileContents());
  const std::size_t blocks = blockFileCount(copy.directory());

  const NodePruningResult configured = NodePruningService::applyConfiguredPolicy(
      copy.directory(), runtime.manifest(), HistoryChainFixture::kBaseTimestamp + 1);
  require(configured.status() == NodePruningStatus::NOOP,
          "a legacy policy is never re-applied");
  const NodePruningResult light = NodePruningService::apply(
      copy.directory(), runtime.manifest(), NodePruningConfig::lightMode(),
      HistoryChainFixture::kBaseTimestamp + 2);
  require(light.success(), "legacy light request runs the safe engine: " +
                               light.reason());
  require(blockFileCount(copy.directory()) == blocks,
          "LIGHT pruning no longer deletes finalized block files");
}

void testForgedJournal(const HistoryChainFixture &chain) {
  using Engine = HistoryPruningEngine;
  using Atomic = storage::AtomicFile;
  for (unsigned kind = 0; kind < 6; ++kind) {
    const DirectoryCopy copy(chain, "forged-" + std::to_string(kind));
    const auto dir = copy.directory();
    const auto journalPath = dir.pruningJournalPath();
    auto options = normalOptions();
    options.crashPoint = PruningCrashPoint::AFTER_PREPARE;
    require(!Engine::run(dir, chain.genesis(), options, chain.kBaseTimestamp).success(),
            "Cannot prepare journal fixture");
    auto journal = PruningJournal::fromFileContents(Atomic::readTextFile(journalPath));
    // A valid checksum does not authorize unrelated data or stale policy.
    switch (kind) {
    case 0: journal.targets[0] = "history/snapshots/16.snapshot"; break;
    case 1: journal.targets[0] = "history/snapshots/24.snapshot"; break;
    case 2: journal.targets[0] = FinalizedBlockStore::blockFilePath(dir, 3)
                                    .lexically_relative(dir.rootPath()); break;
    case 3: journal.manifest.genesisConfigId = test::testHash("another network"); break;
    case 4: journal.manifest.tipHash = test::testHash("another tip"); break;
    case 5: journal.manifest.previousPublication = test::testHash("stale"); break;
    }
    journal.planId = PruningJournal::planIdFor(journal.targets, journal.manifest);
    journal.manifest.lastPlanId = journal.planId;
    Atomic::writeTextFile(journalPath, journal.toFileContents());
    require(Engine::recover(dir, chain.genesis()).status == PruningRecoveryStatus::QUARANTINED &&
                !Engine::loadManifest(dir) && HistoryStore(dir).snapshotHeights().size() == 3 &&
                blockFileCount(dir) == blockFileCount(chain.directory()),
            "Recovery trusted a recomputed plan digest without checking its authority");
  }
}

void testModeOnlyPublication(const HistoryChainFixture &chain) {
  using Engine = HistoryPruningEngine;
  using Atomic = storage::AtomicFile;
  const DirectoryCopy copy(chain, "mode-only");
  const auto dir = copy.directory();
  const auto timestamp = chain.kBaseTimestamp;
  auto options = normalOptions();
  options.retainedCheckpointSnapshots = 3;
  options.retentionBlocks = 1;
  options.crashPoint = PruningCrashPoint::AFTER_PREPARE;
  {
    const storage::HistoryWriteLock lock(dir.rootPath());
    require(!Engine::run(dir, chain.genesis(), options, timestamp).success() &&
                !std::filesystem::exists(dir.pruningJournalPath()),
            "Pruning raced a second history writer");
  }
  require(!Engine::run(dir, chain.genesis(), options, timestamp).success() &&
              std::filesystem::exists(dir.pruningJournalPath()) && !Engine::loadManifest(dir),
          "Empty release set skipped durable preparation");
  options.dryRun = true;
  (void)Engine::run(dir, chain.genesis(), options, timestamp);
  require(std::filesystem::exists(dir.pruningJournalPath()) && !Engine::loadManifest(dir),
          "A dry run completed an interrupted publication");
  require(Engine::recover(dir, chain.genesis()).status == PruningRecoveryStatus::RECOVERED,
          "Mode-only plan cannot recover");
  const auto restored = Engine::loadManifest(dir).value();
  require(restored.mode == NodeStorageMode::NORMAL && restored.retentionBlocks ==
              parameters().minimumPruningRetentionBlocks() && restored.retainedCheckpointSnapshots == 3 &&
              !restored.prunedCheckpointSnapshots, "Wrong recovered retention policy");
  const auto original = restored.toFileContents();
  for (auto corrupt : {original, original.substr(0, original.find("checksum="))}) {
    if (corrupt == original) corrupt.replace(corrupt.find("NORMAL"), 6, "ARCHIVE");
    bool failed = false;
    try {
      (void)PruningManifestV2::fromFileContents(corrupt);
    } catch (const std::invalid_argument &) {
      failed = true;
    }
    require(failed, "A changed mode or missing checksum survived a V3 reload");
  }
  auto legacy = restored;
  legacy.legacy = true;
  legacy.tipHash = {};
  legacy.checkpointInterval = 0;
  legacy.lastPlanId = PruningJournal::planIdFor({}, legacy);
  Atomic::writeTextFile(dir.historyPruningManifestPath(), legacy.toFileContents());
  require(Engine::loadManifest(dir)->legacy && !Engine::snapshotPruned(dir, 8),
          "V2 migration invented snapshot tombstones");
  require(Engine::run(dir, chain.genesis(), normalOptions(), timestamp + 1).success() &&
              !Engine::loadManifest(dir)->legacy && Engine::snapshotPruned(dir, 8) &&
              !Engine::snapshotPruned(dir, 7) && !Engine::snapshotPruned(dir, 16),
          "V2 did not upgrade to verified exact snapshot ranges");
  options = {};
  options.mode = NodeStorageMode::ARCHIVE;
  require(Engine::run(dir, chain.genesis(), options, timestamp + 2).success() &&
              Engine::loadManifest(dir)->mode == NodeStorageMode::ARCHIVE &&
              Engine::snapshotPruned(dir, 8),
          "A mode switch forgot earlier snapshot deletions");
}

void testBrokenSurvivor(const HistoryChainFixture &chain) {
  using Engine = HistoryPruningEngine;
  using Atomic = storage::AtomicFile;
  const DirectoryCopy copy(chain, "missing-proof");
  const auto dir = copy.directory();
  const HistoryStore store(dir);
  auto options = normalOptions();
  options.crashPoint = PruningCrashPoint::AFTER_PREPARE;
  require(!Engine::run(dir, chain.genesis(), options, chain.kBaseTimestamp).success(),
          "Cannot prepare interrupted pruning");
  const auto mustKeepFallback = [&](std::string_view expected) {
    std::string diagnostic;
    try {
      (void)Engine::recover(dir, chain.genesis());
    } catch (const std::exception &error) {
      diagnostic = error.what();
    }
    require(!diagnostic.empty() && diagnostic.find(expected) != std::string::npos &&
                std::filesystem::exists(store.snapshotPath(8)) &&
                std::filesystem::exists(dir.pruningJournalPath()) && !Engine::loadManifest(dir),
            "Recovery must preserve the fallback and journal. " + diagnostic);
  };
  const auto conflicts = dir.checkpointConflictsDirectoryPath();
  require(!std::filesystem::exists(conflicts) || std::filesystem::is_empty(conflicts),
          "Unexpected checkpoint conflicts in fixture");
  std::filesystem::remove(conflicts);
  Atomic::writeTextFile(conflicts, "unreadable conflict inventory");
  mustKeepFallback("conflict directory");
  Atomic::removeDurable(conflicts);
  const auto invalid = store.snapshotPath(32);
  require(std::filesystem::create_directory(invalid), "Cannot create invalid snapshot entry");
  mustKeepFallback("Invalid history entry");
  std::filesystem::remove(invalid);
  const auto deferred = dir.historyDirectoryPath() / "checkpoint.deferred";
  Atomic::writeTextFile(deferred, "pending");
  mustKeepFallback("checkpoint backfill");
  Atomic::removeDurable(deferred);
  const auto last = store.snapshotPath(24);
  const auto backup = Atomic::readTextFile(last);
  Atomic::writeTextFile(last, "damaged");
  mustKeepFallback("");
  Atomic::writeTextFile(last, backup);
  require(Engine::recover(dir, chain.genesis()).status == PruningRecoveryStatus::RECOVERED &&
              Engine::snapshotPruned(dir, 8), "Restoring the verified file did not permit recovery");
}

// Stop inside AtomicFile, before the post-unlink directory barrier. An
// exception would unwind the writer and release resources gracefully.
std::string killAt;
#ifdef _WIN32
constexpr int interrupted = 93;
constexpr wchar_t childCommand[] = L"PruningCrashProbe node_history_PruningTests";
#endif

int runCrashProbe() {
  const auto cwd = std::filesystem::current_path();
  killAt = storage::AtomicFile::readTextFile(cwd / "pruning.step");
  storage::AtomicFile::setFaultHookForTesting(
      [](std::string_view event, const std::filesystem::path &path) {
        if (std::string(event) + " " + path.filename().string() != killAt) return;
#ifdef _WIN32
        if (!::TerminateProcess(::GetCurrentProcess(), interrupted)) std::_Exit(2);
#else
        ::kill(::getpid(), SIGKILL);
#endif
        std::_Exit(3);
      });
  (void)HistoryPruningEngine::run(NodeDataDirectoryConfig(cwd), HistoryChainFixture::genesis(),
                                  normalOptions(), HistoryChainFixture::kBaseTimestamp + 1);
  return 1;
}

void interruptPruning(const std::filesystem::path &cwd) {
#ifdef _WIN32
  std::wstring exe(32768, L'\0');
  const auto length = ::GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  require(length && length < exe.size(), "Cannot locate pruning test executable");
  exe.resize(length);
  std::wstring command(childCommand);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, cwd.c_str(), &startup, &process),
          "Cannot launch pruning crash probe");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == interrupted, "Pruning did not reach the requested interruption");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot fork pruning crash probe");
  if (!pid) {
    ::alarm(30);
    try {
      std::filesystem::current_path(cwd);
      std::_Exit(runCrashProbe());
    } catch (...) {
      std::_Exit(1);
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) require(errno == EINTR, "waitpid failed");
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "Pruning probe was not killed");
#endif
}

std::set<std::string> snapshotPages(const HistoryStore &store) {
  std::set<std::string> names;
  for (const auto &entry : std::filesystem::directory_iterator(store.snapshotPagesDirectory()))
    if (entry.path().extension() == ".page") names.insert(entry.path().filename().string());
  return names;
}

void testForcedInterruption(HistoryChainFixture &chain) {
  chain.produce(8); // 8 and 16 released, 24 and 32 retained
  // Exercise mixed journals, including every checkpoint and every cache
  // unlink. Construct old cache entries from the real finalized snapshots
  // without letting normal cache rotation remove the fixtures first.
  const HistoryStore history(chain.directory());
  const FastSyncSnapshotStore cache(chain.directory().fastSyncSnapshotsDirectoryPath());
  const auto latest = history.loadSnapshot(32, parameters().maxSnapshotBytes()).value();
  require(cache.save(latest.state()), "Could not persist the surviving cache.");
  for (const auto height : {8U, 16U, 24U}) {
    const auto previous = history.loadSnapshot(height, parameters().maxSnapshotBytes()).value();
    storage::AtomicFile::writeTextFile(cache.snapshotPath(height),
        previous.state().digest().toBytes() + previous.state().encode());
  }
  const auto &state = latest.state();
  const FastSyncSnapshot unrelated(
      state.genesisConfigId(), state.chainId(), state.networkName(), state.blockHeight(),
      crypto::sha256("other finalized block"), state.stateRoot(), state.accountRoot(),
      state.protocolDomainDigest(), state.accounts(), state.createdAt(), state.protocolDomains());
  const auto genesis = chain.genesis();
  require(unrelated.verifiesProtocolStateRoot(&genesis), "Fixture needs an internally valid state");
  storage::AtomicFile::writeTextFile(cache.snapshotPath(32),
                                    unrelated.digest().toBytes() + unrelated.encode());
  const auto refused = HistoryPruningEngine::run(chain.directory(), genesis, normalOptions(),
                                                 chain.kBaseTimestamp + 1);
  require(!refused.success() && refused.reason.find("finalized tip") != std::string::npos &&
              !std::filesystem::exists(chain.directory().pruningJournalPath()) &&
              history.snapshotHeights().size() == 4 && cache.exists(8),
          "A cache from another block permitted pruning. " + refused.reason);
  storage::AtomicFile::writeTextFile(cache.snapshotPath(32), state.digest().toBytes() + state.encode());
  const auto planned = HistoryPruningEngine::plan(chain.directory(), chain.genesis(), normalOptions());
  require(planned.success() && planned.plan.checkpointSnapshotsToPrune.size() == 2 &&
              planned.plan.legacySnapshotsToPrune.size() == 3,
          "Missing mixed snapshot release set. " + planned.reason);
  std::vector<std::string> stops{"atomic.rename journal.nodo", "atomic.rename manifest.nodo"};
  auto afterRemoval = [&](const std::string &name) {
    stops.push_back("atomic.remove " + name);
#ifdef _WIN32
    stops.push_back("atomic.retire " + name);
#endif
  };
  for (const auto h : planned.plan.checkpointSnapshotsToPrune)
    afterRemoval(std::to_string(h) + ".snapshot");
  for (const auto h : planned.plan.legacySnapshotsToPrune)
    afterRemoval(std::to_string(h) + ".fastsnap");
  // Derive the page names from real snapshots. Sharing and partitioning
  // can change the number of releases independently of the journal size.
  const DirectoryCopy reference(chain, "pruned-reference");
  const auto clean = HistoryPruningEngine::run(reference.directory(), chain.genesis(),
                                                normalOptions(), chain.kBaseTimestamp + 1);
  const auto survivors = snapshotPages(HistoryStore(reference.directory()));
  const auto original = snapshotPages(history);
  require(clean.success() && !survivors.empty() && survivors.size() < original.size(),
          "Reference pruning did not release any snapshot pages");
  for (const auto &page : original)
    if (!survivors.contains(page)) afterRemoval(page);
  afterRemoval("journal.nodo");
  for (std::size_t i = 0; i < stops.size(); ++i) {
    const DirectoryCopy copy(chain, "stop-" + std::to_string(i));
    const auto dir = copy.directory();
    storage::AtomicFile::writeTextFile(copy.path() / "pruning.step", stops[i]);
    interruptPruning(copy.path());
    if (stops[i] == "atomic.rename journal.nodo") {
      storage::AtomicFile::writeTextFile(copy.path() / "pruning.step", "atomic.sync-parent journal.nodo");
      interruptPruning(copy.path());
      require(HistoryStore(dir).snapshotHeights().size() == 4 &&
                  FastSyncSnapshotStore(dir.fastSyncSnapshotsDirectoryPath()).exists(8),
              "Recovery released files before making PREPARE durable");
    }
    if (stops[i].starts_with("atomic.remove ") && stops[i].ends_with(".page")) {
      storage::AtomicFile::writeTextFile(copy.path() / "pruning.step", "atomic.sync-parent publishing");
      interruptPruning(copy.path());
      require(std::filesystem::exists(dir.pruningJournalPath()) && !HistoryPruningEngine::loadManifest(dir),
              "A page deletion was committed before the directory barrier");
    }
    const auto result = HistoryPruningEngine::recover(dir, chain.genesis());
    const auto manifest = HistoryPruningEngine::loadManifest(dir);
    const HistoryStore recovered(dir);
    require(snapshotPages(recovered) == survivors &&
                storage::AtomicFile::listTemporaryWriteFiles(recovered.snapshotPagesDirectory()).empty(),
            "Snapshot page set differs after " + stops[i]);
    for (const auto height : {24U, 32U}) {
      const auto bytes = recovered.loadSnapshotBytes(height, parameters().maxSnapshotBytes());
      require(bytes && bytes == history.loadSnapshotBytes(height, parameters().maxSnapshotBytes()),
              "Surviving snapshot changed after " + stops[i]);
    }
    const FastSyncSnapshotStore recoveredCache(dir.fastSyncSnapshotsDirectoryPath());
    require(result.status != PruningRecoveryStatus::QUARANTINED && manifest &&
                manifest->prunedLegacySnapshots == 3 && recoveredCache.loadLatest() &&
                !recoveredCache.exists(8) && !recoveredCache.exists(16) && !recoveredCache.exists(24) &&
                storage::AtomicFile::listTemporaryWriteFiles(dir.fastSyncSnapshotsDirectoryPath()).empty() &&
                manifest->prunedCheckpointSnapshots == 2 && manifest->snapshotRanges.size() == 1 &&
                HistoryPruningEngine::snapshotPruned(dir, 8) &&
                HistoryPruningEngine::snapshotPruned(dir, 16) &&
                !HistoryPruningEngine::snapshotPruned(dir, 12) &&
                HistoryStore(dir).snapshotHeights() == std::vector<std::uint64_t>({24, 32}) &&
                storage::AtomicFile::listTemporaryWriteFiles(dir.historyPruningDirectoryPath()).empty() &&
                storage::AtomicFile::listTemporaryWriteFiles(dir.checkpointSnapshotsDirectoryPath()).empty() &&
                blockFileCount(dir) == blockFileCount(chain.directory()) &&
                HistoryPruningEngine::recover(dir).status == PruningRecoveryStatus::NOTHING_TO_RECOVER,
            "Pruning recovery was not idempotent at " + stops[i]);
    const auto restart = chain.cli({"node", "reload", "--data-dir", copy.path().string(),
                                    "--peer-id", chain.peerId(), "--endpoint", "127.0.0.1:9911"});
    require(restart.success() && blockFileCount(dir) == blockFileCount(chain.directory()),
            "Restart failed after " + stops[i] + " " + restart.message());
  }
}

void testExplicitMigration(const HistoryChainFixture &chain) {
  const DirectoryCopy copy(chain, "migration");
  const auto schemaVersion = storage::StorageSchemaVersion::currentNodeDataDirectoryVersion();
  require(StorageMigration::schemaVersion(copy.directory()) == schemaVersion &&
              StorageMigration::supportsHistoryLayout(copy.directory()),
          "the current storage schema supports the history layout");
  const StorageMigrationResult current = StorageMigration::migrate(copy.directory());
  require(current.success && current.fromVersion == schemaVersion &&
              current.toVersion == schemaVersion && current.actions.empty(),
          "migration is idempotent on a current directory");

  for (std::uint64_t legacyVersion = 1; legacyVersion < schemaVersion; ++legacyVersion) {
    storage::AtomicFile::writeTextFile(
        copy.directory().storageSchemaVersionPath(),
        storage::StorageSchemaVersion(
            storage::StorageSchemaVersion::nodeDataDirectorySchemaId(),
            legacyVersion, legacyVersion)
            .toFileContents());
    require(StorageMigration::schemaVersion(copy.directory()) == 0 &&
                !StorageMigration::supportsHistoryLayout(copy.directory()),
            "legacy storage schema directory is rejected");
    require(HistoryPruningEngine::run(copy.directory(),
                                      HistoryChainFixture::genesis(),
                                      normalOptions(),
                                      HistoryChainFixture::kBaseTimestamp + 1)
                    .status == PruningRunStatus::REJECTED,
            "history writes refuse legacy schema directories");
    require(!NodeDataDirectory::loadManifest(copy.directory()).loaded(),
            "legacy schema directory refuses to load");
    const StorageMigrationResult refused = StorageMigration::migrate(copy.directory());
    require(!refused.success,
            "legacy storage schemas have no in-place migration");
  }
}

} // namespace

int main() {
  try {
#ifdef _WIN32
    if (std::wstring_view(::GetCommandLineW()) == childCommand) return runCrashProbe();
#endif
    testRetentionCategories();
    testAllowList();
    HistoryChainFixture chain("pruning-tests");
    chain.produce(24);
    require(HistoryStore(chain.directory()).checkpointHeights() ==
                std::vector<std::uint64_t>({8, 16, 24}),
            "fixture has three checkpoints");
    testIsolatedRehearsal(chain);
    testSafetyKeepsEveryBlock(chain);
    testCrashRecovery(chain);
#ifdef _WIN32
    testLockedPruningJournal(chain);
#endif
    testTamperedJournalIsQuarantined(chain);
    testLegacyLightPolicyIsNeutralized(chain);
    testExplicitMigration(chain);
    testForgedJournal(chain);
    testModeOnlyPublication(chain);
    testBrokenSurvivor(chain);
    testForcedInterruption(chain);
    std::cout << "Pruning tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Pruning tests failed: " << error.what() << "\n";
    return 1;
  }
}
