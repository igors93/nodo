#include "../../common/ConsensusPhaseTestFixtures.hpp"
#include "../../common/TestFramework.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/EpochParticipation.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SnapshotCapacity.hpp"
#include "node/consensus/DurableVote.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/DeferredCheckpoints.hpp"
#include "node/history/RetainedHistory.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using storage::AtomicFile;
using test::require;
using Status = HistoryLookupStatus;
constexpr std::int64_t start = 1910000000;

struct Fixture {
  const fs::path root = fs::temp_directory_path() /
      ("nodo-retained-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  const NodeDataDirectoryConfig dir{root};
  const crypto::KeyPair validator =
      crypto::KeyPair::createDeterministicBls12381KeyPair("retention-validator");
  const crypto::KeyPair user = test::consensusTestUserKey("retention-user");
  const config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), start,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(user)}, "retention-genesis"};
  const p2p::PeerInfo peer{"retention-peer", "127.0.0.1:29912",
                           genesis.networkParameters().protocolVersion(), 0, start};

  Fixture() {
    const auto init = NodeDataDirectory::initialize(dir, genesis, peer, start);
    require(init.initialized(), init.reason());
  }

  ~Fixture() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }

  RuntimeStateLoadResult load(bool full = false) const {
    auto result = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, full);
    require(result.loaded(), "Retention restart failed: " + result.reason());
    return result;
  }

  RuntimeBlockPipelineResult produce(NodeRuntime &runtime) const {
    const auto height = runtime.blockchain().nextHeight();
    const auto now = start + 10 * static_cast<std::int64_t>(height);
    test::admitConsensusTestTransfer(runtime, user, height, now - 1);
    const crypto::Bls12381SignatureProvider provider;
    auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, RuntimeBlockPipelineConfig(1, 1, 1, now), crypto::Signer(validator, provider));
    require(result.finalized() && result.finalizedTransactionIds().size() == 1,
            "Production failed: " + result.reason());
    return result;
  }
};

template <class F> void mustReject(F check, std::string_view reason) {
  try {
    check();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(std::string(reason));
}

void interruptSnapshotRemoval(std::string_view event, const fs::path &path) {
  if (event == "atomic.remove" && path.filename() == "8.snapshot")
    throw std::runtime_error("interrupted after retiring the first checkpoint snapshot");
}

void deferredBatch(const Fixture &source) {
  const Fixture target;
  const auto &dir = target.dir;
  const HistoryStore original(source.dir), restored(dir);
  const auto limits = config::HistoryParameters::developmentLocal();
  const auto first = [&] {
    return DeferredCheckpoints::firstMissing(dir, NodeDataDirectory::loadManifest(dir).manifest());
  };
  {
    const ScopedCheckpointExportLimit budget(1024);
    auto staged = target.load().runtime();
    std::vector<RuntimeBlockPipelineResult> batch;
    for (std::uint64_t h = 1; h <= 27; ++h) {
      const auto artifact = FinalizedBlockArtifactCodec::readBlockArtifactFile(
          FinalizedBlockStore::blockFilePath(source.dir, h));
      auto accepted = RuntimeBlockPipeline::stageCertifiedBlock(
          staged, artifact.block(), artifact.quorumCertificate(),
          artifact.finalizedRecord().finalizedAt(), dir, batch);
      require(accepted.finalized(), accepted.reason());
      batch.push_back(std::move(accepted));
    }
    const auto saved = FinalizedBlockStore::persistBatch(dir, staged, batch, start + 271);
    require(saved.success() && !saved.maintenancePending() && first() == 8 &&
                target.load().manifest().latestBlockHeight() == 27 &&
                restored.checkpointHeights().empty(),
            "A small export budget lost the batch or its first scheduled height.");
  }
  const auto marker = dir.historyDirectoryPath() / "checkpoint.deferred";
  auto bytes = AtomicFile::readTextFile(marker);
  bytes.back() ^= 1;
  AtomicFile::writeTextFile(marker, bytes);
  mustReject([&] { (void)target.load(); }, "Corrupt recovery cursor accepted");
  bytes.back() ^= 1;
  AtomicFile::writeTextFile(marker, bytes);
  (void)target.load(true);
  require(first() == 8 && restored.checkpointHeights().empty(),
          "Independent replay repaired the evidence it should inspect.");
  (void)target.load();
  require(first() == 24 && restored.checkpointHeights() == std::vector<std::uint64_t>{8, 16},
          "Recovery exceeded its per-pass limit or skipped a checkpoint.");
  (void)target.load();
  require(!first(), "Recovery left a stale alert.");
  for (const auto h : {8u, 16u, 24u}) {
    require(CheckpointService::verifyStored(dir, target.genesis, h).isAccepted() &&
                original.loadSnapshotBytes(h, limits.maxSnapshotBytes()) ==
                    restored.loadSnapshotBytes(h, limits.maxSnapshotBytes()),
            "Recovered checkpoint differs from independent replay.");
  }
}

void run() {
  const Fixture f;
  const auto &dir = f.dir;
  const HistoryStore history(dir);
  PruningOptions normal;
  normal.mode = NodeStorageMode::NORMAL;
  const auto initial = HistoryPruningEngine::run(dir, f.genesis, normal, start + 1);
  require(initial.success(), "Cannot select NORMAL: " + initial.reason);
  std::vector<crypto::Hash256> ids, hashes;
  const auto replayEpoch = [&](const NodeRuntime &runtime, std::uint64_t h) {
    return EpochCheckpoint::capture(f.genesis.networkParameters().chainId(), runtime.blockchain(),
                                    runtime.validatorSetHistory(), runtime.finalizationRegistry(), h);
  };
  {
    auto staged = f.load().runtime();
    const RetainedHistory before(staged.blockchain(), &dir);
    std::vector<RuntimeBlockPipelineResult> batch;
    // Cross three checkpoints and end beyond (not on) the confirmation boundary.
    for (unsigned height = 1; height <= 27; ++height) {
      batch.push_back(f.produce(staged));
      ids.push_back(batch.back().finalizedTransactionIds().front());
      hashes.push_back(staged.blockchain().tipHash());
    }
    for (const auto h : {8u, 16u, 24u}) {
      require(staged.hasStagedEpoch(h) && staged.epochAt(h).encode() == replayEpoch(staged, h).encode(),
              "Staged checkpoint did not retain its own finalized participation.");
    }
    AtomicFile::setFaultHookForTesting(interruptSnapshotRemoval);
    const auto result = FinalizedBlockStore::persistBatch(dir, staged, batch, start + 271);
    AtomicFile::setFaultHookForTesting(nullptr);
    require(result.success() && result.maintenancePending(),
            "Expected committed batch with pending maintenance: " + result.reason());
    require(!staged.hasStagedEpoch(8) && !staged.hasStagedEpoch(24),
            "Published runtime retained private batch checkpoints.");
    require(fs::exists(dir.pruningJournalPath()) &&
                fs::exists(FinalizedBlockStore::commitJournalPath(dir)) &&
                !fs::exists(history.snapshotPath(8)),
            "did not reach the nested pruning transaction");
    require(before.tipHeight() == 0 && before.blockByHash(hashes[0]).status == Status::NOT_FOUND,
            "earlier view observed the batch");
    mustReject([&] { (void)RetainedHistory(staged.blockchain(), &dir); },
               "partially published retention view");
    const storage::HistoryWriteLock lock(dir.rootPath());
    mustReject([&] { consensus::requirePublishedTip(staged, dir); },
               "signing allowed while recovering");
  }
  {
    auto recovered = f.load();
    const auto &runtime = recovered.runtime();
    const auto &chain = runtime.blockchain();
    const auto expectedEpoch = replayEpoch(runtime, 27);
    const auto tip = runtime.persistentChainStore()->loadTipState(27);
    require(tip && tip->epochCursor == expectedEpoch.cursor() &&
                runtime.epochAt(27).encode() == expectedEpoch.encode(),
            "Recovery lost or repeated a round from the published batch.");
    const auto policy = HistoryPruningEngine::loadManifest(dir);
    require(!fs::exists(dir.pruningJournalPath()) &&
                !fs::exists(FinalizedBlockStore::commitJournalPath(dir)) &&
                policy && policy->lastFinalizedHeight == 27 && policy->tipHash == hashes.back() &&
                policy->prunedCheckpointSnapshots == 1 && policy->includesPrunedSnapshot(8) &&
                !policy->prunedBlockBodies && !policy->lastPrunedHeight,
            "nested recovery was not exactly once");
    require(history.checkpointHeights() == std::vector<std::uint64_t>{8, 16, 24} &&
                history.snapshotHeights() == std::vector<std::uint64_t>{16, 24} &&
                history.contiguousSegmentCommitmentCount() == 6,
            "checkpoint cadence, commitments or survivors differ from single-block production");
    const RetainedHistory window(chain, &dir);
    require(window.firstRetainedHeight() == 12 &&
                window.blockByHeight(0).status == Status::FOUND &&
                window.blockByHeight(28).status == Status::NOT_FOUND,
            "bad NORMAL bounds");
    for (std::uint64_t h = 1; h <= 27; ++h) {
      const auto expected = h < 12 ? Status::PRUNED : Status::FOUND;
      require(window.blockByHeight(h).status == expected &&
                  window.blockByHash(hashes[h - 1]).status == expected &&
                  window.recordById(ids[h - 1]).status == expected,
              "height, hash and record windows diverged");
      const auto block = chain.blockByHash(hashes[h - 1]);
      const auto qc = runtime.finalizationRegistry().findRecordForHeight(h);
      require(fs::is_regular_file(FinalizedBlockStore::blockFilePath(dir, h)) &&
                  block && block->index() == h && qc && qc->matchesBlock(*block) &&
                  chain.recordById(ids[h - 1]).has_value(),
              "audit history was removed");
    }
    require(runtime.persistentChainStore()->verifyLookupIndexes(), "invalid audit indexes");
    const auto last = chain.indexedRecordLocation(ids.back());
    require(last.has_value(), "last transfer was not indexed");
    mustReject([&] { (void)chain.recordAt(ids.front(), true, *last); },
               "location of a different record was trusted");
    mustReject([&] { (void)chain.recordAt(ids.back(), true, {28, 0}); },
               "read beyond the selected tip");
    auto staged = runtime;
    const auto next = f.produce(staged);
    const auto commit = FinalizedBlockStore::persistStaged(dir, staged, next, start + 281);
    require(commit.success() && !commit.maintenancePending(), commit.reason());
    const RetainedHistory moved(staged.blockchain(), &dir);
    require(moved.firstRetainedHeight() == 13 && window.firstRetainedHeight() == 12 &&
                moved.recordById(ids[11]).status == Status::PRUNED &&
                window.recordById(ids[11]).status == Status::FOUND &&
                HistoryPruningEngine::loadManifest(dir)->lastPlanId == policy->lastPlanId,
            "ordinary finalization did not slide the immutable index window");
  }

  // The canonical checkpoint ID excludes the QC. Swap only the BLS
  // signature for another structurally valid one from this fixture.
  const auto cpPath = history.checkpointPath(8);
  const auto cpBytes = AtomicFile::readTextFile(cpPath);
  const auto another = AtomicFile::readTextFile(history.checkpointPath(16));
  const auto id = history.loadCheckpoint(8)->checkpointId();
  constexpr std::size_t signatureSize = 96;
  auto mismatched = cpBytes;
  mismatched.replace(mismatched.size() - signatureSize, signatureSize,
                     another, another.size() - signatureSize, signatureSize);
  AtomicFile::writeTextFile(cpPath, mismatched);
  const auto altered = history.loadCheckpoint(8);
  require(altered && altered->checkpointId() == id &&
              !CheckpointService::auditRetained(dir, f.genesis).success,
          "audit accepted an invalid certificate on an otherwise valid pruned checkpoint");
  AtomicFile::writeTextFile(cpPath, cpBytes);

  // The snapshot at 8 has been retired. Its replayed signer bitmap and
  // round are still binding, even for a separately certified block.
  const auto cp = history.loadCheckpoint(8).value();
  const auto validators = f.load().runtime().validatorSetHistory().setAt(8);
  const auto alternate = [&](std::uint64_t round) {
    const crypto::Bls12381SignatureProvider provider;
    const auto &fields = cp.fields();
    const auto vote = crypto::Signer(f.validator, provider).signValidatorVote(
        8, fields.blockHash, fields.previousBlockHash, round,
        consensus::ValidatorVoteDecision::PRECOMMIT, fields.blockTimestamp + 7);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        8, fields.blockHash, fields.previousBlockHash, round, {vote}, validators,
        crypto::CryptoPolicy::developmentPolicy(), provider);
    require(qc.certified(), qc.reason());
    const FinalizedStateCheckpoint other(fields, qc.certificate());
    require(other.checkpointId() == id && other.encode() != cp.encode() &&
                AtomicFile::removeDurable(cpPath) && history.saveCheckpoint(other).stored(),
            "cannot install alternate certificate with an unchanged checkpoint body");
  };
  alternate(cp.quorumCertificate().round());
  require(CheckpointService::auditRetained(dir, f.genesis).success,
          "audit rejected a different vote timestamp with identical participation");
  alternate(cp.quorumCertificate().round() + 1);
  require(!CheckpointService::auditRetained(dir, f.genesis).success,
          "audit accepted a valid QC for a different round after snapshot retirement");
  AtomicFile::writeTextFile(cpPath, cpBytes);
  require(CheckpointService::auditRetained(dir, f.genesis).success &&
              !fs::exists(history.snapshotPath(8)),
          "audit of the restored certificate changed the snapshot inventory");

  // Neither a valid checksum on a different historical anchor nor a
  // missing body outside the RPC window is evidence of authorized pruning.
  const auto policyPath = dir.historyPruningManifestPath();
  const auto original = AtomicFile::readTextFile(policyPath);
  auto inconsistent = PruningManifestV2::fromFileContents(original);
  inconsistent.tipHash = hashes.front();
  AtomicFile::writeTextFile(policyPath, inconsistent.toFileContents());
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, f.genesis, f.peer).loaded(),
          "restart trusted a policy published against a different block");
  require(!CheckpointService::auditRetained(dir, f.genesis).success,
          "audit did not bind the retention policy to its real historical height");
  AtomicFile::writeTextFile(policyPath, original);
  const auto body = FinalizedBlockStore::blockFilePath(dir, 1);
  const auto backup = f.root / "saved-first-block";
  fs::rename(body, backup);
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, f.genesis, f.peer, true).loaded(),
          "full audit accepted a missing block outside the RPC window");
  fs::rename(backup, body);
  require(f.load(true).runtime().blockchain().tipHeight() == 28,
          "restoring the original finalized artifact did not restore auditability");

  // Lose both derived files independently of the body and QC journal.
  for (const auto *name : {"blocks.hashidx", "records.hashidx"})
    require(AtomicFile::removeDurable(dir.chainStoreDirectoryPath() / name), name);
  {
    const auto reopened = f.load();
    const auto &chain = reopened.runtime().blockchain();
    const RetainedHistory narrow(chain, &dir);
    require(reopened.runtime().persistentChainStore()->verifyLookupIndexes() &&
                narrow.blockByHash(hashes[11]).status == Status::PRUNED &&
                narrow.recordById(ids[12]).status == Status::FOUND,
            "rebuilt indexes forgot the published window");

    normal.retentionBlocks = 24;
    const auto changed = HistoryPruningEngine::run(dir, f.genesis, normal, start + 282);
    require(changed.success(), changed.reason);
    const RetainedHistory wide(chain, &dir);
    require(wide.matchesStorage(dir) && !narrow.matchesStorage(dir) &&
                wide.firstRetainedHeight() == 5 &&
                wide.blockByHash(hashes[4]).status == Status::FOUND &&
                wide.recordById(ids[4]).status == Status::FOUND &&
                narrow.recordById(ids[4]).status == Status::PRUNED,
            "widening changed the old reader or missed an index");
    PruningOptions archive;
    archive.mode = NodeStorageMode::ARCHIVE;
    const auto all = HistoryPruningEngine::run(dir, f.genesis, archive, start + 283);
    require(all.success(), all.reason);
    require(!fs::exists(history.snapshotPath(8)), "mode switch invented a snapshot");
  }
  const auto backfill = CheckpointService::backfill(dir, f.genesis);
  require(backfill.success && CheckpointService::verifyStored(dir, f.genesis, 8).isAccepted(),
          "verified snapshot recovery failed: " + backfill.reason);
  const auto audit = f.load(true);
  const RetainedHistory archive(audit.runtime().blockchain(), &dir);
  require(archive.mode() == NodeStorageMode::ARCHIVE && archive.firstRetainedHeight() == 0 &&
              archive.tipHeight() == 28 && archive.blockByHash(hashes.front()).status == Status::FOUND &&
              archive.recordById(ids.front()).status == Status::FOUND &&
              history.snapshotHeights() == std::vector<std::uint64_t>{8, 16, 24},
          "archive reopening or independent replay lost history");
  deferredBatch(f);
}
} // namespace

int main() {
  try {
    run();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Retained history tests failed: " << error.what() << '\n';
    return 1;
  }
}
