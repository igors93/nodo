#include "node/history/DeferredCheckpoints.hpp"

#include "config/HistoryParameters.hpp"
#include "core/Block.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/NodePruningService.hpp"
#include "node/NodeRuntime.hpp"
#include "node/SnapshotCapacity.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/StorageMigration.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "utils/Logger.hpp"

#include <algorithm>
#include <filesystem>
#include <limits>

namespace nodo::node {
namespace {
namespace fs = std::filesystem;
using storage::AtomicFile;
using Directory = NodeDataDirectoryConfig;
using Manifest = NodeRuntimeManifest;

fs::path marker(const Directory &dir) {
  return dir.historyDirectoryPath() / "checkpoint.deferred";
}

struct Gap {
  std::uint64_t first;
  std::uint64_t pruneFrom;
  crypto::Hash256 hash;

  std::string encode(const Manifest &manifest) const {
    serialization::CanonicalWriter data;
    data.writeUInt64(first);
    data.writeUInt64(pruneFrom);
    data.writeHash(hash);
    const auto prefix = data.byteString();
    data.writeHash(manifest.genesisConfigId());
    data.writeHash(manifest.checkpointId());
    data.writeHash(manifest.checkpointProofHash());
    return prefix + crypto::taggedHash("LOCAL/CHECKPOINT/GAP/1", data.byteString()).toBytes();
  }
};

Gap load(const Directory &dir, const Manifest &manifest) {
  if (fs::file_size(marker(dir)) != 80)
    throw std::runtime_error("Invalid deferred checkpoint marker length.");
  const auto bytes = AtomicFile::readTextFile(marker(dir));
  serialization::CanonicalReader reader(bytes, 80);
  Gap gap{reader.readUInt64(), reader.readUInt64(), reader.readHash()};
  if (!config::HistoryParameters::forNetwork(manifest.networkName()).isCheckpointHeight(gap.first) ||
      gap.first <= manifest.checkpointHeight() || gap.first > manifest.latestBlockHeight() ||
      gap.pruneFrom < manifest.checkpointHeight() || gap.pruneFrom >= gap.first ||
      gap.hash.isZero() || gap.encode(manifest) != bytes)
    throw std::runtime_error("Invalid deferred checkpoint cursor or chain identity.");
  return gap;
}

void save(const Directory &dir, const Manifest &manifest, const NodeRuntime &runtime,
          std::uint64_t height, std::uint64_t pruneFrom, const std::string &reason) {
  const auto hash = runtime.blockchain().hashAtHeight(height);
  if (!hash || height <= manifest.checkpointHeight() || height > manifest.latestBlockHeight())
    throw std::runtime_error("Cannot defer a checkpoint outside the finalized suffix.");
  const Gap gap{height, std::min(pruneFrom, height - 1), *hash};
  AtomicFile::writeTextFile(marker(dir), gap.encode(manifest));
  if (load(dir, manifest).hash != *hash)
    throw std::runtime_error("Deferred checkpoint marker failed readback.");
  utils::log(utils::LogLevel::WARN, "CheckpointService")
      << "First outstanding checkpoint at height " << height << ". " << reason
      << " Dependent pruning is suspended." << std::endl;
}

// A recovered predecessor must be independently verified. A locally
// stored checkpoint identifier alone cannot attest its epoch transcript.
void repair(const Directory &dir, const NodeRuntime &runtime,
            const config::HistoryParameters &params, std::uint64_t height) {
  const auto &genesis = runtime.config().genesisConfig();
  const auto &network = genesis.networkParameters();
  const auto &chain = runtime.blockchain();
  const auto base = chain.replayBase();
  const auto previous = height - params.checkpointIntervalBlocks();
  const HistoryStore store(dir);
  ProtocolReplayState replay;
  EpochCheckpoint epoch;
  ArchiveFrontier frontier;
  if (previous == chain.baseHeight()) {
    replay = base ? base->state() : ProtocolStateTransition::initialReplayState(genesis);
    if (base) {
      epoch = base->epoch();
      frontier = base->archive();
    }
  } else {
    const auto proof = store.loadCheckpoint(previous);
    const auto snapshot = store.loadSnapshot(previous, params.maxSnapshotBytes());
    const auto parent = chain.blockByHeight(previous);
    if (!proof || !snapshot || !parent || parent->hash() != proof->fields().blockHash ||
        parent->stateRoot() != proof->fields().stateRoot ||
        snapshot->digest(params.snapshotChunkBytes()) != proof->fields().snapshotDigest ||
        !CheckpointService::verifyStored(dir, genesis, previous).isAccepted())
      throw std::runtime_error("Unable to authenticate checkpoint backfill predecessor.");
    epoch = runtime.epochAt(previous);
    if (snapshot->epoch().encode() != epoch.encode())
      throw std::runtime_error("Checkpoint backfill predecessor has different participation.");
    replay = snapshot->toReplayState();
    replay.parentHeader = parent->header();
    replay.receiptsRoot = parent->receiptsRoot();
    frontier = snapshot->archive();
  }

  const auto ctx = crypto::ProtocolCryptoContext::fromNetworkName(network.networkName());
  auto parentHash = chain.hashAtHeight(previous);
  const auto fee = utils::Amount::fromRawUnits(network.minimumFeeRawUnits()).signedRawUnits();
  for (auto cursor = previous; cursor < height;) {
    const auto h = ++cursor;
    const auto block = chain.blockByHeight(h);
    const auto record = runtime.finalizationRegistry().findRecordForHeight(h);
    const auto validators = replay.validatorSetHistory.setAt(h);
    if (!parentHash || !block || block->index() != h || block->previousHash() != *parentHash ||
        !record || !record->matchesBlock(*block) ||
        !BlockTransportCapacity::fitsFinalized(*block, validators.size(), *record) ||
        !record->verify(validators, ctx.policy(), ctx.validatorSignatureProvider()))
      throw std::runtime_error("Invalid certified checkpoint repair history.");
    EpochRewardSettlementService::verifySettlement(epoch, *block, replay.execution.supply,
                                                   network.chainId(), replay.validatorSetHistory);
    epoch.append(network.chainId(), *block, validators, record->quorumCertificate());
    replay = ProtocolStateTransition::replayBlock(genesis, replay, *block, fee, block->timestamp());
    if (block->stateRoot() != replay.stateRoot || block->receiptsRoot() != replay.receiptsRoot)
      throw std::runtime_error("Checkpoint repair diverged from finalized state.");
    parentHash = block->hash();
    if (h != height) continue;
    const auto built = CheckpointService::build(
        genesis, params, h, block->hash(), block->previousHash(), block->timestamp(), replay,
        record->quorumCertificate(), epoch, store, CheckpointService::runtimeBlockSource(runtime),
        base.get(), &frontier);
    const auto result = CheckpointService::persist(store, genesis, built);
    if ((result.status != CheckpointCreationStatus::CREATED &&
         result.status != CheckpointCreationStatus::ALREADY_PRESENT) ||
        !CheckpointService::verifyStored(dir, genesis, h).isAccepted())
      throw std::runtime_error("Checkpoint repair failed readback. " + result.reason);
  }
}

} // namespace

bool DeferredCheckpoints::pending(const Directory &dir) {
  const auto status = fs::symlink_status(marker(dir));
  if (!fs::exists(status)) return false;
  if (!fs::is_regular_file(status)) throw std::runtime_error("Unsafe deferred checkpoint path.");
  return true;
}

std::optional<std::uint64_t> DeferredCheckpoints::firstMissing(
    const Directory &dir, const Manifest &manifest) {
  if (!pending(dir)) return std::nullopt;
  return load(dir, manifest).first;
}

void DeferredCheckpoints::maintainUnderLock(
    const Directory &dir, const NodeRuntime &runtime, const Manifest &manifest,
    std::uint64_t previousHeight) {
  const auto &chain = runtime.blockchain();
  const auto &genesis = runtime.config().genesisConfig();
  const auto tip = chain.tipHeight();
  if (tip != manifest.latestBlockHeight() || chain.tipHash() != manifest.latestBlockHash() ||
      manifest.genesisConfigId() != genesis.deterministicId() || previousHeight > tip)
    throw std::runtime_error("Checkpoint maintenance target differs from finalized history.");
  const auto params = config::HistoryParameters::forNetwork(manifest.networkName());
  const auto step = params.checkpointIntervalBlocks();
  const auto latest = params.checkpointHeightAtOrBelow(tip);
  const HistoryStore store(dir);
  const auto missing = [&](std::uint64_t height) {
    return !store.loadCheckpoint(height) ||
           (!fs::exists(fs::symlink_status(store.snapshotPath(height))) &&
            !HistoryPruningEngine::snapshotPruned(dir, height));
  };
  const auto predecessor = [&](std::uint64_t due) {
    // Limit both backward discovery and forward repair. A long gap moves
    // the durable cursor backwards in steps before any new publication.
    auto first = due;
    for (unsigned n = 0; n < maxRepairs && first - chain.baseHeight() > step; ++n) {
      if (!missing(first - step)) break;
      first -= step;
    }
    return first;
  };
  if (pending(dir)) {
    auto gap = load(dir, manifest);
    if (chain.hashAtHeight(gap.first) != gap.hash)
      throw std::runtime_error("Deferred checkpoint belongs to another chain.");
    if (!StorageMigration::supportsHistoryLayout(dir)) return;
    previousHeight = std::min(previousHeight, gap.pruneFrom);
    const auto first = predecessor(gap.first);
    if (first != gap.first) {
      save(dir, manifest, runtime, first, previousHeight, "A predecessor is missing.");
      return;
    }
    for (unsigned n = 0; n < maxRepairs; ++n) {
      try {
        repair(dir, runtime, params, gap.first);
      } catch (const SnapshotCapacityExceeded &) {
        // No forward progress. Keep the existing durable alert and all
        // previous recovery material without rewriting it on every block.
        return;
      }
      if (gap.first == latest) {
        AtomicFile::removeDurable(marker(dir));
        break;
      }
      gap.first += step;
      save(dir, manifest, runtime, gap.first, previousHeight, "Backfill advanced.");
    }
    if (pending(dir)) return;
  } else {
    if (latest > previousHeight) {
      const auto prior = params.checkpointHeightAtOrBelow(previousHeight);
      if (!StorageMigration::supportsHistoryLayout(dir)) {
        save(dir, manifest, runtime, prior + step, previousHeight,
             "Storage schema is missing or unsupported.");
        return;
      }
      if (prior > chain.baseHeight() && missing(prior)) {
        save(dir, manifest, runtime, predecessor(prior), previousHeight,
             "A retained predecessor is missing.");
        return;
      }
    }
    try {
      CheckpointService::persistIntermediateCheckpoints(dir, runtime, previousHeight);
      const auto cp = CheckpointService::onBlockFinalized(dir, runtime);
      if (cp.status == CheckpointCreationStatus::FAILED ||
          cp.status == CheckpointCreationStatus::CONFLICT)
        throw std::runtime_error("Checkpoint creation failed. " + cp.reason);
      if (cp.status == CheckpointCreationStatus::SKIPPED) {
        if (latest > chain.baseHeight())
          save(dir, manifest, runtime, predecessor(latest), previousHeight, cp.reason);
        return;
      }
    } catch (const CheckpointDelay &error) {
      save(dir, manifest, runtime, predecessor(error.height), previousHeight, error.what());
      return;
    }
  }
  const auto pruning = NodePruningService::applyAfterFinalizationUnderLock(
      dir, manifest, genesis, previousHeight);
  if (!pruning.success()) throw std::runtime_error("Pruning failed. " + pruning.reason());
}

void DeferredCheckpoints::afterVerifiedBackfill(const Directory &dir, const Manifest &manifest) {
  if (pending(dir)) {
    const auto gap = load(dir, manifest);
    const auto verified = HistoryStore(dir).loadCheckpoint(gap.first);
    if (!verified || verified->fields().blockHash != gap.hash)
      throw std::runtime_error("Backfill did not restore the deferred checkpoint.");
    AtomicFile::removeDurable(marker(dir));
  }
}

} // namespace nodo::node
