#include "node/SnapshotCapacity.hpp"
#include "utils/Logger.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "AuthenticatedAccountTip.hpp"
#include "FinalizationTransaction.hpp"
#include "FinalizationWorker.hpp"
#include "node/FinalizationMetrics.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/CommittedEpochReports.hpp"
#include "node/FastSyncSnapshotService.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/history/DeferredCheckpoints.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/RetainedHistory.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string_view>

namespace nodo::node::finalization {
namespace {
using storage::AtomicFile;
using storage::PersistentChainStore;
using Path = std::filesystem::path;
using Hash = crypto::Hash256;
using Status = FinalizedBlockStoreStatus;
using Result = FinalizedBlockStoreResult;

constexpr std::string_view previousMagic = "NODO_FINALIZATION_COMMIT_V2\n";
constexpr std::string_view magic = "NODO_FINALIZATION_COMMIT_V3\n";
static_assert(previousMagic.size() == magic.size());
constexpr std::size_t maxBackup = 16 * 1024 * 1024;

struct Artifact {
  Hash digest;
  bool existed;
};

// Only the small mutable side files require before-images. Artifact files
// are immutable. History tables journal their original append cursors.
struct Journal {
  NodeRuntimeManifest parent;
  NodeRuntimeManifest target;
  std::string undo;
  std::optional<std::string> summary;
  std::optional<std::string> round;
  std::vector<Artifact> artifacts;
  struct Metadata {
    Hash summary;
    Hash round;
  };
  // V2 recorded only the before-images. New appends also bind the exact
  // published bytes until the journal releases the signing barrier.
  std::optional<Metadata> published;

  std::string encode() const {
    serialization::CanonicalWriter out;
    out.writeString(parent.toFileContents());
    out.writeString(target.toFileContents());
    out.writeString(undo);
    for (const auto *copy : {&summary, &round}) {
      out.writeBool(copy->has_value());
      if (*copy) {
        out.writeString(**copy);
      }
    }
    out.writeUInt32(static_cast<std::uint32_t>(artifacts.size()));
    for (const auto &item : artifacts) {
      out.writeHash(item.digest);
      out.writeBool(item.existed);
    }
    out.writeHash(published.value().summary);
    out.writeHash(published.value().round);
    const auto payload = out.byteString();
    return std::string(magic) + crypto::sha256(payload).toBytes() + payload;
  }

  static Journal decode(const std::string &bytes) {
    constexpr auto offset = magic.size() + 32;
    const bool legacy = bytes.starts_with(previousMagic);
    if ((!legacy && !bytes.starts_with(magic)) || bytes.size() < offset ||
        crypto::sha256(std::string_view(bytes).substr(offset)).toBytes() !=
            bytes.substr(magic.size(), 32)) {
      throw std::runtime_error("Damaged finalization transaction journal.");
    }
    serialization::CanonicalReader in(bytes.substr(offset), maxBackup);
    Journal result;
    result.parent = NodeRuntimeManifest::fromFileContents(in.readString());
    result.target = NodeRuntimeManifest::fromFileContents(in.readString());
    result.undo = in.readString();
    if (in.readBool()) result.summary = in.readString();
    if (in.readBool()) result.round = in.readString();
    const auto count = in.readCount(33);
    const auto &a = result.parent;
    const auto &b = result.target;
    if (!count ||
        b.latestBlockHeight() <= a.latestBlockHeight() ||
        b.latestBlockHeight() - a.latestBlockHeight() != count ||
        a.genesisConfigId() != b.genesisConfigId() ||
        a.chainId() != b.chainId() || a.networkName() != b.networkName() ||
        a.protocolVersion() != b.protocolVersion() || a.createdAt() != b.createdAt() ||
        a.checkpointHeight() != b.checkpointHeight() ||
        a.checkpointId() != b.checkpointId() ||
        a.checkpointProofHash() != b.checkpointProofHash() ||
        a.checkpointAcceptedAt() != b.checkpointAcceptedAt()) {
      throw std::runtime_error("Invalid finalization transaction boundaries.");
    }
    for (std::uint32_t i = 0; i < count; ++i) {
      result.artifacts.push_back({in.readHash(), in.readBool()});
    }
    if (!legacy) result.published = Metadata{in.readHash(), in.readHash()};
    in.requireFullyConsumed();
    return result;
  }
};

bool regular(const Path &path) {
  const auto status = std::filesystem::symlink_status(path);
  if (!std::filesystem::exists(status)) return false;
  if (!std::filesystem::is_regular_file(status)) {
    throw std::runtime_error("Expected regular history file at " + path.string());
  }
  return true;
}

std::optional<std::string> backup(const Path &path) {
  if (!regular(path)) return std::nullopt;
  if (std::filesystem::file_size(path) > maxBackup) {
    throw std::runtime_error("Oversized finalization metadata.");
  }
  return AtomicFile::readTextFile(path);
}

void restore(const Path &path, const std::optional<std::string> &prior) {
  if (backup(path) == prior) {
    // A previous recovery may have stopped between replacement and fsync.
    AtomicFile::syncParent(path);
    return;
  }
  if (prior) AtomicFile::writeTextFile(path, *prior);
  else AtomicFile::removeDurable(path);
}

void rollback(const NodeDataDirectoryConfig &dir, const Journal &j,
              PersistentChainStore *live = nullptr) {
  const auto height = j.parent.latestBlockHeight();
  if (live) {
    live->rollbackAppend(height, j.undo);
  } else {
    PersistentChainStore::restoreAppendUndo(dir.chainStoreDirectoryPath(), height, j.undo);
  }
  restore(dir.runtimeSnapshotPath(), j.summary);
  restore(dir.consensusRecoveryPath(), j.round);
  for (std::size_t i = 0; i < j.artifacts.size(); ++i) {
    const auto path = FinalizedBlockStore::blockFilePath(dir, height + 1 + i);
    if (regular(path)) {
      if (crypto::sha256(AtomicFile::readTextFile(path)) != j.artifacts[i].digest) {
        throw std::runtime_error("Conflicting unpublished artifact at " + path.string());
      }
      if (!j.artifacts[i].existed) AtomicFile::removeDurable(path);
    } else if (!j.artifacts[i].existed) {
      AtomicFile::syncParent(path);
    }
  }
  AtomicFile::removeDurable(FinalizedBlockStore::commitJournalPath(dir));
}

// Derive membership from committed records. The journal never grants
// permission to drop an arbitrary list of pending transactions.
struct FinalizedTransactions {
  std::vector<Hash> ids;
  std::map<std::string, std::uint64_t> spent;

  void collect(const core::Block &block) {
    for (const auto &record : block.records()) {
      if (const auto id = record.sourceTransactionId()) {
        const auto tx = core::Transaction::decode(record.payload());
        if (tx.id() != *id) throw std::runtime_error("Invalid transaction identity.");
        ids.push_back(*id);
        auto &nonce = spent[tx.fromAddress()];
        nonce = std::max(nonce, tx.nonce());
      }
    }
  }

  void apply(NodeRuntime &runtime) const {
    auto &pool = runtime.mutableMempool();
    for (const auto &id : ids) pool.removeTransaction(id);
    for (const auto &[sender, nonce] : spent) pool.removeConflicting(sender, nonce);
    pool.reprice(runtime.effectiveMinimumFeeRawUnits(), runtime.nextBaseFeePerUnit());
  }

  void cleanup(const NodeDataDirectoryConfig &dir) const {
    PersistentMempoolStore::removeTransactions(dir, ids);
    PersistentMempoolStore::removeSpentNonces(dir, spent);
  }
};

} // namespace

void maintainUnderLock(const NodeDataDirectoryConfig &dir, const NodeRuntime &runtime,
                       const NodeRuntimeManifest &manifest, std::uint64_t previousHeight) {
  FinalizationStageTimer timer(FinalizationStage::Maintenance);
  CommittedEpochReports::refresh(dir, runtime, manifest);
  try {
    const auto &chain = runtime.blockchain();
    if (ValidatorSetSchedule::isBoundary(chain.tipHeight())) {
      FinalizationStageTimer snapshotTimer(FinalizationStage::SnapshotExport);
      const auto snapshot = FastSyncSnapshotService::buildSnapshot(runtime, chain.tipTimestamp());
      const PersistentSnapshotSyncManifest epoch(
          manifest.chainId(), chain.tipHeight(), chain.tipHash(), manifest.latestStateRoot(),
          snapshot.digest(), manifest.updatedAt());
      if (!epoch.isValid() || !FastSyncSnapshotService::persistSnapshot(dir, snapshot)) {
        throw std::runtime_error("Unable to publish the derived epoch snapshot.");
      }
      AtomicFile::writeTextFile(dir.epochSnapshotManifestPath(), epoch.serialize());
    }
  } catch (const SnapshotCapacityExceeded &error) {
    // The paged tip is durable and was validated before the manifest.
    // Keep all older recovery material when no replacement can be exported.
    utils::log(utils::LogLevel::WARN, "FinalizationTransaction")
        << "Epoch cache deferred at height " << runtime.blockchain().tipHeight() << ". " << error.what() << std::endl;
  }
  DeferredCheckpoints::maintainUnderLock(dir, runtime, manifest, previousHeight);
}

bool isAppendJournal(const std::string &bytes) {
  return bytes.starts_with(magic) || bytes.starts_with(previousMagic);
}

Result publish(const NodeDataDirectoryConfig &dir, NodeRuntime &runtime,
               const NodeRuntimeManifest &parent, std::int64_t updatedAt,
               const std::vector<std::string> &artifacts, const AlarmResolution *resolution) {
  if (CertifiedBlockAlarm::pending(dir) != (resolution != nullptr))
    return Result::rejected(Status::RECOVERY_REQUIRED,
                            "Certified alarm and publication authorization disagree.");
  const auto pending = FinalizedBlockStore::commitJournalPath(dir);
  const auto &chain = runtime.blockchain();
  if (std::filesystem::exists(std::filesystem::symlink_status(dir.pruningJournalPath())) ||
      std::filesystem::exists(std::filesystem::symlink_status(pending))) {
    return Result::rejected(Status::RECOVERY_REQUIRED,
                            "Pending history transaction requires recovery before publication.");
  }

  // The history writer lock also excludes policy changes. A single manifest
  // rename advances the height fence of both logical index ranges.
  try {
    Worker::beforePublish(dir, parent);
    const auto policy = HistoryPruningEngine::loadManifest(dir);
    (void)RetainedHistory::firstHeight(parent, policy);
    RetainedHistory::checkAnchor(chain, policy);
  } catch (const std::exception &error) {
    return Result::rejected(Status::RECOVERY_REQUIRED, error.what());
  }
  if (!runtime.isValid() || artifacts.empty() ||
      artifacts.size() > std::numeric_limits<std::uint32_t>::max() ||
      chain.tipHeight() == std::numeric_limits<std::uint64_t>::max() ||
      runtime.finalizationRegistry().highestFinalizedHeight() != chain.tipHeight() ||
      runtime.consensusRoundManager().currentState().height() != chain.nextHeight()) {
    return Result::rejected(Status::INVALID_RUNTIME, "Invalid staged finalization cursor.");
  }
  const auto tipPath = FinalizedBlockStore::blockFilePath(dir, chain.tipHeight());
  Journal journal;
  journal.parent = parent;
  // Historical catch-up can finalize a block whose timestamp predates
  // local acceptance of the checkpoint. Keep publication time monotonic
  // without changing the block, its certificate or its finalization time.
  if (parent.checkpointHeight() && updatedAt > 0)
    updatedAt = std::max(parent.updatedAt(), updatedAt);
  journal.target = NodeRuntimeManifest::fromRuntime(runtime, parent.createdAt(), updatedAt);
  if (!journal.target.isValid())
    return Result::rejected(Status::INVALID_RUNTIME, "Invalid finalization manifest.");
  const bool retry = chain.tipHeight() == parent.latestBlockHeight();
  if (chain.tipHeight() < artifacts.size() ||
      (!retry && chain.tipHeight() - artifacts.size() != parent.latestBlockHeight()) ||
      (retry && (chain.tipHash() != parent.latestBlockHash() ||
                 chain.tipStateRoot() != parent.latestStateRoot())) ||
      parent.genesisConfigId() != journal.target.genesisConfigId() ||
      parent.checkpointId() != journal.target.checkpointId() ||
      parent.checkpointProofHash() != journal.target.checkpointProofHash() ||
      parent.checkpointAcceptedAt() != journal.target.checkpointAcceptedAt()) {
    return Result::rejected(Status::INVALID_RUNTIME, "Staged history conflicts with the manifest.");
  }

  const auto first = chain.tipHeight() - artifacts.size() + 1;
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(parent.networkName());
  if (!context.isValid()) {
    return Result::rejected(Status::INVALID_CONFIG, "Cannot verify the finality certificate.");
  }
  auto previous = retry ? chain.hashAtHeight(first - 1) : std::optional(parent.latestBlockHash());
  FinalizedTransactions transactions;
  for (std::size_t i = 0; i < artifacts.size(); ++i) {
    const auto height = first + i;
    const auto &bytes = artifacts[i];
    const auto path = FinalizedBlockStore::blockFilePath(dir, height);
    const auto artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(bytes);
    const auto &block = artifact.block();
    const auto record = runtime.finalizationRegistry().findRecordForHeight(height);
    const auto delta = runtime.supplyState().deltaAtHeight(height);
    if (!previous || !block.isValid() || block.index() != height ||
        block.previousHash() != *previous || chain.hashAtHeight(height) != block.hash() ||
        !record || !BlockTransportCapacity::fitsFinalized(
            block, runtime.validatorSetHistory().setAt(height).size(), *record) ||
        record->encode() != artifact.finalizedRecord().encode() ||
        record->quorumCertificate().encode() != artifact.quorumCertificate().encode() ||
        !record->verify(runtime.validatorSetHistory().setAt(height), context.policy(),
                        context.validatorSignatureProvider()) ||
        block.stateRoot() != artifact.postStateRoot() ||
        !delta || delta->encode() != artifact.supplyDelta().encode()) {
      return Result::rejected(Status::INVALID_PIPELINE_RESULT,
                              "Staged block, QC, state or supply differs from its artifact.");
    }
    const bool exists = regular(path);
    if ((exists && AtomicFile::readTextFile(path) != bytes) || (retry && !exists)) {
      return Result::rejected(Status::CONFLICTING_BLOCK_FILE,
                              "Different or missing finalized block artifact.");
    }
    journal.artifacts.push_back({crypto::sha256(bytes), exists});
    previous = block.hash();
    transactions.collect(block);
  }
  // An exact retry must not rewrite the consensus state or change the
  // finalization time of an already published height.
  if (retry) return Result::alreadyStored(parent, tipPath);

  auto store = runtime.persistentChainStore();
  const auto directory = dir.chainStoreDirectoryPath();
  if (!store) {
    store = std::make_shared<PersistentChainStore>(directory);
    runtime.attachPersistentChainStore(store, runtime.storageCacheConfig());
  } else if (!std::filesystem::equivalent(store->directory(), directory)) {
    return Result::rejected(Status::INVALID_RUNTIME, "Unrelated history store.");
  }
  transactions.apply(runtime);
  const auto state = ProtocolStateTransition::buildPersistedTipState(
      runtime, journal.artifacts.back().digest);
  AuthenticatedAccountTip::bind(runtime, state);
  journal.summary = backup(dir.runtimeSnapshotPath());
  journal.round = backup(dir.consensusRecoveryPath());
  journal.undo = PersistentChainStore::captureAppendUndo(directory, parent.latestBlockHeight());
  const auto summary = runtime.serialize() + "\n";
  if (summary.size() > maxBackup)
    throw std::length_error("Runtime summary exceeds the finalization recovery limit.");
  const auto cursor = consensus::ConsensusRecoveryStore::encode(
      runtime.consensusRoundManager().currentState());
  journal.published = Journal::Metadata{crypto::sha256(summary), crypto::sha256(cursor)};
  const auto bytes = journal.encode();
  // Every record written here must also be readable by the restart path.
  (void)Journal::decode(bytes);
  const auto target = journal.target.toFileContents();
  const auto original = journal.parent.toFileContents();
  auto success = Result::stored(journal.target, tipPath);
  try {
    AtomicFile::writeTextFile(pending, bytes);
    for (std::size_t i = 0; i < artifacts.size(); ++i) {
      if (!journal.artifacts[i].existed) {
        AtomicFile::writeTextFile(FinalizedBlockStore::blockFilePath(dir, first + i),
                                  artifacts[i]);
      }
    }
    store->setDurableSync(false);
    runtime.flushPersistentChainStoreOverlays();
    store->putTipState(state);
    store->setDurableSync(true);
    store->sync();
    if (runtime.monetaryLots().needsPageRefresh()) {
      // Switch the staged runtime to lazy pages before publication, while
      // a failed read can still roll the entire append back. Earlier RPC
      // views keep their own immutable trees and their own file leases.
      const auto stored = store->loadTipState(state.height);
      if (!stored || !stored->sameCommitments(state))
        throw std::runtime_error("Persisted history differs from the prepared state.");
      auto tip = ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
      auto &execution = tip.execution;
      execution.burns = economics::BurnHistory::fromTree(stored->trees.at("burns"));
      execution.lots.useStoredPages(stored->trees.at("coin_lots"),
                                    stored->trees.at("@coin_live"), execution.burns);
      if (encodeChangedDomains(execution).values() != state.protocolDomains)
        throw std::runtime_error("Page refresh changed authenticated domains.");
      runtime.mutableMonetaryLots() = std::move(execution.lots);
      runtime.mutableBurnRecords() = std::move(execution.burns);
      runtime.setEncodedState(std::move(execution.encoded));
    }
    AtomicFile::writeTextFile(dir.runtimeSnapshotPath(), summary);
    AtomicFile::writeTextFile(dir.consensusRecoveryPath(), cursor);
    // The only publication point. No write needed to load the new height
    // may follow it. The same manifest also covers a multi-block append.
    AtomicFile::writeTextFile(dir.manifestPath(), target);
  } catch (const std::exception &error) {
    try {
      store->setDurableSync(true);
      const auto visible = AtomicFile::readTextFile(dir.manifestPath());
      if (visible == original) {
        if (regular(pending)) rollback(dir, journal, store.get());
        return Result::rejected(Status::IO_ERROR, error.what());
      }
      if (visible != target) throw std::runtime_error("Unknown manifest after publication.");
      // A rename may have succeeded even though the durability barrier failed.
      // Repeat that barrier before declaring the staged state committed.
      try {
        AtomicFile::syncParent(dir.manifestPath());
      } catch (const std::exception &barrier) {
        return Result::uncertain(journal.target,
            std::string("Manifest visible but durability unconfirmed. Reload required: ") +
                barrier.what());
      }
    } catch (const std::exception &restoreError) {
      return Result::rejected(Status::RECOVERY_REQUIRED,
          std::string("Uncertain publication. Stop signing and reload: ") + restoreError.what());
    }
  }
  try {
    transactions.cleanup(dir);
    // CLI and offline callers wait for projections. The daemon durably
    // hands off the exact range before retiring the append journal.
    if (!Worker::schedule(dir, runtime, journal.target, journal.parent))
      maintainUnderLock(dir, runtime, journal.target, journal.parent.latestBlockHeight());
    AtomicFile::removeDurable(pending);
  } catch (const std::exception &error) {
    runtime.markEpochPublished();
    return Result::stored(journal.target, tipPath,
        std::string("Finalized block published. Maintenance failed: ") + error.what());
  }
  runtime.markEpochPublished();
  return success;
}

void recover(const NodeDataDirectoryConfig &dir, const std::string &bytes) {
  const auto journal = Journal::decode(bytes);
  const auto manifest = AtomicFile::readTextFile(dir.manifestPath());
  if (manifest == journal.parent.toFileContents()) {
    rollback(dir, journal);
    return;
  }
  if (manifest != journal.target.toFileContents()) {
    throw std::runtime_error("Manifest matches neither side of the finalization journal.");
  }
  AtomicFile::syncParent(dir.manifestPath());
  if (journal.published) {
    const auto summary = backup(dir.runtimeSnapshotPath());
    const auto cursor = backup(dir.consensusRecoveryPath());
    if (!summary || !cursor || crypto::sha256(*summary) != journal.published->summary ||
        crypto::sha256(*cursor) != journal.published->round)
      throw std::runtime_error("Published metadata differs from the finalization journal.");
  }
  PersistentChainStore store(dir.chainStoreDirectoryPath(), true,
                             PersistentChainStore::OpenMode::FULL_SCAN);
  auto previous = journal.parent.latestBlockHash();
  auto height = journal.parent.latestBlockHeight();
  FinalizedTransactions transactions;
  for (const auto &item : journal.artifacts) {
    ++height;
    const auto path = FinalizedBlockStore::blockFilePath(dir, height);
    const auto contents = AtomicFile::readTextFile(path);
    if (crypto::sha256(contents) != item.digest) {
      throw std::runtime_error("Committed artifact differs from the finalization journal.");
    }
    const auto artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(contents);
    const auto block = store.loadBlockByHeight(height);
    const auto record = store.loadFinalizationRecord(height);
    const auto delta = store.loadSupplyDelta(height);
    if (!block || block->index() != height || block->previousHash() != previous ||
        block->hash() != artifact.block().hash() ||
        store.findBlockHeightByHash(block->hash()) != height ||
        !record || !record->matchesBlock(*block) ||
        record->encode() != artifact.finalizedRecord().encode() ||
        record->quorumCertificate().encode() != artifact.quorumCertificate().encode() ||
        store.loadStateRoot(height) != block->stateRoot() ||
        !delta || delta->encode() != artifact.supplyDelta().encode()) {
      throw std::runtime_error("Committed history is inconsistent with the finalization journal.");
    }
    previous = block->hash();
    transactions.collect(*block);
  }
  const auto state = store.loadTipState(height);
  const auto round = consensus::ConsensusRecoveryStore::load(dir.consensusRecoveryPath());
  if (previous != journal.target.latestBlockHash() ||
      !round || round->height() != height + 1 ||
      !state || state->blockHash != previous ||
      state->stateRoot != journal.target.latestStateRoot() ||
      state->tipArtifactFileHash != journal.artifacts.back().digest) {
    throw std::runtime_error("Incomplete committed state or consensus cursor.");
  }
  // Remove consumed nonces before mempool admission. Keep the journal until
  // RuntimeStateLoader has authenticated the recovered state and QC.
  transactions.cleanup(dir);
}

void finishRecovery(const NodeDataDirectoryConfig &dir, const NodeRuntime &runtime,
                    const NodeRuntimeManifest &manifest) {
  const auto path = FinalizedBlockStore::commitJournalPath(dir);
  if (!regular(path)) {
    Worker::recover(dir, runtime, manifest);
    return;
  }
  const auto journal = Journal::decode(AtomicFile::readTextFile(path));
  if (journal.target.toFileContents() != manifest.toFileContents()) {
    throw std::runtime_error("Finalization journal changed during reload.");
  }
  if (Worker::pending(dir)) Worker::recover(dir, runtime, manifest);
  else maintainUnderLock(dir, runtime, manifest, journal.parent.latestBlockHeight());
  AtomicFile::removeDurable(path);
}

} // namespace nodo::node::finalization
