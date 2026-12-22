#include "node/CertifiedBlockAlarm.hpp"

#include "FinalizationTransaction.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/consensus/DurableVote.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <system_error>

namespace nodo::node {
namespace {
namespace fs = std::filesystem;
using Hash = crypto::Hash256;
using Record = consensus::FinalizedBlockRecord;
using Status = RuntimeBlockPipelineStatus;
using Result = RuntimeBlockPipelineResult;
using File = storage::AtomicFile;
using Directory = NodeDataDirectoryConfig;
constexpr std::string_view schema = "NODO_CERTIFIED_EXECUTION_V1";
constexpr std::size_t maxDetail = 4096;
constexpr std::size_t maxFile = 64 * 1024 * 1024;
constexpr std::size_t maxEntries = 1024;

// A staged sync prefix is part of the evidence. Reverification derives its
// validator sets by replay, never from a registry supplied by the sender.
struct Entry {
  core::Block block;
  Record record;
};
struct Evidence {
  CertifiedAlarmReport report;
  Hash genesis, baseHash, baseRoot, checkpointProof;
  std::vector<Entry> entries;
};

Hash stateRoot(const NodeRuntime &runtime) {
  if (const auto root = runtime.blockchain().tipStateRoot()) return *root;
  if (runtime.blockchain().tipHeight()) throw std::runtime_error("Missing parent state root.");
  return ProtocolStateTransition::initialReplayState(runtime.config().genesisConfig()).stateRoot.value();
}

void describe(Evidence &e) {
  const auto &last = e.entries.back();
  auto &r = e.report;
  r.genesisConfigId = e.genesis;
  r.baseHash = e.baseHash;
  r.baseStateRoot = e.baseRoot;
  r.checkpointProofHash = e.checkpointProof;
  r.height = last.block.index();
  r.blockHash = last.block.hash();
  r.parentHash = last.block.previousHash();
  r.stateRoot = last.block.stateRoot().value();
  r.receiptsRoot = last.block.receiptsRoot().value();
  r.validatorSetRoot = last.record.quorumCertificate().validatorSetRoot();
  r.certificateHash = last.record.quorumCertificate().certificateHash();
  r.blockBytes = last.block.encode();
  r.certificateBytes = last.record.quorumCertificate().encode();
  r.pending = true;
}

std::string encode(Evidence &e) {
  auto &r = e.report;
  serialization::CanonicalWriter w;
  w.writeString(schema);
  w.writeHash(e.genesis);
  w.writeHash(e.checkpointProof);
  w.writeUInt64(r.baseHeight);
  w.writeHash(e.baseHash);
  w.writeHash(e.baseRoot);
  w.writeHash(r.parentStateRoot);
  w.writeString(r.source);
  w.writeString(r.category);
  w.writeString(r.stage);
  w.writeString(r.detail);
  for (const auto &root : {r.localStateRoot, r.localReceiptsRoot}) {
    w.writeBool(root.has_value());
    if (root) w.writeHash(*root);
  }
  if (e.entries.empty() || e.entries.size() > maxEntries)
    throw std::invalid_argument("Invalid certified evidence count.");
  w.writeUInt32(static_cast<std::uint32_t>(e.entries.size()));
  for (const auto &item : e.entries) {
    w.writeString(item.block.encode());
    w.writeString(item.record.encode());
    if (w.size() > maxFile - Hash::SIZE)
      throw std::length_error("Certified evidence exceeds the local recovery limit.");
  }
  r.alarmId = crypto::taggedHash("NODE/CERTIFIED-EXECUTION/V1", w.bytes());
  w.writeHash(r.alarmId);
  return w.byteString();
}

bool safeTime(const core::Block &block, const Record &record) {
  // The finalization time is transport metadata, outside the signed QC.
  // Never let it turn the local wall-clock check into a consensus halt.
  const auto time = record.finalizedAt();
  return time > 0 && time <= std::numeric_limits<std::int64_t>::max() - 300 &&
         block.timestamp() <= time + 300;
}

bool wellFormed(const core::Block &block, const Record &record) {
  return block.index() && block.index() != std::numeric_limits<std::uint64_t>::max() &&
         block.isValid() && block.encode().size() <= core::Block::MAX_SERIALIZED_BYTES && safeTime(block, record) &&
         record.isStructurallyValid() && record.matchesBlock(block);
}

bool authenticate(const NodeRuntime &runtime, const core::Block &block, const Record &record) {
  const auto &chain = runtime.blockchain();
  if (block.index() != chain.nextHeight() || !block.parent().references(chain.tipHash()) ||
      !wellFormed(block, record)) return false;
  const auto &network = runtime.config().genesisConfig().networkParameters();
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(network.networkName());
  const auto &set = runtime.validatorSetHistory().setAt(block.index());
  const auto required = consensus::QuorumCertificateBuilder::requiredVotingWeight(
      set.totalConsensusWeight(), network.quorumThresholdNumerator(),
      network.quorumThresholdDenominator());
  return context.isValid() && record.quorumCertificate().requiredVotingWeight() == required &&
         record.verify(set, context.policy(), context.validatorSignatureProvider());
}

std::string boundedRead(const fs::path &file) {
  if (!fs::is_regular_file(fs::symlink_status(file)) || fs::file_size(file) > maxFile)
    throw std::runtime_error("Unsafe or oversized certified alarm evidence.");
  return File::readTextFile(file);
}

fs::path guardPath(const Directory &dir) {
  return dir.runtimeDirectoryPath() / "certified_alarm.guard";
}

std::string evidenceBytes(const Directory &dir) {
  if (!fs::is_directory(fs::symlink_status(dir.runtimeDirectoryPath())))
    throw std::runtime_error("Unsafe certified alarm directory.");
  const auto file = CertifiedBlockAlarm::path(dir);
  const auto guard = guardPath(dir);
  if (!fs::exists(fs::symlink_status(file))) return boundedRead(guard);
  auto bytes = boundedRead(file);
  if (fs::exists(fs::symlink_status(guard)) && boundedRead(guard) != bytes)
    throw std::runtime_error("Certified alarm copies disagree.");
  return bytes;
}

Evidence readEvidence(const Directory &dir) {
  const auto bytes = evidenceBytes(dir);
  if (bytes.size() < Hash::SIZE || bytes.size() > maxFile)
    throw std::invalid_argument("Truncated or oversized certified alarm.");
  const auto body = std::string_view(bytes).substr(0, bytes.size() - Hash::SIZE);
  if (crypto::taggedHash("NODE/CERTIFIED-EXECUTION/V1", body).toBytes() !=
      std::string_view(bytes).substr(body.size()))
    throw std::invalid_argument("Certified alarm checksum mismatch.");
  serialization::CanonicalReader reader(bytes, 2 * core::Block::MAX_SERIALIZED_BYTES);
  if (reader.readString() != schema) throw std::invalid_argument("Unknown certified alarm schema.");
  Evidence e;
  auto &r = e.report;
  e.genesis = reader.readHash();
  e.checkpointProof = reader.readHash();
  r.baseHeight = reader.readUInt64();
  e.baseHash = reader.readHash();
  e.baseRoot = reader.readHash();
  r.parentStateRoot = reader.readHash();
  r.source = reader.readString();
  r.category = reader.readString();
  r.stage = reader.readString();
  r.detail = reader.readString();
  if ((r.source != "SYNC" && r.source != "RUNTIME" && r.source != "IMPORT") ||
      (r.category != "EXECUTION_DIVERGENCE" && r.category != "INTERRUPTED_EXECUTION" &&
       r.category != "LOCAL_HISTORY" && r.category != "LOCAL_STORAGE") ||
      r.stage.empty() || r.stage.size() > 64 || r.detail.empty() || r.detail.size() > maxDetail)
    throw std::invalid_argument("Invalid certified alarm metadata.");
  if (reader.readBool()) r.localStateRoot = reader.readHash();
  if (reader.readBool()) r.localReceiptsRoot = reader.readHash();
  const auto count = reader.readCount(8);
  if (!count || count > maxEntries || r.baseHeight >= UINT64_MAX - count)
    throw std::invalid_argument("Invalid certified alarm interval.");
  auto previous = e.baseHash;
  auto parent = e.baseRoot;
  for (std::uint32_t i = 0; i < count; ++i) {
    auto block = core::Block::decode(reader.readString());
    auto record = Record::decode(reader.readString());
    if (!wellFormed(block, record) || block.index() != r.baseHeight + i + 1 ||
        !block.parent().references(previous) ||
        (i + 1 == count && r.parentStateRoot != parent))
      throw std::invalid_argument("Invalid certified alarm linkage.");
    previous = block.hash();
    parent = block.stateRoot().value();
    e.entries.push_back({std::move(block), std::move(record)});
  }
  const auto id = reader.readHash();
  reader.requireFullyConsumed();
  describe(e);
  if (encode(e) != bytes || r.alarmId != id)
    throw std::invalid_argument("Noncanonical certified alarm.");
  return e;
}

void bindCertifiedHistory(Evidence &e, const Directory &dir, const NodeRuntime &runtime,
          const std::vector<Result> &prefix) {
  const auto loaded = NodeDataDirectory::loadManifest(dir);
  if (!loaded.loaded()) throw std::runtime_error("Cannot bind alarm to local manifest.");
  const auto &m = loaded.manifest();
  const auto &chain = runtime.blockchain();
  const auto store = runtime.persistentChainStore();
  if (m.genesisConfigId() != e.genesis || m.checkpointHeight() != chain.baseHeight() ||
      m.latestBlockHeight() > chain.tipHeight() ||
      chain.hashAtHeight(m.latestBlockHeight()) != m.latestBlockHash() ||
      (store && !fs::equivalent(store->directory(), dir.chainStoreDirectoryPath())))
    throw std::runtime_error("Certified block does not extend this published history.");
  e.report.baseHeight = m.latestBlockHeight();
  e.baseHash = m.latestBlockHash();
  e.baseRoot = m.latestStateRoot();
  e.checkpointProof = m.checkpointProofHash();
  const auto size = chain.tipHeight() - e.report.baseHeight;
  if (size >= maxEntries || (!prefix.empty() && size != prefix.size()))
    throw std::runtime_error("Unexpected staged certified history length.");
  for (std::uint64_t i = 0; i < size; ++i) {
    const auto height = e.report.baseHeight + 1 + i;
    auto block = chain.blockByHeight(height);
    auto record = runtime.finalizationRegistry().findRecordForHeight(height);
    if (!block || !record || !record->matchesBlock(*block) ||
        (!prefix.empty() && (prefix[i].block().hash() != block->hash() ||
                             prefix[i].finalizedRecord().encode() != record->encode())))
      throw std::runtime_error("Missing or mismatched staged certified history.");
    e.entries.push_back({std::move(*block), std::move(*record)});
  }
  if ((size ? e.entries.back().block.stateRoot().value() : e.baseRoot) != e.report.parentStateRoot)
    throw std::runtime_error("Certified parent root differs from the published history.");
}

void requireBinding(const Evidence &e, const NodeRuntimeManifest &m) {
  const auto &r = e.report;
  const bool parent = m.latestBlockHeight() == r.baseHeight &&
                      m.latestBlockHash() == e.baseHash && m.latestStateRoot() == e.baseRoot;
  const bool committed = m.latestBlockHeight() == r.height &&
                         m.latestBlockHash() == r.blockHash && m.latestStateRoot() == r.stateRoot;
  if (m.genesisConfigId() != e.genesis || m.checkpointProofHash() != e.checkpointProof ||
      (!parent && !committed))
    throw std::runtime_error("Certified alarm belongs to a different chain, base or tip.");
}
} // namespace

fs::path CertifiedBlockAlarm::path(const Directory &dir) {
  return dir.runtimeDirectoryPath() / "certified_alarm.nodo";
}

std::optional<NodeDataDirectoryConfig> CertifiedBlockAlarm::directoryFor(const NodeRuntime &runtime) {
  const auto store = runtime.persistentChainStore();
  if (!store) return std::nullopt;
  const auto parent = store->directory().parent_path().parent_path();
  return Directory(runtime.blockchain().hasSnapshotBase() ? parent.parent_path() : parent);
}

bool CertifiedBlockAlarm::pending(const Directory &dir) noexcept {
  try {
    const auto folder = fs::symlink_status(dir.runtimeDirectoryPath());
    return (fs::exists(folder) && !fs::is_directory(folder)) ||
           fs::exists(fs::symlink_status(path(dir))) ||
           fs::exists(fs::symlink_status(guardPath(dir)));
  } catch (...) {
    return true;
  }
}

void CertifiedBlockAlarm::requireClear(const Directory &dir) {
  if (!pending(dir)) return;
  std::string detail;
  try {
    const auto r = readEvidence(dir).report;
    detail = r.category + " at height " + std::to_string(r.height) + " (" + r.alarmId.toHex() + ")";
  } catch (const std::exception &error) {
    detail = error.what();
  }
  throw std::runtime_error("Certified block alarm: " + detail +
                           ". Signing blocked. Run nodo alarm status and nodo alarm verify.");
}

void CertifiedBlockAlarm::requireStagedParent(const Directory &dir, const NodeRuntime &runtime) {
  // The local batch builder can have an unpublished certified suffix. It
  // must still extend the exact durable parent and respect all three gates.
  const auto loaded = NodeDataDirectory::loadManifest(dir);
  if (!loaded.loaded()) throw std::runtime_error("Cannot verify the staged consensus parent.");
  const auto published = loaded.manifest().latestBlockHeight();
  // The development batch helper cannot resume a durable vote by signing
  // a fresh PRECOMMIT. Only the explicit directory path can reconcile
  // an intent or reuse a previously signed vote with its exact timestamp.
  std::optional<consensus::ConsensusRecoveryStore::VoteIntent> pendingVote;
  const auto saved = consensus::ConsensusRecoveryStore::load(
      dir.consensusRecoveryPath(), &pendingVote);
  if (!saved || saved->height() - 1 != published || pendingVote ||
      saved->votedPrevote() || saved->lockedBlockHash())
    throw std::runtime_error("Local batch signing requires a clear durable consensus round.");
  if (published >= runtime.blockchain().tipHeight()) {
    consensus::requirePublishedTip(runtime, dir);
    if (saved->serialize() != runtime.consensusRoundManager().currentState().serialize())
      throw std::runtime_error("Local batch differs from the durable consensus round.");
    return;
  }
  requireClear(dir);
  if (!runtime.isRunning() || fs::exists(fs::symlink_status(dir.pruningJournalPath())) ||
      fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(dir))) ||
      runtime.finalizationRegistry().highestFinalizedHeight() != runtime.blockchain().tipHeight())
    throw std::runtime_error("Pending recovery or uncertified local batch.");
  Evidence staged;
  staged.genesis = runtime.config().genesisConfig().deterministicId();
  staged.report.parentStateRoot = stateRoot(runtime);
  bindCertifiedHistory(staged, dir, runtime, {});
}

CertifiedAlarmReport CertifiedBlockAlarm::inspect(const Directory &dir) {
  CertifiedAlarmReport r;
  try {
    const storage::HistoryWriteLock lock(dir.rootPath());
    r.pending = pending(dir);
    if (r.pending) {
      const auto e = readEvidence(dir);
      r = e.report;
      const auto current = NodeDataDirectory::loadManifest(dir);
      if (!current.loaded()) throw std::runtime_error(current.reason());
      requireBinding(e, current.manifest());
      r.reason = "Signing blocked pending operator reconciliation.";
    } else {
      const auto current = NodeDataDirectory::loadManifest(dir);
      if (!current.loaded()) throw std::runtime_error(current.reason());
      r.reason = "No pending certified block alarm.";
    }
    r.success = true;
  } catch (const std::exception &error) {
    r.pending = pending(dir);
    r.reason = error.what();
  }
  return r;
}

RuntimeBlockPipelineResult CertifiedBlockAlarm::evaluate(
    NodeRuntime &staged, const core::Block &block, const Record &record, const Directory *dir,
    const std::vector<Result> &prefix, const std::string &source, bool underLock) {
  if (!staged.isRunning())
    return Result::rejected(Status::INVALID_RUNTIME, "Node runtime is not running.");
  std::optional<Directory> inferred;
  std::optional<storage::HistoryWriteLock> lock;
  Evidence e;
  auto &r = e.report;
  bool arming = false;
  try {
    if (!staged.isValid() || staged.finalizationRegistry().highestFinalizedHeight() !=
                                staged.blockchain().tipHeight())
      return Result::rejected(Status::INVALID_RUNTIME, "Missing valid finalized parent.");
    if (!authenticate(staged, block, record))
      return Result::rejected(Status::FINALIZATION_FAILED,
          "Invalid certified envelope, next-height binding, timestamp or historical PRECOMMIT QC.");

    if (!dir) {
      inferred = directoryFor(staged);
      if (inferred) dir = &*inferred;
    }
    r.baseHeight = staged.blockchain().tipHeight();
    r.parentStateRoot = stateRoot(staged);
    r.source = source;
    r.category = "INTERRUPTED_EXECUTION";
    r.stage = "PREPARED";
    r.detail = "Authenticated candidate. Execution outcome has not been durably recorded.";
    e.genesis = staged.config().genesisConfig().deterministicId();
    e.baseHash = staged.blockchain().tipHash();
    e.baseRoot = r.parentStateRoot;
    if (dir) {
      if (!underLock) lock.emplace(dir->rootPath());
      if (pending(*dir) || fs::exists(fs::symlink_status(dir->pruningJournalPath())) ||
          fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(*dir)))) {
        staged.halt();
        auto result = Result::rejected(Status::PERSISTENCE_FAILED,
                                       "Unresolved certified alarm or history transaction.");
        result.m_recoveryRequired = true;
        return result;
      }
      bindCertifiedHistory(e, *dir, staged, prefix);
    }
    e.entries.push_back({block, record});
    describe(e);
    const auto prepared = encode(e);
    if (dir) {
      // No local execution until a durable, self-contained signing barrier
      // exists. A crash before the rejection rename leaves the same block
      // and QC available for offline reproduction.
      arming = true;
      File::writeTextFile(path(*dir), prepared);
      File::notifyFaultHookForTesting("alarm.prepared", path(*dir));
    }
  } catch (const std::exception &error) {
    auto failure = Result::rejected(Status::PERSISTENCE_FAILED,
        std::string("Certified execution preparation failed: ") + error.what());
    if (arming) {
      staged.haltForCertifiedBlock(std::make_shared<const CertifiedAlarmReport>(r));
      failure.m_recoveryRequired = true;
    }
    return failure;
  }

  r.category = "EXECUTION_DIVERGENCE";
  Result result;
  try {
    result = RuntimeBlockPipeline::applyCertifiedBlock(
        staged, block, record.quorumCertificate(), record.finalizedAt(), r);
    if (result.finalized()) {
      if (!dir) return result;
      r.stage = "BARRIER_RETIREMENT";
      r.category = "LOCAL_STORAGE";
      if (!File::removeDurable(path(*dir)))
        throw std::runtime_error("Certified execution barrier disappeared.");
      return result;
    }
  } catch (const std::system_error &error) {
    r.category = "LOCAL_STORAGE";
    result = Result::rejected(Status::PERSISTENCE_FAILED, error.what());
  } catch (const std::exception &error) {
    result = Result::rejected(r.category == "LOCAL_STORAGE" ? Status::PERSISTENCE_FAILED
                                                            : Status::STATE_TRANSITION_FAILED,
                              error.what());
  } catch (...) {
    result = Result::rejected(Status::STATE_TRANSITION_FAILED, "Unexpected local execution failure.");
  }

  staged.halt();
  r.detail = (runtimeBlockPipelineStatusToString(result.status()) + ": " +
              result.reason()).substr(0, maxDetail);
  result.m_recoveryRequired = true;
  result.m_reason = "CONSENSUS HALTED: " + r.category + " at height " +
                    std::to_string(r.height) + " (" + r.stage + "). " + r.detail;
  try {
    const auto bytes = encode(e);
    if (dir) {
      File::notifyFaultHookForTesting("alarm.rejected", path(*dir));
      File::writeTextFile(path(*dir), bytes);
      // Only a real rejection needs the independent fallback copy.
      File::writeTextFile(guardPath(*dir), bytes);
      File::notifyFaultHookForTesting("alarm.recorded", path(*dir));
    }
  } catch (const std::exception &error) {
    // Never roll back the PREPARED evidence if durable replacement failed.
    result.m_reason += std::string(" Diagnostic write failed, inspect the pending evidence: ") +
                       error.what();
  }
  staged.haltForCertifiedBlock(std::make_shared<const CertifiedAlarmReport>(r));
  return result;
}

CertifiedAlarmReport CertifiedBlockAlarm::verify(
    const Directory &dir, const config::GenesisConfig &genesis) {
  return investigate(dir, genesis, std::nullopt);
}

CertifiedAlarmReport CertifiedBlockAlarm::reconcile(
    const Directory &dir, const config::GenesisConfig &genesis, const Hash &alarmId) {
  return investigate(dir, genesis, alarmId);
}

CertifiedAlarmReport CertifiedBlockAlarm::investigate(
    const Directory &dir, const config::GenesisConfig &genesis, std::optional<Hash> approval) {
  CertifiedAlarmReport r;
  try {
    const storage::HistoryWriteLock lock(dir.rootPath());
    auto evidence = readEvidence(dir);
    r = evidence.report;
    if (approval && *approval != r.alarmId)
      throw std::invalid_argument("Operator approval does not match the active alarm ID.");
    if (!genesis.isValid() || genesis.networkParameters().isHistoricalReplay() ||
        genesis.deterministicId() != evidence.genesis)
      throw std::invalid_argument("Wrong genesis for certified alarm.");
    const auto current = NodeDataDirectory::loadManifest(dir);
    if (!current.loaded()) throw std::runtime_error(current.reason());
    requireBinding(evidence, current.manifest());

    // The only private replay allowed while blocked never escapes to the
    // network or a signer. Resolve any interrupted 3.6 publication first.
    const p2p::PeerInfo offline("alarm-audit", "127.0.0.1:1",
                               genesis.networkParameters().protocolVersion(), 0,
                               current.manifest().updatedAt());
    auto replay = [&] {
      auto loaded = RuntimeStateLoader::loadUnderLock(dir, genesis, offline,
          RuntimeStateLoadMode::FULL_REPLAY_AUDIT, false, {});
      if (!loaded.loaded())
        throw std::runtime_error("Local history verification failed: " + loaded.reason());
      requireBinding(evidence, loaded.manifest());
      return loaded;
    };
    const auto verifyCommitted = [&](const NodeRuntime &runtime) {
      const auto &chain = runtime.blockchain();
      if (chain.tipHeight() != r.height || chain.hashAtHeight(r.baseHeight) != evidence.baseHash)
        throw std::runtime_error("Reconciled history differs from the certified interval.");
      const auto base = chain.blockByHeight(r.baseHeight);
      const auto root = base ? base->stateRoot() : chain.checkpointHeader()
          ? std::optional<Hash>(chain.checkpointHeader()->stateRoot()) : std::nullopt;
      if ((root ? root : ProtocolStateTransition::initialReplayState(genesis).stateRoot) !=
          evidence.baseRoot)
        throw std::runtime_error("Recovered parent state differs from the certified interval.");
      for (const auto &item : evidence.entries) {
        const auto h = item.block.index();
        const auto block = chain.blockByHeight(h);
        const auto record = runtime.finalizationRegistry().findRecordForHeight(h);
        if (!block || !record || block->encode() != item.block.encode() ||
            record->encode() != item.record.encode())
          throw std::runtime_error("Published block or QC differs from the pending evidence.");
      }
    };
    bool published = false;
    {
      const auto loaded = replay();
      if (loaded.manifest().latestBlockHeight() == r.height) {
        // A previous explicitly approved transaction published the exact QC
        // but was interrupted before archiving the alarm. Never append twice.
        verifyCommitted(loaded.runtime());
        r.verified = r.executable = true;
      } else {
        auto staged = loaded.runtime();
        std::vector<std::string> artifacts;
        auto updatedAt = loaded.manifest().updatedAt();
        for (const auto &item : evidence.entries) {
          if (!authenticate(staged, item.block, item.record))
            throw std::runtime_error("The evidence does not authenticate under the replayed validator set.");
          const bool last = item.block.index() == r.height;
          if (last) r.verified = true;
          CertifiedAlarmReport diagnostic;
          const auto result = RuntimeBlockPipeline::applyCertifiedBlock(
              staged, item.block, item.record.quorumCertificate(), item.record.finalizedAt(), diagnostic);
          if (!result.finalized()) {
            r.reason = "Execution still fails at height " + std::to_string(item.block.index()) +
                       " (" + diagnostic.stage + "): " + result.reason();
            r.success = last && !approval;
            return r;
          }
          if (result.finalizedRecord().encode() != item.record.encode())
            throw std::runtime_error("Replay produced a different finality record.");
          artifacts.push_back(FinalizedBlockStore::finalizedBlockFileContents(result));
          updatedAt = std::max(updatedAt, item.record.finalizedAt());
        }
        r.executable = true;
        if (approval) {
          if (readEvidence(dir).report.alarmId != *approval)
            throw std::runtime_error("Certified alarm changed during reconciliation.");
          const finalization::AlarmResolution approved;
          const auto stored = finalization::publish(
              dir, staged, loaded.manifest(), updatedAt, artifacts, &approved);
          if (!stored.success() || stored.recoveryRequired())
            throw std::runtime_error("Reconciliation publication incomplete: " + stored.reason());
          File::notifyFaultHookForTesting("alarm.published", path(dir));
          published = true;
        }
      }
    }
    if (!approval) {
      r.success = true;
      r.reason = "Certified history verified. Explicit reconciliation is still required.";
      return r;
    }
    if (published) verifyCommitted(replay().runtime());
    if (fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(dir))) ||
        fs::exists(fs::symlink_status(dir.pruningJournalPath())))
      throw std::runtime_error("History recovery is still pending.");
    const auto archive = dir.runtimeDirectoryPath() /
        ("certified_alarm." + r.alarmId.toHex() + ".resolved");
    const auto bytes = encode(evidence);
    if (evidenceBytes(dir) != bytes)
      throw std::runtime_error("Certified alarm changed before archival.");
    if (!fs::exists(fs::symlink_status(archive))) File::writeTextFile(archive, bytes);
    if (boundedRead(archive) != bytes)
      throw std::runtime_error("Conflicting certified alarm archive.");
    File::syncParent(archive);
    File::notifyFaultHookForTesting("alarm.archived", archive);
    File::removeDurable(guardPath(dir));
    File::removeDurable(path(dir));
    if (pending(dir)) throw std::runtime_error("Active alarm was not retired.");
    r.pending = false;
    r.success = r.reconciled = true;
    r.reason = "Exact certified history published, replayed and archived. Restart the node.";
  } catch (const std::exception &error) {
    r.pending = pending(dir);
    r.reason = error.what();
  }
  return r;
}

} // namespace nodo::node
