#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/LocalArtifactImportService.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SyncRecoveryPolicy.hpp"
#include "storage/AtomicFile.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using storage::AtomicFile;
using test::require;
using Status = PersistentSyncApplyStatus;
constexpr std::int64_t start = 1910000000;
constexpr std::int64_t now = start + 50;

struct Fixture {
  const fs::path root = fs::temp_directory_path() /
      ("nodo-alarm-sync-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  const NodeDataDirectoryConfig dir{root};
  const crypto::KeyPair validator =
      crypto::KeyPair::createDeterministicBls12381KeyPair("alarm-sync-validator");
  const crypto::KeyPair user = test::consensusTestUserKey("alarm-sync-user");
  const config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), start,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(user)}, "alarm-sync-genesis"};
  const p2p::PeerInfo peer{"alarm-sync-peer", "127.0.0.1:29003",
                           genesis.networkParameters().protocolVersion(), 0, start};
  const crypto::Bls12381SignatureProvider provider;
  PersistentSyncCheckpointStore progress{root};

  Fixture() {
    const auto init = NodeDataDirectory::initialize(dir, genesis, peer, start);
    require(init.initialized(), init.reason());
  }
  ~Fixture() {
    std::error_code ec;
    fs::remove_all(root, ec);
  }

  RuntimeBlockPipelineResult produce(NodeRuntime &runtime) const {
    const auto height = runtime.blockchain().nextHeight();
    const auto timestamp = start + 10 * static_cast<std::int64_t>(height);
    test::admitConsensusTestTransfer(runtime, user, height, timestamp - 1);
    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {1, 1, 1, timestamp}, crypto::Signer(validator, provider));
    require(result.finalized(), "Control block failed: " + result.reason());
    return result;
  }

  consensus::FinalizedBlockRecord certify(const NodeRuntime &runtime, const core::Block &block) const {
    const auto vote = crypto::Signer(validator, provider).signValidatorVote(
        block.index(), block.hash(), block.previousHash(), 1,
        consensus::ValidatorVoteDecision::PRECOMMIT, block.timestamp() + 1);
    const auto &set = runtime.validatorSetHistory().setAt(block.index());
    const auto policy = crypto::CryptoPolicy::developmentPolicy();
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        block.index(), block.hash(), block.previousHash(), 1, {vote}, set, policy, provider);
    require(qc.certified(), qc.reason());
    const consensus::FinalizedBlockRecord record(
        block.index(), block.hash(), block.previousHash(), 1, block.timestamp() + 2, qc.certificate());
    require(record.verify(set, policy, provider), "Test QC must be authentic");
    return record;
  }

  PersistentSyncApplyResult receive(NodeRuntime &runtime, const PersistentSyncCheckpoint &cursor,
                                    const core::Block &block, const std::string &record,
                                    std::optional<crypto::Hash256> state = {}) {
    const auto h = block.index();
    const PersistentBlockSyncItem item(h, block.hash(), block.previousHash(), block.encode(),
                                       state.value_or(*block.stateRoot()), now, record);
    const auto wire = PersistentBlockStateSyncCodec::encodeBlockSyncBatch(
        {"source-peer", h, h, {item}, now});
    const auto batch = PersistentBlockStateSyncCodec::decodeBlockSyncBatch(wire);
    const auto decision = SyncRecoveryPolicy::evaluateResponseBatch(
        batch, "source-peer", cursor, runtime.blockchain());
    require(decision.accepted(), "Expected to reach certified execution: " + decision.reason());
    return PersistentBlockStateSyncApplier::importFinalizedBatch(
        cursor, batch, runtime, dir, &progress, now);
  }
};

fs::path failPath;
void interruptPublication(std::string_view step, const fs::path &path) {
  if (step == "atomic.write" && path == failPath) {
    AtomicFile::setFaultHookForTesting(nullptr);
    throw std::runtime_error("test failure writing a block artifact");
  }
}

void interruptedStagedPrefix() {
  Fixture f;
  auto source = NodeRuntimeFactory::startFromGenesis({f.genesis, f.peer, 16}).runtime();
  const auto first = f.produce(source);
  const auto second = f.produce(source);
  {
    // Exercise the staging API directly. The network wire limit is still
    // one block. Discard the entire private batch before offline replay.
    const auto loaded = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer);
    require(loaded.loaded(), loaded.reason());
    auto staged = loaded.runtime();
    const auto prefix = RuntimeBlockPipeline::stageCertifiedBlock(
        staged, first.block(), first.certificate(), first.finalizedRecord().finalizedAt(), f.dir, {});
    require(prefix.finalized(), prefix.reason());
    AtomicFile::setFaultHookForTesting([](std::string_view step, const fs::path &) {
      if (step == "alarm.prepared") throw std::runtime_error("lost the private batch");
    });
    const auto result = RuntimeBlockPipeline::stageCertifiedBlock(
        staged, second.block(), second.certificate(), second.finalizedRecord().finalizedAt(),
        f.dir, {prefix});
    AtomicFile::setFaultHookForTesting(nullptr);
    require(result.recoveryRequired() && staged.isHalted() &&
                NodeDataDirectory::loadManifest(f.dir).manifest().latestBlockHeight() == 0 &&
                !fs::exists(FinalizedBlockStore::blockFilePath(f.dir, 1)),
            "Interrupted staging published a partial batch: " + result.reason());
  }
  const auto report = CertifiedBlockAlarm::verify(f.dir, f.genesis);
  require(report.success && report.verified && report.executable && report.pending &&
              report.baseHeight == 0 && report.height == 2 && report.parentHash == first.block().hash() &&
              report.parentStateRoot == first.block().stateRoot() &&
              report.certificateBytes == second.certificate().encode(),
          "Missing unpublished parent in offline replay: " + report.reason);
  const auto result = CertifiedBlockAlarm::reconcile(f.dir, f.genesis, report.alarmId);
  require(result.reconciled && !result.pending, result.reason);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer, true);
  require(loaded.loaded() && loaded.runtime().blockchain().tipHash() == second.block().hash(),
          "Cannot reload reconciled prefix: " + loaded.reason());
  for (const auto *item : {&first, &second}) {
    const auto record = loaded.runtime().finalizationRegistry().findRecordForHeight(item->block().index());
    require(record && record->encode() == item->finalizedRecord().encode(),
            "Reconciled batch lost a certified record");
  }
}

void interruptedSync() {
  Fixture f;
  auto source = NodeRuntimeFactory::startFromGenesis({f.genesis, f.peer, 16}).runtime();
  const auto first = f.produce(source);
  const auto &record = first.finalizedRecord();
  {
    const auto loaded = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer);
    require(loaded.loaded(), loaded.reason());
    auto runtime = loaded.runtime();
    const auto base = PersistentSyncCheckpoint::genesis(
        first.block().previousHash(), loaded.manifest().latestStateRoot(), now);
    AtomicFile::setFaultHookForTesting([](std::string_view step, const fs::path &) {
      if (step == "alarm.prepared") throw std::runtime_error("interrupted before sync execution");
    });
    const auto interrupted = f.receive(runtime, base, first.block(), record.encode());
    AtomicFile::setFaultHookForTesting(nullptr);
    require(interrupted.status() == Status::PERSISTENCE_FAILED && runtime.isHalted() &&
                runtime.certifiedBlockAlarm() && !interrupted.checkpoint() && !f.progress.exists() &&
                runtime.blockchain().tipHeight() == 0 &&
                !fs::exists(FinalizedBlockStore::blockFilePath(f.dir, 1)),
            "Sync preparation failure lost the signing barrier: " + interrupted.reason());
  }
  const auto report = CertifiedBlockAlarm::verify(f.dir, f.genesis);
  require(report.success && report.pending && report.verified && report.executable &&
              report.source == "SYNC" && report.category == "INTERRUPTED_EXECUTION" &&
              report.stage == "PREPARED" && report.blockHash == first.block().hash() &&
              !RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer).loaded(),
          "Verification did not preserve the interrupted sync: " + report.reason);
  const auto resolved = CertifiedBlockAlarm::reconcile(f.dir, f.genesis, report.alarmId);
  require(resolved.success && resolved.reconciled && !resolved.pending, resolved.reason);
  const auto reload = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer, true);
  require(reload.loaded() && reload.runtime().isRunning() &&
              reload.runtime().blockchain().tipHash() == first.block().hash(),
          "Reconciled sync did not restore the certified block: " + reload.reason());
  const auto restored = reload.runtime().finalizationRegistry().findRecordForHeight(1);
  require(restored && restored->encode() == record.encode(),
          "Reconciled sync changed the canonical finality record");
}

void run() {
  Fixture f;
  auto source = NodeRuntimeFactory::startFromGenesis({f.genesis, f.peer, 16}).runtime();
  const auto first = f.produce(source);
  const auto second = f.produce(source);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer);
  require(loaded.loaded(), loaded.reason());
  auto runtime = loaded.runtime();
  const auto base = PersistentSyncCheckpoint::genesis(
      first.block().previousHash(), loaded.manifest().latestStateRoot(), now);
  const auto &block = first.block();
  const auto &record = first.finalizedRecord();

  // The QC signs the block, not the redundant root carried by the import file.
  auto bytes = FinalizedBlockStore::finalizedBlockFileContents(first);
  const auto field = bytes.find("postStateRoot=");
  require(field != std::string::npos, "No auxiliary state field in fixture");
  bytes.replace(field + std::string_view("postStateRoot=").size(), 64,
                crypto::sha256("unsigned metadata").toHex());
  const auto altered = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(bytes);
  const auto imported = LocalArtifactImportService::importArtifact(
      f.dir, runtime, f.genesis, altered, bytes, now);
  require(!imported.accepted() && runtime.isRunning() && !CertifiedBlockAlarm::pending(f.dir),
          "Unsigned artifact metadata triggered an alarm or bypassed validation");

  const auto reject = [&](const std::string &proof, std::optional<crypto::Hash256> state = {}) {
    const auto result = f.receive(runtime, base, block, proof, state);
    require(result.status() == Status::REJECTED && !result.checkpoint() &&
                runtime.isRunning() && !runtime.certifiedBlockAlarm() &&
                !CertifiedBlockAlarm::pending(f.dir) && !f.progress.exists() &&
                runtime.blockchain().tipHash() == block.previousHash(),
            "An invalid peer response advanced sync or halted the validator: " + result.reason());
  };
  reject("not a certificate");
  reject(second.finalizedRecord().encode());
  reject(record.encode(), crypto::sha256("wrong envelope"));
  for (const auto time : {block.timestamp() - 301, now + 301, std::numeric_limits<std::int64_t>::max()}) {
    reject(consensus::FinalizedBlockRecord(
        block.index(), block.hash(), block.previousHash(), record.round(), time,
        record.quorumCertificate()).encode());
  }
  // A well-formed signature from another block must never arm an incident.
  auto bad = record.encode();
  const auto other = second.finalizedRecord().encode();
  constexpr std::size_t signatureBytes = 96;
  bad.replace(bad.size() - signatureBytes, signatureBytes,
              other, other.size() - signatureBytes, signatureBytes);
  require(consensus::FinalizedBlockRecord::decode(bad).matchesBlock(block),
          "The control must reach cryptographic verification");
  for (unsigned i = 0; i < 8; ++i) reject(bad);

  // A genuine prepare failure rolls back under 3.6, without reporting a
  // disagreement about execution. A retry must still be possible.
  failPath = FinalizedBlockStore::blockFilePath(f.dir, 1);
  AtomicFile::setFaultHookForTesting(interruptPublication);
  const auto failed = f.receive(runtime, base, block, record.encode());
  AtomicFile::setFaultHookForTesting(nullptr);
  require(failed.status() == Status::PERSISTENCE_FAILED && runtime.isRunning() &&
              !CertifiedBlockAlarm::pending(f.dir) && !f.progress.exists() &&
              !fs::exists(FinalizedBlockStore::commitJournalPath(f.dir)) &&
              runtime.blockchain().tipHeight() == 0,
          "Storage failure misclassified as certified divergence: " + failed.reason());
  const auto accepted = f.receive(runtime, base, block, record.encode());
  require(accepted.applied() && runtime.isRunning(), accepted.reason());

  // The next response is honestly certified but commits to a wrong receipt
  // root. Discarding the staged runtime must preserve all incident evidence.
  const auto &next = second.block();
  const core::Block disputed(2, block.hash(), next.records(), next.timestamp(),
                             next.stateRoot(), crypto::sha256("wrong receipts"), next.resources());
  const auto disputedRecord = f.certify(runtime, disputed);
  const auto before = AtomicFile::readTextFile(f.dir.consensusRecoveryPath());
  const auto divergence = f.receive(runtime, *accepted.checkpoint(), disputed, disputedRecord.encode());
  const auto alarm = CertifiedBlockAlarm::inspect(f.dir);
  const auto manifest = NodeDataDirectory::loadManifest(f.dir);
  const auto progress = f.progress.read();
  require(divergence.status() == Status::CERTIFIED_DIVERGENCE && !divergence.checkpoint() &&
              runtime.isHalted() && runtime.certifiedBlockAlarm() && alarm.pending && alarm.success,
          "Sync failed to halt on the certified mismatch: " + divergence.reason() + " " + alarm.reason);
  require(alarm.alarmId == runtime.certifiedBlockAlarm()->alarmId &&
              alarm.source == "SYNC" && alarm.category == "EXECUTION_DIVERGENCE" &&
              alarm.stage == "STATE_TRANSITION" && !alarm.detail.empty(),
          "Sync alarm did not retain the execution failure: " + alarm.detail);
  require(alarm.height == 2 && alarm.parentHash == block.hash() &&
              alarm.blockHash == disputed.hash() && alarm.stateRoot == disputed.stateRoot() &&
              alarm.parentStateRoot == block.stateRoot() &&
              alarm.receiptsRoot == disputed.receiptsRoot(),
          "Sync alarm changed a certified commitment");
  require(alarm.localStateRoot == next.stateRoot() && alarm.localReceiptsRoot == next.receiptsRoot(),
          "Sync alarm lost the locally computed commitments");
  require(alarm.blockBytes == disputed.encode() &&
              alarm.certificateBytes == disputedRecord.quorumCertificate().encode() &&
              alarm.certificateHash == disputedRecord.quorumCertificate().certificateHash(),
          "Sync alarm changed the certified block or QC");
  require(runtime.blockchain().tipHash() == block.hash() && manifest.loaded() &&
              manifest.manifest().latestBlockHash() == block.hash() &&
              progress.loaded() && progress.checkpoint().finalizedHeight() == 1 &&
              before == AtomicFile::readTextFile(f.dir.consensusRecoveryPath()) &&
              !fs::exists(FinalizedBlockStore::blockFilePath(f.dir, 2)) &&
              !fs::exists(FinalizedBlockStore::commitJournalPath(f.dir)),
          "Rejected sync changed the tip, pending votes, journal or cursor");
  for (bool full : {false, true}) {
    const auto reload = RuntimeStateLoader::loadFromDataDirectory(f.dir, f.genesis, f.peer, full);
    require(!reload.loaded() && CertifiedBlockAlarm::inspect(f.dir).alarmId == alarm.alarmId,
            "Restart ignored pending divergence");
  }
  const auto verification = CertifiedBlockAlarm::verify(f.dir, f.genesis);
  require(verification.verified && !verification.executable && CertifiedBlockAlarm::pending(f.dir),
          "Offline verification lost the certified disagreement: " + verification.reason);
}
} // namespace

int main() {
  try {
    run();
    interruptedSync();
    interruptedStagedPrefix();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Certified sync alarm tests failed: " << error.what() << '\n';
    return 1;
  }
}
