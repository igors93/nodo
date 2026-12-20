#include "../../common/HistoryChainFixture.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ChainAuditor.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/PersistentChainStore.hpp"

#include <iostream>
#include <stdexcept>

using namespace nodo;
using namespace nodo::node;
using nodo::test::HistoryChainFixture;
using nodo::test::require;

namespace {

const auto genesis = HistoryChainFixture::genesis();
const auto parameters = config::HistoryParameters::developmentLocal();
const p2p::PeerInfo peer("partial-peer", "127.0.0.1:9911",
                         genesis.networkParameters().protocolVersion(), 0,
                         HistoryChainFixture::kBaseTimestamp);
const NodeRuntimeConfig runtimeConfig(genesis, peer, genesis.networkParameters().maxPeerCount());

template <typename F> void mustReject(F action, const std::string &what) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(what);
}

RuntimeStateLoadResult reload(const HistoryChainFixture &fixture, bool full = false) {
  const auto load = RuntimeStateLoader::loadFromDataDirectory(
      fixture.directory(), genesis, peer, full, RuntimeStorageCacheConfig{1, 1, 1, 1, 1, 1});
  require(load.loaded(), "reload failed: " + load.reason());
  return load;
}

void checkWindow(const RuntimeStateLoadResult &load, std::uint64_t base,
                 std::uint64_t tip, const crypto::Hash256 &expectedRoot) {
  const auto &runtime = load.runtime();
  const auto &chain = runtime.blockchain();
  require(chain.baseHeight() == base && chain.tipHeight() == tip &&
              chain.nextHeight() == tip + 1 && chain.size() == tip - base + 1 &&
              load.loadedBlockCount() == tip - base && chain.replayBase() &&
              chain.hasSnapshotBase() && !chain.blockByHeight(base) &&
              !chain.blockByHeight(0) && !chain.blockByHeight(base - 1) &&
              chain.hashAtHeight(base) == chain.baseBlock().hash() &&
              !chain.blockBodyByHash(chain.baseBlock().hash()) &&
              chain.firstAvailableBlockHeight() ==
                  (tip == base ? std::nullopt : std::optional(base + 1)),
          "body count, checkpoint or real height mismatch");
  mustReject([&] { (void)chain.genesisBlock(); }, "checkpoint exposed as genesis");
  require(load.manifest().checkpointHeight() == base &&
              runtime.isDiskBacked() && runtime.isHistoryValid() &&
              runtime.validatorSetHistory().hasSet(tip + 1) &&
              runtime.consensusRoundManager().currentState().height() == tip + 1 &&
              runtime.finalizationRegistry().highestFinalizedHeight() == tip &&
              runtime.finalizationRegistry().size() == tip - base &&
              !runtime.finalizationRegistry().findRecordForHeight(base) &&
              runtime.supplyState().baseHeight() == base &&
              !runtime.supplyState().deltaAtHeight(base) &&
              runtime.statePruner().loadHistoricalStateRoot(base) == chain.baseBlock().stateRoot(),
          "consensus, finality, roots or supply used a relative height");
  const auto replay = ProtocolStateTransition::replayToTip(
      genesis, chain, genesis.networkParameters().minimumFeeRawUnits());
  require(replay.stateRoot == expectedRoot && load.manifest().latestStateRoot() == expectedRoot &&
              replay.execution.supply == runtime.supplyState().latestSupply(),
          "checkpoint replay differs from canonical state");
  const auto audit = ChainAuditor::auditCheckpointSuffix(load);
  require(audit.passed() && audit.checkpointHeight() == base, "suffix audit: " + audit.reason());
  require(!ChainAuditor::auditLoadedRuntimeDevMode(load).passed(),
          "partial history reported as audited from genesis");
}

void testRestartAndSync(const HistoryChainFixture &source) {
  const HistoryStore store(source.directory());
  const auto cp = store.loadCheckpoint(8).value();
  const auto bytes = store.loadSnapshotBytes(8, parameters.maxSnapshotBytes()).value();
  const auto now = cp.fields().blockTimestamp + 1;
  const TrustedCheckpointAnchor pin{8, cp.checkpointId()};
  HistoryChainFixture target("authenticated-height-target");
  const auto dir = target.directory();
  const auto oldStore = dir.chainStoreDirectoryPath();
  auto corrupt = bytes;
  corrupt.back() ^= 1;
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, corrupt, now); },
             "corrupt snapshot installed");
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, {8, cp.fields().blockHash},
                                                  cp, bytes, now); },
             "wrong pin installed");
  require(target.height() == 0, "failed installation changed the active tip");
  core::Blockchain unverified;
  unverified.resetFromSnapshot(8, cp.fields().blockHash, cp.fields().stateRoot, cp.fields().blockTimestamp);
  mustReject([&] { ProtocolStateTransition::replayToTip(genesis, unverified, 0); },
             "unauthenticated base used as replay state");
  {
    auto staged = AuthenticatedReplayBase::verify(genesis, pin, cp, bytes, now)->start(runtimeConfig);
    auto foreign = std::make_shared<storage::PersistentChainStore>(target.path() / "foreign");
    foreign->putStateRoot(7, cp.fields().stateRoot);
    mustReject([&] { staged.attachPersistentChainStore(foreign, {}); },
               "attached an older state-root prefix to the checkpoint");
    require(!staged.isDiskBacked() && foreign->storedBlockCount() == 0,
            "failed attachment changed history");
    const auto other = config::GenesisRegistry::get("localnet-soak").genesis();
    mustReject([&] { ProtocolStateTransition::replayToTip(other, staged.blockchain(), 0); },
               "replayed an authenticated base under a different genesis");
    const auto skipped = source.artifact(10).block();
    mustReject([&] { ProtocolStateTransition::replayNextBlock(staged, skipped, 0, skipped.timestamp()); },
               "incremental replay skipped the first successor");
  }
  AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, bytes, now);
  require(oldStore != dir.chainStoreDirectoryPath() &&
              !std::filesystem::exists(FinalizedBlockStore::blockFilePath(dir, 8)),
          "installation replaced genesis or synthesized a checkpoint body");
  checkWindow(reload(target), 8, 8, cp.fields().stateRoot);
  checkWindow(reload(target, true), 8, 8, cp.fields().stateRoot);
  auto runtime = reload(target).runtime();
  const auto savedBase = runtime.persistentChainStore()->loadTipState(8).value();
  const auto syncTime = HistoryChainFixture::timestampFor(10) + 1;
  PersistentSyncCheckpoint checkpoint(PersistentSyncCheckpoint::SCHEMA_VERSION,
      8, cp.fields().blockHash, cp.fields().stateRoot, PersistentSyncStatus::COMPLETE,
      peer.peerId(), now);
  for (std::uint64_t height = 8; height <= 10; ++height) {
    const auto artifact = source.artifact(height);
    const auto &block = artifact.block();
    const PersistentBlockSyncItem item(height, block.hash(), block.previousHash(), block.encode(),
                                       *block.stateRoot(), syncTime, artifact.finalizedRecord().encode());
    const PersistentBlockSyncBatch batch("source", height, height, {item}, syncTime);
    const auto result = PersistentBlockStateSyncApplier::importFinalizedBatch(
        checkpoint, batch, runtime, dir, nullptr, syncTime);
    if (height == 8) {
      require(result.stale(), "checkpoint overlap: " + result.reason());
    } else {
      require(result.applied(), "sync failed: " + result.reason());
      checkpoint = result.checkpoint().value();
    }
  }
  const auto root = source.artifact(10).postStateRoot();
  checkWindow(reload(target), 8, 10, root);
  checkWindow(reload(target, true), 8, 10, root);
  runtime.persistentChainStore()->clearTipState();
  runtime.persistentChainStore()->putTipState(savedBase);
  const auto caughtUp = reload(target);
  require(caughtUp.restoredFromPersistedTipState() && caughtUp.replayedBlockCount() == 2,
          "cached checkpoint did not advance over the durable suffix");
  checkWindow(caughtUp, 8, 10, root);
  runtime.persistentChainStore()->clearTipState();
  const auto rebuilt = reload(target);
  require(rebuilt.replayedBlockCount() == 2, "cache miss replayed the wrong number of blocks");
  checkWindow(rebuilt, 8, 10, root);
  target.produce(1);
  checkWindow(reload(target, true), 8, 11, target.artifact(11).postStateRoot());
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, bytes, now); },
             "installation rolled back a live chain");
  const auto missing = FinalizedBlockStore::blockFilePath(dir, 9);
  const auto saved = missing.string() + ".held";
  std::filesystem::rename(missing, saved);
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, true).loaded(),
          "full replay silently accepted a missing body");
  std::filesystem::rename(saved, missing);
  const HistoryStore proof(NodeDataDirectoryConfig(dir.checkpointDirectoryPath(pin.checkpointId)));
  const auto file = proof.snapshotPath(8);
  std::filesystem::rename(file, file.string() + ".held");
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer).loaded() &&
              !RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, true).loaded(),
          "missing pinned state was silently replaced by the tip cache");
}

// Exercise a real epoch boundary after the consensus window no longer
// reaches genesis. Only the starting checkpoint is synthetic. The suffix
// runs through ordinary transaction submission, production and finalization.
void testEpoch(const HistoryChainFixture &source) {
  constexpr auto boundary = 22 * NODO_VALIDATOR_EPOCH_BLOCKS;
  constexpr auto height = boundary - 8;
  const HistoryStore archive(source.directory());
  const auto original = archive.loadCheckpoint(8).value();
  auto state = archive.loadSnapshot(8, parameters.maxSnapshotBytes())->toReplayState();
  auto validators = state.validatorSetHistory.setAt(8);
  const auto address = validators.activeValidatorAddresses().front();
  const auto stake = validators.entryForAddress(address)->stakeAmount();
  // Economic state already contains the lower stake. The old frozen set
  // remains authoritative through the last certified block of this epoch.
  require(validators.updateStake(address, stake + 100, HistoryChainFixture::timestampFor(height)).success(),
          "failed to construct a distinct frozen consensus set");
  const auto first = FullProtocolStateSnapshot::consensusWindowStart(height);
  require(first > 1, "epoch fixture still contains genesis");
  state.validatorSetHistory = core::ValidatorSetHistory::restore(
      first, height + 1, {{first, validators}}).value();
  auto fields = original.fields();
  fields.height = height;
  fields.validatorSetRoot = validators.validatorSetRoot();
  fields.nextValidatorSetRoot = validators.validatorSetRoot();
  fields.epoch = ValidatorLifecycle::epochIndexForBlock(height);
  fields.blockTimestamp = HistoryChainFixture::timestampFor(height);
  fields.blockHash = original.checkpointId();
  fields.previousCheckpointHeight = height - parameters.checkpointIntervalBlocks();
  fields.previousCheckpointId = original.checkpointId();
  fields.archiveSealedSegmentCount = parameters.sealedSegmentCount(height);
  const auto snapshot = FullProtocolStateSnapshot::fromReplayState(
      genesis, height, fields.blockHash, fields.blockTimestamp, state);
  fields.consensusContextDigest = snapshot.consensusContextDigest();
  fields.snapshotDigest = snapshot.digest(parameters.snapshotChunkBytes());
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const crypto::Bls12381SignatureProvider provider;
  const auto vote = crypto::Signer(key, provider).signValidatorVote(
      height, fields.blockHash, fields.previousBlockHash, 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, fields.blockTimestamp);
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      height, fields.blockHash, fields.previousBlockHash, 1, {vote}, validators,
      crypto::CryptoPolicy::developmentPolicy(), provider);
  require(qc.certified(), qc.reason());
  const FinalizedStateCheckpoint checkpoint(fields, qc.certificate());
  HistoryChainFixture target("authenticated-height-epoch");
  AuthenticatedReplayBase::install(
      target.directory(), runtimeConfig, {height, checkpoint.checkpointId()},
      checkpoint, snapshot.encode(), fields.blockTimestamp + 1);
  checkWindow(reload(target), height, height, fields.stateRoot);
  target.produce(8);
  const auto tipRoot = target.artifact(boundary).postStateRoot();
  const auto fast = reload(target);
  checkWindow(fast, height, boundary, tipRoot);
  checkWindow(reload(target, true), height, boundary, tipRoot);
  const auto &sets = fast.runtime().validatorSetHistory();
  require(!sets.hasSet(first - 1) && sets.hasSet(first) &&
              sets.setAt(boundary).validatorSetRoot() == validators.validatorSetRoot() &&
              sets.setAt(boundary + 1).validatorSetRoot() != validators.validatorSetRoot() &&
              sets.setAt(boundary + 1).encode() ==
                  ValidatorSetSchedule::project(sets.setAt(boundary),
                      fast.runtime().validatorRegistry(), 23).encode(),
          "epoch projection used a relative block position");
  mustReject([&] {
      EpochRewardSettlementService::buildForCandidate(
          fast.runtime(), boundary + 1, HistoryChainFixture::timestampFor(boundary + 1));
    }, "paid rewards for a partially retained epoch");
}

} // namespace

int main() {
  try {
    HistoryChainFixture source("authenticated-height-source");
    source.produce(10);
    testRestartAndSync(source);
    testEpoch(source);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
