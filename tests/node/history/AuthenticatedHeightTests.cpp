#include "../../common/HistoryChainFixture.hpp"
#include "../../common/AuthenticatedCheckpointFixture.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/StakeBacking.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/ChainAuditor.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/history/RetainedHistory.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <iostream>
#include <stdexcept>
#include <type_traits>

using namespace nodo;
using namespace nodo::node;
using nodo::test::HistoryChainFixture;
using nodo::test::require;

namespace {

static_assert(!std::is_default_constructible_v<core::AuthenticatedCheckpointHeader>);
static_assert(!std::is_constructible_v<core::AuthenticatedCheckpointHeader, core::BlockHeader>);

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
              chain.nextHeight() == tip + 1 && chain.size() == tip - base &&
              load.loadedBlockCount() == tip - base && chain.replayBase() &&
              chain.hasSnapshotBase() && !chain.blockByHeight(base) &&
              !chain.blockByHeight(0) && !chain.blockByHeight(base - 1) &&
              chain.checkpointHeader() && chain.hashAtHeight(base) == chain.baseHash() &&
              chain.checkpointHeader()->blockHeader().blockId() == chain.baseHash() &&
              chain.checkpointHeader()->quorumCertificate().blockHash() == chain.baseHash() &&
              !chain.blockByHash(chain.baseHash()) &&
              !chain.blockBodyByHash(chain.baseHash()) &&
              chain.firstAvailableBlockHeight() ==
                  (tip == base ? std::nullopt : std::optional(base + 1)),
          "body count, checkpoint or real height mismatch");
  mustReject([&] { (void)chain.genesisBlock(); }, "checkpoint exposed as genesis");
  const RetainedHistory available(chain);
  require(available.firstRetainedHeight() == base + 1 &&
              available.blockByHeight(base).status == HistoryLookupStatus::UNAVAILABLE &&
              available.blockByHash(chain.baseHash()).status == HistoryLookupStatus::UNAVAILABLE &&
              available.blockByHeight(0).status == HistoryLookupStatus::UNAVAILABLE &&
              available.blockByHeight(tip + 1).status == HistoryLookupStatus::NOT_FOUND,
          "an uninstalled prefix or checkpoint is not a pruned body");
  const auto storage = runtime.persistentChainStore();
  require(storage && !storage->loadBlockByHeight(base) &&
              storage->storedBlockCount() == tip - base &&
              storage->lowestStoredBlockHeight() == chain.firstAvailableBlockHeight(),
          "checkpoint leaked into the block index");
  if (base == tip) {
    require(chain.tipIsCheckpoint() && !chain.empty() && chain.blocks().empty() &&
                chain.forEachBlock([](const core::Block &) { return false; }),
            "standalone checkpoint must have a tip and zero iterable bodies");
    mustReject([&] { (void)chain.latestBlock(); }, "checkpoint returned as a tip body");
  }
  require(load.manifest().checkpointHeight() == base &&
              runtime.isDiskBacked() && runtime.isHistoryValid() &&
              runtime.validatorSetHistory().hasSet(tip + 1) &&
              runtime.consensusRoundManager().currentState().height() == tip + 1 &&
              runtime.finalizationRegistry().highestFinalizedHeight() == tip &&
              runtime.finalizationRegistry().size() == tip - base &&
              !runtime.finalizationRegistry().findRecordForHeight(base) &&
              runtime.supplyState().baseHeight() == base &&
              !runtime.supplyState().deltaAtHeight(base) &&
              runtime.statePruner().loadHistoricalStateRoot(base) == chain.checkpointHeader()->stateRoot(),
          "consensus, finality, roots or supply used a relative height");
  const auto replay = ProtocolStateTransition::replayToTip(
      genesis, chain, genesis.networkParameters().minimumFeeRawUnits());
  require(replay.stateRoot == expectedRoot && load.manifest().latestStateRoot() == expectedRoot &&
              replay.execution.supply == runtime.supplyState().latestSupply() &&
              replay.execution.lots.encode() == runtime.monetaryLots().encode(),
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
  const auto header = source.artifact(8).block().header();
  const TrustedCheckpointAnchor pin{8, cp.checkpointId()};
  {
    const auto accepted = HistoryChainFixture::timestampFor(10) + 2;
    HistoryChainFixture range("authenticated-range");
    std::vector<BootstrapFinalizedBlock> suffix;
    for (auto h : {9, 10}) {
      const auto item = source.artifact(h);
      suffix.push_back({item.block(), item.finalizedRecord()});
    }
    const auto install = [&] {
      return AuthenticatedReplayBase::install(range.directory(), runtimeConfig, pin, cp,
                                              bytes, accepted, header, suffix);
    };
    std::swap(suffix.front(), suffix.back());
    mustReject(install, "out-of-order checkpoint suffix published");
    std::swap(suffix.front(), suffix.back());
    const auto last = suffix.back();
    suffix.back().finalizedRecord = suffix.front().finalizedRecord;
    mustReject(install, "published a valid first block and invalid second certificate");
    require(range.height() == 0 && reload(range).runtime().blockchain().tipHeight() == 0,
            "failed suffix validation exposed a partial history");
    suffix.back() = last;
    const auto active = install();
    require(active.isDiskBacked() && active.blockchain().tipHeight() == 10,
            "installed runtime did not bind to the published store");
    checkWindow(reload(range), 8, 10, last.block.stateRoot().value());
    checkWindow(reload(range, true), 8, 10, last.block.stateRoot().value());
    // A logical cache name must never retire the same name in the
    // inactive genesis generation, including during journal recovery.
    const auto directory = range.directory();
    const FastSyncSnapshotStore cache(directory.fastSyncSnapshotsDirectoryPath());
    const auto saved = store.loadSnapshot(8, parameters.maxSnapshotBytes()).value();
    require(cache.save(saved.state()), "failed to create the checkpoint cache");
    const auto inactive = range.path() / "runtime" / "fast_sync_snapshots" / "1.fastsnap";
    storage::AtomicFile::writeTextFile(inactive, "inactive");
    storage::AtomicFile::writeTextFile(cache.snapshotPath(1), "obsolete");
    PruningOptions opts;
    opts.crashPoint = PruningCrashPoint::AFTER_PREPARE;
    HistoryPruningEngine::run(directory, genesis, opts, accepted + 1);
    require(std::filesystem::exists(directory.pruningJournalPath()), "cache retirement was not staged");
    HistoryPruningEngine::recover(directory);
    require(!std::filesystem::exists(directory.pruningJournalPath()) &&
                !std::filesystem::exists(cache.snapshotPath(1)) && cache.load(8) &&
                storage::AtomicFile::readTextFile(inactive) == "inactive",
            "cache recovery changed the wrong generation");
    checkWindow(reload(range), 8, 10, last.block.stateRoot().value());
    const auto full = reload(source);
    require(AuthenticatedReplayBase::verifyRecovery(full.runtime(), pin, cp, bytes, accepted)
                ->checkpointId() == pin.checkpointId,
            "checkpoint cannot reproduce a complete local history");
    mustReject([&] {
      AuthenticatedReplayBase::verifyRecovery(full.runtime(), {8, header.blockId()}, cp, bytes, accepted);
    }, "approved recovery with an unauthenticated pin");
  }
  HistoryChainFixture target("authenticated-height-target");
  const auto dir = target.directory();
  const auto oldStore = dir.chainStoreDirectoryPath();
  auto corrupt = bytes;
  corrupt.back() ^= 1;
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, corrupt, now, header); },
             "corrupt snapshot installed");
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, {8, cp.fields().blockHash},
                                                  cp, bytes, now, header); },
             "wrong pin installed");
  require(target.height() == 0, "failed installation changed the active tip");
  auto rejectHeader = [&](auto mutate) {
    auto changed = header;
    mutate(changed);
    mustReject([&] {
      AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, bytes, now, changed);
    }, "checkpoint accepted a changed header");
  };
  rejectHeader([](auto &h) { ++h.height; });
  rejectHeader([](auto &h) { ++h.timestamp; });
  rejectHeader([](auto &h) { ++h.recordCount; });
  rejectHeader([](auto &h) { h.parentId = h.recordsRoot; });
  rejectHeader([](auto &h) { h.recordsRoot = h.parentId; });
  rejectHeader([](auto &h) { h.stateRoot = h.parentId; });
  rejectHeader([](auto &h) { h.receiptsRoot = h.parentId; });
  rejectHeader([](auto &h) { h.receiptsRoot.reset(); });
  rejectHeader([](auto &h) { h.stateRoot.reset(); });
  const FinalizedStateCheckpoint foreignQc(cp.fields(), source.artifact(9).quorumCertificate());
  mustReject([&] {
    AuthenticatedReplayBase::install(dir, runtimeConfig, pin, foreignQc, bytes, now, header);
  }, "checkpoint accepted the certificate for another block");
  require(target.height() == 0 && oldStore == dir.chainStoreDirectoryPath(),
          "rejected header or certificate published a checkpoint");
  {
    auto staged = AuthenticatedReplayBase::verify(genesis, pin, cp, bytes, now, header)->start(runtimeConfig);
    auto foreign = std::make_shared<storage::PersistentChainStore>(target.path() / "foreign");
    foreign->putStateRoot(7, cp.fields().stateRoot);
    mustReject([&] { staged.attachPersistentChainStore(foreign, {}); },
               "attached an older state-root prefix to the checkpoint");
    require(!staged.isDiskBacked() && foreign->storedBlockCount() == 0,
            "failed attachment changed history");
    const auto other = config::GenesisRegistry::get("localnet-soak").genesis();
    mustReject([&] { ProtocolStateTransition::replayToTip(other, staged.blockchain(), 0); },
               "replayed an authenticated base under a different genesis");
    mustReject([&] {
      ProtocolStateTransition::replayNextBlock(staged, source.artifact(8).block(), 0, now);
    }, "replay accepted a body at the checkpoint height");
    const auto next = source.artifact(9).block();
    const auto rejectSuccessor = [&](const core::Block &candidate) {
      mustReject([&] {
        ProtocolStateTransition::replayNextBlock(
            staged, candidate, genesis.networkParameters().minimumFeeRawUnits(), next.timestamp());
      }, "incremental replay accepted an invalid first successor");
    };
    rejectSuccessor({9, header.parentId, next.records(), next.timestamp(),
                     next.stateRoot(), next.receiptsRoot()});
    rejectSuccessor({9, header.blockId(), next.records(), header.timestamp,
                     next.stateRoot(), next.receiptsRoot()});
    rejectSuccessor({9, header.blockId(), next.records(), next.timestamp()});
    rejectSuccessor({9, header.blockId(), next.records(), next.timestamp(),
                     header.parentId, next.receiptsRoot()});
    rejectSuccessor({9, header.blockId(), next.records(), next.timestamp(),
                     next.stateRoot(), header.parentId});
    const auto valid = ProtocolStateTransition::replayNextBlock(
        staged, next, genesis.networkParameters().minimumFeeRawUnits(), next.timestamp());
    require(valid.stateRoot == next.stateRoot() && valid.receiptsRoot == next.receiptsRoot(),
            "replay rejected a valid first successor");
    auto changedState = staged.blockchain().replayBase()->state();
    changedState.accounts = core::AccountStateView{};
    mustReject([&] {
      ProtocolStateTransition::replayFromState(genesis, changedState, staged.blockchain(), 8, 0);
    }, "incremental replay trusted a copied state root over altered accounts");
    changedState = staged.blockchain().replayBase()->state();
    changedState.execution.lots = MonetaryLots::genesis(genesis);
    mustReject([&] {
      ProtocolStateTransition::replayFromState(genesis, changedState, staged.blockchain(), 8, 0);
    }, "empty suffix accepted a checkpoint projected onto stale monetary lots");
    const auto skipped = source.artifact(10).block();
    mustReject([&] { ProtocolStateTransition::replayNextBlock(staged, skipped, 0, skipped.timestamp()); },
               "incremental replay skipped the first successor");
  }
  AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, bytes, now, header);
  require(oldStore != dir.chainStoreDirectoryPath() &&
              !std::filesystem::exists(FinalizedBlockStore::blockFilePath(dir, 8)),
          "installation replaced genesis or synthesized a checkpoint body");
  checkWindow(reload(target), 8, 8, cp.fields().stateRoot);
  checkWindow(reload(target, true), 8, 8, cp.fields().stateRoot);
  auto runtime = reload(target).runtime();
  const auto savedBase = runtime.persistentChainStore()->loadTipState(8).value();
  require(runtime.blockchain().checkpointHeader()->blockHeader() == header &&
              runtime.blockchain().checkpointHeader()->quorumCertificate().encode() ==
                  cp.quorumCertificate().encode(),
          "restart lost the original header or certificate");
  require(savedBase.protocolDomains.at("coin_lots") == runtime.monetaryLots().tree().summary("coin_lots"),
          "checkpoint restore lost canonical monetary lots");
  const auto rejectLedger = [&](auto change) {
    auto forged = savedBase;
    change(forged.protocolDomains);
    mustReject([&] { runtime.persistentChainStore()->putTipState(forged); },
               "store accepted an inconsistent lot descriptor");
    mustReject([&] {
      ProtocolStateTransition::authenticatePersistedTipState(
          genesis, forged, runtime.blockchain(), &runtime.validatorSetHistory());
    }, "restart accepted a missing, truncated or stale lot ledger");
  };
  rejectLedger([](auto &domains) { domains.erase("coin_lots"); });
  rejectLedger([](auto &domains) { domains.at("coin_lots").pop_back(); });
  rejectLedger([](auto &domains) { domains.at("coin_lots") = MonetaryLots::genesis(genesis).encode(); });
  auto badCache = savedBase;
  badCache.tipArtifactFileHash = header.blockId();
  runtime.persistentChainStore()->clearTipState();
  runtime.persistentChainStore()->putTipState(badCache);
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer).loaded(),
          "cached state at the pin claimed a block artifact");
  runtime.persistentChainStore()->clearTipState();
  runtime.persistentChainStore()->putTipState(savedBase);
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
  mustReject([&] { AuthenticatedReplayBase::install(dir, runtimeConfig, pin, cp, bytes, now, header); },
             "installation rolled back a live chain");
  const auto missing = FinalizedBlockStore::blockFilePath(dir, 9);
  const auto saved = missing.string() + ".held";
  std::filesystem::rename(missing, saved);
  require(!RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, true).loaded(),
          "full replay silently accepted a missing body");
  std::filesystem::rename(saved, missing);
  const HistoryStore proof(NodeDataDirectoryConfig(dir.checkpointDirectoryPath(pin.checkpointId)));
  const auto headerFile = proof.directory().rootPath() / "header.nodo";
  const auto rejectRestart = [&] {
    for (const bool full : {false, true}) {
      require(!RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, full).loaded(),
              "corrupt checkpoint proof survived restart");
    }
  };
  auto tampered = header;
  tampered.recordsRoot = header.parentId;
  storage::AtomicFile::writeTextFile(headerFile, tampered.encode());
  rejectRestart();
  storage::AtomicFile::writeTextFile(headerFile, header.encode() + "x");
  rejectRestart();
  std::filesystem::rename(headerFile, headerFile.string() + ".held");
  rejectRestart();
  storage::AtomicFile::writeTextFile(headerFile, header.encode());
  const auto certificate = proof.checkpointPath(8);
  const auto savedProof = storage::AtomicFile::readTextFile(certificate);
  auto alteredProof = savedProof;
  alteredProof.back() ^= 1;
  storage::AtomicFile::writeTextFile(certificate, alteredProof);
  rejectRestart();
  storage::AtomicFile::writeTextFile(certificate, savedProof);
  const auto file = proof.snapshotPath(8);
  const auto savedState = storage::AtomicFile::readTextFile(file);
  auto alteredState = savedState;
  alteredState.back() ^= 1;
  storage::AtomicFile::writeTextFile(file, alteredState);
  rejectRestart();
  storage::AtomicFile::writeTextFile(file, savedState);
  checkWindow(reload(target), 8, 11, target.artifact(11).postStateRoot());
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
  auto inflated = validators;
  require(inflated.updateStake(address, stake + 100, HistoryChainFixture::timestampFor(height)).success(),
          "failed to construct an unfunded validator set");
  mustReject([&] { StakeBacking::verifySelection(state.execution, inflated, height + 1); },
             "checkpoint allowed unfunded voting weight");

  // Lock an actual 100-unit delegation two epochs before it can vote.
  // The old set stays frozen until the final block activates that lot.
  const auto owner = genesis.genesisAccounts().front().address();
  const auto liquid = state.accounts.accountOrDefault(owner);
  const utils::Amount extra(100);
  constexpr auto depositHeight = boundary - 2 * NODO_VALIDATOR_EPOCH_BLOCKS + 1;
  const auto user = crypto::KeyPair::createDeterministicEd25519KeyPair(
      config::GenesisRegistry::localnetUserKeySeed());
  const crypto::Ed25519SignatureProvider ed;
  const auto deposit = core::TransactionBuilder::buildSignedStakeDeposit(
      core::TransactionBuildRequest(address, extra, utils::Amount{}, liquid.nonce() + 1,
                                    HistoryChainFixture::timestampFor(depositHeight)),
      crypto::Signer(user, ed), genesis.networkParameters().chainId());
  require(deposit.fromAddress() == owner &&
              state.accounts.putAccount({owner, liquid.balance() - extra, deposit.nonce()}),
          "failed to fund the pending stake");
  state.execution.staking.deposit(owner, address, extra, depositHeight, false, deposit.id());
  state.execution.lots.apply(deposit, depositHeight, state.execution.governance);
  mustReject([&] { StakeBacking::verify(state.accounts, state.execution, boundary, &genesis); },
             "overdue stake activation was accepted");
  auto delayed = state.execution;
  require(delayed.staking.activatePending(boundary + 1), "expected delegation activation");
  require(delayed.validators.updateStake(address, stake + 100,
                                        HistoryChainFixture::timestampFor(boundary)).success(),
          "expected an updated economic validator registry");
  StakeBacking::verify(state.accounts, delayed, boundary, &genesis);
  const auto forgedHistory = core::ValidatorSetHistory::restore(
      boundary - 1, boundary + 1, {{boundary - 1, inflated}});
  require(forgedHistory.has_value(), "expected a structurally complete voting window");
  mustReject([&] { StakeBacking::verifyWindow(delayed, *forgedHistory, genesis); },
             "a future activation backed a past checkpoint vote");
  state.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
      state.accounts, protocolExecutionDomains(state.execution));
  require(state.stateRoot.has_value(), "invalid funded checkpoint root");
  const auto first = FullProtocolStateSnapshot::consensusWindowStart(height);
  require(first > 1, "epoch fixture still contains genesis");
  state.validatorSetHistory = core::ValidatorSetHistory::restore(
      first, height + 1, {{first, validators}}).value();
  auto fields = original.fields();
  fields.height = height;
  fields.accountsRoot = state.accounts.stateRoot();
  fields.stateRoot = *state.stateRoot;
  fields.validatorSetRoot = validators.validatorSetRoot();
  fields.nextValidatorSetRoot = validators.validatorSetRoot();
  fields.epoch = ValidatorLifecycle::epochIndexForBlock(height);
  fields.blockTimestamp = HistoryChainFixture::timestampFor(height);
  auto committed = source.artifact(8).block().header();
  committed.height = height;
  committed.stateRoot = state.stateRoot;
  committed.timestamp = fields.blockTimestamp;
  fields.blockHash = committed.blockId();
  fields.blockHeader = committed;
  fields.previousCheckpointHeight = height - parameters.checkpointIntervalBlocks();
  fields.previousCheckpointId = original.checkpointId();
  fields.archiveSealedSegmentCount = parameters.sealedSegmentCount(height);
  const auto snapshot = FullProtocolStateSnapshot::fromReplayState(
      genesis, height, fields.blockHash, fields.blockTimestamp, state,
      test::fixtureEpoch(committed, address), test::fixtureArchive(fields.archiveSealedSegmentCount));
  fields.archiveIndexRoot = snapshot.archive().root();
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
  const auto earlyVote = crypto::Signer(key, provider).signValidatorVote(
      height, fields.blockHash, fields.previousBlockHash, 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, fields.blockTimestamp - 1);
  const auto early = consensus::QuorumCertificateBuilder::buildFromVotes(
      height, fields.blockHash, fields.previousBlockHash, 1, {earlyVote}, validators,
      crypto::CryptoPolicy::developmentPolicy(), provider);
  require(early.certified(), early.reason());
  const FinalizedStateCheckpoint premature(fields, early.certificate());
  mustReject([&] {
    AuthenticatedReplayBase::verify(
        genesis, {height, premature.checkpointId()}, premature, snapshot.encode(),
        fields.blockTimestamp + 1, committed);
  }, "accepted a valid signature predating its certified block");
  HistoryChainFixture target("authenticated-height-epoch");
  AuthenticatedReplayBase::install(
      target.directory(), runtimeConfig, {height, checkpoint.checkpointId()},
      checkpoint, snapshot.encode(), fields.blockTimestamp + 1, committed);
  checkWindow(reload(target), height, height, fields.stateRoot);
  target.produce(8);
  const auto tipRoot = target.artifact(boundary).postStateRoot();
  const auto fast = reload(target);
  checkWindow(fast, height, boundary, tipRoot);
  checkWindow(reload(target, true), height, boundary, tipRoot);
  const auto &sets = fast.runtime().validatorSetHistory();
  require(!sets.hasSet(first - 1) && sets.hasSet(first) &&
              sets.setAt(boundary).validatorSetRoot() == validators.validatorSetRoot() &&
              sets.setAt(boundary + 1).consensusWeightFor(address) == stake + 100 &&
              sets.setAt(boundary + 1).validatorSetRoot() != validators.validatorSetRoot() &&
              sets.setAt(boundary + 1).encode() ==
                  ValidatorSetSchedule::project(sets.setAt(boundary),
                      fast.runtime().validatorRegistry(), 23).encode(),
          "epoch projection used a relative block position");
  const auto expected = EpochRewardSettlementService::buildForCandidate(
      fast.runtime(), boundary + 1, HistoryChainFixture::timestampFor(boundary + 1));
  require(expected.isValid(), "The authenticated prefix must complete the epoch.");
  // Re-pin at the last block of the epoch, with zero bodies available.
  // Every vote used by the next settlement must now come from the snapshot.
  {
    const HistoryStore history(target.directory());
    const auto next = history.loadCheckpoint(boundary);
    const auto payload = history.loadSnapshotBytes(boundary, parameters.maxSnapshotBytes());
    require(next && payload, "missing checkpoint at the epoch boundary");
    HistoryChainFixture paid("authenticated-settlement");
    const TrustedCheckpointAnchor anchor{boundary, next->checkpointId()};
    const auto accepted = HistoryChainFixture::timestampFor(boundary) + 1;
    AuthenticatedReplayBase::install(paid.directory(), runtimeConfig, anchor, *next,
                                    *payload, accepted, target.artifact(boundary).block().header());
    const auto fresh = reload(paid);
    checkWindow(fresh, boundary, boundary, tipRoot);
    const auto rebuilt = EpochRewardSettlementService::buildForCandidate(
        fresh.runtime(), boundary + 1, HistoryChainFixture::timestampFor(boundary + 1));
    require(rebuilt.serialize() == expected.serialize(), "re-pinning changed settlement evidence");
    paid.produce(1);
    const auto artifact = paid.artifact(boundary + 1);
    std::string reason;
    require(EpochRewardSettlementService::candidateRecordsMatch(
                fast.runtime(), artifact.block(), reason), "re-pinned settlement differs. " + reason);
    bool score = false;
    for (const auto &record : artifact.block().records()) {
      if (record.type() == core::LedgerRecordType::VALIDATOR_SCORE)
        score = economics::ValidatorScoreRecord::decode(record.payload()).previousScore() == 72;
    }
    require(score && expected.totalMinted() > utils::Amount(0),
            "settlement discarded prior validator score or omitted issuance");
    checkWindow(reload(paid), boundary, boundary + 1, artifact.postStateRoot());
    checkWindow(reload(paid, true), boundary, boundary + 1, artifact.postStateRoot());
  }
  // A certified candidate omitting the due settlement now contradicts
  // authenticated participation. It is not a gap in the local history.
  const auto end = target.artifact(boundary).block();
  const auto time = HistoryChainFixture::timestampFor(boundary + 1);
  const core::Block candidate(boundary + 1, end.hash(), end.records(), time,
                              end.stateRoot(), end.receiptsRoot(), end.resources());
  const auto settlementVote = crypto::Signer(key, provider).signValidatorVote(
      candidate.index(), candidate.hash(), end.hash(), 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, time + 1);
  const auto certificate = consensus::QuorumCertificateBuilder::buildFromVotes(
      candidate.index(), candidate.hash(), end.hash(), 1, {settlementVote},
      sets.setAt(candidate.index()), crypto::CryptoPolicy::developmentPolicy(), provider);
  require(certificate.certified(), certificate.reason());
  auto runtime = fast.runtime();
  const auto dir = target.directory();
  const auto rejected = RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, candidate, certificate.certificate(), time + 2, &dir);
  const auto report = CertifiedBlockAlarm::inspect(dir);
  require(rejected.status() == RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED &&
              rejected.recoveryRequired() && runtime.isHalted() && report.pending && report.success &&
              report.stage == "EPOCH_SETTLEMENT" && report.category == "EXECUTION_DIVERGENCE" &&
              report.checkpointProofHash == fast.manifest().checkpointProofHash() &&
              report.baseHeight == boundary && report.height == boundary + 1 &&
              report.certificateHash == certificate.certificate().certificateHash() &&
              target.height() == boundary,
          "invalid epoch settlement misclassified: " + rejected.reason() + " " + report.reason);
  const auto verified = CertifiedBlockAlarm::verify(dir, genesis);
  require(verified.verified && !verified.executable && verified.pending,
          "the checkpoint alarm could not be reproduced: " + verified.reason);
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
