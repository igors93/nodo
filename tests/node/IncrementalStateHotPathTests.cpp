#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "crypto/Signer.hpp"
#include "node/ChainAuditor.hpp"
#include "node/FinalizationJournal.hpp"
#include "node/FinalizedArtifactValidationContext.hpp"
#include "node/FinalizedArtifactValidator.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/GovernanceArtifactValidator.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ProtocolInvariantChecker.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/RuntimeStateVerifier.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using Clock = std::chrono::steady_clock;
using nodo::test::require;

constexpr std::int64_t kBaseTime = 1920000000;
constexpr std::int64_t kFee = 10'000;

std::filesystem::path makeTempDir(const std::string &tag) {
  const auto suffix = Clock::now().time_since_epoch().count();
  const auto path = std::filesystem::temp_directory_path() /
                    ("nodo-item33-" + tag + "-" + std::to_string(suffix));
  std::filesystem::create_directories(path);
  return path;
}

struct DirGuard {
  std::filesystem::path path;
  explicit DirGuard(std::filesystem::path p) : path(std::move(p)) {}
  ~DirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

std::int64_t minFeeOf(const config::GenesisConfig &genesis) {
  return static_cast<std::int64_t>(
      genesis.networkParameters().minimumFeeRawUnits());
}

consensus::QuorumCertificate certifyBlock(
    const node::NodeRuntime &runtime, const core::Block &block,
    const crypto::Signer &validatorSigner, std::int64_t timestamp) {
  const auto ctx = crypto::ProtocolCryptoContext::fromNetworkName(
      runtime.config().genesisConfig().networkParameters().networkName());
  const auto &set = runtime.validatorSetHistory().setAt(block.index());
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), 1,
      {consensus::ValidatorVoteBuilder::buildPrecommit(set, block, 1, timestamp,
                                                       validatorSigner)},
      set, ctx.policy(), ctx.signatureProvider(), 2, 3);
  require(qc.certified(), "QC build failed: " + qc.reason());
  return qc.certificate();
}

node::RuntimeBlockPipelineResult produceAndCommit(
    node::NodeRuntime &runtime, const crypto::Signer &validatorSigner,
    std::int64_t now, const node::NodeDataDirectoryConfig *dir = nullptr) {
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, now + 1));
  require(candidate.produced(),
          "Block production failed: " + candidate.reason());
  const auto qc = certifyBlock(runtime, candidate.block(), validatorSigner,
                               now + 2);
  const auto result = node::RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, candidate.block(), qc, now + 3, dir);
  require(result.finalized(), "Block commit failed: " + result.reason());
  return result;
}

void assertRuntimeStatesIdentical(const node::NodeRuntime &incremental,
                                  const node::NodeRuntime &fullReplay,
                                  const config::GenesisConfig &genesis,
                                  const std::string &contextLabel) {
  const std::int64_t minFee = minFeeOf(genesis);
  const auto &incTip = incremental.blockchain().latestBlock();
  const auto &fullTip = fullReplay.blockchain().latestBlock();
  require(incTip.index() == fullTip.index() && incTip.hash() == fullTip.hash() &&
              incTip.stateRoot() == fullTip.stateRoot(),
          contextLabel + ": tip block mismatch between incremental and full replay.");

  const auto incAccounts = incremental.cachedAccountStateAtTip(minFee);
  const auto fullAccounts = fullReplay.cachedAccountStateAtTip(minFee);
  require(incAccounts.stateRoot() == fullAccounts.stateRoot() &&
              incAccounts.serialize() == fullAccounts.serialize(),
          contextLabel + ": account state view mismatch.");

  const auto incState =
      node::ProtocolStateTransition::replayStateFromRuntime(incremental, minFee);
  const auto repeated = node::ProtocolStateTransition::replayNextBlock(
      incremental, incTip, minFee, incTip.timestamp());
  const auto restored = node::ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
      genesis, incremental.blockchain(), minFee);
  const auto canonical = node::ProtocolStateTransition::replayToTip(
      genesis, fullReplay.blockchain(), minFee);
  require(restored.has_value() && canonical.receiptsRoot && !canonical.totalFee.isZero(),
          contextLabel + ": expected a persisted transfer with nonzero fees.");
  for (const auto *tip : {&incState, &repeated, &*restored}) {
    require(tip->receiptsRoot == canonical.receiptsRoot &&
                tip->totalFee == canonical.totalFee &&
                tip->stateRoot == canonical.stateRoot,
            contextLabel + ": current tip receipts, fees or state differ from replay.");
  }
  const auto fullState =
      node::ProtocolStateTransition::replayStateFromRuntime(fullReplay, minFee);
  const auto incDomains = node::ProtocolDomainCodec::encodeState(incState.execution);
  const auto fullDomains = node::ProtocolDomainCodec::encodeState(fullState.execution);
  require(incDomains == fullDomains,
          contextLabel + ": encoded protocol domains differ from full replay.");

  const auto incRoot =
      node::RuntimeStateVerifier::calculateLatestStateRoot(incremental);
  const auto fullRoot =
      node::RuntimeStateVerifier::calculateLatestStateRootFromGenesis(
          genesis, fullReplay.blockchain());
  require(incRoot.has_value() && fullRoot.has_value() && *incRoot == *fullRoot,
          contextLabel + ": protocol state root differs from full replay.");
  require(incremental.supplyState().latestSupply() ==
              fullReplay.supplyState().latestSupply(),
          contextLabel + ": supply differs from full replay.");
  require(incremental.validatorSetHistory().highestRecordedHeight() ==
              fullReplay.validatorSetHistory().highestRecordedHeight(),
          contextLabel + ": validator set history height differs.");
  require(incremental.validatorSetHistory()
                  .setAt(incTip.index() + 1)
                  .validatorSetRoot() ==
              fullReplay.validatorSetHistory()
                  .setAt(fullTip.index() + 1)
                  .validatorSetRoot(),
          contextLabel + ": next validator set root differs.");
}

double medianMs(std::vector<double> samples) {
  require(!samples.empty(), "Expected timing samples.");
  const auto mid = samples.begin() + static_cast<std::ptrdiff_t>(samples.size() / 2);
  std::nth_element(samples.begin(), mid, samples.end());
  return *mid;
}

// ---------------------------------------------------------------------------
// 1. Consistency: incremental hot paths vs full replay across rich tx types
// ---------------------------------------------------------------------------
void testConsistencyAcrossRichProtocolTransactions() {
  const DirGuard guard(makeTempDir("consistency"));
  const node::NodeDataDirectoryConfig dir(guard.path);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("item33-cons-val");
  const auto userKey = test::consensusTestUserKey("item33-cons-user");
  const auto recipientKey = test::consensusTestUserKey("item33-cons-recip");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "item33-consistency-genesis");
  const p2p::PeerInfo peer("item33-peer", "127.0.0.1:29931",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);
  const std::string chainId = genesis.networkParameters().chainId();

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Data directory init failed.");

  auto initialLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(initialLoad.loaded(), initialLoad.reason());
  require(initialLoad.restoredFromPersistedTipState() &&
              initialLoad.replayedBlockCount() == 0,
          "Genesis reload must restore from persisted tip state with 0 replays.");

  node::NodeRuntime runtime = initialLoad.runtime();
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Signer valSigner(valKey, blsProvider);
  const crypto::Ed25519SignatureProvider edProvider;
  const crypto::Signer userSigner(userKey, edProvider);
  const std::string valAddr = valKey.address().value();
  const std::string recipAddr = recipientKey.address().value();

  auto admit = [&](const core::Transaction &tx, std::int64_t ts) {
    const auto res = runtime.mutableMempool().admitTransaction(
        tx, crypto::CryptoPolicy::developmentPolicy(),
        crypto::SecurityContext::USER_TRANSACTION, ts);
    require(res.accepted(), "Tx admission failed: " + res.reason());
  };

  // Block 1: transfer
  admit(core::TransactionBuilder::buildSignedTransfer(
            core::TransactionBuildRequest(recipAddr, utils::Amount::fromRawUnits(500),
                                          utils::Amount::fromRawUnits(kFee), 1,
                                          kBaseTime + 10),
            userSigner, chainId),
        kBaseTime + 11);
  produceAndCommit(runtime, valSigner, kBaseTime + 12, &dir);

  // Block 2: stake deposit
  admit(core::TransactionBuilder::buildSignedStakeDeposit(
            core::TransactionBuildRequest(valAddr, utils::Amount::fromRawUnits(1'000'000),
                                          utils::Amount::fromRawUnits(kFee), 2,
                                          kBaseTime + 20),
            userSigner, chainId),
        kBaseTime + 21);
  produceAndCommit(runtime, valSigner, kBaseTime + 22, &dir);

  // Block 3: voluntary burn
  admit(core::TransactionBuilder::buildSignedBurn(
            core::TransactionBuildRequest(recipAddr, utils::Amount::fromRawUnits(250),
                                          utils::Amount::fromRawUnits(kFee), 3,
                                          kBaseTime + 30),
            userSigner, chainId),
        kBaseTime + 31);
  produceAndCommit(runtime, valSigner, kBaseTime + 32, &dir);

  // Block 4: stake top-up + transfer
  admit(core::TransactionBuilder::buildSignedStakeTopUp(
            core::TransactionBuildRequest(valAddr, utils::Amount::fromRawUnits(500'000),
                                          utils::Amount::fromRawUnits(kFee), 4,
                                          kBaseTime + 40),
            userSigner, chainId),
        kBaseTime + 41);
  const auto block4Result =
      produceAndCommit(runtime, valSigner, kBaseTime + 42, &dir);

  // Block 5: governance proposal
  admit(core::TransactionBuilder::buildSignedGovernanceProposal(
            core::GovernanceProposalPayload::treasurySpend(
                recipAddr, 10, /*votingStartDelayBlocks=*/1,
                /*votingPeriodBlocks=*/3)
                .encode(),
            utils::Amount::fromRawUnits(kFee), 5, kBaseTime + 50, userSigner,
            chainId),
        kBaseTime + 51);
  const auto block5Result =
      produceAndCommit(runtime, valSigner, kBaseTime + 52, &dir);
  (void)block4Result;

  // Compare hot-path AUTHENTICATED_TIP reload vs explicit FULL_REPLAY_AUDIT.
  const auto fastLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer, /*retainLoadedArtifacts=*/false);
  require(fastLoad.loaded(), "Fast load failed: " + fastLoad.reason());
  require(fastLoad.restoredFromPersistedTipState() &&
              fastLoad.replayedBlockCount() == 0 &&
              fastLoad.loadedBlockCount() == 5,
          "Hot-path load must restore directly from persisted tip with 0 replays.");

  const auto auditLoad = node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
      dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT,
      /*retainLoadedArtifacts=*/true);
  require(auditLoad.loaded(), "Full audit load failed: " + auditLoad.reason());
  require(!auditLoad.restoredFromPersistedTipState() &&
              auditLoad.replayedBlockCount() == 5,
          "Full replay audit must replay all 5 blocks from genesis.");

  assertRuntimeStatesIdentical(fastLoad.runtime(), auditLoad.runtime(), genesis,
                               "fastLoad vs auditLoad");

  // Full ChainAuditor must still pass on auditLoad.
  const auto audit = node::ChainAuditor::auditLoadedRuntimeDevMode(auditLoad);
  require(audit.passed(), "ChainAuditor failed: " + audit.reason());

  // Force account cache invalidation on disk-backed runtime and verify cache
  // miss restores from persisted authenticated tip state identically.
  node::NodeRuntime coldCacheRuntime = fastLoad.runtime();
  coldCacheRuntime.invalidateAccountStateCache();
  const std::int64_t minFee = minFeeOf(genesis);
  const auto coldAccounts =
      node::RuntimeAccountStateBuilder::accountStateViewAtTip(coldCacheRuntime,
                                                              minFee);
  const auto persistedBuilderAccounts =
      node::RuntimeAccountStateBuilder::accountStateViewAtTip(
          genesis, coldCacheRuntime.blockchain(), minFee);
  const auto genesisReplayAccounts =
      node::RuntimeAccountStateBuilder::replayAccountStateViewFromGenesis(
          genesis, coldCacheRuntime.blockchain(), minFee);
  require(coldAccounts.stateRoot() == genesisReplayAccounts.stateRoot() &&
              coldAccounts.serialize() == genesisReplayAccounts.serialize() &&
              persistedBuilderAccounts.serialize() ==
                  genesisReplayAccounts.serialize(),
          "RuntimeAccountStateBuilder hot paths must match genesis replay.");

  // Verify RuntimeStateVerifier hot paths vs full-replay audit paths.
  const auto tipVerify = node::RuntimeStateVerifier::verifyManifestMatchesRuntime(
      fastLoad.manifest(), coldCacheRuntime);
  const auto fullVerify =
      node::RuntimeStateVerifier::verifyManifestMatchesRuntimeFromGenesis(
          fastLoad.manifest(), coldCacheRuntime);
  require(tipVerify.verified() && fullVerify.verified() &&
              tipVerify.latestStateRoot() == fullVerify.latestStateRoot() &&
              tipVerify.latestStateRoot() == block5Result.postStateRoot(),
          "RuntimeStateVerifier tip and full-genesis checks must agree.");

  const auto rootFromRuntime =
      node::RuntimeStateVerifier::calculateLatestStateRoot(coldCacheRuntime);
  const auto rootFromStore =
      node::RuntimeStateVerifier::calculateLatestStateRoot(
          genesis, coldCacheRuntime.blockchain());
  const auto rootFromGenesis =
      node::RuntimeStateVerifier::calculateLatestStateRootFromGenesis(
          genesis, coldCacheRuntime.blockchain());
  require(rootFromRuntime == rootFromGenesis &&
              rootFromStore == rootFromGenesis,
          "All RuntimeStateVerifier root calculations must match.");

  // Verify GovernanceArtifactValidator (both inside FinalizedArtifactValidator
  // and standalone) against block 6 built on top of tip 5.
  node::NodeRuntime tip5 = fastLoad.runtime();
  node::NodeRuntime nextRuntime = tip5;
  admit(core::TransactionBuilder::buildSignedTransfer(
            core::TransactionBuildRequest(recipAddr, utils::Amount::fromRawUnits(77),
                                          utils::Amount::fromRawUnits(kFee), 6,
                                          kBaseTime + 60),
            userSigner, chainId),
        kBaseTime + 61);
  // Copy mempool tx into nextRuntime
  require(nextRuntime.mutableMempool()
              .admitTransaction(
                  core::TransactionBuilder::buildSignedTransfer(
                      core::TransactionBuildRequest(
                          recipAddr, utils::Amount::fromRawUnits(77),
                          utils::Amount::fromRawUnits(kFee), 6, kBaseTime + 60),
                      userSigner, chainId),
                  crypto::CryptoPolicy::developmentPolicy(),
                  crypto::SecurityContext::USER_TRANSACTION, kBaseTime + 61)
              .accepted(),
          "Tx 6 admission failed.");
  const auto block6Result =
      produceAndCommit(nextRuntime, valSigner, kBaseTime + 62, nullptr);
  const auto block6Artifact =
      node::FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(
          node::FinalizedBlockStore::finalizedBlockFileContents(block6Result));

  const auto cryptoCtx = crypto::ProtocolCryptoContext::fromNetworkName(
      genesis.networkParameters().networkName());
  const std::uint64_t reqWeight =
      consensus::QuorumCertificateBuilder::requiredVotingWeight(
          tip5.validatorRegistry().totalConsensusWeight(),
          genesis.networkParameters().quorumThresholdNumerator(),
          genesis.networkParameters().quorumThresholdDenominator());

  // 1) Through FinalizedArtifactValidator (reuses StateArtifactValidator's postExecutionState).
  node::FinalizedArtifactValidationContext fullCtx(
      genesis, tip5, cryptoCtx, dir.blocksDirectoryPath() / "block_6.nodo",
      reqWeight, minFee);
  const auto combinedRes =
      node::FinalizedArtifactValidator::validate(fullCtx, block6Artifact);
  require(combinedRes.accepted() && fullCtx.hasPostExecutionState(),
          "FinalizedArtifactValidator must accept and cache postExecutionState: " +
              combinedRes.reason());

  // 2) Standalone GovernanceArtifactValidator (no pre-populated postExecutionState).
  tip5.invalidateAccountStateCache();
  node::FinalizedArtifactValidationContext standaloneCtx(
      genesis, tip5, cryptoCtx, dir.blocksDirectoryPath() / "block_6.nodo",
      reqWeight, minFee);
  const auto govRes =
      node::GovernanceArtifactValidator::validate(standaloneCtx, block6Artifact);
  require(govRes.accepted(),
          "Standalone GovernanceArtifactValidator failed: " + govRes.reason());

  // 3) ProtocolStateTransition::replayNextBlock uses tip state incrementally.
  const auto nextReplay = node::ProtocolStateTransition::replayNextBlock(
      tip5, block6Result.block(), minFee, block6Result.block().timestamp());
  require(nextReplay.stateRoot == block6Result.postStateRoot(),
          "replayNextBlock must match certified postStateRoot.");
}

// ---------------------------------------------------------------------------
// 2. Uncommitted transactional overlay (3.1 + 3.2 integration)
// ---------------------------------------------------------------------------
void testUncommittedOverlayIncrementalDelta() {
  const DirGuard guard(makeTempDir("overlay-delta"));
  const node::NodeDataDirectoryConfig dir(guard.path);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("item33-ov-val");
  const auto userKey = test::consensusTestUserKey("item33-ov-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "item33-overlay-genesis");
  const p2p::PeerInfo peer("item33-ov-peer", "127.0.0.1:29932",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Signer valSigner(valKey, blsProvider);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Init failed.");
  auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(loaded.loaded(), loaded.reason());
  node::NodeRuntime runtime = loaded.runtime();

  for (std::uint64_t h = 1; h <= 5; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    produceAndCommit(runtime, valSigner, now, &dir);
  }

  // Stage 2 uncommitted blocks on a copy without persisting to disk.
  node::NodeRuntime staged = runtime;
  for (std::uint64_t h = 6; h <= 7; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(staged, userKey, h, now);
    produceAndCommit(staged, valSigner, now, nullptr);
  }
  require(staged.blockchain().latestBlock().index() == 7 &&
              staged.blockchain().uncommittedBlockCount() == 2 &&
              runtime.blockchain().latestBlock().index() == 5,
          "Staged overlay must stay isolated from committed runtime.");

  // Force cache miss on staged runtime: must start from persisted tip 5 and
  // incrementally replay only blocks 6 and 7.
  staged.invalidateAccountStateCache();
  const std::int64_t minFee = minFeeOf(genesis);
  const auto incAccounts =
      node::RuntimeAccountStateBuilder::accountStateViewAtTip(
          genesis, staged.blockchain(), minFee);
  const auto fullAccounts =
      node::RuntimeAccountStateBuilder::replayAccountStateViewFromGenesis(
          genesis, staged.blockchain(), minFee);
  require(incAccounts.serialize() == fullAccounts.serialize() &&
              incAccounts.stateRoot() == fullAccounts.stateRoot(),
          "Overlay incremental account state must match full genesis replay.");

  const auto incRoot = node::RuntimeStateVerifier::calculateLatestStateRoot(
      genesis, staged.blockchain());
  const auto fullRoot =
      node::RuntimeStateVerifier::calculateLatestStateRootFromGenesis(
          genesis, staged.blockchain());
  require(incRoot == fullRoot && incRoot == staged.blockchain().latestBlock().stateRoot(),
          "Overlay incremental state root must match full genesis replay.");
}

// ---------------------------------------------------------------------------
// 3. Crash recovery (A/B slot rollback), incremental catch-up, & legacy fallback
// ---------------------------------------------------------------------------
void testCrashRecoveryAndIncrementalCatchUp() {
  const DirGuard guard(makeTempDir("recovery"));
  const node::NodeDataDirectoryConfig dir(guard.path);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("item33-rec-val");
  const auto userKey = test::consensusTestUserKey("item33-rec-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "item33-recovery-genesis");
  const p2p::PeerInfo peer("item33-rec-peer", "127.0.0.1:29933",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Signer valSigner(valKey, blsProvider);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Init failed.");
  auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(loaded.loaded(), loaded.reason());
  node::NodeRuntime runtime = loaded.runtime();

  for (std::uint64_t h = 1; h <= 10; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    produceAndCommit(runtime, valSigner, now, &dir);
  }

  // A) Simulate crash after writing uncommitted height 11 into PersistentChainStore
  //    (including its tipstate slot + commit journal) while manifest stays at 10.
  {
    node::NodeRuntime phantomRuntime = runtime;
    const std::int64_t now11 = kBaseTime + 11 * 10;
    test::admitConsensusTestTransfer(phantomRuntime, userKey, 11, now11);
    const auto res11 = produceAndCommit(phantomRuntime, valSigner, now11, nullptr);
    const auto store = runtime.persistentChainStore();
    store->putBlock(res11.block());
    store->putStateRoot(11, res11.postStateRoot());
    store->putTipState(
        node::ProtocolStateTransition::buildPersistedTipState(phantomRuntime));
    storage::AtomicFile::writeTextFile(
        node::FinalizedBlockStore::commitJournalPath(dir),
        node::FinalizationJournal::serialize(
            11, res11.block().hash(), res11.postStateRoot(), {}));
    require(store->loadTipState(10).has_value() &&
                store->loadTipState(11).has_value(),
            "A/B tipstate slots must preserve committed height 10 alongside staged 11.");
  }

  const auto recovered = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(recovered.loaded(), "Crash recovery failed: " + recovered.reason());
  require(recovered.manifest().latestBlockHeight() == 10 &&
              recovered.restoredFromPersistedTipState() &&
              recovered.replayedBlockCount() == 0,
          "Crash recovery must drop staged height 11 and restore committed height 10 in O(1).");
  require(!recovered.runtime().persistentChainStore()->loadTipState(11).has_value() &&
              recovered.runtime().persistentChainStore()->loadTipState(10).has_value(),
          "Uncommitted tipstate slot 11 must be purged while committed slot 10 survives.");

  // B) Incremental catch-up (persisted tip state at S=10 while manifest is at H=12).
  runtime = recovered.runtime();
  const auto savedTip10 = runtime.persistentChainStore()->loadTipState(10);
  require(savedTip10.has_value(), "Expected committed tip state 10.");
  for (std::uint64_t h = 11; h <= 12; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    produceAndCommit(runtime, valSigner, now, &dir);
  }
  runtime.persistentChainStore()->clearTipState();
  runtime.persistentChainStore()->putTipState(*savedTip10);
  runtime.persistentChainStore()->sync();

  // The lagging cache describes a replay cursor, not a truncation point.
  // Fail after reading part of the suffix, then reopen the physical store.
  const auto lastFile = node::FinalizedBlockStore::blockFilePath(dir, 12);
  const auto saved = guard.path / "last-block.saved";
  std::filesystem::rename(lastFile, saved);
  const auto failedCatchUp = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  std::filesystem::rename(saved, lastFile);
  require(!failedCatchUp.loaded() && failedCatchUp.status() ==
              node::RuntimeStateLoadStatus::BLOCK_FILE_MISSING,
          "Missing catch-up artifact must reject a partial replay.");
  {
    storage::PersistentChainStore physical(
        dir.chainStoreDirectoryPath(), true,
        storage::PersistentChainStore::OpenMode::FULL_SCAN);
    const auto manifest = node::NodeDataDirectory::loadManifest(dir);
    const auto tip = physical.loadBlockByHeight(12);
    const auto cursor = physical.loadLatestTipState(12);
    require(manifest.loaded() && manifest.manifest().latestBlockHeight() == 12 &&
                tip && tip->hash() == manifest.manifest().latestBlockHash() &&
                physical.findBlockHeightByHash(tip->hash()) == 12 &&
                physical.highestStoredFinalizationHeight() == 12 &&
                physical.loadStateRoot(12) == tip->stateRoot() &&
                physical.loadSupplyDelta(12) && physical.loadValidatorSetChange(1) &&
                cursor && cursor->height == 10,
            "Failed catch-up must preserve published indices and the replay cursor.");
  }

  const auto catchUp = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(catchUp.loaded(), "Incremental catch-up failed: " + catchUp.reason());
  require(catchUp.restoredFromPersistedTipState() &&
              catchUp.replayedBlockCount() == 2 &&
              catchUp.loadedBlockCount() == 12,
          "Incremental catch-up must replay ONLY blocks 11..12 from tipstate 10.");

  const auto fullAudit = node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
      dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT, true);
  require(fullAudit.loaded(), fullAudit.reason());
  assertRuntimeStatesIdentical(catchUp.runtime(), fullAudit.runtime(), genesis,
                               "catchUp vs fullAudit");

  // Next reload after catch-up must restore height 12 with 0 replays.
  const auto afterCatchUp = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(afterCatchUp.loaded() && afterCatchUp.restoredFromPersistedTipState() &&
              afterCatchUp.replayedBlockCount() == 0,
          "Reload after catch-up must use refreshed tipstate 12 with 0 replays.");

  // C) Legacy directory fallback: remove both tipstate files -> full replay
  //    succeeds and populates tipstate for future O(1) loads.
  afterCatchUp.runtime().persistentChainStore()->clearTipState();
  const auto legacyLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(legacyLoad.loaded() && !legacyLoad.restoredFromPersistedTipState() &&
              legacyLoad.replayedBlockCount() == 12,
          "Missing tipstate must fall back cleanly to full replay.");
  assertRuntimeStatesIdentical(legacyLoad.runtime(), fullAudit.runtime(), genesis,
                               "legacyFallback vs fullAudit");
  const auto postLegacyFast = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(postLegacyFast.loaded() &&
              postLegacyFast.restoredFromPersistedTipState() &&
              postLegacyFast.replayedBlockCount() == 0,
          "Reload after legacy fallback must now use freshly persisted tipstate.");
}

// ---------------------------------------------------------------------------
// 4. Tamper detection (fail-closed) & controlled full-replay recovery
// ---------------------------------------------------------------------------
void testTamperDetectionAndControlledRecovery() {
  const DirGuard guard(makeTempDir("tamper"));
  const node::NodeDataDirectoryConfig dir(guard.path);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("item33-tamp-val");
  const auto userKey = test::consensusTestUserKey("item33-tamp-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "item33-tamper-genesis");
  const p2p::PeerInfo peer("item33-tamp-peer", "127.0.0.1:29934",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Signer valSigner(valKey, blsProvider);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Init failed.");
  auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(loaded.loaded(), loaded.reason());
  node::NodeRuntime runtime = loaded.runtime();

  for (std::uint64_t h = 1; h <= 4; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    produceAndCommit(runtime, valSigner, now, &dir);
  }

  const auto tip4 = runtime.persistentChainStore()->loadTipState(4);
  require(tip4.has_value(), "Expected persisted tip state at height 4.");
  const auto tip3 = runtime.persistentChainStore()->loadTipState(3);
  require(tip3.has_value(), "Expected previous tip state at height 3.");

  // Both publication and authenticated reload must bind the exact directory.
  // These replacements have valid slot checksums, including the one that
  // changes only the artifact digest while leaving every domain untouched.
  {
    const auto reopened = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
    require(reopened.loaded(), reopened.reason());
    const auto readAccounts = [&](const core::Blockchain &chain) {
      return node::RuntimeAccountStateBuilder::accountStateViewAtTip(
          genesis, chain, minFeeOf(genesis));
    };
    const auto store = runtime.persistentChainStore();
    const auto reject = [&](const storage::PersistedTipState &replacement) {
      store->putTipState(replacement);
      for (const auto *chain : {&runtime.blockchain(), &reopened.runtime().blockchain()}) {
        bool rejected = false;
        try {
          (void)readAccounts(*chain);
        } catch (const std::exception &) {
          rejected = true;
        }
        require(rejected, "A replacement directory authorized a cold account read.");
      }
    };
    auto replacement = *tip4;
    require(tip3->epochCursor && tip4->epochCursor, "Expected both persisted epoch cursors.");
    replacement.epochCursor = tip3->epochCursor;
    reject(replacement);
    require(!node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer).loaded(),
            "Restart accepted another height's epoch cursor.");
    replacement = *tip4;
    replacement.tipArtifactFileHash = tip3->tipArtifactFileHash;
    reject(replacement);
    replacement = *tip4;
    replacement.trees.at("@coin_live") = tip3->trees.at("@coin_live");
    reject(replacement);
    replacement = *tip4;
    auto accounts = core::AccountStateView::fromTree(replacement.trees.at("accounts"));
    const auto original = accounts.accounts().at(0);
    require(accounts.putAccount({original.address(), original.balance(), original.nonce() + 1}),
            "Cannot prepare a different account nonce.");
    replacement.trees.at("accounts") = accounts.storageTree();
    replacement.accountRoot = accounts.stateRoot();
    reject(replacement);
    store->putTipState(*tip4);
    require(readAccounts(runtime.blockchain()).stateRoot() == tip4->accountRoot &&
                readAccounts(reopened.runtime().blockchain()).stateRoot() == tip4->accountRoot,
            "Restoring the exact authenticated directory did not recover account reads.");
  }

  // A) Forged valid-checksum tipstate with altered account balance must fail closed.
  {
    storage::PersistedTipState forged = *tip4;
    auto altered = core::AccountStateView::fromTree(forged.trees.at("accounts"));
    const auto origAcc = altered.accounts().at(0);
    require(altered.putAccount({origAcc.address(),
        utils::Amount::fromRawUnits(origAcc.balance().rawUnits() + 999'999), origAcc.nonce()}),
        "Cannot prepare forged account.");
    forged.trees.at("accounts") = altered.storageTree();
    runtime.persistentChainStore()->putTipState(forged);
    runtime.persistentChainStore()->sync();

    const auto rejected = node::RuntimeStateLoader::loadFromDataDirectory(
        dir, genesis, peer);
    require(!rejected.loaded(),
            "Forged tipstate balance must be rejected on reload.");

    bool builderThrew = false;
    try {
      (void)node::RuntimeAccountStateBuilder::accountStateViewAtTip(
          genesis, runtime.blockchain(), minFeeOf(genesis));
    } catch (const std::exception &) {
      builderThrew = true;
    }
    require(builderThrew,
            "RuntimeAccountStateBuilder must fail closed on forged tipstate.");

    const auto verifierRes = node::RuntimeStateVerifier::verifyLatestStateRoot(
        genesis, runtime.blockchain(), tip4->stateRoot);
    require(!verifierRes.verified(),
            "RuntimeStateVerifier must fail closed on forged tipstate.");
  }

  // B) Corrupt bytes (bad checksum) in tipstate.a/tipstate.b must fail closed.
  {
    runtime.persistentChainStore()->clearTipState();
    runtime.persistentChainStore()->putTipState(*tip4);
    const auto slotA = dir.chainStoreDirectoryPath() / "tipstate.a";
    require(std::filesystem::exists(slotA), "Expected tipstate.a on disk.");
    std::string bytes;
    {
      std::ifstream in(slotA, std::ios::binary);
      bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    require(bytes.size() > 64, "tipstate.a too small.");
    bytes.back() ^= static_cast<char>(0xFF);
    {
      std::ofstream out(slotA, std::ios::binary | std::ios::trunc);
      out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }

    const auto rejected = node::RuntimeStateLoader::loadFromDataDirectory(
        dir, genesis, peer);
    require(!rejected.loaded(),
            "Corrupt tipstate checksum must fail closed.");

    // Controlled recovery via explicit FULL_REPLAY_AUDIT rebuilds clean state.
    const auto recovered = node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
        dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT,
        /*retainLoadedArtifacts=*/true);
    require(recovered.loaded(),
            "Controlled full-replay recovery failed: " + recovered.reason());
    const auto audit = node::ChainAuditor::auditLoadedRuntimeDevMode(recovered);
    require(audit.passed(), "Audit after controlled recovery failed: " + audit.reason());

    // After controlled recovery, hot-path reload is healthy again.
    const auto healthy = node::RuntimeStateLoader::loadFromDataDirectory(
        dir, genesis, peer);
    require(healthy.loaded() && healthy.restoredFromPersistedTipState() &&
                healthy.replayedBlockCount() == 0,
            "Hot-path reload must succeed after controlled full-replay recovery.");
  }

  // The previous slot can be damaged even while the newest slot is intact.
  // Only a successful replay may repair the secondary copy.
  {
    auto store = runtime.persistentChainStore();
    store->clearTipState();
    store->putTipState(*tip3);
    store->putTipState(*tip4);
    const auto previous = dir.chainStoreDirectoryPath() / "tipstate.a";
    const auto latest = dir.chainStoreDirectoryPath() / "tipstate.b";
    const auto original = storage::AtomicFile::readTextFile(latest);
    std::filesystem::resize_file(previous, 48);
    const auto rejected = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
    require(!rejected.loaded(), "A truncated secondary copy must be reported.");
    const auto artifact = node::FinalizedBlockStore::blockFilePath(dir, 2);
    const auto saved = guard.path / "block-2.saved";
    std::filesystem::rename(artifact, saved);
    const auto incomplete = node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
        dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT, true);
    std::filesystem::rename(saved, artifact);
    require(!incomplete.loaded() && std::filesystem::file_size(previous) == 48 &&
                storage::AtomicFile::readTextFile(latest) == original,
            "An incomplete audit must preserve both tip slots.");
    const auto repaired = node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
        dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT, true);
    require(repaired.loaded() && repaired.replayedBlockCount() == 4,
            "Canonical replay failed to repair a damaged secondary slot: " +
                repaired.reason());
    const auto healthy = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
    require(healthy.loaded() && healthy.restoredFromPersistedTipState() &&
                healthy.replayedBlockCount() == 0 &&
                healthy.manifest().latestBlockHash() == tip4->blockHash,
            "Tip reload failed after secondary slot recovery: " + healthy.reason());
  }

  // Without H-1, a failed diagnostic must not silently change the expected
  // artifact digest and make an identical second attempt succeed.
  {
    auto store = runtime.persistentChainStore();
    auto conflicting = *tip4;
    conflicting.tipArtifactFileHash = tip3->tipArtifactFileHash;
    store->clearTipState();
    store->putTipState(conflicting);
    for (int attempt = 0; attempt < 2; ++attempt) {
      const auto failed = node::RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
      const auto retained = store->loadTipState(4);
      require(!failed.loaded() && retained &&
                  retained->tipArtifactFileHash == conflicting.tipArtifactFileHash,
              "Rejected reload must not rebind the persisted artifact digest.");
    }
    store->putTipState(*tip4);
  }

  // C) Tampering block_4.nodo on disk must still be rejected by hot-path reload.
  {
    const auto tipPath = node::FinalizedBlockStore::blockFilePath(dir, 4);
    const std::string original = storage::AtomicFile::readTextFile(tipPath);
    std::string tampered = original + "\n";
    storage::AtomicFile::writeTextFile(tipPath, tampered);

    const auto rejected = node::RuntimeStateLoader::loadFromDataDirectory(
        dir, genesis, peer);
    require(!rejected.loaded() &&
                rejected.status() == node::RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
            "Hot-path reload must reject modified tip artifact file.");

    storage::AtomicFile::writeTextFile(tipPath, original);
  }
}

// ---------------------------------------------------------------------------
// 5. Measure opening work separately from decoding the live protocol state.
// ---------------------------------------------------------------------------
void testHistoryLengthIndependencePerformance() {
  const DirGuard guard(makeTempDir("perf"));
  const node::NodeDataDirectoryConfig dir(guard.path);

  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("item33-perf-val");
  const auto userKey = test::consensusTestUserKey("item33-perf-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), kBaseTime,
      {config::BootstrapValidatorConfig::funded(valKey, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(userKey)}, "item33-perf-genesis");
  const p2p::PeerInfo peer("item33-perf-peer", "127.0.0.1:29935",
                           genesis.networkParameters().protocolVersion(), 0,
                           kBaseTime);
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::Signer valSigner(valKey, blsProvider);
  const std::int64_t minFee = minFeeOf(genesis);

  require(node::NodeDataDirectory::initialize(dir, genesis, peer, kBaseTime)
              .initialized(),
          "Init failed.");
  auto initialLoad = node::RuntimeStateLoader::loadFromDataDirectory(
      dir, genesis, peer);
  require(initialLoad.loaded(), initialLoad.reason());
  node::NodeRuntime runtime = initialLoad.runtime();

  struct PerfPoint {
    std::uint64_t height = 0;
    std::uint64_t openingReads = 0;
    double accountBuilderHotMs = 0.0;
    double accountBuilderGenesisMs = 0.0;
    double verifierHotMs = 0.0;
    double verifierGenesisMs = 0.0;
    double reloadHotMs = 0.0;
    double reloadFullMs = 0.0;
    double commitMs = 0.0;
  };

  auto measureAtHeight = [&](std::uint64_t h, double commitMs) -> PerfPoint {
    PerfPoint p;
    p.height = h;
    p.commitMs = commitMs;
    const auto manifestRes = node::NodeDataDirectory::loadManifest(dir);
    require(manifestRes.loaded(), manifestRes.reason());
    const auto &manifest = manifestRes.manifest();

    constexpr int kReps = 5;
    std::vector<double> accHot, verHot, relHot;
    for (int i = 0; i < kReps; ++i) {
      // Cold-cache RuntimeAccountStateBuilder via persisted tip state.
      auto t0 = Clock::now();
      const auto acc = node::RuntimeAccountStateBuilder::accountStateViewAtTip(
          genesis, runtime.blockchain(), minFee);
      accHot.push_back(std::chrono::duration<double, std::milli>(
                           Clock::now() - t0)
                           .count());
      require(!acc.stateRoot().isZero(), "Invalid account root.");

      // Hot-path RuntimeStateVerifier::verifyManifestMatchesRuntime.
      t0 = Clock::now();
      const auto vr = node::RuntimeStateVerifier::verifyManifestMatchesRuntime(
          manifest, runtime);
      verHot.push_back(std::chrono::duration<double, std::milli>(
                           Clock::now() - t0)
                           .count());
      require(vr.verified(), "Manifest verification failed: " + vr.reason());

      // Hot-path RuntimeStateLoader::loadFromDataDirectory (AUTHENTICATED_TIP).
      t0 = Clock::now();
      const auto lr = node::RuntimeStateLoader::loadFromDataDirectory(
          dir, genesis, peer);
      relHot.push_back(std::chrono::duration<double, std::milli>(
                           Clock::now() - t0)
                           .count());
      require(lr.loaded() && lr.restoredFromPersistedTipState() &&
                  lr.replayedBlockCount() == 0,
              "Hot reload failed: " + lr.reason());
      const auto store = lr.runtime().persistentChainStore();
      require(store && store->usedCleanOpen(),
              "Normal reload unexpectedly scanned the history indices.");
      p.openingReads = std::max(p.openingReads, store->openingReadCount());
    }

    p.accountBuilderHotMs = medianMs(accHot);
    p.verifierHotMs = medianMs(verHot);
    p.reloadHotMs = medianMs(relHot);

    // Baseline full-replay timings (O(H)).
    auto t0 = Clock::now();
    const auto fullAcc =
        node::RuntimeAccountStateBuilder::replayAccountStateViewFromGenesis(
            genesis, runtime.blockchain(), minFee);
    p.accountBuilderGenesisMs =
        std::chrono::duration<double, std::milli>(Clock::now() - t0).count();

    t0 = Clock::now();
    const auto fullVer =
        node::RuntimeStateVerifier::verifyManifestMatchesRuntimeFromGenesis(
            manifest, runtime);
    p.verifierGenesisMs =
        std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    require(fullVer.verified(), fullVer.reason());

    t0 = Clock::now();
    const auto fullRel =
        node::RuntimeStateLoader::loadFromDataDirectoryWithMode(
            dir, genesis, peer, node::RuntimeStateLoadMode::FULL_REPLAY_AUDIT,
            false);
    p.reloadFullMs =
        std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    require(fullRel.loaded() && !fullRel.restoredFromPersistedTipState() &&
                fullRel.replayedBlockCount() == h,
            fullRel.reason());

    // Exact cryptographic parity at this height.
    require(fullAcc.stateRoot() ==
                runtime.cachedAccountStateAtTip(minFee).stateRoot(),
            "Account root parity failed at height " + std::to_string(h));
    require(fullVer.latestStateRoot() == manifest.latestStateRoot(),
            "State root parity failed at height " + std::to_string(h));

    return p;
  };

  constexpr std::uint64_t kSmallHeight = 16;
  constexpr std::uint64_t kLargeHeight = 256;
  PerfPoint smallPoint, largePoint;
  const auto pages = dir.chainStoreDirectoryPath() / "tipstate.pages";
  std::uintmax_t lastEnd = std::filesystem::file_size(pages);

  for (std::uint64_t h = 1; h <= kLargeHeight; ++h) {
    const std::int64_t now = kBaseTime + static_cast<std::int64_t>(h) * 10;
    test::admitConsensusTestTransfer(runtime, userKey, h, now);
    const auto t0 = Clock::now();
    produceAndCommit(runtime, valSigner, now, &dir);
    const double commitMs =
        std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    const auto end = std::filesystem::file_size(pages);
    require(end >= lastEnd && end - lastEnd < 128 * 1024,
            "A single live transfer rewrote unrelated history pages.");
    lastEnd = end;
    require(!runtime.monetaryLots().needsPageRefresh(),
            "Finalization retained an unbounded monetary event tail.");
    if (h == kSmallHeight) {
      smallPoint = measureAtHeight(h, commitMs);
    } else if (h == kLargeHeight) {
      largePoint = measureAtHeight(h, commitMs);
    }
  }

  std::cout << "Item 3.3 scaling sample (16x chain growth: H=" << kSmallHeight
            << " -> H=" << kLargeHeight << "):\n"
            << "  H=" << smallPoint.height
            << " openingReads=" << smallPoint.openingReads
            << " | acctHot=" << smallPoint.accountBuilderHotMs << "ms"
            << " acctFull=" << smallPoint.accountBuilderGenesisMs << "ms"
            << " | verHot=" << smallPoint.verifierHotMs << "ms"
            << " verFull=" << smallPoint.verifierGenesisMs << "ms"
            << " | reloadHot=" << smallPoint.reloadHotMs << "ms"
            << " reloadFull=" << smallPoint.reloadFullMs << "ms\n"
            << "  H=" << largePoint.height
            << " openingReads=" << largePoint.openingReads
            << " | acctHot=" << largePoint.accountBuilderHotMs << "ms"
            << " acctFull=" << largePoint.accountBuilderGenesisMs << "ms"
            << " | verHot=" << largePoint.verifierHotMs << "ms"
            << " verFull=" << largePoint.verifierGenesisMs << "ms"
            << " | reloadHot=" << largePoint.reloadHotMs << "ms"
            << " reloadFull=" << largePoint.reloadFullMs << "ms\n";

  // Both boundary hashes can probe up to 64 buckets. The other reads cover
  // the marker, file headers and fixed-size edges of the five tables.
  constexpr std::uint64_t maxOpeningReads = 2 * 64 + 64;
  require(smallPoint.openingReads > 0 && smallPoint.openingReads <= maxOpeningReads &&
              largePoint.openingReads > 0 && largePoint.openingReads <= maxOpeningReads,
          "Opening the dense history exceeded the fixed index-read budget.");

  // Compare the two approaches on the same machine and workload.
  require(largePoint.accountBuilderHotMs * 5.0 < largePoint.accountBuilderGenesisMs,
          "RuntimeAccountStateBuilder hot path must be >>5x faster than full genesis replay at H=256.");
  require(largePoint.verifierHotMs * 5.0 < largePoint.verifierGenesisMs,
          "RuntimeStateVerifier hot path must be >>5x faster than full genesis replay at H=256.");
  require(largePoint.reloadHotMs * 5.0 < largePoint.reloadFullMs,
          "RuntimeStateLoader authenticated tip reload must be >>5x faster than full replay at H=256.");

  // Prove hot-path latency stays bounded / flat across 16x history growth
  // (allow generous OS jitter margin while still ruling out O(H) linear growth).
  const double maxAcctMs = std::max(5.0, smallPoint.accountBuilderHotMs * 4.0);
  const double maxVerMs = std::max(5.0, smallPoint.verifierHotMs * 4.0);
  const double maxReloadMs = std::max(25.0, smallPoint.reloadHotMs * 4.0);
  require(largePoint.accountBuilderHotMs <= maxAcctMs,
          "RuntimeAccountStateBuilder hot-path latency grew unexpectedly with history.");
  require(largePoint.verifierHotMs <= maxVerMs,
          "RuntimeStateVerifier hot-path latency grew unexpectedly with history.");
  require(largePoint.reloadHotMs <= maxReloadMs,
          "RuntimeStateLoader hot-path reload latency grew unexpectedly with history.");
}

} // namespace

int main() {
  try {
    testConsistencyAcrossRichProtocolTransactions();
    testUncommittedOverlayIncrementalDelta();
    testCrashRecoveryAndIncrementalCatchUp();
    testTamperDetectionAndControlledRecovery();
    testHistoryLengthIndependencePerformance();
    std::cout << "IncrementalStateHotPathTests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "IncrementalStateHotPathTests FAILED: " << error.what() << "\n";
    return 1;
  }
}
