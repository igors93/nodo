#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "config/GenesisRegistry.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "core/Block.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/FastSyncSnapshotService.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/FastSyncSnapshotVerifier.hpp"
#include "node/ProtocolExecutionStateParser.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "storage/PersistentChainStore.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>

using namespace nodo::node;
using namespace nodo::core;
using namespace nodo::config;
using namespace nodo::crypto;
using namespace nodo::p2p;

namespace {

constexpr std::int64_t kTimestamp = 1700000000LL;
using nodo::test::require;

KeyPair validatorKey() {
  return KeyPair::createDeterministicBls12381KeyPair("fastsync-validator");
}

KeyPair userKey() {
  return KeyPair::createDeterministicEd25519KeyPair("fastsync-user");
}

Signer validatorSigner() {
  static const Bls12381SignatureProvider provider;
  return Signer(validatorKey(), provider);
}

Signer userSigner() {
  static const Ed25519SignatureProvider provider;
  return Signer(userKey(), provider);
}

GenesisConfig genesisConfig() {
  return GenesisConfig(
      NetworkParameters::developmentLocal(), kTimestamp,
      {BootstrapValidatorConfig::funded(validatorKey(), 1, 1'000'000,
                                "fastsync-validator",
                                userKey().address().value())},
      {GenesisAccountConfig(userKey().address().value(),
                            nodo::utils::Amount::fromRawUnits(1000000000000),
                            0)},
      "fastsync-genesis");
}

std::string validatorAddress() { return validatorKey().address().value(); }

void admitTransaction(NodeRuntime &runtime, const Transaction &tx,
                      std::int64_t timestamp) {
  auto result = runtime.mutableMempool().admitTransaction(
      tx, CryptoPolicy::developmentPolicy(), SecurityContext::USER_TRANSACTION,
      timestamp);
  require(result.accepted(),
          "Transaction must enter the mempool: " + result.reason());
}

void admit(NodeRuntime &runtime, std::uint64_t nonce, std::int64_t timestamp) {
  Transaction tx = TransactionBuilder::buildSignedTransfer(
      TransactionBuildRequest(
          "some-recipient", nodo::utils::Amount::fromRawUnits(1000),
          nodo::utils::Amount::fromRawUnits(10'000), nonce, timestamp),
      userSigner(), genesisConfig().networkParameters().chainId());
  admitTransaction(runtime, tx, timestamp);
}

void admitStakeDeposit(NodeRuntime &runtime, std::uint64_t nonce,
                       std::int64_t timestamp) {
  Transaction tx = TransactionBuilder::buildSignedStakeDeposit(
      TransactionBuildRequest(
          validatorAddress(), nodo::utils::Amount::fromRawUnits(5000000),
          nodo::utils::Amount::fromRawUnits(10'000), nonce, timestamp),
      userSigner(), genesisConfig().networkParameters().chainId());
  admitTransaction(runtime, tx, timestamp);
}

// Keep the proposal active through the snapshot so that its vote is present.
std::string admitGovernanceProposal(NodeRuntime &runtime, std::uint64_t nonce,
                                    std::int64_t timestamp) {
  Transaction tx = TransactionBuilder::buildSignedGovernanceProposal(
      GovernanceProposalPayload::parameterChange(
          nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 250, /*effectiveHeight=*/500,
          /*votingStartDelayBlocks=*/0, /*votingPeriodBlocks=*/1000)
          .encode(),
      nodo::utils::Amount::fromRawUnits(10'000), nonce, timestamp, userSigner(),
      genesisConfig().networkParameters().chainId());
  admitTransaction(runtime, tx, timestamp);
  return tx.id().toHex();
}

void admitGovernanceVote(NodeRuntime &runtime, const std::string &proposalId,
                         std::uint64_t nonce, std::int64_t timestamp) {
  const GovernanceVotePayload votePayload(nodo::crypto::Hash256::parseHex(proposalId), validatorAddress(),
                                          GovernanceVoteChoice::YES);
  Transaction tx = TransactionBuilder::buildSignedGovernanceVote(
      nodo::crypto::Hash256::parseHex(proposalId), votePayload, nodo::utils::Amount::fromRawUnits(10'000), nonce,
      timestamp, userSigner(), genesisConfig().networkParameters().chainId());
  admitTransaction(runtime, tx, timestamp);
}

NodeRuntime startRuntime() {
  const auto started = NodeRuntimeFactory::startFromGenesis(NodeRuntimeConfig(
      genesisConfig(),
      PeerInfo("local", "127.0.0.1:29996", "nodo/test", 0, kTimestamp), 16));
  require(started.started(), "Runtime must start from genesis.");
  return started.runtime();
}

void produceBlock(NodeRuntime &runtime, std::int64_t timestamp,
                  const NodeDataDirectoryConfig &directoryConfig) {
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, RuntimeBlockPipelineConfig(10, 1, 1, timestamp),
      validatorSigner(), &directoryConfig);
  require(result.finalized(), "Block must finalize: " + result.reason());
}

// Include the complete target tree so an unexpected index, artifact or
// checkpoint write is visible even when the published tip stays unchanged.
std::map<std::filesystem::path, std::string>
directoryContents(const std::filesystem::path &root) {
  std::map<std::filesystem::path, std::string> contents;
  for (const auto &entry : std::filesystem::recursive_directory_iterator(root)) {
    const auto key = entry.path().lexically_relative(root);
    if (entry.is_directory()) {
      contents.emplace(key, "directory");
      continue;
    }
    require(entry.is_regular_file(), "Unexpected target directory entry");
    std::ifstream input(entry.path(), std::ios::binary);
    require(input.good(), "Cannot read " + entry.path().string());
    std::string bytes(std::istreambuf_iterator<char>{input}, {});
    require(!input.bad(), "Error reading " + entry.path().string());
    contents.emplace(key, "file:" + bytes);
  }
  return contents;
}

} // namespace

int main() {
  try {
    std::filesystem::path dirSource =
        std::filesystem::temp_directory_path() / "nodo-fast-sync-source";
    std::filesystem::path dirTarget =
        std::filesystem::temp_directory_path() / "nodo-fast-sync-target";
    std::filesystem::remove_all(dirSource);
    std::filesystem::remove_all(dirTarget);

    NodeDataDirectoryConfig sourceConfig(dirSource);
    NodeDataDirectoryConfig targetConfig(dirTarget);
    auto sourceInit = NodeDataDirectory::initialize(
        sourceConfig, genesisConfig(),
        PeerInfo("local_source", "127.0.0.1:29996", "nodo/test", 0, kTimestamp),
        kTimestamp);
    require(sourceInit.success(),
            "Source node directory init failed: " + sourceInit.reason());

    auto targetInit = NodeDataDirectory::initialize(
        targetConfig, genesisConfig(),
        PeerInfo("local_target", "127.0.0.1:29997", "nodo/test", 0, kTimestamp),
        kTimestamp);
    require(targetInit.success(),
            "Target node directory init failed: " + targetInit.reason());

    // Build a genuine snapshot with a deposit, an active proposal and a vote.
    NodeRuntime sourceNode = startRuntime();
    admitStakeDeposit(sourceNode, 1, kTimestamp + 1);
    const std::string proposalId =
        admitGovernanceProposal(sourceNode, 2, kTimestamp + 1);
    produceBlock(sourceNode, kTimestamp + 2, sourceConfig);
    admitGovernanceVote(sourceNode, proposalId, 3, kTimestamp + 3);
    produceBlock(sourceNode, kTimestamp + 4, sourceConfig);

    require(sourceNode.governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
                GovernanceProposalStatus::ACTIVE,
            "Fixture proposal must still be open for voting at snapshot "
            "time.");
    require(!sourceNode.governanceExecutor().proposalSnapshot(
                 Hash256::parseHex(proposalId)).votes.empty() &&
                sourceNode.stakingRegistry().activeStakeFor(validatorAddress()).rawUnits() > 0,
            "The source must contain a vote and an active stake");

    const FastSyncSnapshot snapshot =
        FastSyncSnapshotService::buildSnapshot(sourceNode, kTimestamp + 4);
    require(snapshot.isValid(), "Snapshot must be valid");
    require(snapshot.blockHeight() == 2, "Snapshot height should be 2");

    PersistentSyncCheckpointStore checkpoints(dirTarget);
    require(!checkpoints.exists(), "Unexpected initial sync checkpoint");
    const FastSyncSnapshotStore store(targetConfig.fastSyncSnapshotsDirectoryPath());
    require(FastSyncSnapshotService::persistSnapshot(targetConfig, snapshot),
            "Failed to save snapshot to target cache");

    const PersistentSnapshotSyncManifest manifest(
        "source-peer", snapshot.blockHeight(), snapshot.blockHash(),
        snapshot.stateRoot(), snapshot.digest(), snapshot.createdAt());

    // Matching bytes and commitments establish consistency but grant no
    // authority to advance the local chain to the advertised height.
    const auto payload = store.load(2).value();
    const auto verified = FastSyncSnapshotVerifier::verifyAgainstManifest(
        payload, genesisConfig(), manifest);
    require(verified.accepted() && payload.encode() == snapshot.encode() &&
                payload.blockHash() == sourceNode.blockchain().tipHash() &&
                payload.stateRoot() == sourceNode.blockchain().tipStateRoot(),
            "Stored snapshot must match the finalized source: " + verified.reason());
    const auto domains = ProtocolExecutionStateParser::parse(payload.protocolDomains());
    require(domains.governance.encode() == sourceNode.governanceExecutor().encode() &&
                domains.staking.encode() == sourceNode.stakingRegistry().encode(),
            "Snapshot must preserve all governance, vote and staking data");

    require(!checkpoints.exists(), "Caching and verifying a snapshot created a sync checkpoint");

    const auto loaded = RuntimeStateLoader::loadFromDataDirectory(
        targetConfig, genesisConfig(),
        PeerInfo("local_target", "127.0.0.1:29997", "nodo/test", 0, kTimestamp));
    require(loaded.loaded(), "Target reload failed: " + loaded.reason());
    NodeRuntime targetNode = loaded.runtime();
    const auto history = targetNode.persistentChainStore();
    require(history && targetNode.isDiskBacked(), "Expected a persistent target.");
    const auto initial = ProtocolStateTransition::buildPersistedTipState(targetNode);
    require(initial.height == 0, "Target node must start at genesis");
    const auto localCheckpoint = PersistentSyncCheckpoint::genesis(
        initial.blockHash, initial.stateRoot, kTimestamp);
    require(checkpoints.save(localCheckpoint).isSaved(), "Failed to persist initial checkpoint");
    require(FastSyncSnapshotService::persistSnapshot(targetConfig, snapshot),
            "Failed to refresh snapshot cache");
    const auto cached = checkpoints.read();
    require(cached.loaded() && cached.checkpoint().serialize() == localCheckpoint.serialize(),
            "Refreshing the local snapshot cache advanced the existing sync checkpoint");

    ChainStatusMessage remoteStatus(
        "localnet", genesisConfig().networkParameters().chainId(), "1.0", 2,
        snapshot.blockHash(), 2, snapshot.blockHash());
    PersistentSyncPlan plan =
        PersistentBlockStateSyncPlanner::planFromRemoteStatus(
            localCheckpoint, remoteStatus, "target-peer", "source-peer", 100,
            kTimestamp + 2);
    require(plan.status() == PersistentSyncPlanStatus::REQUEST_BLOCKS,
            "Planner should request blocks when gap is small");

    const auto originalRound = targetNode.consensusRoundManager().currentState().serialize();
    const auto originalSets = targetNode.validatorSetHistory().serialize();
    const auto expectUnchanged = [&](const PersistentSnapshotSyncManifest &candidate) {
      const auto before = directoryContents(dirTarget);
      const auto result = PersistentBlockStateSyncApplier::importSnapshot(
          localCheckpoint, candidate, targetNode, targetConfig, &checkpoints, kTimestamp + 5);
      require(result.status() == PersistentSyncApplyStatus::REJECTED &&
                  !result.checkpoint() && !result.reason().empty(),
              "A manifest must never authorize a chain or sync checkpoint update");
      require(directoryContents(dirTarget) == before,
              "Rejected snapshot changed files in the target data directory");
      const auto saved = checkpoints.read();
      require(saved.loaded() && saved.checkpoint().serialize() == localCheckpoint.serialize(),
              "Rejected snapshot advanced the durable sync checkpoint");
      const auto &chain = targetNode.blockchain();
      require(targetNode.isDiskBacked() && targetNode.persistentChainStore() == history &&
                  chain.size() == 1 && chain.tipHeight() == 0 && !chain.checkpointHeader() &&
                  chain.tipHash() == initial.blockHash && !chain.blockByHeight(2) &&
                  history->storedBlockCount() == 1 &&
                  history->loadBlockByHeight(0).value().hash() == initial.blockHash &&
                  !history->loadBlockByHeight(2) && !history->loadStateRoot(2),
              "Rejected snapshot must leave the genesis chain and its store intact");
      require(ProtocolStateTransition::buildPersistedTipState(targetNode).encode() == initial.encode() &&
                  targetNode.finalizationRegistry().size() == 0 &&
                  targetNode.consensusRoundManager().currentState().serialize() == originalRound &&
                  targetNode.validatorSetHistory().serialize() == originalSets,
              "Rejected snapshot changed protocol state, finality or consensus");
    };
    expectUnchanged(manifest);
    const PersistentSnapshotSyncManifest boundaryManifest(
        "source-peer", NODO_VALIDATOR_EPOCH_BLOCKS, snapshot.blockHash(),
        snapshot.stateRoot(), snapshot.digest(), snapshot.createdAt());
    expectUnchanged(boundaryManifest);
    const PersistentSnapshotSyncManifest invalidManifest(
        "source-peer", snapshot.blockHeight(), snapshot.blockHash(),
        snapshot.stateRoot(), nodo::test::testHash("invalid_digest"), snapshot.createdAt());
    require(FastSyncSnapshotVerifier::verifyAgainstManifest(
                payload, genesisConfig(), invalidManifest).status() ==
                FastSyncSnapshotVerificationStatus::DIGEST_MISMATCH,
            "Corrupt manifest must fail the independent payload check");
    expectUnchanged(invalidManifest);
    expectUnchanged(PersistentSnapshotSyncManifest{});

    // An unavailable publication path must also remain untouched.
    const auto targetPath = targetConfig.runtimeSnapshotPath();
    const auto saved = dirTarget / "saved-runtime";
    std::filesystem::rename(targetPath, saved);
    std::filesystem::create_directory(targetPath);
    expectUnchanged(manifest);
    std::filesystem::remove(targetPath);
    std::filesystem::rename(saved, targetPath);

    // The target can still advance from genesis by checking every block and QC.
    admit(sourceNode, 4, kTimestamp + 6);
    produceBlock(sourceNode, kTimestamp + 7, sourceConfig);
    auto cursor = localCheckpoint;
    for (std::uint64_t h = 1; h <= 3; ++h) {
      const auto block = sourceNode.blockchain().blockByHeight(h).value();
      const auto record = sourceNode.finalizationRegistry().findRecordForHeight(h).value();
      const PersistentBlockSyncItem item(
          h, block.hash(), block.previousHash(), block.encode(),
          block.stateRoot().value(), kTimestamp + 7, record.encode());
      const PersistentBlockSyncBatch batch("source-peer", h, h, {item}, kTimestamp + 7);
      const auto result = PersistentBlockStateSyncApplier::importFinalizedBatch(
          cursor, batch, targetNode, targetConfig, &checkpoints, kTimestamp + 8);
      require(result.applied(), "Finalized sync failed: " + result.reason());
      cursor = result.checkpoint().value();
      require(cursor.finalizedHeight() == h && targetNode.blockchain().tipHash() == block.hash() &&
                  history->loadBlockByHeight(h).value().hash() == block.hash() &&
                  history->loadSupplyDelta(h) && !targetNode.blockchain().checkpointHeader() &&
                  targetNode.storageMemoryStats().uncommittedStateRoots == 0 &&
                  targetNode.storageMemoryStats().uncommittedSupplyDeltas == 0,
              "Finalized sync must persist each real block at its original height");
      if (h == snapshot.blockHeight()) {
        require(FastSyncSnapshotService::buildSnapshot(targetNode, snapshot.createdAt()).encode() ==
                    snapshot.encode(),
                "Verified block replay must reconstruct the same complete snapshot");
      }
    }

    std::filesystem::remove_all(dirSource);
    std::filesystem::remove_all(dirTarget);

    std::cout << "Fast sync import tests passed successfully!\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Test failed: " << e.what() << "\n";
    return 1;
  }
}
