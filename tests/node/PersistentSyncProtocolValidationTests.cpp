#include "../common/FundedProtocolFixture.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
using namespace nodo;
using namespace nodo::node;
namespace funded = test::fundedProtocol;
constexpr auto kTimestamp = funded::timestamp;

// Canonical 32-byte hashes with wrong economic values.
static const nodo::crypto::Hash256 kWrongStateRoot =
    nodo::crypto::Hash256::parseHex(
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
static const nodo::crypto::Hash256 kWrongReceiptsRoot =
    nodo::crypto::Hash256::parseHex(
        "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe");

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

consensus::FinalizedBlockRecord
buildFinalizedRecord(const core::Block &block,
                     const crypto::KeyPair &validatorKp,
                     const core::ValidatorRegistry &registry,
                     std::int64_t voteTime) {
  constexpr std::uint64_t kRound = 1;
  const crypto::Bls12381SignatureProvider blsProvider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const std::string address =
      crypto::AddressDerivation::deriveFromPublicKey(validatorKp.publicKey())
          .value();

  const consensus::ValidatorVoteRecord vote =
      consensus::ValidatorVoteRecord::createVote(
          address, validatorKp.publicKey(),
          validatorKp.privateKeyForSigningOnly(), block.index(), block.hash(),
          block.previousHash(), kRound,
          consensus::ValidatorVoteDecision::PRECOMMIT,
          voteTime, blsProvider);

  const consensus::QuorumCertificateBuildResult qcResult =
      consensus::QuorumCertificateBuilder::buildFromVotes(
          block.index(), block.hash(), block.previousHash(), kRound, {vote},
          registry, policy, blsProvider);

  requireCondition(qcResult.certified(),
                   "QC build failed: " + qcResult.reason());

  return consensus::FinalizedBlockRecord(block.index(), block.hash(),
                                         block.previousHash(), kRound,
                                         block.timestamp(), qcResult.certificate());
}

PersistentSyncApplyResult applyOne(core::Blockchain &chain, const core::Block &block,
                                   std::string bytes, std::string proof) {
  const auto genesis = ProtocolStateTransition::initialReplayState(funded::genesis());
  const auto checkpoint = PersistentSyncCheckpoint::genesis(
      chain.tipHash(), genesis.stateRoot.value(), kTimestamp);
  const PersistentBlockSyncItem item(
      block.index(), block.hash(), block.previousHash(), std::move(bytes),
      block.stateRoot().value(), kTimestamp + 1, std::move(proof));
  const PersistentBlockSyncBatch batch("peer-a", 1, 1, {item}, kTimestamp + 2);
  return PersistentBlockStateSyncApplier::applyValidatedBatch(
      checkpoint, batch, chain, funded::base().validatorRegistry(),
      crypto::CryptoPolicy::developmentPolicy(), crypto::Bls12381SignatureProvider{},
      funded::context, kTimestamp + 3);
}

std::string proofFor(const core::Block &block) {
  return buildFinalizedRecord(block, funded::validator(), funded::base().validatorRegistry(),
                              block.timestamp()).encode();
}

void testRejectsIncorrectCommitment(bool state) {
  auto chain = funded::base().blockchain();
  const auto good = funded::committed(chain);
  const core::Block bad(good.index(), good.parent(), good.records(), good.timestamp(),
                        state ? kWrongStateRoot : *good.stateRoot(),
                        state ? *good.receiptsRoot() : kWrongReceiptsRoot,
                        good.resources());

  // Supply a genuine QC over this exact hash so rejection has to reach
  // execution and compare the selected root at the offending height.
  const auto result = applyOne(chain, bad, bad.encode(), proofFor(bad));
  requireCondition(!result.applied() && result.status() == PersistentSyncApplyStatus::REJECTED,
                   "A certified incorrect commitment must be rejected.");
  requireCondition(result.reason().find("height 1") != std::string::npos &&
                       result.reason().find(state ? "State root mismatch" : "Receipts root mismatch")
                           != std::string::npos,
                   "Expected root mismatch at height 1. " + result.reason());
  requireCondition(!result.checkpoint() && chain.size() == 1 && chain.tipHash() == good.previousHash(),
                   "Persistent sync advanced past a rejected block.");
}

void testApplyValidatedBatchRejectsNonCanonicalRoots() {
  auto chain = funded::base().blockchain();
  const auto block = funded::committed(chain);
  const auto proof = proofFor(block);
  for (const auto &root : {*block.stateRoot(), *block.receiptsRoot()}) {
    auto bytes = block.encode();
    const auto offset = bytes.find(root.toBytes());
    requireCondition(offset != std::string::npos, "Missing raw root in serialized block.");
    bytes.replace(offset, crypto::Hash256::SIZE, "DRAFT_ROOT");
    const auto result = applyOne(chain, block, std::move(bytes), proof);
    requireCondition(!result.applied() && !result.checkpoint() && chain.size() == 1,
                     "Batch with non-canonical root advanced sync.");
  }
}

void testApplyValidatedBatchAcceptsBlockWithCorrectRoots() {
  auto blockchain = funded::base().blockchain();
  const auto goodBlock = funded::committed(blockchain);
  const auto early = buildFinalizedRecord(goodBlock, funded::validator(),
      funded::base().validatorRegistry(), goodBlock.timestamp() - 1);
  const auto rejected = applyOne(blockchain, goodBlock, goodBlock.encode(), early.encode());
  requireCondition(!rejected.applied() && !rejected.checkpoint() && blockchain.size() == 1,
                   "A QC predating the block must not advance sync.");

  const auto result = applyOne(blockchain, goodBlock, goodBlock.encode(), proofFor(goodBlock));
  requireCondition(result.applied(),
                   "Batch with correct roots and valid QC must be accepted. " + result.reason());
  requireCondition(result.checkpoint().has_value(),
                   "Accepted batch must return an advanced checkpoint.");
  requireCondition(result.checkpoint()->finalizedHeight() == 1,
                   "Advanced checkpoint must be at height 1.");
  requireCondition(
      blockchain.size() == 2U,
      "Blockchain must grow by one after successful persistent sync.");
}

void testProtocolCommitmentRejectsItemsWithoutFinalizedRecord() {
  auto chain = funded::base().blockchain();
  const auto block = funded::committed(chain);
  const auto result = applyOne(chain, block, block.encode(), {});
  requireCondition(!result.applied() && !result.checkpoint() && chain.size() == 1 &&
                       result.reason().find("FinalizedBlockRecord") != std::string::npos,
                   "Expected a missing finality proof. " + result.reason());
}

constexpr auto kImportGenesisTimestamp = funded::timestamp;
struct ImportRuntimeFixture {
  NodeRuntime runtime;
  core::Block canonicalBlock;
};

// Runtime whose canonical chain already contains a block at height 1 — the
// position of a node whose tip advanced while a sync response was in flight.
ImportRuntimeFixture importRuntimeWithCanonicalBlock() {
  const auto &genesis = funded::genesis();
  const p2p::PeerInfo peer("psync-import-node", "127.0.0.1:39111",
                           genesis.networkParameters().protocolVersion(), 0, kImportGenesisTimestamp);
  const NodeRuntimeStartResult started =
      NodeRuntimeFactory::startFromGenesis(NodeRuntimeConfig(genesis, peer, 8));
  requireCondition(started.started(),
                   "Import fixture runtime failed to start: " +
                       started.reason());

  auto runtime = started.runtime();
  const auto draft = funded::draft(runtime.blockchain());
  const auto tx = core::Transaction::decode(draft.records().front().payload());
  const auto admitted = runtime.mutableMempool().admitTransaction(
      tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
      draft.timestamp());
  requireCondition(admitted.accepted(), admitted.reason());
  const crypto::Bls12381SignatureProvider bls;
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, {1, 1, 1, draft.timestamp()}, crypto::Signer(funded::validator(), bls));
  requireCondition(result.finalized(), result.reason());
  return {std::move(runtime), result.block()};
}

PersistentSyncCheckpoint checkpointAtTip(const NodeRuntime &runtime) {
  const core::Block &tip = runtime.blockchain().latestBlock();
  return PersistentSyncCheckpoint(
      PersistentSyncCheckpoint::SCHEMA_VERSION, tip.index(), tip.hash(),
      tip.stateRoot().value(),
      PersistentSyncStatus::IDLE, "psync-import-node",
      kImportGenesisTimestamp + 30);
}

void testImportFinalizedBatchReportsStaleBatchInsteadOfFailure() {
  ImportRuntimeFixture fixture = importRuntimeWithCanonicalBlock();
  const PersistentSyncCheckpoint checkpoint = checkpointAtTip(fixture.runtime);

  // The batch re-delivers exactly the block the node already finalized.
  const PersistentBlockSyncItem item(
      1, fixture.canonicalBlock.hash(), fixture.canonicalBlock.previousHash(),
      fixture.canonicalBlock.encode(), *fixture.canonicalBlock.stateRoot(),
      kImportGenesisTimestamp + 21);
  const PersistentBlockSyncBatch batch("peer-a", 1, 1, {item},
                                       kImportGenesisTimestamp + 22);
  const NodeDataDirectoryConfig directory(
      std::filesystem::temp_directory_path() / "nodo-psync-import-stale");

  const PersistentSyncApplyResult result =
      PersistentBlockStateSyncApplier::importFinalizedBatch(
          checkpoint, batch, fixture.runtime, directory, nullptr,
          kImportGenesisTimestamp + 40);

  requireCondition(result.status() == PersistentSyncApplyStatus::STALE,
                   "A batch entirely behind the local tip must be STALE, "
                   "got: " +
                       result.serialize());
  requireCondition(!result.checkpoint().has_value(),
                   "A stale batch must not advance the checkpoint.");
  requireCondition(fixture.runtime.blockchain().size() == 2U,
                   "A stale batch must not mutate the local chain.");
}

void testImportFinalizedBatchRejectsOverlapDisagreeingWithLocalChain() {
  ImportRuntimeFixture fixture = importRuntimeWithCanonicalBlock();
  const PersistentSyncCheckpoint checkpoint = checkpointAtTip(fixture.runtime);

  // Same height as the local block, different block hash: the peer is on a
  // different chain, so the batch must be rejected — never treated as stale.
  const PersistentBlockSyncItem item(
      1, kWrongReceiptsRoot, fixture.canonicalBlock.previousHash(),
      fixture.canonicalBlock.encode(), *fixture.canonicalBlock.stateRoot(),
      kImportGenesisTimestamp + 21);
  const PersistentBlockSyncBatch batch("peer-a", 1, 1, {item},
                                       kImportGenesisTimestamp + 22);
  const NodeDataDirectoryConfig directory(
      std::filesystem::temp_directory_path() / "nodo-psync-import-disagree");

  const PersistentSyncApplyResult result =
      PersistentBlockStateSyncApplier::importFinalizedBatch(
          checkpoint, batch, fixture.runtime, directory, nullptr,
          kImportGenesisTimestamp + 40);

  requireCondition(result.status() == PersistentSyncApplyStatus::REJECTED,
                   "An overlapping batch that disagrees with the local chain "
                   "must be rejected.");
  requireCondition(result.reason().find("disagrees") != std::string::npos,
                   "Rejection reason must name the chain disagreement, got: " +
                       result.reason());
}

void testImportFinalizedBatchRejectsBatchStartingPastLocalTip() {
  ImportRuntimeFixture fixture = importRuntimeWithCanonicalBlock();
  const PersistentSyncCheckpoint checkpoint = checkpointAtTip(fixture.runtime);

  // fromHeight 3 with a local tip at height 1 leaves a gap at height 2.
  const PersistentBlockSyncItem item(
      3, fixture.canonicalBlock.hash(), fixture.canonicalBlock.previousHash(),
      fixture.canonicalBlock.encode(), *fixture.canonicalBlock.stateRoot(),
      kImportGenesisTimestamp + 21);
  const PersistentBlockSyncBatch batch("peer-a", 3, 3, {item},
                                       kImportGenesisTimestamp + 22);
  const NodeDataDirectoryConfig directory(
      std::filesystem::temp_directory_path() / "nodo-psync-import-gap");

  const PersistentSyncApplyResult result =
      PersistentBlockStateSyncApplier::importFinalizedBatch(
          checkpoint, batch, fixture.runtime, directory, nullptr,
          kImportGenesisTimestamp + 40);

  requireCondition(result.status() == PersistentSyncApplyStatus::REJECTED,
                   "A batch starting past the local tip must be rejected.");
  requireCondition(
      result.reason().find("starts at height 3") != std::string::npos,
      "Rejection reason must name the gap boundary, got: " + result.reason());
}

} // namespace

int main() {
  try {
    testRejectsIncorrectCommitment(true);
    testRejectsIncorrectCommitment(false);
    testApplyValidatedBatchRejectsNonCanonicalRoots();
    testApplyValidatedBatchAcceptsBlockWithCorrectRoots();
    testProtocolCommitmentRejectsItemsWithoutFinalizedRecord();
    testImportFinalizedBatchReportsStaleBatchInsteadOfFailure();
    testImportFinalizedBatchRejectsOverlapDisagreeingWithLocalChain();
    testImportFinalizedBatchRejectsBatchStartingPastLocalTip();

    std::cout << "PersistentSync protocol validation tests passed.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "FAILED: " << e.what() << '\n';
    return 1;
  }
}
