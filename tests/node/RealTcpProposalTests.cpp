#include "../common/TestFramework.hpp"
#include "../common/RealTcpProposalEvidence.hpp"

#include "consensus/ProposerSchedule.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/FinalizedSlashingEvidenceAudit.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentSlashingEvidencePool.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SlashingEvidenceGossipAdmission.hpp"
#include "node/SlashingEvidenceMessages.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/consensus/BlockFinalizationPhase.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "storage/SlashingEvidenceStore.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {
using namespace nodo;
using test::require;
using Proof = consensus::ProposerEquivocationEvidence;

struct Directory {
  const std::filesystem::path path =
      std::filesystem::temp_directory_path() /
      ("nodo-proposal-" + std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count()));
  Directory() {
    require(std::filesystem::create_directory(path), "Create private test directory");
  }
  ~Directory() {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
  }
};

node::NodeRuntime reload(const node::NodeDataDirectoryConfig &directory,
                         const config::GenesisConfig &genesis,
                         const p2p::PeerInfo &peer) {
  auto result = node::RuntimeStateLoader::loadFromDataDirectory(directory, genesis, peer);
  require(result.loaded(), "Replay failed: " + result.reason());
  return result.runtime();
}

node::NodeRuntime initialize(const node::NodeDataDirectoryConfig &directory,
                            const config::GenesisConfig &genesis,
                            const p2p::PeerInfo &peer) {
  const auto result = node::NodeDataDirectory::initialize(
      directory, genesis, peer, genesis.genesisTimestamp() + 1);
  require(result.initialized(), "Initialize node data directory");
  return reload(directory, genesis, peer);
}

// Neither the equivocator nor its successor is needed for the 3-of-4 quorum.
void finalize(node::NodeRuntime &runtime, const node::NodeDataDirectoryConfig &directory,
              const std::vector<crypto::KeyPair> &keys, const std::string &offender,
              const core::Block &block) {
  const crypto::Bls12381SignatureProvider provider;
  using Step = consensus::ValidatorVoteDecision;
  for (const auto phase : {Step::PREVOTE, Step::PRECOMMIT}) {
    for (const auto &key : keys) {
      if (key.address().value() == offender) continue;
      const auto vote = crypto::Signer(key, provider).signValidatorVote(
          block.index(), block.hash(), block.previousHash(), 1, phase, block.timestamp());
      const auto result = runtime.submitConsensusVote(vote);
      require(result.accepted(), "Vote admission failed: " + result.reason());
    }
  }
  const auto result = consensus::BlockFinalizationPhase::tryFinalize(
      runtime, block, block.index(), block.hash(), block.previousHash(), 1,
      crypto::CryptoPolicy::developmentPolicy(), provider, block.timestamp() + 1, &directory);
  require(result.finalized(), "Finalization failed: " + result.reason());
}

void submitRotation(node::NodeRuntime &runtime, const crypto::KeyPair &owner,
                    const std::string &oldAddress, const crypto::KeyPair &successor) {
  const auto &genesis = runtime.config().genesisConfig();
  const auto &network = genesis.networkParameters();
  const auto time = genesis.genesisTimestamp() + 1;
  const crypto::Ed25519SignatureProvider provider;
  // The bootstrap voting position belongs to the BLS identity. Its
  // designated Ed25519 owner must create their own position before rotating.
  const auto deposit = core::TransactionBuilder::buildSignedStakeDeposit(
      core::TransactionBuildRequest(oldAddress, utils::Amount::fromRawUnits(1'000'000),
                                    utils::Amount::fromRawUnits(10'000), 1, time),
      crypto::Signer(owner, provider), network.chainId());
  const auto rotation = core::TransactionBuilder::buildSignedValidatorKeyRotation(
      core::TransactionBuildRequest(oldAddress, utils::Amount(), utils::Amount::fromRawUnits(10'000),
                                    2, time),
      successor.publicKey(), core::ValidatorMetadataId{"new-key"},
      node::ValidatorSetSchedule::activationEpoch(1), core::RotationReasonId{"routine-rotation"},
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          successor.publicKey(), successor.privateKeyForSigningOnly()),
      crypto::Signer(owner, provider), network.chainId());
  const auto &accounts = runtime.cachedAccountStateAtTip(runtime.effectiveMinimumFeeRawUnits());
  const node::TransactionAdmissionContext context(
      accounts, runtime.mempool(), runtime.stakingRegistry(), runtime.validatorRegistry(),
      runtime.governanceExecutor(), 1, genesis.genesisTimestamp());
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const auto purpose = crypto::SecurityContext::USER_TRANSACTION;
  for (const auto &tx : {deposit, rotation}) {
    const auto checked = node::TransactionAdmissionValidator::validateNetworkSubmission(
        tx, network, accounts, runtime.mempool(), policy, purpose, provider,
        runtime.effectiveMinimumFeeRawUnits(), &context);
    require(checked.accepted(), "Rotation validation failed: " + checked.reason());
    const auto admitted = runtime.mutableMempool().admitTransaction(tx, policy, purpose, time);
    require(admitted.accepted(), "Rotation admission failed: " + admitted.reason());
  }
}

node::PersistentSlashingEvidencePoolLoadResult restore(
    const node::NodeRuntime &runtime, storage::SlashingEvidenceStore &store,
    consensus::EvidencePool &pool, std::int64_t now) {
  const auto &genesis = runtime.config().genesisConfig();
  return node::PersistentSlashingEvidencePool::restore(
      pool, store, runtime.consensusRoundManager().currentState().height(), now,
      runtime.validatorSetHistory(), genesis.networkParameters().chainId(),
      genesis.deterministicId(), crypto::CryptoPolicy::developmentPolicy(),
      crypto::Bls12381SignatureProvider{}, runtime.validatorPenaltyLedger());
}

void receiveAfterRotation(const node::NodeRuntime &runtime, storage::SlashingEvidenceStore &store,
                          const Proof &proof, std::int64_t now) {
  const auto &genesis = runtime.config().genesisConfig();
  const auto &network = genesis.networkParameters();
  consensus::EvidencePool pool;
  pool.setPersistence(&store);
  node::SlashingEvidenceGossipAdmission admission;
  const auto admit = [&](const Proof &value) {
    const node::SlashingEvidenceAnnouncement announcement(
        network.networkName(), network.chainId(), "detector", value, now);
    const p2p::NetworkEnvelope envelope(
        network.networkName(), network.chainId(), network.protocolVersion(),
        p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE, "detector", now, 60,
        announcement.encode());
    return admission.admit(envelope, network.networkName(), network.chainId(),
                           genesis.deterministicId(), 2, runtime.validatorSetHistory(),
                           crypto::CryptoPolicy::developmentPolicy(),
                           crypto::Bls12381SignatureProvider{}, pool, now);
  };
  auto forged = proof.firstHeader();
  forged.signature = proof.secondHeader().signature;
  require(!admit(Proof(forged, proof.secondHeader(), now)).accepted() &&
              pool.size() == 0 && store.count() == 0, "Reject a substituted signature before storage");
  const auto result = admit(proof);
  require(result.accepted(), "Delayed proof admission failed: " + result.reason());
  require(admit(Proof(proof.secondHeader(), proof.firstHeader(), now)).duplicate() &&
              store.count() == 1 && pool.size() == 1 &&
              store.loadProposerEquivocation(proof.evidenceId()).payload() == proof.payload(),
          "Reordered headers and a different detection time must not duplicate the offense");
}

void checkPenalty(const node::NodeRuntime &runtime, const Proof &proof,
                  const std::string &successor, const core::Block &block) {
  const auto &ledger = runtime.validatorPenaltyLedger();
  const auto &validator = runtime.validatorRegistry();
  const auto &stake = runtime.stakingRegistry();
  require(runtime.blockchain().latestBlock().encode() == block.encode(),
          "Committed block and roots diverged");
  const auto audit = node::FinalizedSlashingEvidenceAudit::auditBlockEffects(
      block, ledger, validator, stake);
  require(audit.passed() && audit.evidenceCount() == 1, "Slashing audit: " + audit.reason());
  require(ledger.size() == 1 && ledger.containsEvidence(proof.evidenceId()) &&
              ledger.validatorIsTombstoned(proof.proposerAddress()) &&
              stake.currentAddressFor(proof.proposerAddress()) == successor,
          "One penalty must remain associated with the historical signing key");
  const auto *account = stake.accountFor(successor);
  const auto *entry = validator.entryForAddress(successor);
  require(account && entry && account->tombstoned() && entry->exited() &&
              account->slashedAmount().rawUnits() == 100'000,
          "The rotated stake must lose exactly ten percent and be tombstoned");
}

void verifySync(const node::NodeDataDirectoryConfig &source,
                const node::NodeDataDirectoryConfig &destination,
                const config::GenesisConfig &genesis, const p2p::PeerInfo &peer,
                const Proof &proof, const std::string &successor, const core::Block &tip) {
  const auto now = tip.timestamp() + 2;
  auto runtime = initialize(destination, genesis, peer);
  auto checkpoint = node::PersistentSyncCheckpoint::genesis(
      runtime.blockchain().latestBlock().hash(),
      node::ProtocolStateTransition::initialReplayState(genesis).stateRoot.value(), now);
  node::PersistentSyncCheckpointStore checkpoints(destination.rootPath());
  for (std::uint64_t height = 1; height <= tip.index(); ++height) {
    const auto artifact = node::FinalizedBlockArtifactCodec::readBlockArtifactFile(
        node::FinalizedBlockStore::blockFilePath(source, height));
    const auto &block = artifact.block();
    const node::PersistentBlockSyncItem item(
        height, block.hash(), block.previousHash(), block.encode(), artifact.postStateRoot(),
        now, artifact.finalizedRecord().encode());
    using Codec = node::PersistentBlockStateSyncCodec;
    const auto bytes = Codec::encodeBlockSyncBatch(
        node::PersistentBlockSyncBatch("proposal-source", height, height, {item}, now));
    const auto batch = Codec::decodeBlockSyncBatch(bytes);
    const auto sync = [&] {
      return node::PersistentBlockStateSyncApplier::importFinalizedBatch(
          checkpoint, batch, runtime, destination, &checkpoints, now);
    };
    const auto imported = sync();
    require(imported.applied(), "Batch sync failed: " + imported.reason());
    checkpoint = imported.checkpoint().value();
    require(sync().stale(), "Repeated batch must be stale");
    require(runtime.validatorPenaltyLedger().size() == (height == 1 ? 0U : 1U),
            "A stale response must never duplicate penalties");
  }
  checkPenalty(runtime, proof, successor, tip);
  checkPenalty(reload(destination, genesis, peer), proof, successor, tip);
}

void run() {
  const auto start = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch()).count() - 1;
  const auto owner = crypto::KeyPair::createDeterministicEd25519KeyPair("proposal-owner");
  std::vector<crypto::KeyPair> keys;
  std::vector<config::BootstrapValidatorConfig> validators;
  for (int i = 0; i < 4; ++i) {
    const auto name = "proposal-validator-" + std::to_string(i);
    keys.push_back(crypto::KeyPair::createDeterministicBls12381KeyPair(name));
    validators.push_back(config::BootstrapValidatorConfig::funded(keys.back(), 1, 1'000'000, name, owner.address().value()));
  }
  const auto network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis(
      network, start, validators, {config::GenesisAccountConfig(
          owner.address().value(), utils::Amount::fromRawUnits(1'000'000'000'000), 0)},
      "tcp-proposal-test");
  const auto proof = test::receiveTcpProposalEvidence(genesis, keys, owner);
  require(proof.isConflictPair() && proof.blockIndex() == 1 && proof.round() == 2 &&
              proof.encode().size() == 954, "Only two compact headers and detection time may cross this boundary");

  const Directory root;
  const node::NodeDataDirectoryConfig source(root.path / "source");
  const p2p::PeerInfo peer("proposal-source", "127.0.0.1:20937", network.protocolVersion(), 0, start);
  const auto successor = crypto::KeyPair::createDeterministicBls12381KeyPair("proposal-new-key");
  const auto successorAddress = successor.address().value();
  {
    auto runtime = initialize(source, genesis, peer);
    submitRotation(runtime, owner, proof.proposerAddress(), successor);
    const auto rotation = consensus::BlockProductionPhase::produce(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, start + 2));
    require(rotation.produced(), "Rotation block failed: " + rotation.reason());
    finalize(runtime, source, keys, proof.proposerAddress(), rotation.block());
  }
  const auto now = std::max<std::int64_t>(start + 4, proof.detectedAt() + 1);
  storage::SlashingEvidenceStore store(source.pendingSlashingEvidenceDirectoryPath());
  {
    const auto rotated = reload(source, genesis, peer);
    require(!rotated.validatorRegistry().hasValidator(proof.proposerAddress()) &&
                rotated.validatorRegistry().hasValidator(successorAddress) &&
                rotated.validatorSetHistory().setAt(1).hasValidator(proof.proposerAddress()) &&
                !rotated.validatorSetHistory().setAt(1).hasValidator(successorAddress),
            "Rotation must change the registry while preserving the historical set");
    receiveAfterRotation(rotated, store, proof, now);
  }
  auto runtime = reload(source, genesis, peer);
  consensus::EvidencePool pending;
  const auto restored = restore(runtime, store, pending, now);
  require(restored.success() && restored.loadedEvidenceCount() == 1,
          "Restore pending proof against the old signing set: " + restored.reason());
  const auto batch = consensus::PendingSlashingEvidenceBatch(
      pending.doubleVoteEvidenceBeforeHeight(2), pending.proposerEquivocationEvidenceBeforeHeight(2));
  const auto inclusion = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 0, 1, now), batch);
  require(inclusion.produced(), "Evidence-only block failed: " + inclusion.reason());
  const auto &tip = inclusion.block();
  const auto embedded = node::CanonicalSlashingTransition::proposerEquivocationEvidenceFromBlock(tip);
  require(tip.records().size() == 1 && embedded.size() == 1 &&
              embedded.front().payload() == proof.payload(), "Only the compact proof must be included");
  finalize(runtime, source, keys, proof.proposerAddress(), tip);
  checkPenalty(runtime, proof, successorAddress, tip);

  auto replayed = reload(source, genesis, peer);
  checkPenalty(replayed, proof, successorAddress, tip);
  consensus::EvidencePool cleaned;
  const auto cleanup = restore(replayed, store, cleaned, now + 1);
  require(cleanup.success() && cleanup.removedFinalizedEvidenceCount() == 1 &&
              cleaned.size() == 0 && store.count() == 0, "Prune committed proof on restart");
  const auto duplicate = consensus::BlockProductionPhase::produce(
      replayed, node::RuntimeBlockPipelineConfig(10, 0, 1, now + 2), batch);
  require(!duplicate.produced() && duplicate.reason().find("already finalized") != std::string::npos,
          "Committed proof must not be re-included: " + duplicate.reason());
  checkPenalty(replayed, proof, successorAddress, tip);

  verifySync(source, node::NodeDataDirectoryConfig(root.path / "batch"),
             genesis, peer, proof, successorAddress, tip);
  const node::NodeDataDirectoryConfig observer(root.path / "observer");
  test::syncTcpProposalEvidence(genesis, source, observer, tip.index());
  checkPenalty(reload(observer, genesis, peer), proof, successorAddress, tip);
}
} // namespace

int main() {
  try {
    run();
    std::cout << "Real TCP compact proposal evidence tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Real TCP compact proposal evidence tests failed: " << error.what() << '\n';
    return 1;
  }
}
