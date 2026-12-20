#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/BlockStateTransitionValidator.hpp"
#include "core/StateTransitionEngine.hpp"
#include "core/BlockCapacity.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/LocalArtifactImportService.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeMonetaryValidation.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "node/consensus/DurableVote.hpp"
#include "p2p/LoopbackTransport.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
namespace fs = std::filesystem;

constexpr std::size_t limit = 2;
constexpr std::int64_t genesisTime = 1'900'000'000;
constexpr std::int64_t timeOfBlock = genesisTime + 10;
constexpr std::int64_t now = timeOfBlock + 5;

struct Scratch {
  fs::path path = fs::temp_directory_path() /
                  ("nodo-capacity-" + std::to_string(
                      std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(path), "Cannot reserve capacity test directory"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
  }
};

// Count actual requests for BLS signatures, including a signature discarded
// by a later validation failure.
struct SigningProbe final : crypto::SignatureProvider {
  crypto::Bls12381SignatureProvider bls;
  mutable unsigned calls = 0;

  crypto::CryptoAlgorithm algorithm() const override { return bls.algorithm(); }
  crypto::Signature sign(const std::string &message, const crypto::PublicKey &key,
                         const crypto::PrivateKey &secret,
                         crypto::SigningDomain domain) const override {
    ++calls;
    return bls.sign(message, key, secret, domain);
  }
  crypto::SignatureVerificationResult verify(
      const std::string &message, const crypto::Signature &signature) const override {
    return bls.verify(message, signature);
  }
};

crypto::KeyPair validator() {
  return crypto::KeyPair::createDeterministicBls12381KeyPair("capacity-validator");
}

NodeRuntime start(std::size_t maximum, std::size_t count,
                  const std::vector<crypto::KeyPair> &otherValidators = {}) {
  const config::NetworkParameters network(config::NetworkParameterValues{
      .chainId = "nodo-localnet-1",
      .networkName = "localnet",
      .protocolVersion = config::kProtocolVersion,
      .epochDurationSeconds = 60,
      .minimumValidatorCount = 1,
      .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3,
      .maxTransactionsPerBlock = maximum,
      .maxPeerCount = 16});
  const auto user = test::consensusTestUserKey("capacity-user");
  std::vector<config::BootstrapValidatorConfig> validators;
  // The first key alone can certify a block even in the evidence fixture.
  validators.push_back(config::BootstrapValidatorConfig::funded(validator(), 1, 100'000'000, "capacity"));
  for (const auto &key : otherValidators) {
    validators.push_back(config::BootstrapValidatorConfig::funded(key, 1, 1'000'000, "offender-" + std::to_string(validators.size())));
  }
  const config::GenesisConfig genesis(
      network, genesisTime, validators, {test::fundedConsensusTestAccount(user)}, "capacity");
  const p2p::PeerInfo peer("capacity-peer", "127.0.0.1:19707", config::kProtocolVersion,
                           0, genesisTime);
  const auto started = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
  require(started.started(), started.reason());
  auto runtime = started.runtime();
  for (std::size_t i = 1; i <= count; ++i) {
    test::admitConsensusTestTransfer(runtime, user, i, genesisTime + 1);
  }
  return runtime;
}

consensus::FinalizedBlockRecord certify(const NodeRuntime &target, const core::Block &block) {
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Signer signer(validator(), bls);
  const auto &set = target.validatorSetHistory().setAt(block.index());
  const auto vote = signer.signValidatorVote(
      block.index(), block.hash(), block.previousHash(), 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, block.timestamp() + 1);
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), 1, {vote}, set, policy, bls);
  require(qc.certified(), qc.reason());
  const consensus::FinalizedBlockRecord record(
      block.index(), block.hash(), block.previousHash(), 1, block.timestamp() + 2,
      qc.certificate());
  require(record.verify(set, policy, bls), "Fixture QC failed verification");
  return record;
}

// Build the reference transaction list with one extra slot. The monetary
// ledger commits the genesis ID, so both roots must be re-executed against
// the receiving chain. Only the fixture executor gets the larger capacity.
RuntimeBlockPipelineResult certifiedFixture(const NodeRuntime &target, std::size_t count,
    std::optional<core::BlockResources> resources = {}) {
  auto source = start(limit + 1, count);
  const crypto::Bls12381SignatureProvider bls;
  const auto r = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      source, {limit + 1, 1, 1, timeOfBlock}, crypto::Signer(validator(), bls));
  require(r.finalized() && r.block().records().size() == count,
          "Reference production failed: " + r.reason());
  const auto &genesis = target.config().genesisConfig();
  const auto initial = ProtocolStateTransition::initialReplayState(genesis);
  const auto tracker = std::make_shared<ProtocolExecutionState>(initial.execution);
  const auto network = source.config().genesisConfig().networkParameters();
  const auto factory = makeProtocolDomainExecutorFactory(
      initial.execution, initial.validatorSetHistory, network, genesis.deterministicId(), tracker);
  const core::StateTransitionPreviewContext context(
      0, initial.accounts, false, true, "", now, network.chainId(), network.networkName(),
      encodeChangedDomains(*tracker), {}, factory, true, r.block().resources().baseFeePerUnit);
  const core::Block draft(1, target.blockchain().tipHash(), r.block().records(), timeOfBlock);
  const auto preview = core::StateTransitionEngine::executeBlock(draft, context);
  require(preview.accepted(), "Reference execution failed: " + preview.reason());
  const core::Block block(1, target.blockchain().tipHash(), r.block().records(),
                          timeOfBlock, preview.stateRoot(), preview.receiptsRoot(),
                          resources.value_or(preview.resources()));
  const auto record = certify(target, block);
  const auto money = RuntimeMonetaryValidation::validateFirstBlockCandidate(
      genesis, block, r.feeEconomicBalance().burnAmount(), tracker->burns);
  require(money.isAccepted(), money.reason());
  return RuntimeBlockPipelineResult::finalized(
      block, record.quorumCertificate(), record, r.finalizedTransactionIds(), preview.stateRoot(),
      r.totalFee(), r.rewardDistributions(), r.lockedStakePositions(), r.securityScoreRecords(),
      r.securityCheckpoints(), r.validatorRiskAssessments(), r.validatorContainmentDecisions(),
      r.validatorNetworkPolicies(), r.monetaryFirewallAudit(), r.genesisTreasurySnapshot(),
      r.protectionRewardBudget(), r.protectionRewardGrants(), r.protectionWorkRecords(),
      r.protectionRewardSummary(), r.protectionRewardSettlements(), r.inflationEpochSnapshot(),
      r.mintAuthorizationRecord(), r.supplyExpansionRecord(), r.feeEconomicBalance(),
      r.feeBurnRecord(), r.treasuryFeeRecord(), r.slashingEvidenceRecords(),
      r.slashingPreparationRecords(), r.slashingEvidenceSummary(),
      r.cryptographicSlashingEvidenceRecords(), r.stakePenaltyRecords(),
      r.cryptographicSlashingSummary(), r.governancePolicySnapshot(), r.governanceActionGuards(),
      r.governanceSummary(), money.supplyDelta(), r.treasuryExecutionEvidence());
}

void checkOutcome(const std::string &path, bool accepted, bool expected,
                  const std::string &reason) {
  require(accepted == expected && (accepted || reason.find("Block capacity") != std::string::npos),
          path + " gave an unexpected capacity decision: " + reason);
}

void checkSignatures(NodeRuntime runtime, const core::Block &block, bool allowed) {
  const auto &genesis = runtime.config().genesisConfig();
  const auto &network = genesis.networkParameters();
  const auto &peer = runtime.config().localPeer();
  p2p::LoopbackTransport transport(std::make_shared<p2p::LoopbackTransportBus>());
  p2p::GossipMesh mesh({peer.peerId(), network.networkName(), network.chainId(),
                        network.protocolVersion(), genesis.deterministicId(), 60, 2, 100, 50},
                       transport);
  SigningProbe probe;
  const crypto::Signer signer(validator(), probe);
  const auto proposal = consensus::BlockProposalPhase::propose(
      runtime, block, signer.address(), 1, timeOfBlock, signer, mesh, probe.bls);
  checkOutcome("Proposal", proposal.proposed(), allowed, proposal.reason());
  require(probe.calls == (allowed ? 1U : 0U), "Unexpected proposal signature count");
  const auto prevote = consensus::BlockVotingPhase::castPrevote(
      runtime, block, 1, timeOfBlock + 1, signer, mesh);
  const auto precommit = consensus::BlockVotingPhase::castPrecommit(
      runtime, block, 1, timeOfBlock + 2, signer, mesh);
  const auto votes = runtime.consensusRoundManager().voteCollector().votePool()
                         .votesForBlock(1, block.hash(), 1);
  checkOutcome("PREVOTE", prevote.cast(), allowed, prevote.reason());
  checkOutcome("PRECOMMIT", precommit.cast(), allowed, precommit.reason());
  require(probe.calls == (allowed ? 3U : 0U) && votes.size() == (allowed ? 2U : 0U),
          "Unexpected vote signature or pool count");

  Scratch scratch;
  const NodeDataDirectoryConfig dir(scratch.path);
  const auto init = NodeDataDirectory::initialize(dir, genesis, peer, genesisTime + 1);
  require(init.initialized(), init.reason());
  const auto recovery = dir.consensusRecoveryPath();
  const auto before = storage::AtomicFile::readTextFile(recovery);
  bool signedVote = false;
  try {
    signedVote = consensus::signRoundVote(
        runtime, &dir, recovery, runtime.consensusRoundManager().currentState(), &block,
        consensus::ValidatorVoteDecision::PREVOTE, now, signer).has_value();
  } catch (const std::exception &e) {
    checkOutcome("Durable vote", false, allowed, e.what());
  }
  if (!allowed) {
    std::string rejection;
    try {
      (void)consensus::signLocalFinalityVote(runtime, dir, block, now, signer);
    } catch (const std::exception &e) {
      rejection = e.what();
    }
    require(rejection.find("Block capacity") != std::string::npos,
            "Local finality vote missed the capacity error: " + rejection);
  }
  require(runtime.isRunning() && signedVote == allowed && probe.calls == (allowed ? 4U : 0U) &&
              (storage::AtomicFile::readTextFile(recovery) != before) == allowed,
          "Durable vote reserved or signed an incorrect digest");
}

void checkImport(const NodeRuntime &parent, const RuntimeBlockPipelineResult &fixture,
                 bool allowed, bool sync) {
  Scratch scratch;
  const NodeDataDirectoryConfig dir(scratch.path);
  const auto &genesis = parent.config().genesisConfig();
  const auto &peer = parent.config().localPeer();
  const auto init = NodeDataDirectory::initialize(dir, genesis, peer, genesisTime + 1);
  require(init.initialized(), init.reason());
  const auto &block = fixture.block();
  const auto initial = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(initial.loaded(), initial.reason());
  auto runtime = initial.runtime();
  if (sync) {
    const auto cursor = PersistentSyncCheckpoint::genesis(
        block.previousHash(), initial.manifest().latestStateRoot(), now);
    const PersistentBlockSyncItem item(1, block.hash(), block.previousHash(), block.encode(),
                                       fixture.postStateRoot(), now, fixture.finalizedRecord().encode());
    const auto result = PersistentBlockStateSyncApplier::importFinalizedBatch(
        cursor, {"capacity-source", 1, 1, {item}, now}, runtime, dir, nullptr, now);
    checkOutcome("Sync", result.applied(), allowed, result.reason());
    require(allowed || result.status() == PersistentSyncApplyStatus::CERTIFIED_DIVERGENCE,
            "A valid QC with invalid capacity was attributed to the sender: " + result.reason());
    require(result.checkpoint().has_value() == allowed, "Invalid sync cursor advance");
  } else {
    const auto bytes = FinalizedBlockStore::finalizedBlockFileContents(fixture);
    const auto artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(bytes);
    require(artifact.isValid(), "Invalid encoded artifact");
    const auto result = LocalArtifactImportService::importArtifact(
        dir, runtime, genesis, artifact, bytes, now);
    checkOutcome("Artifact import", result.accepted(), allowed, result.detail());
  }
  if (allowed) {
    const auto expected = ProtocolStateTransition::replayNextBlock(parent, block, 0);
    const auto actual = ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
    require(expected.receipts.size() == block.records().size() &&
                actual.receipts.size() == expected.receipts.size() &&
                expected.stateRoot == actual.stateRoot && expected.receiptsRoot == actual.receiptsRoot &&
                actual.execution.supply == runtime.supplyState().latestSupply() &&
                actual.accounts.serialize() == runtime.cachedAccountStateAtTip(0).serialize(),
            "Imported state or supply differs from parent execution");
    for (std::size_t i = 0; i < expected.receipts.size(); ++i) {
      const auto &receipt = actual.receipts.at(i);
      const auto tx = core::Transaction::decode(block.records().at(i).payload());
      require(receipt.encode() == expected.receipts.at(i).encode() &&
                  receipt.resourceUnits() == core::BlockCapacity::estimate(tx) &&
                  receipt.transactionId() == tx.id() && receipt.fee() == tx.fee() &&
                  core::TransactionReceipt::decode(receipt.encode()).encode() == receipt.encode(),
              "Import or sync altered metered receipts or ordered effects");
    }
  }
  const auto expectedHash = allowed ? block.hash() : block.previousHash();
  const auto restarted = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, true);
  if (!allowed) {
    const auto manifest = NodeDataDirectory::loadManifest(dir);
    const auto incident = CertifiedBlockAlarm::inspect(dir);
    require(runtime.isHalted() && runtime.certifiedBlockAlarm() && !restarted.loaded() &&
                manifest.loaded() && manifest.manifest().latestBlockHash() == expectedHash &&
                runtime.blockchain().tipHash() == expectedHash &&
                !runtime.finalizationRegistry().hasFinalizedHeight(1) &&
                !fs::exists(FinalizedBlockStore::blockFilePath(dir, 1)) &&
                !fs::exists(FinalizedBlockStore::commitJournalPath(dir)) &&
                incident.pending && incident.success && incident.height == 1 &&
                incident.source == (sync ? "SYNC" : "IMPORT") && incident.blockHash == block.hash() &&
                incident.certificateHash == fixture.certificate().certificateHash() &&
                incident.detail.find("Block capacity") != std::string::npos,
            std::string(sync ? "Sync" : "Artifact import") +
                " lost a certified capacity rejection or published it: " + incident.reason);
    return;
  }
  require(restarted.loaded() && runtime.blockchain().tipHash() == expectedHash &&
              restarted.manifest().latestBlockHash() == expectedHash &&
              restarted.runtime().blockchain().tipHash() == expectedHash &&
              restarted.runtime().finalizationRegistry().hasFinalizedHeight(1) == allowed &&
              fs::exists(FinalizedBlockStore::blockFilePath(dir, 1)) == allowed &&
              !fs::exists(FinalizedBlockStore::commitJournalPath(dir)),
          "Import disagreed with disk or audit replay: " + restarted.reason());
}

void testCount(std::size_t count) {
  const bool allowed = count <= limit;
  auto runtime = start(limit, count);
  const auto fixture = certifiedFixture(runtime, count);
  require(fixture.finalized(), "Invalid certified capacity vector");
  const auto &block = fixture.block();
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, {limit + 1, 1, 1, timeOfBlock});
  require(candidate.produced() && candidate.block().records().size() == std::min(count, limit) &&
              (candidate.block().hash() == block.hash()) == allowed &&
              runtime.mempool().size() == count,
          "Producer failed to enforce network maximum: " + candidate.reason());
  const auto validation = core::BlockStateTransitionValidator::validateCandidateBlock(
      runtime.blockchain(), block, ProtocolStateTransition::contextForNextBlock(runtime, 0));
  checkOutcome("Validation", validation.accepted(), allowed, validation.reason());
  checkSignatures(runtime, block, allowed);
  auto history = runtime.blockchain();
  history.addBlock(block);
  std::optional<ProtocolReplayState> replay;
  try {
    replay = ProtocolStateTransition::replayToTip(runtime.config().genesisConfig(), history, 0);
  } catch (const std::exception &e) {
    checkOutcome("Replay", false, allowed, e.what());
  }
  require(replay.has_value() == allowed && (!replay ||
              (replay->stateRoot == block.stateRoot() && replay->receiptsRoot == block.receiptsRoot())),
          "Replay accepted a different state or an oversized block");
  checkImport(runtime, fixture, allowed, false);
  checkImport(runtime, fixture, allowed, true);
  const auto before = ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
  const auto committed = RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, block, fixture.certificate(), fixture.finalizedRecord().finalizedAt());
  checkOutcome("Finalization", committed.finalized(), allowed, committed.reason());
  require(runtime.blockchain().tipHash() == (allowed ? block.hash() : block.previousHash()) &&
              runtime.finalizationRegistry().hasFinalizedHeight(1) == allowed &&
              runtime.mempool().size() == (allowed ? 0 : count),
          "Certified commit left an inconsistent tip, QC or mempool");
  if (!allowed) {
    require(runtime.isHalted() && committed.recoveryRequired() &&
                runtime.cachedAccountStateAtTip(0).serialize() == before.accounts.serialize() &&
                runtime.supplyState().latestSupply() == before.execution.supply,
            "An invalid certified block changed state or allowed signing to continue");
  }
}

void testFalseResourceCommitments() {
  const auto parent = start(limit, 1);
  const auto control = certifiedFixture(parent, 1);
  const auto work = control.block().resources();
  require(work.baseFeePerUnit == 1 && !work.feeBase && work.resourceUnits > 2762,
          "Missing mandatory or transaction units");
  for (const auto altered : {core::BlockResources{2, work.resourceUnits, 0},
                             core::BlockResources{1, work.resourceUnits, 1},
                             core::BlockResources{1, work.resourceUnits - 1, 0},
                             core::BlockResources{1, work.resourceUnits + 1, 0}}) {
    auto runtime = parent;
    const auto fixture = certifiedFixture(parent, 1, altered);
    const auto &block = fixture.block();
    const auto [context, tracker] = ProtocolStateTransition::contextForNextBlockWithState(runtime, 0);
    const auto before = tracker->supply;
    const auto preview = core::StateTransitionEngine::executeBlock(block, context);
    require(!preview.accepted() && tracker->supply == before && preview.receipts().empty() &&
                tracker->burns.empty(), "Rejected metering published a partial transition");
    checkSignatures(runtime, block, false);
    checkImport(parent, fixture, false, true);
    checkImport(parent, fixture, false, false);
    auto history = runtime.blockchain();
    history.addBlock(block);
    bool rejected = false;
    try {
      (void)ProtocolStateTransition::replayToTip(runtime.config().genesisConfig(), history, 0);
    } catch (const std::exception &e) {
      checkOutcome("Metered replay", false, false, e.what());
      rejected = true;
    }
    const auto committed = RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, block, fixture.certificate(), fixture.finalizedRecord().finalizedAt());
    require(rejected && !committed.finalized() && parent.blockchain().tipHash() ==
                runtime.blockchain().tipHash() && runtime.supplyState().latestSupply() == before &&
                runtime.mempool().size() == 1, "False certified work changed the parent");
  }
}

void testEvidenceWithFullUserCount() {
  constexpr auto cap = core::ProtocolLimits::MAX_SLASHING_EVIDENCE_PER_BLOCK;
  std::vector<crypto::KeyPair> otherValidators;
  for (std::size_t i = 0; i <= cap; ++i) {
    otherValidators.push_back(crypto::KeyPair::createDeterministicBls12381KeyPair(
        "capacity-offender-" + std::to_string(i)));
  }
  auto runtime = start(limit, 1, otherValidators);
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Signer validatorSigner(validator(), bls);
  const auto first = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, {limit, 1, 1, timeOfBlock}, validatorSigner);
  require(first.finalized() && runtime.validatorSetHistory().setAt(1).size() == cap + 2 &&
              runtime.validatorSetHistory().setAt(2).size() == cap + 2,
          "Evidence fixture lost its historical validator set: " + first.reason());
  const auto user = test::consensusTestUserKey("capacity-user");
  for (std::size_t i = 1; i <= limit; ++i) {
    test::admitConsensusTestTransfer(runtime, user, i + 1, now);
  }
  std::vector<consensus::DoubleVoteEvidence> evidence;
  for (const auto &key : otherValidators) {
    const crypto::Signer signer(key, bls);
    const auto vote = [&](const crypto::Hash256 &hash) {
      return signer.signValidatorVote(1, hash, first.block().previousHash(), 1,
                                      consensus::ValidatorVoteDecision::PRECOMMIT,
                                      timeOfBlock + 1);
    };
    evidence.emplace_back(vote(first.block().hash()), vote(crypto::sha256("conflict")), now);
  }
  std::sort(evidence.begin(), evidence.end(), [](const auto &a, const auto &b) {
    return a.evidenceId() < b.evidenceId();
  });
  const RuntimeBlockPipelineConfig settings(limit, limit, 1, now + 2);
  for (auto n : {cap - 1, cap}) {
    const std::vector<consensus::DoubleVoteEvidence> selected(
        evidence.begin(), evidence.begin() + n);
    const auto result = consensus::BlockProductionPhase::produce(
        runtime, settings, {selected});
    require(result.produced() && result.block().records().size() == n + limit &&
                CanonicalSlashingTransition::doubleVoteEvidenceFromBlock(result.block()).size() == n,
            "Mandatory evidence displaced a user: " + result.reason());
    const auto context = ProtocolStateTransition::contextForNextBlock(runtime, 0);
    const auto checked = core::BlockStateTransitionValidator::validateCandidateBlock(
        runtime.blockchain(), result.block(), context);
    require(checked.accepted(), checked.reason());
    if (n != cap) continue;
    auto records = result.block().records();
    records.push_back(CanonicalSlashingTransition::buildEvidenceRecord(evidence.back(), now + 2));
    const core::Block oversized(2, first.block().hash(), records, now + 2,
                                result.block().stateRoot(), result.block().receiptsRoot(),
                                result.block().resources());
    // Check the specific error to exclude a rejection caused by stale roots.
    const auto rejected = core::BlockStateTransitionValidator::validateCandidateBlock(
        runtime.blockchain(), oversized, ProtocolStateTransition::contextForNextBlock(runtime, 0));
    checkOutcome("Evidence count", rejected.accepted(), false, rejected.reason());
    auto next = runtime;
    const auto proof = certify(next, result.block());
    const auto committed = RuntimeBlockPipeline::commitCertifiedBlock(
        next, result.block(), proof.quorumCertificate(), proof.finalizedAt());
    require(committed.finalized() && next.mempool().empty() &&
                next.validatorRegistry().activeCount() == 2 &&
                next.validatorSetHistory().setAt(2).size() == cap + 2,
            "The evidence limit altered the certifying set: " + committed.reason());
    const auto replay = ProtocolStateTransition::replayToTip(
        next.config().genesisConfig(), next.blockchain(), 0);
    require(replay.stateRoot == result.block().stateRoot() &&
                replay.receiptsRoot == result.block().receiptsRoot(),
            "Full evidence and user work disagreed with replay");
  }
  require(!consensus::BlockProductionPhase::produce(runtime, settings, {evidence}).produced(),
          "Producer accepted one proof over the evidence limit");
}
} // namespace

int main() {
  try {
    for (auto n : {limit - 1, limit, limit + 1}) testCount(n);
    testFalseResourceCommitments();
    testEvidenceWithFullUserCount();
    std::cout << "Network transaction limits agree from proposal through replay and import.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Block capacity paths failed: " << e.what() << '\n';
    return 1;
  }
}
