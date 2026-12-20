#include "../common/HashTestSupport.hpp"
#include "config/NetworkParameters.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SigningDomain.hpp"
#include "node/NodeRuntime.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::consensus::ChainForkSummary;
using nodo::consensus::VoteCollectStatus;
using nodo::crypto::KeyPair;
using nodo::crypto::PublicKey;
using nodo::node::LocalPeerManager;
using nodo::node::NodeRuntimeConfig;
using nodo::node::NodeRuntimeFactory;
using nodo::node::PeerUpdateStatus;
using nodo::p2p::LocalSyncDecision;
using nodo::p2p::PeerInfo;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

PublicKey publicKey(const std::string &suffix) {
  return KeyPair::createDeterministicBls12381KeyPair(
             "node-runtime-validator-key-" + suffix)
      .publicKey();
}

BootstrapValidatorConfig validator(const std::string &suffix) {
  return BootstrapValidatorConfig::funded(KeyPair::createDeterministicBls12381KeyPair(
                                      "node-runtime-validator-key-" + suffix), 1, 1'000'000,
                                  "node-runtime-validator-metadata-" + suffix);
}

GenesisConfig genesisConfig() {
  return GenesisConfig(NetworkParameters::developmentLocal(), kTimestamp,
                       {validator("a"), validator("b")},
                       "node-runtime-genesis");
}

PeerInfo peer(const std::string &id, std::uint64_t height = 0,
              std::int64_t lastSeen = kTimestamp) {
  return PeerInfo(id, "127.0.0.1:9000", "nodo/0.11", height, lastSeen);
}

nodo::consensus::ValidatorVoteRecord
vote(const std::string &validatorAddress, std::uint64_t height,
     std::uint64_t round,
     const std::string &blockLabel = "node-runtime-block-hash-a") {
  const nodo::crypto::Hash256 blockHash = nodo::test::testHash(blockLabel);
  const nodo::crypto::PublicKey votePublicKey(
      nodo::crypto::CryptoAlgorithm::BLS12_381, std::string(96, 'a'));

  nodo::crypto::SignatureBundle bundle;
  bundle.addSignature(nodo::crypto::Signature(
      nodo::crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
      nodo::crypto::SigningDomain::VALIDATOR_VOTE,
      nodo::crypto::CryptoAlgorithm::BLS12_381, votePublicKey,
      std::string(192, 'b')));

  return nodo::consensus::ValidatorVoteRecord(
      validatorAddress, votePublicKey, height, blockHash,
      nodo::test::testHash("node-runtime-previous-hash"), round,
      nodo::consensus::ValidatorVoteDecision::PRECOMMIT,
      nodo::consensus::VoteReason::precommit(), kTimestamp + 1, bundle);
}

void testNodeRuntimeStartsFromGenesis() {
  const NodeRuntimeConfig config(genesisConfig(), peer("local-node", 0), 8);

  const auto result = NodeRuntimeFactory::startFromGenesis(config);

  requireCondition(result.started(),
                   "Node runtime should start from valid genesis config.");

  requireCondition(result.runtime().blockchain().size() == 1U,
                   "Runtime blockchain should start at genesis.");

  requireCondition(result.runtime().validatorRegistry().activeCount() == 2U,
                   "Runtime should have bootstrap validator registry.");

  requireCondition(result.runtime().chainSummary().isValid(),
                   "Runtime chain summary should be valid.");
}

void testRuntimeInitializesConsensusRoundFromProposerSchedule() {
  const auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  const auto &state = start.runtime().consensusRoundManager().currentState();

  const std::string expectedProposer =
      nodo::consensus::ProposerSchedule::selectProposer(
          start.runtime().validatorRegistry(),
          genesisConfig().networkParameters().chainId(), 1, 1);

  requireCondition(
      state.height() == 1 && state.round() == 1 &&
          state.proposerAddress() == expectedProposer &&
          !state.proposerAddress().empty(),
      "Runtime should initialize consensus round with deterministic proposer.");
}

void testRuntimeConsensusVoteAdmissionChecksCurrentRoundReplayAndConflicts() {
  auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  nodo::node::NodeRuntime runtime = start.runtime();

  const auto accepted =
      runtime.submitConsensusVote(vote("validator-network-a", 1, 1));

  const auto replay =
      runtime.submitConsensusVote(vote("validator-network-a", 1, 1));

  const auto conflicting = runtime.submitConsensusVote(
      vote("validator-network-a", 1, 1, "node-runtime-block-hash-b"));

  runtime.mutableConsensusRoundManager().advanceRound(2, "validator-b",
                                                      kTimestamp + 2);

  const auto stale =
      runtime.submitConsensusVote(vote("validator-network-b", 1, 1));

  requireCondition(accepted.accepted(),
                   "Current-round vote should be accepted.");

  requireCondition(replay.status() == VoteCollectStatus::REJECTED_REPLAY,
                   "Duplicate vote should be rejected as replay.");

  requireCondition(conflicting.status() ==
                       VoteCollectStatus::REJECTED_CONFLICTING,
                   "Conflicting same-validator vote should be rejected.");

  requireCondition(
      stale.status() == VoteCollectStatus::REJECTED_STALE_ROUND,
      "Old-round vote should be rejected by runtime consensus path.");
}

void testRuntimeAdvancesConsensusRoundOnTimeout() {
  auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  nodo::node::NodeRuntime runtime = start.runtime();

  const std::string expectedProposer =
      nodo::consensus::ProposerSchedule::selectProposer(
          runtime.validatorSetHistory().setAt(1),
          genesisConfig().networkParameters().chainId(), 1, 2);
  requireCondition(runtime.mutableValidatorRegistry()
                       .jailValidator(expectedProposer, 2, kTimestamp + 1)
                       .success(),
                   "Mutable registry should diverge from the frozen voting set.");
  requireCondition(runtime.validatorRegistry().validatorSetRoot() !=
                       runtime.validatorSetHistory().setAt(1).validatorSetRoot(),
                   "The regression fixture must use two different sets.");

  requireCondition(
      !runtime.advanceConsensusRoundIfTimedOut(kTimestamp + 8),
      "Runtime should not advance consensus round before timeout.");

  requireCondition(runtime.advanceConsensusRoundIfTimedOut(kTimestamp + 10),
                   "Runtime should advance consensus round after timeout.");

  requireCondition(
      runtime.consensusRoundManager().currentState().round() == 2 &&
          runtime.consensusRoundManager().currentState().proposerAddress() ==
              expectedProposer,
      "Round timeout should advance to deterministic next-round proposer.");
}

void testRuntimeRejectsMidEpochValidatorSetInjection() {
  auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));
  requireCondition(start.started(), "Runtime should start.");
  nodo::node::NodeRuntime runtime = start.runtime();
  auto changed = runtime.validatorRegistry();
  const std::string address = changed.eligibleValidatorAddresses().front();
  requireCondition(changed.jailValidator(address, 2, kTimestamp + 1).success(),
                   "Validator-set injection fixture must change membership.");
  requireCondition(runtime.mutableValidatorSetHistory().recordSet(2, changed),
                   "Historical set fixture should record the injected set.");
  requireCondition(!runtime.isValid(),
                   "Runtime must reject an injected mid-epoch set change.");
}

void testPeerManagerAddUpdateCapacityAndBestPeer() {
  LocalPeerManager manager(2);

  requireCondition(manager.addOrUpdatePeer(peer("peer-a", 1)).success(),
                   "Peer A should be accepted.");

  requireCondition(manager.addOrUpdatePeer(peer("peer-b", 3)).success(),
                   "Peer B should be accepted.");

  requireCondition(manager.addOrUpdatePeer(peer("peer-c", 5)).status() ==
                       PeerUpdateStatus::CAPACITY_REACHED,
                   "Third peer should be rejected by capacity.");

  const PeerInfo *best = manager.bestSyncPeer(1);

  requireCondition(best != nullptr && best->peerId() == "peer-b",
                   "Best sync peer should be highest peer above local height.");

  requireCondition(
      manager.addOrUpdatePeer(peer("peer-a", 4, kTimestamp + 1)).success(),
      "Peer A update should succeed.");

  best = manager.bestSyncPeer(1);

  requireCondition(best != nullptr && best->peerId() == "peer-a",
                   "Updated Peer A should become best sync peer.");
}

void testRuntimeCreatesChainSummaryMessage() {
  const auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  const auto message =
      start.runtime().localChainSummaryMessage("remote-node", kTimestamp + 10);

  requireCondition(message.isValid(),
                   "Runtime should create valid chain summary message.");
}

void testRuntimeEvaluatesBetterPeerForSync() {
  const auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  const ChainForkSummary remoteSummary(3, 2, nodo::test::testHash("remote-latest-hash"));

  const auto plan = start.runtime().evaluatePeerForSync(
      peer("remote-node", 2), remoteSummary, kTimestamp + 20);

  requireCondition(plan.decision() == LocalSyncDecision::REQUEST_BLOCKS &&
                       plan.shouldRequestBlocks(),
                   "Better remote peer should trigger sync request.");
}

void testRuntimeRejectsInvalidConfig() {
  const NodeRuntimeConfig invalidConfig(GenesisConfig(), peer("local-node", 0),
                                        8);

  const auto result = NodeRuntimeFactory::startFromGenesis(invalidConfig);

  requireCondition(!result.started(),
                   "Invalid runtime config should be rejected.");
}

void testRuntimeHalt() {
  auto start = NodeRuntimeFactory::startFromGenesis(
      NodeRuntimeConfig(genesisConfig(), peer("local-node", 0), 8));

  requireCondition(start.started(), "Runtime should start.");

  nodo::node::NodeRuntime runtime = start.runtime();

  requireCondition(runtime.isRunning(),
                   "Runtime should start in RUNNING state.");

  requireCondition(!runtime.isHalted(),
                   "Runtime should not be halted initially.");

  requireCondition(runtime.isValid(), "Runtime should be valid initially.");

  runtime.halt();

  requireCondition(runtime.isHalted(),
                   "Runtime should be HALTED after halt().");

  requireCondition(!runtime.isRunning(),
                   "Runtime should not be RUNNING after halt().");

  requireCondition(!runtime.isValid(),
                   "Runtime should not be valid after halt().");
}

} // namespace

int main() {
  try {
    testNodeRuntimeStartsFromGenesis();
    testRuntimeInitializesConsensusRoundFromProposerSchedule();
    testRuntimeConsensusVoteAdmissionChecksCurrentRoundReplayAndConflicts();
    testRuntimeAdvancesConsensusRoundOnTimeout();
    testRuntimeRejectsMidEpochValidatorSetInjection();
    testPeerManagerAddUpdateCapacityAndBestPeer();
    testRuntimeCreatesChainSummaryMessage();
    testRuntimeEvaluatesBetterPeerForSync();
    testRuntimeRejectsInvalidConfig();
    testRuntimeHalt();

    std::cout << "Nodo node runtime tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo node runtime tests failed: " << error.what() << "\n";
    return 1;
  }
}
