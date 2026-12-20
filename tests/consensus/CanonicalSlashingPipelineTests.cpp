#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "config/NetworkParameters.hpp"
#include "node/StakeBacking.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/consensus/BlockFinalizationPhase.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "core/StateRootCalculator.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "crypto/Signer.hpp"
#include "economics/StakeAccount.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900000000LL;
using nodo::test::require;

crypto::KeyPair validatorKey(const std::string &seed) {
  return crypto::KeyPair::createDeterministicBls12381KeyPair(seed);
}

crypto::KeyPair userKey() {
  return test::consensusTestUserKey("canonical-slashing-user");
}

config::GenesisConfig genesisConfig() {
  return config::GenesisConfig(
      config::NetworkParameters::developmentLocal(), kTimestamp,
      {config::BootstrapValidatorConfig::funded(
           validatorKey("slash-validator-a"), 1, 1'000'000,
           "slash-validator-a"),
       config::BootstrapValidatorConfig::funded(
           validatorKey("slash-validator-b"), 1, 1'000'000,
           "slash-validator-b")},
      {test::fundedConsensusTestAccount(userKey())}, "canonical-slashing-test");
}

node::NodeRuntime startRuntime() {
  const auto started = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesisConfig(),
                              p2p::PeerInfo("slashing-peer", "127.0.0.1:29991",
                                            "nodo/test", 0, kTimestamp),
                              16));
  require(started.started(), "Runtime must start from genesis.");
  return started.runtime();
}

crypto::Signer signer(const std::string &seed) {
  static const crypto::Bls12381SignatureProvider provider;
  return crypto::Signer(validatorKey(seed), provider);
}

struct TestGossipMesh {
  std::shared_ptr<p2p::LoopbackTransportBus> bus;
  p2p::LoopbackTransport transport;
  p2p::GossipMesh mesh;

  TestGossipMesh()
      : bus(std::make_shared<p2p::LoopbackTransportBus>()), transport(bus),
        mesh(p2p::GossipMeshConfig(
                 "slashing-peer", "localnet", "chain-localnet", "1",
                 genesisConfig().deterministicId(), 60, 4, 100, 50),
             transport) {}
};

consensus::BlockFinalizationPhaseResult finalize(node::NodeRuntime &runtime,
                                                 const core::Block &block,
                                                 std::int64_t timestamp) {
  TestGossipMesh gossip;
  const std::vector<std::string> validatorSeeds = {"slash-validator-a",
                                                   "slash-validator-b"};
  for (const std::string &seed : validatorSeeds) {
    const crypto::Signer validatorSigner = signer(seed);
    require(consensus::BlockVotingPhase::castPrevote(
                runtime, block, 1, timestamp, validatorSigner, gossip.mesh)
                .cast(),
            "Historical validator prevote must be accepted.");
    require(consensus::BlockVotingPhase::castPrecommit(
                runtime, block, 1, timestamp + 1, validatorSigner, gossip.mesh)
                .cast(),
            "Historical validator precommit must be accepted.");
  }

  const crypto::ProtocolCryptoContext context =
      crypto::ProtocolCryptoContext::fromNetworkName("localnet");
  return consensus::BlockFinalizationPhase::tryFinalize(
      runtime, block, block.index(), block.hash(), block.previousHash(), 1,
      context.policy(), context.signatureProvider(), timestamp + 2);
}

consensus::DoubleVoteEvidence doubleVoteEvidence() {
  const crypto::KeyPair key = validatorKey("slash-validator-a");
  const crypto::Bls12381SignatureProvider provider;

  const auto makeVote = [&](const std::string &blockHash) {
    return consensus::ValidatorVoteRecord::createVote(
        key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
        1, nodo::test::testHash(blockHash),
        nodo::test::testHash("genesis-parent-hash"), 1,
        consensus::ValidatorVoteDecision::PRECOMMIT, kTimestamp + 10, provider);
  };

  return consensus::DoubleVoteEvidence(makeVote("conflicting-block-a"),
                                       makeVote("conflicting-block-b"),
                                       kTimestamp + 11);
}

void testEvidenceIsFinalizedByTheNextBlock() {
  node::NodeRuntime runtime = startRuntime();
  test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);

  const auto firstCandidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, kTimestamp + 2));
  require(firstCandidate.produced(), "First candidate must be produced.");
  require(finalize(runtime, firstCandidate.block(), kTimestamp + 3).finalized(),
          "First block must finalize before its evidence is admissible.");

  const auto originalStake = runtime.stakingRegistry();
  const auto beforeSlash = runtime.supplyState().latestSupply();
  const consensus::DoubleVoteEvidence evidence = doubleVoteEvidence();
  const auto evidenceCandidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 0, 1, kTimestamp + 20),
      {evidence});
  require(evidenceCandidate.produced(),
          "An evidence-only next block must be produced. Reason: " + evidenceCandidate.reason());
  require(evidenceCandidate.block().records().size() == 1 &&
              evidenceCandidate.block().records().front().type() ==
                  core::LedgerRecordType::SLASHING_EVIDENCE,
          "The next block must contain the explicit slashing evidence record.");

  const core::Block restored = core::Block::decode(
      evidenceCandidate.block().encode());
  require(restored.hash() == evidenceCandidate.block().hash(),
          "The evidence block must survive canonical serialization.");

  require(
      finalize(runtime, evidenceCandidate.block(), kTimestamp + 21).finalized(),
      "The evidence block must finalize.");

  const std::string offender =
      validatorKey("slash-validator-a").address().value();
  require(
      runtime.validatorPenaltyLedger().containsEvidence(evidence.evidenceId()),
      "The finalized evidence must enter the canonical penalty ledger.");
  const core::ValidatorRegistryEntry *offenderEntry =
      runtime.validatorRegistry().entryForAddress(offender);
  require(offenderEntry != nullptr && offenderEntry->jailed(),
          "The offending validator must be jailed for the next height.");
  const economics::StakeAccount *offenderStake =
      runtime.stakingRegistry().accountFor(offender);
  require(offenderStake != nullptr && offenderStake->jailed() &&
              offenderStake->slashedAmount().rawUnits() == 50000,
          "The offending validator stake must be slashed and jailed "
          "deterministically.");
  const auto *lot = runtime.stakingRegistry().registrationLot(offender);
  const auto burn = runtime.burnRecords().find(evidence.evidenceId());
  require(lot && burn && burn->burnType() == economics::BurnType::SLASH_BURN &&
              burn->sourceAddress() == offender && burn->amount() == lot->slashedAmount &&
              lot->lockedAmount() + burn->amount() == lot->originalAmount &&
              runtime.supplyState().latestSupply() + burn->amount() == beforeSlash,
          "The evidence must consume exactly the debited lot principal once.");
  require(runtime.stakingRegistry().activeStakeFor(offender).rawUnits() <
              static_cast<std::int64_t>(
                  core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS),
          "The offending validator active stake must drop below the consensus "
          "minimum.");
  require(runtime.validatorRegistry().activeCount() == 1,
          "The non-offending validator must keep consensus live.");

  const auto replay = node::ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
  const auto current = runtime.validatorSetHistory().setAt(burn->blockHeight());
  node::StakeBacking::verifySelection(replay.execution, current, burn->blockHeight() + 1);
  const auto next = node::ValidatorSetSchedule::project(
      current, replay.execution.validators, 2, &replay.execution.staking);
  require(!next.consensusWeightFor(offender) && next.totalConsensusWeight(),
          "Churn must never carry a confiscated vote into the next epoch.");
  node::StakeBacking::verifySelection(replay.execution, next, node::NODO_VALIDATOR_EPOCH_BLOCKS + 1);
  bool rejected = false;
  try {
    node::StakeBacking::verifySelection(replay.execution, current, node::NODO_VALIDATOR_EPOCH_BLOCKS + 1);
  } catch (const std::invalid_argument &) { rejected = true; }
  require(rejected, "An old burn authorized voting in a subsequent epoch.");
  auto omitted = replay.execution;
  omitted.staking = originalStake;
  omitted.staking.applyPenaltyState(offender, {}, true, false, burn->blockHeight());
  omitted.supply = beforeSlash;
  omitted.burns = {};
  rejected = false;
  try {
    node::StakeBacking::verify(replay.accounts, omitted, burn->blockHeight());
  } catch (const std::invalid_argument &) { rejected = true; }
  require(rejected, "A funded penalty was silently skipped by restoring the old principal.");
  auto wrongHeight = replay.execution;
  wrongHeight.burns = economics::BurnHistory({economics::BurnRecord(
      burn->burnId(), burn->blockHeight() - 1, burn->epoch(), offender,
      burn->amount(), economics::BurnType::SLASH_BURN)});
  rejected = false;
  try {
    node::StakeBacking::verify(replay.accounts, wrongHeight, burn->blockHeight());
  } catch (const std::exception &) { rejected = true; }
  require(rejected, "A burn at a different height certified the loss.");

  const core::StateTransitionPreviewContext stateContext =
      node::RuntimeAccountStateBuilder::previewContextAtTip(
          runtime,
          static_cast<std::int64_t>(runtime.effectiveMinimumFeeRawUnits()));
  const std::optional<crypto::Hash256> rebuiltRoot =
      core::StateRootCalculator::calculateProtocolStateRoot(
          stateContext.accountStateView(),
          stateContext.deterministicStateDomains());
  require(rebuiltRoot == runtime.blockchain().latestBlock().stateRoot(),
          "Slashing state must be committed by the finalized state root.");

  const auto duplicate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(10, 0, 1, kTimestamp + 30),
      {evidence});
  require(runtime.supplyState().latestSupply() + burn->amount() == beforeSlash &&
              runtime.burnRecords().slashCount() == 1, "Evidence was charged twice.");
  require(!duplicate.produced(),
          "Already-finalized evidence must not be accepted again.");
}

} // namespace

int main() {
  try {
    testEvidenceIsFinalizedByTheNextBlock();
    std::cout << "Canonical slashing pipeline tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Canonical slashing pipeline tests FAILED: " << error.what()
              << "\n";
    return 1;
  }
}
