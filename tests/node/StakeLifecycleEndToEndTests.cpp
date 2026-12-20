#include "../common/HashTestSupport.hpp"
#include "config/GenesisRegistry.hpp"
#include "config/NetworkParameters.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/SlashingEvidence.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/Block.hpp"
#include "core/Transaction.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/hash.h"
#include "economics/EpochEmissionPolicy.hpp"
#include "economics/EpochRewardLedgerBuilder.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/ChainAuditor.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/NodeRuntime.hpp"

#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/ValidatorStakeWeightUpdater.hpp"
#include "p2p/PeerMessage.hpp"
#include "utils/Time.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace nodo;

namespace {

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string &message) {
  if (!condition)
    throw std::runtime_error(message);
}

void testStakeLifecycleEndToEnd() {
  // Use a funded bootstrap validator for both the historical vote and the
  // penalty. Exercise the epoch hook directly on copies of the initial state.
  config::GenesisConfig genesis =
      config::GenesisRegistry::get("localnet-soak").genesis();
  const std::string validatorAddress =
      genesis.bootstrapValidators().front().validatorAddress();

  p2p::PeerInfo localPeer("test-peer", "127.0.0.1:9000",
                          genesis.networkParameters().protocolVersion(), 0, kTimestamp);
  node::NodeRuntimeStartResult start =
      node::NodeRuntimeFactory::startFromGenesis(node::NodeRuntimeConfig(
          genesis, localPeer, genesis.networkParameters().maxPeerCount()));
  requireCondition(start.started(), "Runtime should start.");
  node::NodeRuntime runtime = start.runtime();

  requireCondition(runtime.validatorRegistry().activeCount() > 0,
                   "Genesis should have validators.");

  const auto &allocation = genesis.bootstrapValidators().front().stakeLot();
  const auto &genesisLot = runtime.stakingRegistry().stakeLots().at(allocation.id);
  requireCondition(genesisLot.activeAmount == allocation.amount &&
                       genesisLot.ownerAddress == allocation.ownerAddress &&
                       runtime.validatorRegistry().consensusWeightFor(validatorAddress) ==
                           allocation.amount.rawUnits(),
                   "Voting weight must equal the owner's locked genesis lot.");

  core::ValidatorRegistry registryAfterEpoch1 = runtime.validatorRegistry();
  node::ValidatorStakeWeightUpdater::synchronizeAtEpochBoundary(
      node::NODO_VALIDATOR_EPOCH_BLOCKS, kTimestamp,
      runtime.stakingRegistry(), registryAfterEpoch1);

  requireCondition(registryAfterEpoch1.activeCount() > 0,
                   "Epoch 1 should preserve validators.");

  // Exercise reward distribution for this validator.
  const std::uint64_t epoch = 1;
  std::vector<economics::ValidationWorkRecord> workRecords;
  workRecords.emplace_back(validatorAddress, epoch,
                           economics::ValidationWorkType::VALIDATE_BLOCK,
                           economics::ValidationWorkResult::ACCEPTED,
                           nodo::test::testHash("evidence-hash"),
                           nodo::test::testHash("work-id-a"), 100, kTimestamp);

  std::vector<economics::ValidatorScoreRecord> scoreRecords;
  scoreRecords.emplace_back(
      validatorAddress, epoch, 100, 100,
      economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
      nodo::test::testHash("evidence"),
      kTimestamp);

  const economics::EpochRewardDistribution distribution =
      economics::EpochRewardDistributor::distribute(
          epoch, 1, node::NODO_VALIDATOR_EPOCH_BLOCKS,
          utils::Amount::fromRawUnits(100000000), utils::Amount(), 100,
          economics::EpochEmissionPolicy::developmentDefaultPolicy(),
          workRecords, scoreRecords, nodo::test::testHash("end-hash"), kTimestamp);

  requireCondition(distribution.genesisRewardRecords().size() > 0,
                   "Distribution should yield rewards.");

  crypto::Bls12381SignatureProvider provider;
  const auto validatorA = crypto::KeyPair::createDeterministicBls12381KeyPair(
      config::GenesisRegistry::soakValidatorKeySeed(0));
  requireCondition(validatorA.address().value() == validatorAddress,
                   "Expected the first funded genesis key.");

  const auto makeVote = [&](const std::string &blockHash) {
    return consensus::ValidatorVoteRecord::createVote(
        validatorA.address().value(), validatorA.publicKey(),
        validatorA.privateKeyForSigningOnly(), 2,
        nodo::test::testHash(blockHash), nodo::test::testHash("previous-block"),
        1, consensus::ValidatorVoteDecision::PRECOMMIT,
        kTimestamp, provider);
  };
  consensus::DoubleVoteEvidence evidence(makeVote("block-a"),
                                         makeVote("block-b"), kTimestamp);

  const core::LedgerRecord record =
      node::CanonicalSlashingTransition::buildEvidenceRecord(evidence,
                                                             kTimestamp);
  std::vector<core::LedgerRecord> evidenceRecords = {record};

  node::StakingRegistry staking = runtime.stakingRegistry();
  bool rejected = false;
  try {
    staking.setAccount(validatorAddress, economics::StakeAccount(validatorAddress,
                       allocation.amount + allocation.amount));
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  requireCondition(rejected && staking.sharesWith(runtime.stakingRegistry()),
                   "An unbacked account override must fail without changing state.");
  consensus::ValidatorPenaltyLedger penaltyLedger =
      runtime.validatorPenaltyLedger();

  core::ValidatorSetHistory history;
  history.recordSet(1, registryAfterEpoch1);
  history.recordSet(2, registryAfterEpoch1);

  const auto burns = node::CanonicalSlashingTransition::applyEvidenceRecords(
      evidenceRecords, 3, kTimestamp, history, genesis.networkParameters(),
      genesis.deterministicId(),
      crypto::CryptoPolicy::developmentPolicy(), provider, penaltyLedger,
      registryAfterEpoch1, staking);

  const auto *entry = registryAfterEpoch1.entryForAddress(validatorAddress);
  const auto restored = node::StakingRegistry::decode(staking.encode());
  const auto &penalized = restored.stakeLots().at(allocation.id);
  requireCondition(entry && entry->jailed() &&
                       registryAfterEpoch1.consensusWeightFor(validatorAddress) == 0,
                   "Jailed validator must have no assignable weight.");
  requireCondition(burns.size() == 1 && burns.front().amount().isPositive() &&
                       burns.front().amount() == penalized.slashedAmount &&
                       penalized.lockedAmount() + penalized.slashedAmount == allocation.amount &&
                       penalized.ownerAddress == allocation.ownerAddress,
                   "Stake loss must reconcile exactly to the effective burn after reload.");

  // The simulated transition operated on copies. The live genesis and all
  // original lot balances must still pass the independent chain audit.
  const node::RuntimeStateLoadResult load =
      node::RuntimeStateLoadResult::loaded(
          runtime,
          node::NodeRuntimeManifest::fromRuntime(runtime, kTimestamp,
                                                 kTimestamp),
          0, 0);
  const node::ChainAuditResult audit =
      node::ChainAuditor::auditLoadedRuntimeDevMode(load);

  requireCondition(audit.passed(),
                   "Chain audit should pass for the current chain state.");
}

} // namespace

int main() {
  try {
    testStakeLifecycleEndToEnd();
    std::cout << "Stake lifecycle E2E tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Stake lifecycle E2E tests failed: " << error.what() << "\n";
    return 1;
  }
}
