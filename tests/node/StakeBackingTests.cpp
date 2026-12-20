#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/StakeBacking.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using node::StakeBacking;
using node::ProtocolStateTransition;
using utils::Amount;
using test::require;
constexpr std::int64_t now = 1'900'000'000;
constexpr Amount liquid{1'000'000'000'000};
constexpr Amount left{1'234'567};
constexpr Amount right{2'345'678};
constexpr Amount fee{100'000};

template <typename F> void rejects(F operation, const char *message) {
  try {
    operation();
  } catch (const std::invalid_argument &) {
    return;
  }
  throw std::logic_error(message);
}

struct Fixture {
  crypto::KeyPair first = crypto::KeyPair::createDeterministicBls12381KeyPair("stake-a");
  crypto::KeyPair second = crypto::KeyPair::createDeterministicBls12381KeyPair("stake-b");
  crypto::KeyPair owner = crypto::KeyPair::createDeterministicEd25519KeyPair("stake-owner");
  std::string a = first.address().value();
  std::string b = second.address().value();
  std::string user = owner.address().value();

  config::GenesisConfig genesis(bool both) const {
    using Validator = config::BootstrapValidatorConfig;
    std::vector<Validator> entries{Validator::funded(first, 1, left.rawUnits(), "first", user)};
    if (both) entries.push_back(Validator::funded(second, 1, right.rawUnits(), "second", user));
    return config::GenesisConfig(config::NetworkParameters::developmentLocal(), now, entries,
                                 {config::GenesisAccountConfig(user, liquid, 0)}, "stake-test");
  }
};

void sameOwner(const Fixture &f) {
  const auto genesis = f.genesis(true);
  const auto replay = ProtocolStateTransition::initialReplayState(genesis);
  const auto &state = replay.execution;
  const auto *a = state.staking.registrationLot(f.a);
  const auto *b = state.staking.registrationLot(f.b);
  require(a && b && a->lotId != b->lotId && a->ownerAddress == f.user && b->ownerAddress == f.user &&
              a->lockedAmount() == left && b->lockedAmount() == right &&
              state.validators.consensusWeightFor(f.a) == left.rawUnits() &&
              state.validators.consensusWeightFor(f.b) == right.rawUnits() &&
              replay.accounts.totalBalance() == liquid && state.supply == liquid + left + right,
          "Genesis must count each operator allocation exactly once.");
  StakeBacking::verify(replay.accounts, state, 0, &genesis);
  StakeBacking::verifySelection(state, state.validators, 1);

  // The total remains correct. A global or per-owner balance check alone
  // would miss the extra unit of voting weight assigned to the first key.
  auto shifted = state;
  require(shifted.validators.updateStake(f.a, left.rawUnits() + 1, now).success() &&
              shifted.validators.updateStake(f.b, right.rawUnits() - 1, now).success() &&
              shifted.validators.totalConsensusWeight() == state.validators.totalConsensusWeight(),
          "Expected individually valid weights with an unchanged aggregate.");
  rejects([&] { StakeBacking::verify(replay.accounts, shifted, 0, &genesis); },
          "Cross-validator stake was accepted in economic state.");
  rejects([&] { StakeBacking::verifySelection(state, shifted.validators, 1); },
          "The first validator borrowed another validator's lot to vote.");
  rejects([&] { (void)StakeBacking::initial(genesis, shifted.validators); },
          "Genesis reconstructed changed weights without allocations.");

  // Only the second validator has spare collateral in this historical set.
  auto reduced = state.validators;
  require(reduced.updateStake(f.b, right.rawUnits() - 1, now).success(),
          "Could not reduce historical weight.");
  core::ValidatorSetHistory history;
  require(history.recordSet(1, reduced), "Could not seed withdrawal history.");
  StakeBacking::requireWithdrawalCoverage(state.staking, history, f.b, Amount{1}, 1);
  rejects([&] { StakeBacking::requireWithdrawalCoverage(state.staking, history, f.a, Amount{1}, 1); },
          "Withdrawal borrowed collateral from a second key of the same owner.");

  auto rotated = state;
  const auto replacement = crypto::KeyPair::createDeterministicBls12381KeyPair("stake-rotated");
  const auto next = replacement.address().value();
  const core::ValidatorRegistrationRecord record(next, replacement, 3, "new-key", now + 1);
  require(rotated.validators.rotateValidatorKey(f.a, record, now + 1).success(), "Rotation failed.");
  const crypto::Ed25519SignatureProvider ed;
  const auto rotation = core::TransactionBuilder::buildSignedValidatorKeyRotation(
      core::TransactionBuildRequest(f.a, Amount{}, Amount{}, 1, now + 1), replacement.publicKey(),
      core::ValidatorMetadataId{"new-key"}, 3, core::RotationReasonId{"operator-approved"},
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          replacement.publicKey(), replacement.privateKeyForSigningOnly()),
      crypto::Signer(f.owner, ed), genesis.networkParameters().chainId());
  rotated.staking.rotateValidatorAddress(f.a, next, f.user, 1, rotation.id());
  rejects([&] { StakeBacking::verify(replay.accounts, rotated, 1, &genesis); },
          "Rotation without its signed order was accepted.");
  auto rotatedAccounts = replay.accounts;
  require(rotatedAccounts.putAccount({f.user, liquid, 1}), "Rotation nonce did not advance.");
  rotated.lots.apply(rotation, 1, rotated.governance);
  StakeBacking::verify(rotatedAccounts, rotated, 1, &genesis);
  StakeBacking::verifySelection(rotated, state.validators, 2);
  rejects([&] { StakeBacking::verifySelection(rotated, rotated.validators, 2); },
          "Replacement key voted before its activation.");
  auto fakeJail = state;
  fakeJail.staking.applyPenaltyState(f.a, Amount{}, true, false, 1);
  require(fakeJail.validators.updateStake(f.a, 0, now + 1).success(), "Failed to simulate jail.");
  rejects([&] { StakeBacking::verify(replay.accounts, fakeJail, 1, &genesis); },
          "A fabricated jail bypassed the churn restriction.");
  auto duplicate = rotated.validators;
  require(duplicate.restoreEntry(*state.validators.entryForAddress(f.a)), "Could not build duplicate set.");
  rejects([&] { StakeBacking::verifySelection(rotated, duplicate, 2); },
          "Both key generations voted on the same lot.");
}

// Recompute both commitments independently, as an untrusted snapshot source
// could. The only inconsistency is the claimed economic state.
node::FastSyncSnapshot recommit(const node::FastSyncSnapshot &source,
                                const node::ProtocolExecutionState &state) {
  const auto domains = node::ProtocolDomainCodec::encodeState(state);
  serialization::CanonicalWriter digest;
  digest.writeUInt32(static_cast<std::uint32_t>(domains.size()));
  for (const auto &[name, payload] : domains) {
    digest.writeString(name);
    digest.writeString(payload);
  }
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
      source.accountStateView(), node::protocolExecutionDomains(state));
  require(root.has_value(), "Failed to compute the test snapshot commitment.");
  return node::FastSyncSnapshot(source.genesisConfigId(), source.chainId(), source.networkName(),
      source.blockHeight(), source.blockHash(), *root, source.accountRoot(),
      crypto::taggedHash("SNAPSHOT/DOMAINS", digest.byteString()), source.accounts(),
      source.createdAt(), domains);
}

void runtimeRegistration(const Fixture &f) {
  const auto genesis = f.genesis(false);
  const auto &network = genesis.networkParameters();
  const p2p::PeerInfo peer("backing-test", "127.0.0.1:9633", network.protocolVersion(), 0, now);
  const auto started = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peer, 16));
  require(started.started(), "Could not start the funded validator.");
  auto runtime = started.runtime();
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Signer sender(f.owner, ed), validator(f.first, bls);
  const auto proof = crypto::Bls12381SignatureProvider::createProofOfPossession(
      f.second.publicKey(), f.second.privateKeyForSigningOnly());
  const auto registration = core::TransactionBuilder::buildSignedValidatorRegistration(
      core::TransactionBuildRequest(f.b, right, fee, 1, now + 10), f.second.publicKey(),
      core::ValidatorMetadataId{"new-key"}, proof, sender, network.chainId());
  constexpr Amount extra{1'000'003};
  const auto deposit = core::TransactionBuilder::buildSignedStakeDeposit(
      core::TransactionBuildRequest(f.a, extra, fee, 2, now + 30), sender, network.chainId());

  const auto finalize = [&](const core::Transaction &tx, std::int64_t timestamp) {
    const auto admitted = runtime.mutableMempool().admitTransaction(tx,
        crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
        timestamp - 1);
    require(admitted.accepted(), "Stake transaction admission failed: " + admitted.reason());
    const auto result = node::RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, node::RuntimeBlockPipelineConfig(100, 1, 1, timestamp), validator);
    require(result.finalized() && result.finalizedTransactionIds().size() == 1 &&
                result.finalizedTransactionIds().front() == tx.id(),
            "Stake block did not finalize its transaction: " + result.reason());
    return result.postStateRoot();
  };

  finalize(registration, now + 20);
  const auto root = finalize(deposit, now + 40);
  const auto replay = ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
  const auto &state = replay.execution;
  StakeBacking::verify(replay.accounts, state, 2, &genesis);
  const auto *funded = state.staking.registrationLot(f.b);
  const auto &top = state.staking.stakeLots().at(deposit.id());
  require(funded && funded->lotId == registration.id() && funded->lockHeight == 1 &&
              funded->pendingActivationAmount == right && funded->ownerAddress == f.user &&
              top.lockHeight == 2 && !top.registration && top.pendingActivationAmount == extra &&
              state.staking.stakeLots().size() == 3 &&
              state.validators.consensusWeightFor(f.b) == 0 &&
              state.validators.consensusWeightFor(f.a) == left.rawUnits(),
          "Pending allocations created votes or lack unique transaction provenance.");
  require(replay.stateRoot == root && state.staking.encode() == runtime.stakingRegistry().encode() &&
              replay.accounts.totalBalance() == liquid - right - extra - fee - fee &&
              state.supply == genesis.initialSupply() - fee - fee &&
              state.supply == runtime.supplyState().latestSupply(),
          "Replay or the runtime double-counted locked principal or fees.");

  const auto source = node::FastSyncSnapshot::fromRuntime(runtime, now + 50);
  const auto snapshot = node::FastSyncSnapshot::decode(source.encode());
  require(snapshot.verifiesProtocolStateRoot() && recommit(snapshot, state).digest() == snapshot.digest() &&
              snapshot.protocolDomains().at("staking") == state.staking.encode(),
          "Snapshot failed to preserve the funded staking ledger.");
  auto forged = state;
  require(forged.validators.updateStake(f.a, left.rawUnits() + 1, now + 40).success(),
          "Failed to construct a self-consistent forged validator registry.");
  const auto inflated = recommit(snapshot, forged);
  require(inflated.isValid() && !inflated.verifiesProtocolStateRoot(),
          "Rehashed snapshot assigned voting power to immature collateral.");
  forged = state;
  forged.supply = forged.supply + Amount{1};
  const auto extraSupply = recommit(snapshot, forged);
  require(extraSupply.isValid() && !extraSupply.verifiesProtocolStateRoot(),
          "Rehashed snapshot minted unallocated supply.");
}

} // namespace

int main() {
  try {
    const Fixture fixture;
    sameOwner(fixture);
    runtimeRegistration(fixture);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
