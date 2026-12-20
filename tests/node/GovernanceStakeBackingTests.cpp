#include "../common/TestFramework.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/StakeBacking.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include <iostream>
#include <memory>
#include <string>

namespace {
using namespace nodo;
using test::require;
using core::TransactionBuilder;
using crypto::KeyPair;
using utils::Amount;

constexpr std::int64_t now = 1'900'000'000;
const Amount fee = Amount::fromRawUnits(10'000);

struct Fixture {
  const crypto::Ed25519SignatureProvider provider{};
  const crypto::Signer owner{
      KeyPair::createDeterministicEd25519KeyPair("vote-owner"), provider};
  const KeyPair first = KeyPair::createDeterministicBls12381KeyPair("vote-first");
  const KeyPair other = KeyPair::createDeterministicBls12381KeyPair("vote-other");
  const config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), now,
      {config::BootstrapValidatorConfig::funded(first, 1, 2'000'000, "first", owner.address()),
       config::BootstrapValidatorConfig::funded(other, 1, 12'000'000, "other", owner.address())},
      {config::GenesisAccountConfig(owner.address(), Amount::fromRawUnits(1'000'000), 0)},
      "governance-stake"};
  const std::string chain = genesis.networkParameters().chainId();
  core::AccountStateView accounts =
      node::ProtocolStateTransition::initialAccountStateView(genesis);
  const node::ProtocolExecutionState initial =
      node::ProtocolStateTransition::initialExecutionState(genesis);
  const core::Transaction proposal;
  const std::shared_ptr<node::ProtocolExecutionState> state =
      std::make_shared<node::ProtocolExecutionState>(initial);

  explicit Fixture(std::uint64_t proposalNonce = 1)
      : proposal(TransactionBuilder::buildSignedGovernanceProposal(
            core::GovernanceProposalPayload::parameterChange(
                core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 500, 200'000, 0, 100'000).encode(),
            fee, proposalNonce, now + 1, owner, chain)) {}

  core::Transaction vote(const KeyPair &key, std::uint64_t nonce) const {
    return TransactionBuilder::buildSignedGovernanceVote(
        proposal.id(), core::GovernanceVotePayload(
                           proposal.id(), key.address().value(), core::GovernanceVoteChoice::YES),
        fee, nonce, now + 1, owner, chain);
  }

  auto executor(std::uint64_t height, const core::ValidatorRegistry &selected) const {
    core::ValidatorSetHistory history;
    require(history.recordSet(height, selected), "Could not freeze the voting set.");
    return node::makeProtocolDomainExecutorFactory(
        *state, history, genesis.networkParameters(), genesis.deterministicId(), state)();
  }

  core::TransactionExecutionResult execute(core::TransactionDomainExecutor &executor,
                                            const core::Transaction &tx,
                                            std::uint64_t height = 1) {
    const auto result = core::TransactionExecutionRouter::execute(
        tx, core::TransactionExecutionContext(accounts, height, now + 1, true, false,
                                              true, "", &executor));
    if (result.success()) accounts = result.accounts();
    return result;
  }

  void finishFirstBlock(core::TransactionDomainExecutor &executor) {
    const auto result = executor.finalizeBlock(accounts, fee + fee + fee + fee, {}, 1, now + 1);
    require(result.applied(), result.reason());
    accounts = result.accounts();
    executor.publish();
    state->lots.verify(accounts, *state, 1, &genesis);
  }

  void rotate(core::TransactionDomainExecutor &executor, const KeyPair &oldKey,
              const KeyPair &newKey, std::uint64_t nonce) {
    const auto tx = TransactionBuilder::buildSignedValidatorKeyRotation(
        core::TransactionBuildRequest(oldKey.address().value(), Amount(), fee, nonce, now + 1),
        newKey.publicKey(), core::ValidatorMetadataId{"rotated"},
        node::ValidatorSetSchedule::activationEpoch(1), core::RotationReasonId{"maintenance"},
        crypto::Bls12381SignatureProvider::createProofOfPossession(
            newKey.publicKey(), newKey.privateKeyForSigningOnly()),
        owner, chain);
    const auto result = execute(executor, tx);
    require(result.success(), result.reason());
  }
};

void testRotationPreservesVotingIdentity() {
  Fixture f;
  const auto middle = KeyPair::createDeterministicBls12381KeyPair("vote-middle");
  const auto last = KeyPair::createDeterministicBls12381KeyPair("vote-last");
  auto executor = f.executor(1, f.initial.validators);
  const auto submitted = f.execute(*executor, f.proposal);
  require(submitted.success(), submitted.reason());
  executor->publish();
  const auto open = f.state->governance;
  const auto originalVote = f.vote(f.first, 2);
  const auto cast = f.execute(*executor, originalVote);
  require(cast.success(), cast.reason());
  f.rotate(*executor, f.first, middle, 3);
  f.rotate(*executor, middle, last, 4);
  const auto repeat = f.vote(last, 5);
  const auto premature = f.execute(*executor, repeat);
  require(!premature.success() && premature.reason().find("voting set") != std::string::npos,
          "The replacement key cannot vote before selection.");
  f.finishFirstBlock(*executor);
  f.state->staking = node::StakingRegistry::decode(f.state->staking.encode());
  f.state->governance = node::GovernanceExecutor::decode(f.state->governance.encode());
  f.state->lots = node::MonetaryLots::decode(f.state->lots.encode());
  node::StakeBacking::verify(f.accounts, *f.state, 1, &f.genesis);

  auto forged = *f.state;
  std::string auditReason;
  require(forged.governance.castVote(f.proposal.id(), last.address().value(),
                                      core::GovernanceVoteChoice::YES, 2'000'000,
                                      1, now + 1, f.vote(last, 5).id(), auditReason), auditReason);
  bool failed = false;
  try { node::StakeBacking::verifyGovernance(forged); }
  catch (const std::invalid_argument &) { failed = true; }
  require(failed, "A restored governance proposal counted two generations of the same key.");

  forged.governance = open;
  require(forged.governance.castVote(f.proposal.id(), f.first.address().value(),
                                      core::GovernanceVoteChoice::YES, 2'000'001,
                                      1, now + 1, originalVote.id(), auditReason), auditReason);
  failed = false;
  try { node::StakeBacking::verifyGovernance(forged); }
  catch (const std::invalid_argument &) { failed = true; }
  require(failed, "A restored governance proposal counted an unfunded vote.");

  const auto activation = node::ValidatorSetSchedule::activationHeight(1);
  const auto selected = node::ValidatorSetSchedule::project(
      f.initial.validators, f.state->validators,
      node::ValidatorSetSchedule::activationEpoch(1), &f.state->staking);
  require(selected.consensusWeightFor(last.address().value()) == 2'000'000,
          "The replacement key should receive the original voting weight.");
  auto restored = f.executor(activation, selected);
  const auto before = f.state->governance.encode();
  const auto duplicate = f.execute(*restored, repeat, activation);
  restored->publish();
  require(!duplicate.success() && duplicate.reason().find("already voted") != std::string::npos &&
              before == f.state->governance.encode(),
          "A vote confirmed before two rotations cannot be repeated after reload.");

  mempool::Mempool pool;
  const auto allowed = [&](const core::Transaction &tx, const node::GovernanceExecutor &votes) {
    const node::TransactionAdmissionContext context(
        f.accounts, pool, f.state->staking, f.state->validators, votes, activation, now + 1);
    std::string reason;
    return node::TransactionAdmissionPolicy::checkDomainRules(tx, context, reason);
  };
  require(allowed(repeat, open) && !allowed(repeat, f.state->governance),
          "Admission must recognize the confirmed vote under the original key.");
  const auto queued = pool.admitTransaction(originalVote, crypto::CryptoPolicy::developmentPolicy(),
                                            crypto::SecurityContext::USER_TRANSACTION, now + 1);
  require(queued.accepted(), queued.reason());
  require(!allowed(repeat, open) && allowed(f.vote(last, 2), open),
          "An old pending vote blocks a second vote but permits same-nonce replacement.");
  const auto independent = f.vote(f.other, 5);
  require(allowed(independent, f.state->governance) &&
              f.execute(*restored, independent, activation).success(),
          "A distinct stake lot owned by the same account must retain its vote.");
  restored->publish();
  f.state->lots.verify(f.accounts, *f.state, activation, &f.genesis, fee);
  node::StakeBacking::verifyGovernance(*f.state);
}

void testGovernanceRespectsActiveAndSelectedStake() {
  Fixture f(2);
  auto selected = f.initial.validators;
  require(selected.updateStake(f.other.address().value(), 10'000'000, now + 1).success(),
          "Could not model a stake increase awaiting selection.");
  auto executor = f.executor(1, selected);
  const auto unlock = TransactionBuilder::buildSignedStakeUnlock(
      core::TransactionBuildRequest(f.first.address().value(), Amount::fromRawUnits(1'000'000),
                                    fee, 1, now + 1), f.owner, f.chain);
  const auto unbonded = f.execute(*executor, unlock);
  require(unbonded.success(), unbonded.reason());
  const auto submitted = f.execute(*executor, f.proposal);
  require(submitted.success(), submitted.reason());
  require(!f.execute(*executor, f.vote(f.first, 3), 2).success(),
          "Missing selection history must prevent a vote.");
  const auto first = f.execute(*executor, f.vote(f.first, 3));
  require(first.success(), first.reason());
  const auto other = f.execute(*executor, f.vote(f.other, 4));
  require(other.success(), other.reason());
  f.finishFirstBlock(*executor);
  const auto snapshot = f.state->governance.proposalSnapshot(f.proposal.id());
  require(snapshot.totalEligibleWeight == 12'000'000 && snapshot.votes.size() == 2,
          "The proposal quorum must use the frozen total even after an unlock.");
  for (const auto &vote : snapshot.votes) {
    require(vote.weight == (vote.validatorAddress == f.first.address().value() ? 1'000'000 : 10'000'000),
            "A vote cannot exceed either active or selected stake.");
  }
}
} // namespace

int main() {
  try {
    testRotationPreservesVotingIdentity();
    testGovernanceRespectsActiveAndSelectedStake();
    std::cout << "Governance stake backing tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Governance stake backing tests failed: " << error.what() << '\n';
    return 1;
  }
}
