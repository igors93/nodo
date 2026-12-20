#include "../common/TestFramework.hpp"

#include "core/StateTransitionEngine.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/TransactionAdmissionValidator.hpp"

#include <algorithm>
#include <iostream>
#include <string>
#include <utility>

namespace {
using namespace nodo;
using namespace nodo::node;
using core::TransactionBuilder;
using crypto::KeyPair;
using test::require;
using utils::Amount;

constexpr std::int64_t now = 1'900'000'000;
constexpr Amount funding{1'000'000}, fee{30'000};
constexpr auto user = crypto::SecurityContext::USER_TRANSACTION;

struct Fixture {
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Signer proposer{KeyPair::createDeterministicEd25519KeyPair("deposit-proposer"), ed};
  const crypto::Signer voter{KeyPair::createDeterministicEd25519KeyPair("deposit-voter"), ed};
  const crypto::Signer validator{KeyPair::createDeterministicBls12381KeyPair("deposit-validator"), bls};
  const config::NetworkParameters network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis{
      network, now,
      {config::BootstrapValidatorConfig::funded(validator.keyPair(), 1, 1'000'000,
                                                "deposit", voter.address())},
      {{proposer.address(), funding, 0}, {voter.address(), funding, 0}}, "proposal-deposits"};
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const std::string payload = core::GovernanceProposalPayload::motion(
      crypto::sha256("deposit motion"), 1, 1).encode();

  NodeRuntime start() const {
    const p2p::PeerInfo peer("deposit-peer", "127.0.0.1:19971", network.protocolVersion(), 0, now);
    const auto result = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
    require(result.started(), result.reason());
    return result.runtime();
  }

  core::Transaction proposal(Amount deposit) const {
    core::Transaction tx(core::TransactionType::GOVERNANCE_PROPOSE, proposer.address(),
                         "nodo_governance", deposit, fee, 1, now + 1, payload);
    tx.withChainId(network.chainId());
    return proposer.signTransaction(std::move(tx));
  }

  TransactionAdmissionResult admit(const NodeRuntime &runtime, const core::Transaction &tx) const {
    const auto &accounts = runtime.cachedAccountStateAtTip(0);
    const TransactionAdmissionContext context(accounts, runtime);
    return TransactionAdmissionValidator::validateNetworkSubmission(
        tx, context, policy, user, ed);
  }

  void finalize(NodeRuntime &runtime, const core::Transaction &tx) const {
    const auto verified = admit(runtime, tx);
    require(verified.accepted(), verified.reason());
    const auto queued = runtime.mutableMempool().admitTransaction(tx, policy, user, tx.timestamp());
    require(queued.accepted(), queued.reason());
    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {1, 1, 1, tx.timestamp() + 1}, validator);
    require(result.finalized() && result.block().records().front().sourceId() == tx.id() &&
                runtime.mempool().empty(), "Proposal lifecycle failed. " + result.reason());
  }

  void reconcile(const NodeRuntime &runtime, Amount liquid, Amount held, Amount burned) const {
    const auto &chain = runtime.blockchain();
    const auto replay = ProtocolStateTransition::replayToTip(genesis, chain, 0);
    const auto &state = replay.execution;
    state.lots.verify(replay.accounts, state, chain.tipHeight(), &genesis);
    const auto snapshot = FastSyncSnapshot::decode(
        FastSyncSnapshot::fromRuntime(runtime, chain.tipTimestamp()).encode());
    const auto restored = snapshot.verifiedExecutionState(&genesis);
    require(restored && restored->lots.encode() == state.lots.encode() &&
                runtime.monetaryLots().encode() == state.lots.encode() &&
                replay.stateRoot == chain.tipStateRoot() && snapshot.stateRoot() == replay.stateRoot,
            "Proposal lots changed in replay or snapshot restoration");
    require(state.lots.deposits() == held && state.lots.availableBalance(proposer.address()) == liquid &&
                replay.accounts.accountOrDefault(proposer.address()).balance() == liquid,
            "Liquid and escrowed proposal funds do not reconcile");

    Amount expectedSupply = genesis.initialSupply() - burned;
    for (std::uint64_t h = 1; h <= chain.tipHeight(); ++h) {
      const auto record = state.burns.find(economics::BurnRecord::feeBurnId(h));
      require(record && record->burnType() == economics::BurnType::FEE_BURN &&
                  record->amount() == fee, "Proposal deposit was mixed with fee burning");
      expectedSupply = expectedSupply - fee;
    }
    std::size_t depositBurns = 0;
    for (const auto &record : state.burns.records()) {
      if (record.burnType() == economics::BurnType::FEE_BURN) continue;
      require(record.burnType() == economics::BurnType::GOVERNANCE_DEPOSIT_BURN &&
                  record.sourceAddress() == proposer.address() &&
                  record.blockHeight() == 2 && record.amount() == burned,
              "Incorrect owner, height or amount of the forfeited deposit");
      ++depositBurns;
    }
    require(depositBurns == (burned.isPositive() ? 1U : 0U) &&
                state.supply == expectedSupply && runtime.supplyState().latestSupply() == expectedSupply,
            "Proposal settlement altered the supply more than once");
  }
};

void rejectUnfunded(const Fixture &fixture) {
  const auto runtime = fixture.start();
  const auto before = runtime.monetaryLots().encode();
  for (const auto deposit : {Amount{}, funding - fee + Amount{1}}) {
    const auto tx = fixture.proposal(deposit);
    require(!fixture.admit(runtime, tx).accepted(), "Unfunded proposal entered the queue");
    if (tx.isStructurallyValid(fixture.policy, user)) {
      const auto record = core::LedgerRecord::fromTransaction(tx, fixture.policy, user, now + 2);
      const core::Block draft(1, runtime.blockchain().tipHash(), {record}, now + 2);
      const auto preview = core::StateTransitionEngine::executeBlock(
          draft, ProtocolStateTransition::contextForNextBlock(runtime, 0));
      require(!preview.accepted() && !preview.processedTransactionCount(),
              "An unfunded proposal reached receipt generation");
    }
    require(runtime.monetaryLots().encode() == before && !runtime.governanceExecutor().hasProposal(tx.id()),
            "A rejected proposal reserved a deposit");
  }
}

void settle(const Fixture &f, const core::Transaction &proposal, GovernanceProposalStatus expected) {
  auto runtime = f.start();
  f.finalize(runtime, proposal);
  const auto liquid = funding - fee - proposal.amount();
  const auto change = runtime.monetaryLots().availableIds(f.proposer.address());
  const auto open = runtime.governanceExecutor();
  require(change.size() == 1 && runtime.governanceExecutor().proposalStatus(proposal.id()) ==
              GovernanceProposalStatus::ACTIVE, "The deposit must be unavailable throughout voting");
  f.reconcile(runtime, liquid, proposal.amount(), {});

  // The only validator belongs to a different account. A refund must
  // always go to the proposer, including when the voter pays the last fee.
  const bool approved = expected == GovernanceProposalStatus::EXECUTED;
  if (expected == GovernanceProposalStatus::EXPIRED) {
    f.finalize(runtime, TransactionBuilder::buildSignedTransfer(
        {"no-quorum", Amount{1}, fee, 1, now + 3}, f.voter, f.network.chainId()));
  } else {
    const core::GovernanceVotePayload vote(proposal.id(), f.validator.address(),
        approved ? core::GovernanceVoteChoice::YES : core::GovernanceVoteChoice::NO);
    f.finalize(runtime, TransactionBuilder::buildSignedGovernanceVote(
        proposal.id(), vote, fee, 1, now + 3, f.voter, f.network.chainId()));
  }
  const auto decision = runtime.governanceExecutor().proposalSnapshot(proposal.id());
  require(decision.status == expected && decision.decidedAtHeight == 3 &&
              decision.tally.approved() == approved, "Unexpected motion outcome");
  const auto burned = approved ? Amount{} : proposal.amount();
  f.reconcile(runtime, funding - fee - burned, {}, burned);

  // Keep every monetary total and owner balance intact. A settled deposit
  // still needs the matching decision in the governance domain.
  auto stale = ProtocolStateTransition::replayToTip(f.genesis, runtime.blockchain(), 0);
  stale.execution.governance = open;
  bool rejected = false;
  try {
    stale.execution.lots.verify(stale.accounts, stale.execution, 2, &f.genesis);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected, "A settled deposit lacked an authenticated governance decision");

  auto available = runtime.monetaryLots().availableIds(f.proposer.address());
  require(std::erase(available, change.front()) == 1 && available.size() == (approved ? 1U : 0U),
          "Expected only an approved motion to create a fresh refund lot");
  if (approved) {
    // Spend exactly the refund, leaving the original change untouched.
    core::Transaction tx(core::TransactionType::TRANSFER, f.proposer.address(), f.voter.address(),
                         proposal.amount() - fee, fee, 2, now + 5, available);
    tx.withChainId(f.network.chainId());
    f.finalize(runtime, f.proposer.signTransaction(std::move(tx)));
  } else {
    f.finalize(runtime, TransactionBuilder::buildSignedTransfer(
        {"after-rejection", Amount{1}, fee, 2, now + 5}, f.voter, f.network.chainId()));
  }
  require(runtime.monetaryLots().availableIds(f.proposer.address()) == change,
          "A settled deposit was released a second time");
  f.reconcile(runtime, liquid, {}, burned);
}
} // namespace

int main() {
  try {
    const Fixture fixture{};
    rejectUnfunded(fixture);
    const auto minimum = TransactionBuilder::buildSignedGovernanceProposal(
        fixture.payload, fee, 1, now + 1, fixture.proposer, fixture.network.chainId());
    require(minimum.amount() == Amount{1}, "The builder must fund the minimum proposal deposit");
    settle(fixture, minimum, GovernanceProposalStatus::REJECTED);
    const auto larger = fixture.proposal(Amount{90'001});
    settle(fixture, larger, GovernanceProposalStatus::EXECUTED);
    settle(fixture, larger, GovernanceProposalStatus::EXPIRED);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Governance lot pipeline failed. " << error.what() << '\n';
    return 1;
  }
}
