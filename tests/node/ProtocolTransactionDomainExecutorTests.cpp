#include "../common/TestFramework.hpp"
#include "config/NetworkParameters.hpp"
#include "core/TransactionExecutionRouter.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace nodo;
constexpr std::int64_t kTimestamp = 1900000000;
const crypto::Ed25519SignatureProvider kEd;
const crypto::Signer kSigner(
    crypto::KeyPair::createDeterministicEd25519KeyPair("router-domain-owner"), kEd);
const std::string kOwner = kSigner.address();
const auto kValidator =
    crypto::KeyPair::createDeterministicBls12381KeyPair("router-domain-validator");
const config::GenesisConfig kGenesis{
    config::NetworkParameters::developmentLocal(), kTimestamp,
    {config::BootstrapValidatorConfig::funded(
        kValidator, 1, core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS + 2000,
        "domain-validator-meta", kOwner)},
    {config::GenesisAccountConfig(kOwner, utils::Amount(10'000'000), 0)}, "router-domain"};
using nodo::test::require;

struct Fixture {
  node::ProtocolExecutionState state;
  std::string validatorAddress;
};

Fixture fixture() {
  return {node::ProtocolStateTransition::initialExecutionState(kGenesis),
          kValidator.address().value()};
}

core::AccountStateView accounts() {
  return node::ProtocolStateTransition::initialAccountStateView(kGenesis);
}

core::ValidatorSetHistory selected(const Fixture &base, std::uint64_t height) {
  core::ValidatorSetHistory history;
  require(history.recordSet(height, base.state.validators), "Cannot freeze the selected set.");
  return history;
}

core::Transaction tx(core::TransactionType type, const std::string &target,
                     std::int64_t amount, std::uint64_t nonce,
                     std::string data = {}) {
  auto transaction = data.empty()
             ? core::Transaction(
                   type, kOwner, target, utils::Amount::fromRawUnits(amount),
                   utils::Amount::fromRawUnits(10), nonce, kTimestamp + nonce)
             : core::Transaction(type, kOwner, target,
                                 utils::Amount::fromRawUnits(amount),
                                 utils::Amount::fromRawUnits(10), nonce,
                                 kTimestamp + nonce, std::move(data));
  transaction.withChainId(kGenesis.networkParameters().chainId());
  return kSigner.signTransaction(transaction);
}

core::TransactionExecutionResult
execute(const core::Transaction &transaction,
        const core::AccountStateView &current,
        core::TransactionDomainExecutor &executor, std::uint64_t height) {
  return core::TransactionExecutionRouter::execute(
      transaction,
      core::TransactionExecutionContext(
          current, height, kTimestamp + static_cast<std::int64_t>(height), true,
          false, true, "", &executor));
}

void testCanonicalDomainHandlersAndDeterministicReplay() {
  const Fixture base = fixture();
  auto run = [&](std::shared_ptr<node::ProtocolExecutionState> tracker) {
    auto factory = node::makeProtocolDomainExecutorFactory(
        base.state, selected(base, 200), kGenesis.networkParameters(), kGenesis.deterministicId(), tracker);
    auto executor = factory();
    core::AccountStateView view = accounts();

    const std::vector<core::Transaction> transactions = {
        tx(core::TransactionType::BURN, "nodo_burn", 100, 1),
        tx(core::TransactionType::STAKE_DEPOSIT, base.validatorAddress, 1000,
           2),
        tx(core::TransactionType::STAKE_TOP_UP, base.validatorAddress, 1000, 3),
        tx(core::TransactionType::STAKE_UNLOCK, base.validatorAddress, 500, 4),
        tx(core::TransactionType::GOVERNANCE_PROPOSE, "nodo_governance", 1, 5,
           core::GovernanceProposalPayload::parameterChange(
               nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 250, 201, 0, 1)
               .encode())};

    std::string proposalId;
    std::vector<nodo::crypto::Hash256> receiptHashes;
    for (const auto &transaction : transactions) {
      const auto result = execute(transaction, view, *executor, 200);
      require(result.success(),
              "protocol handler rejected valid transaction: " +
                  result.reason());
      require(result.receipt().isValid(),
              "protocol handler generated invalid receipt");
      view = result.accounts();
      receiptHashes.push_back(result.receipt().receiptHash());
      if (transaction.type() == core::TransactionType::GOVERNANCE_PROPOSE) {
        proposalId = transaction.id().toHex();
      }
    }

    const core::GovernanceVotePayload vote(nodo::crypto::Hash256::parseHex(proposalId), base.validatorAddress,
                                           core::GovernanceVoteChoice::YES);
    const auto voteResult = execute(tx(core::TransactionType::GOVERNANCE_VOTE,
                                       proposalId, 0, 6, vote.encode()),
                                    view, *executor, 200);
    require(voteResult.success(),
            "authorized governance vote must execute: " + voteResult.reason());
    view = voteResult.accounts();
    receiptHashes.push_back(voteResult.receipt().receiptHash());

    const auto finalized = executor->finalizeBlock(
        view, utils::Amount::fromRawUnits(60), {}, 200, kTimestamp + 200);
    require(finalized.applied(),
            "governance decision must finalize at voting boundary: " +
                finalized.reason());
    view = finalized.accounts();

    require(tracker->supply == base.state.supply &&
                tracker->burns.empty() && tracker->governance.encode() == base.state.governance.encode(),
            "A block preview published its effects before acceptance");
    executor->publish();
    tracker->lots.verify(view, *tracker, 200, &kGenesis);
    const utils::Amount expectedSupply = base.state.supply - utils::Amount(160);
    require(tracker->supply == expectedSupply,
            "voluntary and fee burns must reduce canonical supply");
    require(
        tracker->staking.ownedStake(kOwner, base.validatorAddress).rawUnits() ==
            core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS + 4000,
        "deposit, top-up and unlock must update the owned stake "
        "position");
    require(
        tracker->governance.proposalApproved(nodo::crypto::Hash256::parseHex(proposalId)) &&
            tracker->governance.currentValueForTarget(
                node::GovernanceParameterTarget::MINIMUM_FEE_RAW) == "250",
        "governance change must apply only after the authorized weighted vote");
    return std::make_pair(view.serialize(),
                          tracker->lots.encode() + tracker->governance.encode() +
                              tracker->staking.encode() +
                              tracker->validators.encode() +
                              std::to_string(tracker->supply.rawUnits()) +
                              receiptHashes.front().toBytes() +
                              receiptHashes.back().toBytes());
  };

  auto firstTracker =
      std::make_shared<node::ProtocolExecutionState>(base.state);
  auto secondTracker =
      std::make_shared<node::ProtocolExecutionState>(base.state);
  require(run(firstTracker) == run(secondTracker),
          "replaying the same mixed transaction sequence must produce "
          "identical state and receipts");
}

void testWithdrawalCannotDrainStillSlashableVotingWeight() {
  Fixture base = fixture();
  constexpr std::uint64_t extraStake = 2000;
  const std::uint64_t unlockHeight = node::ValidatorSetSchedule::activationHeight(1) + 1;
  const std::int64_t unlockTime = kTimestamp + static_cast<std::int64_t>(unlockHeight);
  const auto frozen = base.state.validators;
  auto tracker = std::make_shared<node::ProtocolExecutionState>(base.state);
  auto pending = node::makeProtocolDomainExecutorFactory(
      base.state, selected(base, unlockHeight), kGenesis.networkParameters(),
      kGenesis.deterministicId(), tracker)();
  const auto unlock = tx(core::TransactionType::STAKE_UNLOCK, base.validatorAddress, extraStake, 1);
  const auto result = execute(unlock, accounts(), *pending, unlockHeight);
  require(result.success(), result.reason());
  const auto settled = pending->finalizeBlock(result.accounts(), unlock.fee(), {}, unlockHeight, unlockTime);
  require(settled.applied(), settled.reason());
  pending->publish();
  base.state = *tracker;
  const std::uint64_t matureHeight =
      unlockHeight + node::StakingRegistry::UNBONDING_DELAY_BLOCKS;
  const std::int64_t matureTime =
      unlockTime + node::AccountabilityWindow::kUnbondingSeconds +
      node::AccountabilityWindow::kFutureBlockSkewSeconds;
  require(base.state.staking
              .withdrawableStake(kOwner, base.validatorAddress, matureHeight,
                                 matureTime)
              .rawUnits() == static_cast<std::int64_t>(extraStake),
          "Both unbonding deadlines must have matured.");

  core::ValidatorSetHistory history;
  const std::uint64_t first =
      matureHeight - node::AccountabilityWindow::kEvidenceMaxAgeBlocks;
  require(history.recordSet(first, frozen),
          "Historical selected set must begin at the evidence horizon.");
  for (std::uint64_t height = first + 1; height <= matureHeight; ++height)
    require(history.recordSet(height, history.setAt(height - 1)),
            "Historical selected set must cover the evidence horizon.");

  auto factory = node::makeProtocolDomainExecutorFactory(
      base.state, history, kGenesis.networkParameters(), kGenesis.deterministicId(), tracker);
  auto executor = factory();
  const auto withdraw = tx(core::TransactionType::STAKE_WITHDRAW, base.validatorAddress, extraStake, 2);
  const auto rejected = core::TransactionExecutionRouter::execute(
      withdraw, core::TransactionExecutionContext(settled.accounts(), matureHeight, matureTime,
                                                 true, false, true, "", executor.get()));
  executor->publish();
  require(!rejected.success() && rejected.reason().find("slashable votes") != std::string::npos &&
              tracker->lots.encode() == base.state.lots.encode(),
          "Cooldown alone must never release collateral for live vote evidence.");
}

void testValidatorRegistrationExitAndUnjail() {
  Fixture base = fixture();
  auto tracker = std::make_shared<node::ProtocolExecutionState>(base.state);
  auto factory = node::makeProtocolDomainExecutorFactory(
      base.state, selected(base, 100), kGenesis.networkParameters(), kGenesis.deterministicId(), tracker);
  auto executor = factory();
  core::AccountStateView view = accounts();

  const crypto::KeyPair newValidator =
      crypto::KeyPair::createDeterministicBls12381KeyPair(
          "new-domain-validator");
  const std::string newAddress =
      crypto::AddressDerivation::deriveFromPublicKey(newValidator.publicKey())
          .value();
  const core::ValidatorRegistrationPayload registration(
      newValidator.publicKey(), nodo::core::ValidatorMetadataId{"new-validator-meta"},
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          newValidator.publicKey(), newValidator.privateKeyForSigningOnly()));
  const auto registered =
      execute(tx(core::TransactionType::VALIDATOR_REGISTER, newAddress,
                 core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS, 1,
                 registration.encode()),
              view, *executor, 100);
  require(registered.success(),
          "validator registration must execute: " + registered.reason());
  require(tracker->validators.entryForAddress(newAddress) == nullptr,
          "Preview must not publish a pending validator.");
  executor->publish();
  require(tracker->validators.entryForAddress(newAddress) != nullptr &&
              tracker->validators.entryForAddress(newAddress)->ownerAddress() ==
                  kOwner,
          "validator registration must commit identity, owner and pending "
          "lifecycle state");

  const auto exit = execute(tx(core::TransactionType::VALIDATOR_EXIT_REQUEST,
                               base.validatorAddress, 0, 2),
                            registered.accounts(), *executor, 100);
  executor->publish();
  require(exit.success() &&
              tracker->validators.entryForAddress(base.validatorAddress)
                      ->status() ==
                  core::ValidatorRegistrationStatus::EXIT_REQUESTED,
          "validator owner must be able to request deterministic exit");

  Fixture jailed = fixture();
  require(jailed.state.validators
              .jailValidator(jailed.validatorAddress, 1, kTimestamp + 2)
              .success(),
          "jailed fixture registry update failed");
  jailed.state.staking.applyPenaltyState(jailed.validatorAddress, {}, true, false, 1);
  auto jailedTracker =
      std::make_shared<node::ProtocolExecutionState>(jailed.state);
  auto jailedFactory = node::makeProtocolDomainExecutorFactory(
      jailed.state, selected(base, 100), kGenesis.networkParameters(), kGenesis.deterministicId(), jailedTracker);
  auto jailedExecutor = jailedFactory();
  const auto unjailed =
      execute(tx(core::TransactionType::VALIDATOR_UNJAIL_REQUEST,
                 jailed.validatorAddress, 0, 1),
              accounts(), *jailedExecutor, 100);
  jailedExecutor->publish();
  require(
      unjailed.success() &&
          !jailedTracker->validators.entryForAddress(jailed.validatorAddress)
               ->jailed() &&
          !jailedTracker->staking.accountOrDefault(jailed.validatorAddress)
               .jailed(),
      "authorized unjail must update validator registry and staking state "
      "together");
}

} // namespace

int main() {
  try {
    testCanonicalDomainHandlersAndDeterministicReplay();
    testWithdrawalCannotDrainStillSlashableVotingWeight();
    testValidatorRegistrationExitAndUnjail();
    std::cout << "Protocol transaction domain executor tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Protocol transaction domain executor tests failed: "
              << error.what() << '\n';
    return 1;
  }
}
