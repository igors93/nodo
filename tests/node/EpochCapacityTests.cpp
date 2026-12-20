#include "../common/AuthenticatedCheckpointFixture.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"
#include "core/BlockCapacity.hpp"
#include "core/BlockStateTransitionValidator.hpp"
#include "core/MempoolBlockProducer.hpp"
#include "core/StateTransitionEngine.hpp"
#include "economics/EpochEmissionPolicy.hpp"
#include "economics/EpochRewardDistributor.hpp"
#include "economics/EpochRewardLedgerBuilder.hpp"
#include "node/EpochParticipation.hpp"
#include "node/FeeEconomics.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <cstddef>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace nodo;
using test::require;
using test::testHash;
using Protocol = node::ProtocolStateTransition;
using Records = std::vector<core::LedgerRecord>;
constexpr auto end = node::NODO_VALIDATOR_EPOCH_BLOCKS;
constexpr auto height = end + 1;

void checkEpochCapacity() {
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto header = test::authenticatedHeader(end);
  const auto chain = core::Blockchain::fromCheckpoint(header);
  const auto &state = header.replayBase()->state();
  const auto now = header.timestamp() + 10;
  const auto validator = state.validatorSetHistory.setAt(height).eligibleValidatorAddresses().at(0);
  const auto context = [&] {
    return Protocol::contextFromReplayState(
        genesis, state, 0, std::make_shared<node::ProtocolExecutionState>(state.execution), now);
  };

  // This fixture supplies the compact participation result. The history
  // reconstruction test separately checks its derivation from an epoch of QCs.
  const node::EpochParticipationSnapshot participation(
      1, 1, end, 2 * end,
      {{validator, 1, economics::ValidationWorkType::CONSENSUS_VOTE,
        economics::ValidationWorkResult::ACCEPTED, header.hash(), testHash("votes"), end, now},
       {validator, 1, economics::ValidationWorkType::VALIDATE_BLOCK,
        economics::ValidationWorkResult::ACCEPTED, header.hash(), testHash("proposals"), end, now}},
      {{validator, 1, 0, 100, economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
        testHash("uptime"), now}});
  const auto distribution = economics::EpochRewardDistributor::distribute(
      1, 1, end, state.execution.supply, utils::Amount(), participation.targetWorkWeight(),
      economics::EpochEmissionPolicy::developmentDefaultPolicy(), participation.workRecords(),
      participation.scoreRecords(), header.hash(), now);
  const auto rewards = economics::EpochRewardLedgerBuilder::buildLedgerRecords(distribution, now);
  auto mandatory = participation.ledgerRecords(now);
  mandatory.insert(mandatory.end(), rewards.records().begin(), rewards.records().end());
  const auto minted = distribution.distributedSecurityEmission();
  require(mandatory.size() == 5 && minted.isPositive(), "Expected a full epoch settlement");

  // Recompute the joint ceiling from the actual development ledger, not
  // from the V1 fixed-size record encoding. An entirely participating set
  // needs both kinds of work, one score and one payout for each member.
  using Capacity = core::BlockCapacity;
  using Meter = Capacity::Meter;
  std::size_t perValidator = 0, summary = 0;
  for (const auto &record : mandatory) {
    if (record.type() == core::LedgerRecordType::PROTECTION_EPOCH)
      summary += Capacity::nestedBytes(record);
    else
      perValidator += Capacity::nestedBytes(record);
  }
  for (const auto n : {794U, 795U, 796U}) {
    const auto required = Capacity::limits.maxTxUnits + 32 * (1459 + 2560 + 1317) +
        1450 + 2 * 1317 + 128 * n + summary + n * perValidator +
        (1 + 4 * n) * (1024 + 64 + 124);
    require((required <= Capacity::limits.maxBlockUnits) == (n <= 795) &&
                Capacity::supportsEpoch(n) == (n <= 795),
            "The development schedule lost its guaranteed settlement and user slot");
  }
  require(!Capacity::supportsEpoch(0) && !Capacity::supportsEpoch(Meter::kMaxAccountedValidators + 1),
          "An empty or unaccountable development schedule passed");
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  constexpr auto user = crypto::SecurityContext::USER_TRANSACTION;
  const auto sender = test::consensusTestUserKey(config::GenesisRegistry::localnetUserKeySeed());
  const auto amount = utils::Amount::fromRawUnits(1000);
  const auto fee = utils::Amount::fromRawUnits(10'000);
  const crypto::Ed25519SignatureProvider provider;
  const auto transfer = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest("epoch-recipient", amount, fee, 1, now - 2),
      crypto::Signer(sender, provider), genesis.networkParameters().chainId());
  mempool::Mempool pool;
  const auto produce = [&](const Records &suffix) {
    return core::MempoolBlockProducer::produceCandidateBlock(
        chain, pool, context(), policy, user, {1, 0}, now, suffix);
  };
  const auto only = produce(mandatory);
  require(only.produced() && only.plan().transactions().empty() &&
          only.block().records().size() == mandatory.size(), only.reason());
  const auto onlyState = Protocol::replayBlock(genesis, state, only.block(), 0, now);
  require(onlyState.stateRoot == only.block().stateRoot() &&
          onlyState.receiptsRoot == only.block().receiptsRoot() &&
          onlyState.execution.supply == state.execution.supply + minted,
          "A settlement without user traffic must still commit the full reward");

  const auto admitted = pool.admitTransaction(transfer, policy, user, now - 1);
  require(admitted.accepted(), admitted.reason());
  const auto mixed = produce(mandatory);
  require(mixed.produced(), mixed.reason());
  const auto &block = mixed.block();
  require(block.index() == height && block.records().size() == mandatory.size() + 1 &&
          block.records().front().sourceTransactionId() == transfer.id() &&
          pool.contains(transfer.id()), "Epoch work displaced the user or mutated the pool");
  for (std::size_t i = 0; i < mandatory.size(); ++i) {
    require(block.records()[i + 1].encode() == mandatory[i].encode(),
            "Producer trimmed or reordered a mandatory settlement record");
  }
  const auto validation = core::BlockStateTransitionValidator::validateCandidateBlock(
      chain, block, context());
  require(validation.accepted() && validation.totalFee() == fee, validation.reason());
  auto appended = chain;
  appended.addBlock(core::Block::decode(block.encode()));
  const auto replayed = Protocol::replayToTip(genesis, appended, 0);
  const auto burn = node::FeeEconomics::buildFeeEconomicBalance(height, fee, block.metered()).burnAmount();
  require(replayed.stateRoot == block.stateRoot() && replayed.receiptsRoot == block.receiptsRoot() &&
          replayed.accounts.accountOrDefault(sender.address().value()).nonce() == 1 &&
          replayed.accounts.accountOrDefault("epoch-recipient").balance() == amount &&
          replayed.accounts.accountOrDefault(validator).balance() ==
              state.accounts.accountOrDefault(validator).balance() + minted &&
          replayed.execution.supply == state.execution.supply - burn + minted,
          "Replay lost a transfer, fee burn or epoch credit");
  const auto nextContext = Protocol::contextFromReplayState(
      genesis, replayed, 0, std::make_shared<node::ProtocolExecutionState>(replayed.execution),
      now + 1);
  const core::Block repeated(height + 1, block.hash(), mandatory, now + 1);
  require(!core::StateTransitionEngine::executeBlock(repeated, nextContext).accepted(),
          "A following block replayed the previous epoch payout");

  // Use a draft to show each omission fails independently of the header roots.
  for (std::size_t i = 0; i < mandatory.size(); ++i) {
    auto incomplete = mandatory;
    incomplete.erase(incomplete.begin() + static_cast<std::ptrdiff_t>(i));
    require(!produce(incomplete).produced(), "Producer accepted incomplete epoch work");
    incomplete.insert(incomplete.begin(), block.records().front());
    const core::Block draft(height, header.hash(), incomplete, now);
    const auto execution = core::StateTransitionEngine::executeBlock(draft, context());
    require(!execution.accepted() && execution.processedTransactionCount() == 1 &&
            execution.reason().find("EPOCH_REWARD_RULE_VIOLATION") != std::string::npos,
            "Missing settlement step escaped execution or failed before processing the user");
    bool rejected = false;
    try {
      const core::Block forged(height, header.hash(), incomplete, now, block.stateRoot(),
                               block.receiptsRoot(), block.resources());
      (void)Protocol::replayBlock(genesis, state, forged, 0, now);
    } catch (const std::logic_error &error) {
      rejected = std::string(error.what()).find("EPOCH_REWARD_RULE_VIOLATION") != std::string::npos;
    }
    require(rejected, "Historical replay accepted an incomplete settlement");
  }
}
} // namespace

int main() {
  try {
    checkEpochCapacity();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Epoch capacity test failed: " << error.what() << '\n';
    return 1;
  }
}
