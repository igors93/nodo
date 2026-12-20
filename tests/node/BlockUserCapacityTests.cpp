#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/BlockCapacity.hpp"
#include "core/StateTransitionEngine.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
using utils::Amount;

constexpr std::int64_t genesisTime = 1'900'000'000;
constexpr std::uint64_t userLimit = 3'750'000;
static_assert(userLimit == 3 * core::BlockCapacity::limits.maxBlockUnits / 4);

void testTransactionBoundaries() {
  using Capacity = core::BlockCapacity;
  constexpr auto maximum = Capacity::limits.maxTxUnits;
  static_assert(maximum == 306'268);
  const auto units = [](std::size_t bytes, std::size_t receipt, std::size_t inputs,
                        std::size_t created, std::size_t effects) {
    return Capacity::transactionUnits(core::TransactionType::GOVERNANCE_EXECUTE,
                                      bytes, receipt, {inputs, created}, effects);
  };
  require(units(262144, 8284, 128, 2, 256) == maximum, "Largest legal transaction work");
  require(units(262143, 8284, 128, 2, 256) == maximum - 1 &&
              units(262144, 8283, 128, 2, 256) == maximum - 1 &&
              units(262144, 8284, 127, 2, 256) == maximum - 128 &&
              units(262144, 8284, 128, 1, 256) == maximum - 256 &&
              units(262144, 8284, 128, 2, 255) == maximum - 64,
          "Incorrect marginal transaction work");
  // Drop unrelated costs so only the individual bound can trigger rejection.
  require(!units(262145, 92, 0, 0, 0) && !units(445, 8285, 0, 0, 0) &&
              !units(445, 92, 129, 0, 0) && !units(445, 92, 0, 3, 0) &&
              !units(445, 92, 0, 0, 257) && !units(262145, 8284, 128, 2, 256),
          "Transaction exceeded an independent limit");
}

void testUnits(std::uint64_t target) {
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("units-validator");
  const std::array users{test::consensusTestUserKey("units-user-a"),
                         test::consensusTestUserKey("units-user-b"),
                         test::consensusTestUserKey("units-user-c"),
                         test::consensusTestUserKey("units-user-d")};
  std::vector<config::GenesisAccountConfig> allocations;
  for (const auto &user : users) allocations.push_back(test::fundedConsensusTestAccount(user));
  // With 1,000 transfers the 200-byte receipt label limit would bind
  // before the work limit. Leave headroom for 1,020 real spends.
  const config::NetworkParameters network(config::NetworkParameterValues{
      .chainId = "nodo-localnet-1", .networkName = "localnet",
      .protocolVersion = config::kProtocolVersion, .epochDurationSeconds = 60,
      .minimumValidatorCount = 1, .quorumThresholdNumerator = 2,
      .quorumThresholdDenominator = 3, .maxTransactionsPerBlock = 1024,
      .maxPeerCount = 128});
  const config::GenesisConfig genesis(
      network, genesisTime,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "units")},
      std::move(allocations), "units");
  const p2p::PeerInfo peer("units-peer", "127.0.0.1:19708", config::kProtocolVersion, 0, genesisTime);
  const auto started = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
  require(started.started(), started.reason());
  auto runtime = started.runtime();
  const crypto::Ed25519SignatureProvider ed;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  constexpr auto security = crypto::SecurityContext::USER_TRANSACTION;

  // All spends select real lots, reserving eight inputs and two outputs.
  // Each label byte appears twice (transaction and receipt). For odd
  // totals a burn adds the two domains "burns" and "supply" (19 bytes).
  constexpr std::size_t perSender = 255;
  constexpr auto count = perSender * users.size();
  constexpr auto commonWork = 1024 + 8 * 128 + 2 * 256;
  constexpr auto transferWork = commonWork + 2 * 64 + 256;
  constexpr auto burnWork = commonWork + 4 * 64 + 128;
  constexpr auto receiptBase = 160 + 4 + 9; // includes the coin_lots domain
  constexpr auto transferBase = 218 + receiptBase + 1 + transferWork;
  constexpr auto burnUnits = 226 + receiptBase + 9 + 19 + burnWork;
  static_assert(transferBase == 3336 && burnUnits % 2 == 1);
  const auto burns = target % 2;
  const auto transfers = count - burns;
  const auto extra = (target - transfers * transferBase - burns * burnUnits) / 2;
  std::uint64_t measured = 0, lastUnits = 0;
  std::vector<core::LedgerRecord> records;
  for (std::size_t i = 0; i < count; ++i) {
    // Non-overlapping fee rates preserve this order across the four
    // funded senders while keeping each below the pending nonce quota.
    const auto owner = i / perSender;
    const crypto::Signer sender(users[owner], ed);
    const bool burn = i < burns;
    const auto label = 1 + extra / transfers + (i < burns + extra % transfers);
    require(label <= 200, "Receipt label exceeded its independent limit");
    core::Transaction unsignedTx(burn ? core::TransactionType::BURN : core::TransactionType::TRANSFER,
                                 sender.address(), burn ? "nodo_burn" : std::string(label, 'x'),
                                 Amount{1'000}, Amount{60'000 - 10'000 * owner},
                                 i % perSender + 1, genesisTime + 1);
    unsignedTx.withChainId(genesis.networkParameters().chainId());
    const auto tx = sender.signTransaction(std::move(unsignedTx));
    const auto accepted = runtime.mutableMempool().admitTransaction(
        tx, policy, security, genesisTime + 2);
    require(accepted.accepted(), accepted.reason());
    records.push_back(core::LedgerRecord::fromTransaction(tx, policy, security, genesisTime + 5));
    lastUnits = burn ? burnUnits : transferBase + 2 * (label - 1);
    require(core::BlockCapacity::estimate(tx) == lastUnits,
            "Automatic lot selection estimate differs from the independent work calculation");
    measured += lastUnits;
  }
  require(measured == target, "Input sizes differ from the intended work boundary");

  const core::Block draft(1, runtime.blockchain().tipHash(), records, genesisTime + 5);
  const auto execution = core::StateTransitionEngine::executeBlock(
      draft, ProtocolStateTransition::contextForNextBlock(runtime, 0));
  const bool overflow = target > userLimit;
  require(execution.accepted() != overflow && execution.processedTransactionCount() == count &&
              (!overflow || execution.status() == core::StateTransitionPreviewStatus::CAPACITY_EXCEEDED),
          "Execution disagreed at " + std::to_string(target) + " units: " + execution.reason());
  require(overflow || execution.receipts().size() == count, "Incomplete transfer receipts");
  for (const auto &receipt : execution.receipts()) {
    const auto domains = receipt.transactionType() == core::TransactionType::BURN ? 19 : 0;
    require(receipt.encode().size() == receiptBase + receipt.toAddress().size() + domains,
            "Monetary receipt framing changed");
  }

  const crypto::Bls12381SignatureProvider bls;
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, {count, count - 1, 1, genesisTime + 5}, crypto::Signer(validator, bls));
  const auto selected = count - (overflow ? 1 : 0);
  require(result.finalized() && result.block().records().size() == selected &&
              runtime.mempool().size() == count - selected &&
              (!overflow || runtime.mempool().contains(records.back().sourceId())),
          "Production failed to keep the longest valid prefix: " + result.reason());
  core::BlockCapacity cached;
  for (const auto &record : result.block().records()) {
    require(cached.chargeCached(core::Transaction::decode(record.payload())),
            "Could not recover transaction cost at the persisted tip");
  }
  const auto selectedUnits = measured - (overflow ? lastUnits : 0);
  require(cached.finish(result.block(), 1) == selectedUnits + 2 * 1317 + 128,
          "Tip recovery disagreed with executed receipt and schedule costs");
  require(result.block().baseFeePerUnit() == 1 &&
              result.block().resourceUnits() == selectedUnits + 2 * 1317 + 128 &&
              runtime.nextBaseFeePerUnit() == 2 &&
              ProtocolStateTransition::contextForNextBlock(runtime, 0).baseFeePerUnit() == 2,
          "Congested parent did not raise the price on every runtime path");
  if (!overflow) {
    require(execution.stateRoot() == result.postStateRoot() &&
                execution.receiptsRoot() == result.block().receiptsRoot(),
            "Producer changed an admissible result");
  }
  const auto replay = ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
  require(replay.stateRoot == result.postStateRoot() &&
              replay.receiptsRoot == result.block().receiptsRoot(),
          "Replay disagreed with the committed prefix");
  for (std::size_t i = 0; i < users.size(); ++i) {
    const auto expected = perSender - (overflow && i + 1 == users.size());
    require(replay.accounts.accountOrDefault(users[i].address().value()).nonce() == expected,
            "Replay disagreed with the sender's committed prefix");
  }
}
} // namespace

int main() {
  try {
    testTransactionBoundaries();
    for (auto n : {userLimit - 1, userLimit, userLimit + 1}) testUnits(n);
    std::cout << "User work boundary matched production, finalization and replay.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "Block user work failed: " << e.what() << '\n';
    return 1;
  }
}
