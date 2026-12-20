#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/BlockCapacity.hpp"
#include "core/StateTransitionEngine.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"

#include <algorithm>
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

// The development account profile charges declared inputs and creates no
// CoinLot outputs. Use disjoint, canonically ordered IDs in each transfer.
core::Transaction transfer(const crypto::Signer &sender, std::size_t nonce,
                           std::size_t inputCount, std::size_t labelBytes) {
  std::vector<crypto::Hash256> inputs;
  for (std::size_t i = 0; i < inputCount; ++i) {
    inputs.push_back(crypto::sha256(std::to_string(nonce) + "/" + std::to_string(i)));
  }
  std::sort(inputs.begin(), inputs.end());
  core::Transaction tx(core::TransactionType::TRANSFER, sender.address(),
                       std::string(labelBytes, 'x'), Amount::fromRawUnits(1'000),
                       Amount::fromRawUnits(30'000), nonce, genesisTime + 1, std::move(inputs));
  tx.withChainId("nodo-localnet-1");
  return sender.signTransaction(std::move(tx));
}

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
  const auto user = test::consensusTestUserKey("units-user");
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), genesisTime,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "units")},
      {test::fundedConsensusTestAccount(user)}, "units");
  const p2p::PeerInfo peer("units-peer", "127.0.0.1:19708", config::kProtocolVersion, 0, genesisTime);
  const auto started = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
  require(started.started(), started.reason());
  auto runtime = started.runtime();
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Signer sender(user, ed);
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  constexpr auto security = crypto::SecurityContext::USER_TRANSACTION;

  // Independent byte and work calculation. With a one-byte label the
  // transaction and receipt use 218 and 161 bytes. Each additional label
  // byte appears in both. One extra plain transfer selects odd totals.
  constexpr std::size_t full = 168;
  constexpr std::size_t inputs = 128;
  constexpr auto transferWork = 1024 + 64 + 256; // signature, one effect, transfer surcharge
  constexpr auto base = 218 + 161 + transferWork;
  const std::size_t count = full + target % 2;
  const auto extra = (target - count * base - full * inputs * (32 + 128)) / 2;
  std::uint64_t measured = 0, lastUnits = 0;
  std::vector<core::LedgerRecord> records;
  for (std::size_t i = 0; i < count; ++i) {
    const auto label = 1 + extra / count + (i < extra % count);
    const auto tx = transfer(sender, i + 1, i < full ? inputs : 0, label);
    const auto accepted = runtime.mutableMempool().admitTransaction(
        tx, policy, security, genesisTime + 2);
    require(accepted.accepted(), accepted.reason());
    records.push_back(core::LedgerRecord::fromTransaction(tx, policy, security, genesisTime + 5));
    lastUnits = tx.encode().size() + 160 + label + transferWork +
                128 * tx.inputCoinLotIds().size();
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
    require(receipt.encode().size() == 160 + receipt.toAddress().size(),
            "Transfer receipt framing changed");
  }

  const crypto::Bls12381SignatureProvider bls;
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, {count, full, 1, genesisTime + 5}, crypto::Signer(validator, bls));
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
              replay.receiptsRoot == result.block().receiptsRoot() &&
              replay.accounts.accountOrDefault(sender.address()).nonce() == selected,
          "Replay disagreed with the committed prefix");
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
