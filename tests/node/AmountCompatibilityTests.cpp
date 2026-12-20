#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionReceipt.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AccountStateSnapshotStore.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistedTipState.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
using test::testHash;
using utils::Amount;
namespace fs = std::filesystem;

constexpr Amount maximum(Amount::MAX_RAW_UNITS);
constexpr std::int64_t now = 1'900'000'000;

struct Directory {
  fs::path path = fs::temp_directory_path() / ("nodo-amount-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  Directory() { require(fs::create_directory(path), "Cannot reserve test directory"); }
  ~Directory() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
  }
};

template <typename F> void rejects(F decode) {
  bool rejected = false;
  try { decode(); } catch (const std::exception &) { rejected = true; }
  require(rejected, "Accepted an invalid monetary encoding");
}

std::string oldBytes(std::int64_t raw) {
  serialization::CanonicalWriter writer;
  writer.writeInt64(raw);
  return writer.byteString();
}

// Replace exactly one known monetary field, keeping its complete framing.
template <typename F>
void rejectHighBit(const std::string &valid, Amount amount, F decode) {
  decode(valid);
  const auto field = oldBytes(amount.signedRawUnits());
  const auto offset = valid.find(field);
  require(offset != std::string::npos && valid.find(field, offset + 1) == std::string::npos,
          "Ambiguous legacy field in fixture");
  for (const auto negative : {std::int64_t{-1}, INT64_MIN}) {
    auto bad = valid;
    bad.replace(offset, field.size(), oldBytes(negative));
    rejects([&] { decode(bad); });
  }
}

void testLegacyEncoding() {
  for (const auto value : {Amount{}, Amount(1), Amount(100'000'000), maximum}) {
    serialization::CanonicalWriter writer;
    writer.writeAmount(value);
    require(writer.byteString() == oldBytes(value.signedRawUnits()),
            "Historical signed encoding changed");
    serialization::CanonicalReader reader(writer.bytes());
    require(reader.readAmount() == value && reader.fullyConsumed(), "Incorrect balance");
  }
  rejects([] { serialization::CanonicalReader(std::string(7, '\0')).readAmount(); });
  rejectHighBit(SupplyDomainCodec::encode(maximum), maximum, SupplyDomainCodec::decode);

  core::AccountStateView accounts;
  require(accounts.putAccount({"recipient", maximum, 9}), "Cannot store maximum");
  const auto root = core::StateRootCalculator::calculateAccountStateRoot(accounts).value();
  const auto genesis = testHash("genesis"), block = testHash("block"), state = testHash("state");
  storage::PersistedTipState tip{genesis, 1, block, state, root, {}, accounts.accounts(), {}};
  rejectHighBit(tip.encode(), maximum, storage::PersistedTipState::decode);
  tip.accounts.emplace_back("other", Amount(1), 0);
  rejects([&] { (void)tip.encode(); });
  tip.accounts.back() = core::AccountState("other", Amount(), 0);
  auto excessive = tip.encode();
  const auto other = excessive.find("other");
  require(other != std::string::npos, "Missing second account");
  excessive.replace(other + 5, 8, oldBytes(1));
  rejects([&] { (void)storage::PersistedTipState::decode(excessive); });

  const FastSyncSnapshot snapshot(genesis, "local-chain", "localnet", 1, block,
                                  state, root, testHash("domains"), accounts.accounts(), now);
  rejectHighBit(snapshot.encode(), maximum, FastSyncSnapshot::decode);
  Directory scratch;
  storage::AccountStateSnapshotStore store(scratch.path);
  store.save({genesis, 1, block, accounts});
  const auto good = storage::AtomicFile::readTextFile(store.snapshotPath());
  const auto loaded = store.load();
  require(loaded && loaded->view().accountOrDefault("recipient").balance() == maximum,
          "Maximum balance lost on disk");
  const auto decimal = std::to_string(maximum.rawUnits());
  for (const auto malformed : {"-1", "-0", "+1", "01", "9223372036854775808",
                               "18446744073709551616"}) {
    auto bad = good;
    bad.replace(bad.find(decimal), decimal.size(), malformed);
    storage::AtomicFile::writeTextFile(store.snapshotPath(), bad);
    require(!store.load(), "Malformed snapshot balance was normalized");
  }
}

void testFinalizedMaximum() {
  Directory scratch;
  const auto v = crypto::KeyPair::createDeterministicBls12381KeyPair("maximum-validator");
  const auto user = test::consensusTestUserKey("maximum-sender");
  const Amount principal(1'000'000);
  const config::GenesisConfig genesis(
      config::NetworkParameters::developmentLocal(), now,
      {config::BootstrapValidatorConfig::funded(v, 1, 1'000'000, "validator")},
      {config::GenesisAccountConfig(user.address().value(), maximum - principal, 0)}, "maximum");
  const p2p::PeerInfo peer("maximum", "127.0.0.1:19717", config::kProtocolVersion, 0, now);
  const NodeDataDirectoryConfig dir(scratch.path);
  const auto init = NodeDataDirectory::initialize(dir, genesis, peer, now + 1);
  require(init.initialized(), init.reason());
  const auto start = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(start.loaded(), start.reason());
  auto runtime = start.runtime();
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  constexpr auto security = crypto::SecurityContext::USER_TRANSACTION;
  const Amount fee(123'456'789);
  const auto sent = maximum - principal - fee;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", sent, fee, 1, now + 2}, crypto::Signer(user, ed),
      genesis.networkParameters().chainId());
  for (const auto value : {sent, fee}) {
    rejectHighBit(tx.encode(), value, core::Transaction::decode);
    const auto receipt = core::TransactionReceipt::applied(tx.id(), tx.type(), tx.fromAddress(),
        tx.toAddress(), sent, fee, 0, 1, testHash("receipt"), {"accounts"});
    rejectHighBit(receipt.encode(), value, core::TransactionReceipt::decode);
  }
  const auto admitted = runtime.mutableMempool().admitTransaction(tx, policy, security, now + 3);
  require(admitted.accepted(), admitted.reason());
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, {1, 1, 1, now + 4}, crypto::Signer(v, bls), &dir);
  require(result.finalized(), result.reason());
  const auto replay = ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
  Amount balances;
  for (const auto &account : replay.accounts.accounts()) balances = balances + account.balance();
  const auto burned = result.feeBurnRecord().burnAmount();
  require(result.block().metered() && burned == fee &&
              result.rewardDistributions().empty() &&
              result.treasuryFeeRecord().treasuryAmount().isZero(),
          "The maximum debit must burn the entire signed fee");
  require(replay.accounts.accountOrDefault(user.address().value()).balance().isZero() &&
          replay.accounts.accountOrDefault("recipient").balance() == sent &&
          balances + principal + burned == maximum && replay.execution.supply == balances + principal &&
          result.supplyDelta().supplyAfter() == balances + principal &&
          replay.stateRoot == result.postStateRoot(), "Maximum debit lost value during replay");

  const auto bytes = FinalizedBlockStore::finalizedBlockFileContents(result);
  const auto artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(bytes);
  require(artifact.isValid(), "Maximum transfer lost on serialization");
  const std::string key = "\ntotalFeeRawUnits=";
  const auto field = bytes.find(key);
  require(field != std::string::npos, "Finalized fee field missing");
  for (const auto malformed : {"-1", "-0", "0123456789", "9223372036854775808"}) {
    auto altered = bytes;
    altered.replace(field + key.size(), std::to_string(fee.rawUnits()).size(), malformed);
    rejects([&] { (void)FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(altered); });
  }
  const auto restart = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, true);
  require(restart.loaded(), restart.reason());
  require(restart.runtime().supplyState().latestSupply() == balances + principal &&
              restart.runtime().blockchain().tipHash() == result.block().hash() &&
              restart.runtime().cachedAccountStateAtTip(0).serialize() == replay.accounts.serialize(),
          "Restart disagreed with maximum transfer and replay");
}
} // namespace

int main() {
  try {
    testLegacyEncoding();
    testFinalizedMaximum();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Monetary compatibility failed: " << error.what() << '\n';
    return 1;
  }
}
