#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "config/ProtocolVersion.hpp"
#include "core/BlockCapacity.hpp"
#include "core/MempoolBlockProducer.hpp"
#include "core/StateTransitionEngine.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/TransactionAdmissionValidator.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
using utils::Amount;
namespace fs = std::filesystem;
constexpr std::int64_t now = 1'900'000'000;
constexpr auto security = crypto::SecurityContext::USER_TRANSACTION;

struct Directory {
  fs::path path = fs::temp_directory_path() / ("nodo-metered-admission-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  Directory() { require(fs::create_directory(path), "Cannot reserve test directory"); }
  ~Directory() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
  }
};

void testMeteredAdmission() {
  Directory scratch;
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("metered-validator");
  const auto user = test::consensusTestUserKey("metered-sender");
  const auto network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis(
      network, now, {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "validator")},
      {test::fundedConsensusTestAccount(user)}, "metered-admission");
  const p2p::PeerInfo peer("metered", "127.0.0.1:19673", config::kProtocolVersion, 0, now);
  const NodeDataDirectoryConfig dir(scratch.path);
  const auto init = NodeDataDirectory::initialize(dir, genesis, peer, now + 1);
  require(init.initialized(), init.reason());
  const auto start = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(start.loaded(), start.reason());
  auto runtime = start.runtime();
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const auto transfer = [&](std::uint64_t nonce, std::uint64_t fee) {
    return core::TransactionBuilder::buildSignedTransfer(
        {"recipient", Amount(1000), Amount(fee), nonce, now + 2},
        crypto::Signer(user, ed), network.chainId());
  };
  const auto units = core::BlockCapacity::estimate(transfer(1, 0)).value();
  const auto cost = runtime.effectiveMinimumFeeRawUnits() + units * runtime.nextBaseFeePerUnit();
  const auto head = transfer(1, cost);
  const auto next = transfer(2, cost + 1);
  const auto accounts = runtime.cachedAccountStateAtTip(0);
  const auto parent = runtime.blockchain().tipHash();
  const auto supply = runtime.supplyState().latestSupply();
  const TransactionAdmissionContext context(accounts, runtime);
  const auto preview = [&](const core::Transaction &tx) {
    return TransactionAdmissionValidator::validateNetworkSubmission(
        tx, network, accounts, runtime.mempool(), policy, security, ed,
        runtime.effectiveMinimumFeeRawUnits(), &context);
  };
  const auto low = transfer(1, cost - 1);
  require(preview(low).status() == TransactionAdmissionStatus::BELOW_MINIMUM_FEE &&
              !runtime.mutableMempool().admitTransaction(low, policy, security, now + 3).success(),
          "Underpriced transfer admitted");
  require(!preview(next).accepted(), "Dry run admitted a nonce gap");
  const auto ready = preview(head);
  require(ready.accepted(), ready.reason());
  require(runtime.mempool().empty() && runtime.blockchain().tipHash() == parent &&
              runtime.cachedAccountStateAtTip(0).stateRoot() == accounts.stateRoot() &&
              runtime.supplyState().latestSupply() == supply,
          "A preview published an unfinalized change");
  const auto store = [&](const core::Transaction &tx) {
    const auto saved = PersistentMempoolStore::persistTransaction(
        dir, tx, user.publicKey(), now + 3, &context);
    require(saved.stored(), saved.reason());
    const auto result = runtime.mutableMempool().admitTransaction(tx, policy, security, now + 3);
    require(result.success(), result.reason());
  };
  store(head);
  const auto pending = preview(next);
  require(pending.accepted(), pending.reason());
  store(next);
  const auto replace = transfer(1, cost * 2);
  require(preview(replace).accepted(), "Valid replacement rejected");
  store(replace);
  require(!fs::exists(PersistentMempoolStore::transactionFilePath(dir, head.id())) &&
              runtime.mempool().size() == 2, "Stale replacement survived a durable write");

  // File order uses transaction IDs. A recovered queue must still preview
  // nonce 1 before nonce 2 and drop a newly unaffordable pending suffix.
  const auto stale = transfer(3, cost - 1);
  require(PersistentMempoolStore::persistTransaction(dir, stale, user.publicKey(), now + 4).stored(),
          "Cannot prepare stale transaction on disk");
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(loaded.loaded(), loaded.reason());
  auto restored = loaded.runtime();
  const auto queued = restored.mempool().transactionsForBlock(3, accounts);
  require(queued.size() == 2 && queued[0].id() == replace.id() && queued[1].id() == next.id() &&
              restored.mempool().entry(next.id())->units() == units &&
              !fs::exists(PersistentMempoolStore::transactionFilePath(dir, stale.id())),
          "Reload did not enforce nonce and price against the tip");
  const auto executed = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      restored, {2, 1, 1, now + 6}, crypto::Signer(validator, bls), &dir);
  require(executed.finalized(), executed.reason());
  const auto checked = core::StateTransitionEngine::executeBlock(
      executed.block(), ProtocolStateTransition::contextForNextBlock(runtime, 0));
  require(checked.accepted() && checked.receipts().size() == 2 &&
              checked.receipts()[0].resourceUnits() == units &&
              checked.receipts()[1].resourceUnits() == units &&
              restored.mempool().empty() &&
              restored.supplyState().latestSupply() + replace.fee() + next.fee() == supply,
          "Admission, executed receipts or complete fee burn disagree");

  const auto overspent = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", accounts.accountOrDefault(user.address().value()).balance() - Amount(cost),
       Amount(cost), 3, now + 7},
      crypto::Signer(user, ed), network.chainId());
  const auto dependent = transfer(4, cost);
  require(PersistentMempoolStore::persistTransaction(
              dir, overspent, user.publicKey(), now + 8).stored() &&
              PersistentMempoolStore::persistTransaction(
                  dir, dependent, user.publicKey(), now + 8).stored(),
          "Cannot simulate a pending balance invalidated by a committed block");
  const auto restarted = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
  require(restarted.loaded(), restarted.reason());
  require(restarted.runtime().blockchain().tipHash() == executed.block().hash() &&
              restarted.runtime().mempool().empty() &&
              !fs::exists(PersistentMempoolStore::transactionFilePath(dir, overspent.id())) &&
              !fs::exists(PersistentMempoolStore::transactionFilePath(dir, dependent.id())),
          "An unspendable queue blocked recovery or stranded a future nonce");

  // Simulate a high-rate queue made unspendable by a change of parent.
  // A one-slot proposal must still consider the next eligible sender.
  // The original directory already committed a different height one.
  // A stale copy of its signer cannot be used to construct the peer fork.
  auto staleSigner = start.runtime();
  staleSigner.mutableMempool() = runtime.mempool();
  const auto refused = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      staleSigner, {1, 1, 1, now + 7}, crypto::Signer(validator, bls));
  require(refused.status() == RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED,
          "A stale disk-backed runtime signed a competing block");
  auto peerRuntime = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16}).runtime();
  auto recipient = peerRuntime;
  recipient.mutableMempool() = runtime.mempool();
  auto &pool = peerRuntime.mutableMempool();
  const auto other = test::consensusTestUserKey("unfunded");
  const auto invalid = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", Amount(1000), Amount(cost * 5), 1, now + 2},
      crypto::Signer(other, ed), network.chainId());
  require(pool.admitTransaction(invalid, policy, security, now + 3).success() &&
              pool.admitTransaction(head, policy, security, now + 4).success() &&
              pool.transactionsForBlock(1, accounts).at(0).id() == invalid.id(),
          "Cannot prepare stale head");
  const auto before = pool.serialize();
  const auto proposed = core::MempoolBlockProducer::produceCandidateBlock(
      peerRuntime.blockchain(), pool, ProtocolStateTransition::contextForNextBlock(peerRuntime, 0),
      policy, security, {1, 1}, now + 7);
  require(proposed.produced() && proposed.plan().transactions().at(0).id() == head.id() &&
              pool.serialize() == before && peerRuntime.blockchain().tipHash() == parent,
          "A stale transaction blocked valid users or modified the live pool");
  const auto peerBlock = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      peerRuntime, {1, 1, 1, now + 7}, crypto::Signer(validator, bls));
  require(peerBlock.finalized(), peerBlock.reason());
  const auto imported = RuntimeBlockPipeline::commitCertifiedBlock(
      recipient, peerBlock.block(), peerBlock.certificate(), now + 8);
  require(imported.finalized(), imported.reason());
  require(recipient.mempool().size() == 1 && recipient.mempool().contains(next.id()) &&
              recipient.mempool().baseFeePerUnit() == recipient.nextBaseFeePerUnit(),
          "A peer's conflicting nonce survived commit or invalidated its valid successor");
}
} // namespace

int main() {
  try {
    testMeteredAdmission();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Metered admission failed: " << error.what() << '\n';
    return 1;
  }
}
