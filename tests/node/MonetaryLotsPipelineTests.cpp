#include "../common/HistoryChainFixture.hpp"

#include "core/BlockStateTransitionValidator.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/StateTransitionEngine.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/LocalArtifactImportService.hpp"
#include "node/MonetaryLots.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"
#include "node/history/HistoryStore.hpp"
#include "p2p/LoopbackTransport.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::HistoryChainFixture;
using test::require;
using crypto::Hash256;
using utils::Amount;

constexpr Amount fee{30'000};
constexpr auto user = crypto::SecurityContext::USER_TRANSACTION;
const auto genesis = HistoryChainFixture::genesis();
const auto &network = genesis.networkParameters();
const auto policy = crypto::CryptoPolicy::developmentPolicy();
const p2p::PeerInfo peer(HistoryChainFixture::peerId(), "127.0.0.1:9911",
                         network.protocolVersion(), 0, HistoryChainFixture::kBaseTimestamp);
const NodeRuntimeConfig configForTest(genesis, peer, network.maxPeerCount());
const crypto::Ed25519SignatureProvider ed;
const crypto::Bls12381SignatureProvider bls;
const crypto::Signer sender(
    crypto::KeyPair::createDeterministicEd25519KeyPair(config::GenesisRegistry::localnetUserKeySeed()), ed);
const crypto::Signer recipient(crypto::KeyPair::createDeterministicEd25519KeyPair("lot-recipient"), ed);
const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("nodo-localnet-validator-seed");

void rejects(const auto &action, const std::string &message) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

NodeRuntime reload(const HistoryChainFixture &fixture, bool replay = false) {
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(fixture.directory(), genesis, peer, replay);
  require(loaded.loaded(), loaded.reason());
  return loaded.runtime();
}

core::Transaction transfer(std::uint64_t nonce, std::vector<Hash256> ids, Amount offer = fee) {
  // The recipient's first lot alone could pay the entire second debit.
  // A different owner must be the reason it cannot fund that transfer.
  const auto amount = nonce == 1 ? Amount{1'000'000} : Amount{500'000};
  core::Transaction tx(core::TransactionType::TRANSFER, sender.address(), recipient.address(),
                       amount, offer, nonce, HistoryChainFixture::timestampFor(nonce) - 5,
                       std::move(ids));
  tx.withChainId(network.chainId());
  return sender.signTransaction(std::move(tx));
}

core::LedgerRecord record(const core::Transaction &tx, std::int64_t blockTime) {
  return core::LedgerRecord::fromTransaction(tx, policy, user, blockTime);
}

TransactionAdmissionResult admit(const NodeRuntime &runtime, const core::Transaction &tx) {
  const auto &accounts = runtime.cachedAccountStateAtTip(0);
  const TransactionAdmissionContext context(accounts, runtime);
  return TransactionAdmissionValidator::validateNetworkSubmission(
        tx, context, policy, user, ed);
}

// Count real signer calls to detect a vote discarded only after signing.
struct SigningProbe final : crypto::SignatureProvider {
  mutable unsigned calls = 0;
  crypto::CryptoAlgorithm algorithm() const override { return bls.algorithm(); }
  crypto::Signature sign(const std::string &message, const crypto::PublicKey &pub,
                         const crypto::PrivateKey &secret, crypto::SigningDomain domain) const override {
    ++calls;
    return bls.sign(message, pub, secret, domain);
  }
  crypto::SignatureVerificationResult verify(
      const std::string &message, const crypto::Signature &signature) const override {
    return bls.verify(message, signature);
  }
};

void checkVote(NodeRuntime runtime, const core::Block &block, bool allowed) {
  const auto validation = core::BlockStateTransitionValidator::validateCandidateBlock(
      runtime.blockchain(), block, ProtocolStateTransition::contextForNextBlock(runtime, 0));
  require(validation.accepted() == allowed, "Unexpected proposal decision. " + validation.reason());
  p2p::LoopbackTransport transport(std::make_shared<p2p::LoopbackTransportBus>());
  p2p::GossipMesh mesh({peer.peerId(), network.networkName(), network.chainId(),
                        network.protocolVersion(), genesis.deterministicId(), 60, 2, 100, 50},
                       transport);
  SigningProbe probe;
  const crypto::Signer signer(key, probe);
  const auto vote = consensus::BlockVotingPhase::castPrevote(
      runtime, block, 1, block.timestamp() + 1, signer, mesh);
  require(vote.cast() == allowed && probe.calls == (allowed ? 1U : 0U),
          "Unexpected PREVOTE signature. " + vote.reason());
}

RuntimeBlockPipelineResult produce(NodeRuntime &runtime, const core::Transaction &tx) {
  const auto admitted = admit(runtime, tx);
  require(admitted.accepted(), "Valid explicit spend rejected. " + admitted.reason());
  const auto queued = runtime.mutableMempool().admitTransaction(tx, policy, user, tx.timestamp() + 1);
  require(queued.accepted(), queued.reason());
  const auto lots = runtime.monetaryLots().encode();
  const RuntimeBlockPipelineConfig options(1, 1, 1, tx.timestamp() + 5);
  const auto candidate = consensus::BlockProductionPhase::produce(runtime, options);
  require(candidate.produced() && runtime.monetaryLots().encode() == lots,
          "Candidate changed the parent's lots. " + candidate.reason());
  checkVote(runtime, candidate.block(), true);
  const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
      runtime, options, crypto::Signer(key, bls));
  require(result.finalized() && result.block().hash() == candidate.block().hash() &&
              result.finalizedTransactionIds() == std::vector<Hash256>{tx.id()} &&
              runtime.mempool().empty() && runtime.monetaryLots().encode() != lots,
          "Finalization changed the selected transaction or state. " + result.reason());
  return result;
}

core::Block invalidSpend(const NodeRuntime &parent, const core::Block &control,
                         const Hash256 &input, const std::string &label) {
  const auto tx = transfer(control.index(), {input});
  require(tx.verifyAuthorization(network.chainId(), policy, user, ed),
          label + " must have a genuine sender signature");
  const auto admission = admit(parent, tx);
  require(!admission.accepted(), label + " passed network admission");

  // A draft has no supplied roots. Rejection must already happen during
  // execution, even if a later header comparison would also fail.
  const core::Block draft(control.index(), control.previousHash(), {record(tx, control.timestamp())},
                          control.timestamp());
  const auto context = ProtocolStateTransition::contextForNextBlock(parent, 0);
  const auto preview = core::StateTransitionEngine::executeBlock(draft, context);
  require(!preview.accepted() && preview.processedTransactionCount() == 0,
          label + " reached receipt generation. " + preview.reason());
  auto producer = parent;
  const auto queued = producer.mutableMempool().admitTransaction(tx, policy, user, tx.timestamp() + 1);
  if (queued.accepted()) {
    const auto produced = consensus::BlockProductionPhase::produce(producer, {1, 1, 1, draft.timestamp()});
    require(!produced.produced(), label + " selected from a stale mempool");
  }
  const core::Block block(control.index(), control.previousHash(), draft.records(), control.timestamp(),
                          control.stateRoot(), control.receiptsRoot(), control.resources());
  require(block.isValid(true), "Expected a structurally valid block");
  checkVote(parent, block, false);
  rejects([&] { ProtocolStateTransition::replayNextBlock(parent, block, 0); },
          label + " passed replay");
  return block;
}

void rejectReuseInBatch(NodeRuntime parent, const Hash256 &id) {
  rejects([&] { transfer(1, {id, id}); }, "Duplicate lot IDs in a single input vector accepted");
  const auto first = transfer(1, {id});
  const auto second = transfer(2, {id});
  require(first.id() != second.id(), "Expected two independently signed transactions");
  const auto before = parent.monetaryLots().encode();
  const auto accepted = parent.mutableMempool().admitTransaction(first, policy, user, first.timestamp() + 1);
  require(accepted.accepted() && !admit(parent, second).accepted(),
          "Pending prefix allowed consecutive nonces to spend the same lot");
  const auto blockTime = second.timestamp() + 5;
  const core::Block draft(1, parent.blockchain().tipHash(),
                          {record(first, blockTime), record(second, blockTime)}, blockTime);
  const auto result = core::StateTransitionEngine::executeBlock(
      draft, ProtocolStateTransition::contextForNextBlock(parent, 0));
  require(!result.accepted() && result.processedTransactionCount() == 1 &&
              parent.monetaryLots().encode() == before && parent.blockchain().tipHeight() == 0,
          "Double spend committed its valid prefix. " + result.reason());
}

void verifyTip(const NodeRuntime &runtime, const std::string &expected) {
  const auto &chain = runtime.blockchain();
  const auto replayed = ProtocolStateTransition::replayToTip(genesis, chain, 0);
  const auto &lots = runtime.monetaryLots();
  lots.verify(replayed.accounts, replayed.execution, chain.tipHeight(), &genesis);
  require(replayed.execution.lots.encode() == expected && lots.encode() == expected &&
              replayed.stateRoot == chain.tipStateRoot() &&
              replayed.execution.supply == runtime.supplyState().latestSupply(),
          "Replay, runtime and finalized lot commitments disagree");
  for (const auto &account : replayed.accounts.accounts())
    require(lots.availableBalance(account.address()) == account.balance(),
            "Owner balance mismatch for " + account.address());
  if (const auto store = runtime.persistentChainStore()) {
    const auto persisted = store->loadTipState(chain.tipHeight());
    require(persisted && persisted->protocolDomains.at("coin_lots") == lots.tree().summary("coin_lots") &&
                persisted->trees.at("coin_lots").root() == lots.tree().root() &&
                persisted->trees.at("@coin_live").root() == lots.liveTree().root(),
            "Tip state did not commit the canonical registry");
    auto incomplete = *persisted;
    incomplete.protocolDomains.erase("coin_lots");
    rejects([&] {
      ProtocolStateTransition::authenticatePersistedTipState(
          genesis, incomplete, chain, &runtime.validatorSetHistory());
    }, "Tip authentication allowed a missing lot domain");
  }
}

void checkNamedSubset(NodeRuntime runtime) {
  const auto ids = runtime.monetaryLots().availableIds(recipient.address());
  require(ids.size() == 2 && runtime.monetaryLots().availableBalance(recipient.address()) == Amount{1'500'000},
          "Expected two unspent payments to the same recipient");
  const auto payment = [](std::vector<Hash256> inputs) {
    core::Transaction tx(core::TransactionType::TRANSFER, recipient.address(), sender.address(),
                         Amount{1'200'000}, fee, 1, HistoryChainFixture::timestampFor(3) - 5,
                         std::move(inputs));
    tx.withChainId(network.chainId());
    return recipient.signTransaction(std::move(tx));
  };
  const auto before = runtime.monetaryLots().encode();
  for (const auto &id : ids) {
    // Either input alone falls short, even though the account can pay.
    const auto tx = payment({id});
    const auto blockTime = tx.timestamp() + 5;
    const core::Block draft(3, runtime.blockchain().tipHash(), {record(tx, blockTime)}, blockTime);
    const auto preview = core::StateTransitionEngine::executeBlock(
        draft, ProtocolStateTransition::contextForNextBlock(runtime, 0));
    require(tx.verifyAuthorization(network.chainId(), policy, user, ed) &&
                !admit(runtime, tx).accepted() && !preview.accepted() &&
                preview.processedTransactionCount() == 0 && runtime.monetaryLots().encode() == before,
            "An explicit shortfall silently consumed unnamed lots");
  }
  produce(runtime, payment(ids));
  const auto &lots = runtime.monetaryLots();
  const auto change = lots.availableIds(recipient.address());
  require(change.size() == 1 && change.front() != ids[0] && change.front() != ids[1] &&
              lots.availableBalance(recipient.address()) == Amount{270'000} &&
              runtime.supplyState().latestSupply() == genesis.initialSupply() - fee - fee - fee,
          "Multi-input payment failed to consume both inputs and return the exact change");
  verifyTip(runtime, lots.encode());
}

void checkPreviewBase(const NodeRuntime &runtime, const core::Block &committed) {
  const core::Block draft(committed.index(), committed.previousHash(), committed.records(),
                          committed.timestamp());
  const auto canonical = ProtocolStateTransition::contextForNextBlock(runtime, 0);
  // Reuse the real executor, varying only its advertised parent and pricing.
  const auto context = [&](core::StateDomains domains, std::uint64_t price, bool required = true) {
    return core::StateTransitionPreviewContext(
        canonical.minimumFeeRawUnits(), canonical.accountStateView(), false, true, "", 0,
        network.chainId(), network.networkName(), std::move(domains), {},
        [canonical] { return canonical.createDomainExecutor(); }, required, price);
  };
  const auto &domains = canonical.deterministicStateDomains();
  const auto price = canonical.baseFeePerUnit();
  const auto accepted = core::StateTransitionEngine::executeBlock(draft, context(domains, price));
  require(price && accepted.accepted() && accepted.stateRoot() == committed.stateRoot() &&
              accepted.receiptsRoot() == committed.receiptsRoot(),
          "Control preview failed to reproduce the committed transfer. " + accepted.reason());

  const auto reject = [&](const core::StateTransitionPreviewContext &bad, const std::string &label) {
    for (const auto &result : {core::StateTransitionEngine::executeBlock(draft, bad),
                               core::StateTransitionPreview::previewBlock(draft, bad)}) {
      require(result.status() == core::StateTransitionPreviewStatus::INVALID_CONTEXT &&
                  !result.processedTransactionCount() && result.receipts().empty(),
              label + " reached user execution. " + result.reason());
    }
    const auto validation = core::BlockStateTransitionValidator::validateCandidateBlock(
        runtime.blockchain(), committed, bad);
    require(!validation.accepted(), label + " authorized a committed block");
  };
  auto missing = domains.values();
  require(missing.erase("coin_lots") == 1, "The authenticated parent must carry lots");
  auto stale = domains;
  stale.set("coin_lots", MonetaryLots::genesis(genesis).encode());
  reject(context(missing, price), "Missing parent lots");
  reject(context(stale, price), "A valid genesis ledger substituted at height one");
  reject(context(domains, 0), "Metering disabled on a current executor");
  reject(context(missing, 0), "Legacy pricing without historical replay");
  reject(context(missing, 0, false), "Optional current executor with legacy pricing");

  auto replay = ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
  replay.execution.lots = {};
  rejects([&] {
    ProtocolStateTransition::contextFromReplayState(
        genesis, replay, 0, std::make_shared<ProtocolExecutionState>());
  },
          "A cached encoding supplied a missing replay ledger");
}

void rejectRebalancedSnapshot(const NodeRuntime &runtime) {
  const auto snapshot = FastSyncSnapshot::decode(
      FastSyncSnapshot::fromRuntime(runtime, runtime.blockchain().tipTimestamp()).encode());
  require(snapshot.verifiesProtocolStateRoot() &&
              snapshot.protocolDomains().at("coin_lots") == runtime.monetaryLots().encode(),
          "Fast snapshot failed to carry the finalized lot registry");
  // Rebuild both commitments to isolate ledger validation from stale hashes.
  const auto rebuild = [&](const auto &values) {
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(values.size()));
    for (const auto &[name, bytes] : values) {
      writer.writeString(name);
      writer.writeString(bytes);
    }
    const auto digest = crypto::taggedHash("SNAPSHOT/DOMAINS", writer.byteString());
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
        snapshot.accountStateView(), values.contains("coin_lots")
            ? protocolExecutionDomains(ProtocolDomainCodec::decodeState(values)) : values);
    return FastSyncSnapshot(snapshot.genesisConfigId(), snapshot.chainId(), snapshot.networkName(),
        snapshot.blockHeight(), snapshot.blockHash(), root.value(), snapshot.accountRoot(), digest,
        snapshot.accountStateView().accounts(), snapshot.createdAt(), values);
  };
  auto domains = snapshot.protocolDomains();
  require(rebuild(domains).encode() == snapshot.encode(), "Incorrect control snapshot commitments");
  domains.erase("coin_lots");
  rejects([&] { ProtocolDomainCodec::decodeState(domains); }, "Domain codec accepted absent lots");
  const auto missing = rebuild(domains);
  require(missing.isValid() && !missing.verifiesProtocolStateRoot(&genesis),
          "Recomputed snapshot omitted the lot history");
  domains["coin_lots"] = MonetaryLots::genesis(genesis).encode();
  const auto stale = rebuild(domains);
  require(stale.isValid() && !stale.verifiesProtocolStateRoot(&genesis),
          "Recomputed snapshot reused genesis lots after a finalized spend");
  domains["coin_lots"] = runtime.monetaryLots().encode() + "x";
  rejects([&] { ProtocolDomainCodec::decodeState(domains); }, "Domain codec accepted trailing bytes");

  // Keep total supply and all domain digests intact. Even a newly
  // recomputed state root cannot authorize a unit moved between owners.
  auto accounts = snapshot.accountStateView();
  const auto a = accounts.accountOrDefault(sender.address());
  const auto b = accounts.accountOrDefault(recipient.address());
  require(accounts.putAccount({a.address(), a.balance() - Amount{1}, a.nonce()}) &&
              accounts.putAccount({b.address(), b.balance() + Amount{1}, b.nonce()}) &&
              accounts.totalBalance() == snapshot.accountStateView().totalBalance(),
          "Could not prepare a balanced account substitution");
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
      accounts, protocolExecutionDomains(ProtocolDomainCodec::decodeState(snapshot.protocolDomains())));
  require(root && *root != snapshot.stateRoot(), "Account substitution did not change the root");
  const FastSyncSnapshot altered(snapshot.genesisConfigId(), snapshot.chainId(), snapshot.networkName(),
      snapshot.blockHeight(), snapshot.blockHash(), *root, accounts.stateRoot(),
      snapshot.protocolDomainDigest(), accounts.accounts(), snapshot.createdAt(), snapshot.protocolDomains());
  require(altered.isValid() && !altered.verifiesProtocolStateRoot(),
          "A recomputed snapshot reassigned value without moving its backing lot");
}

void rejectRewrittenHistory(const NodeRuntime &runtime, const core::Block &valid,
                            const core::Block &invalid) {
  // Both transfers carry real, valid signatures for the same amount, fee,
  // owner and nonce. Only the chosen input (and hence the signature) differs.
  const auto original = valid.records().front().payload();
  const auto replacement = invalid.records().front().payload();
  auto bytes = runtime.monetaryLots().encode();
  const auto offset = bytes.find(original);
  require(original.size() == replacement.size() && original != replacement &&
              offset != std::string::npos && CoinLotsDomainCodec::decode(bytes).encode() == bytes,
          "Missing canonical signed transaction in the lot history");
  bytes.replace(offset, original.size(), replacement);
  rejects([&] { CoinLotsDomainCodec::decode(bytes); },
          "A signed invalid spend survived reconstruction of the snapshot's lot history");
}

// Exercise certified rejection independently of the local signer guard.
// The test validator deliberately certifies an invalid proposal on its own
// private chain so the receiving node reaches execution after verifying QC.
consensus::FinalizedBlockRecord certify(const NodeRuntime &parent, const core::Block &block) {
  const auto vote = crypto::Signer(key, bls).signValidatorVote(
      block.index(), block.hash(), block.previousHash(), 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, block.timestamp() + 1);
  const auto &set = parent.validatorSetHistory().setAt(block.index());
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), 1, {vote}, set, policy, bls);
  require(qc.certified(), qc.reason());
  const consensus::FinalizedBlockRecord finalized(
      block.index(), block.hash(), block.previousHash(), 1, block.timestamp() + 2, qc.certificate());
  require(finalized.verify(set, policy, bls), "Expected a genuine finalization certificate");
  return finalized;
}

void checkPeerImport(const RuntimeBlockPipelineResult &first, const core::Block &invalid,
                     const std::string &expected, const std::string &name) {
  HistoryChainFixture peerStore("lot-peer-" + name);
  const auto dir = peerStore.directory();
  auto runtime = reload(peerStore);
  const auto now = invalid.timestamp() + 5;
  const auto sync = [&](const PersistentSyncCheckpoint &cursor, const core::Block &block,
                        const consensus::FinalizedBlockRecord &proof) {
    const PersistentBlockSyncItem item(block.index(), block.hash(), block.previousHash(), block.encode(),
                                       block.stateRoot().value(), now, proof.encode());
    const auto bytes = PersistentBlockStateSyncCodec::encodeBlockSyncBatch(
        {"lot-peer", block.index(), block.index(), {item}, now});
    const auto batch = PersistentBlockStateSyncCodec::decodeBlockSyncBatch(bytes);
    return PersistentBlockStateSyncApplier::importFinalizedBatch(cursor, batch, runtime, dir, nullptr, now);
  };
  const auto cursor = PersistentSyncCheckpoint::genesis(
      runtime.blockchain().tipHash(), NodeDataDirectory::loadManifest(dir).manifest().latestStateRoot(), now);
  const auto imported = sync(cursor, first.block(), first.finalizedRecord());
  require(imported.applied() && imported.checkpoint(), "Failed valid peer import. " + imported.reason());
  verifyTip(runtime, expected);
  verifyTip(reload(peerStore, true), expected);

  const auto bad = certify(runtime, invalid);
  const auto rejected = sync(*imported.checkpoint(), invalid, bad);
  const auto alarm = CertifiedBlockAlarm::inspect(dir);
  require(rejected.status() == PersistentSyncApplyStatus::CERTIFIED_DIVERGENCE &&
              !rejected.checkpoint() && runtime.isHalted() && runtime.monetaryLots().encode() == expected &&
              runtime.blockchain().tipHash() == first.block().hash() && peerStore.height() == 1 &&
              !runtime.finalizationRegistry().hasFinalizedHeight(2) &&
              !std::filesystem::exists(FinalizedBlockStore::blockFilePath(dir, 2)) &&
              alarm.pending && alarm.source == "SYNC" && alarm.blockHash == invalid.hash() &&
              alarm.certificateHash == bad.quorumCertificate().certificateHash() &&
              !RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer).loaded(),
          name + " changed confirmed state or failed to halt after QC. " + rejected.reason());
}

void checkCheckpoint(const RuntimeBlockPipelineResult &first, const std::string &expected,
                     const Hash256 &consumedId) {
  HistoryChainFixture source("lot-import");
  {
    auto runtime = reload(source);
    const auto bytes = FinalizedBlockStore::finalizedBlockFileContents(first);
    const auto artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(bytes);
    const auto imported = LocalArtifactImportService::importArtifact(
        source.directory(), runtime, genesis, artifact, bytes, first.block().timestamp() + 5);
    require(imported.accepted(), "Artifact import failed. " + imported.detail());
    verifyTip(runtime, expected);
  }
  verifyTip(reload(source), expected);
  verifyTip(reload(source, true), expected);
  source.produce(7);
  const auto bytes = reload(source).monetaryLots().encode();
  const HistoryStore history(source.directory());
  const auto checkpoint = history.loadCheckpoint(8).value();
  const auto snapshot = history.loadSnapshotBytes(
      8, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  HistoryChainFixture target("lot-checkpoint");
  AuthenticatedReplayBase::install(
      target.directory(), configForTest, {8, checkpoint.checkpointId()}, checkpoint, snapshot,
      checkpoint.fields().blockTimestamp + 1, source.artifact(8).block().header());
  const auto pinned = reload(target);
  require(pinned.blockchain().tipIsCheckpoint() && pinned.blockchain().size() == 0,
          "The checkpoint test must have no earlier local bodies");
  verifyTip(pinned, bytes);
  verifyTip(reload(target, true), bytes);
  require(!admit(pinned, transfer(9, {consumedId})).accepted(),
          "A spent input became available again after removing the local prefix");
  source.produce(1);
  target.produce(1);
  require(target.artifact(9).block().encode() == source.artifact(9).block().encode(),
          "The checkpoint and full-history producer disagree on lot selection");
  verifyTip(reload(target, true), reload(source).monetaryLots().encode());
}

void checkReplacementPreservesNamedChange(const Hash256 &input, const Hash256 &change,
                                          bool interruptCleanup) {
  HistoryChainFixture fixture("lot-replacement");
  auto runtime = reload(fixture);
  const auto head = transfer(1, {input});
  const auto dependent = transfer(2, {change});
  const auto tail = transfer(3, {});
  const auto replacement = transfer(1, {input}, fee + fee);
  const auto accounts = runtime.cachedAccountStateAtTip(0);
  const TransactionAdmissionContext context(accounts, runtime);
  const auto store = [&](const core::Transaction &tx) {
    return PersistentMempoolStore::persistTransaction(
        fixture.directory(), tx, sender.keyPair().publicKey(), tx.timestamp() + 1, context);
  };
  require(admit(runtime, replacement).accepted(), "Replacement must be valid by itself");
  for (const auto *tx : {&head, &dependent, &tail}) {
    const auto saved = store(*tx);
    require(saved.stored(), saved.reason());
    const auto queued = runtime.mutableMempool().admitTransaction(*tx, policy, user, tx->timestamp() + 1);
    require(queued.accepted(), queued.reason());
  }
  // Both orders fit the sender's balance. Only the original head produces
  // the output named in nonce 2, even though its replacement pays more.
  const auto before = runtime.mempool().serialize();
  require(admit(runtime, replacement).status() == TransactionAdmissionStatus::DOMAIN_REJECTED &&
              !store(replacement).success() && runtime.mempool().serialize() == before &&
              !std::filesystem::exists(PersistentMempoolStore::transactionFilePath(
                   fixture.directory(), replacement.id())),
          "Replacement orphaned a pending explicit input");
  const auto restarted = reload(fixture);
  require(restarted.mempool().size() == 3 && restarted.mempool().contains(head.id()) &&
              restarted.mempool().contains(dependent.id()) && restarted.mempool().contains(tail.id()),
          "A rejected replacement changed the persisted queue");

  // A peer is free to certify the alternative head. In this case the
  // original change never exists and the dependent nonce must be freed.
  auto remote = NodeRuntimeFactory::startFromGenesis(configForTest).runtime();
  const auto other = produce(remote, replacement);
  const auto dir = fixture.directory();
  const auto onDisk = [&](const core::Transaction &tx) {
    return std::filesystem::exists(PersistentMempoolStore::transactionFilePath(dir, tx.id()));
  };
  if (interruptCleanup) {
    storage::AtomicFile::setFaultHookForTesting([](std::string_view step, const std::filesystem::path &path) {
      if (step == "atomic.remove" && path.filename().string().starts_with("tx_"))
        throw std::runtime_error("interrupted pending suffix cleanup");
    });
  }
  const auto imported = RuntimeBlockPipeline::commitCertifiedBlock(
      runtime, other.block(), other.certificate(), other.block().timestamp() + 1, &dir);
  storage::AtomicFile::setFaultHookForTesting(nullptr);
  require(imported.finalized() && imported.maintenancePending() == interruptCleanup, imported.reason());
  require(runtime.mempool().empty() && !onDisk(tail) && onDisk(head) == interruptCleanup &&
              onDisk(dependent) == interruptCleanup && runtime.isHalted() == interruptCleanup,
          "Pending cleanup must retire the tail before the exact change dependency");
  const auto recovered = reload(fixture);
  require(recovered.blockchain().tipHash() == other.block().hash() && recovered.mempool().empty() &&
              !onDisk(head) && !onDisk(dependent) && !onDisk(tail) && reload(fixture, true).mempool().empty(),
          "A peer's confirmed alternative left an unspendable change dependency");
}

void testMonetaryLots() {
  const auto start = NodeRuntimeFactory::startFromGenesis(configForTest);
  require(start.started(), start.reason());
  auto runtime = start.runtime();
  const auto initial = runtime.monetaryLots().availableIds(sender.address());
  require(initial.size() == 1, "Expected one liquid genesis allocation");
  rejectReuseInBatch(runtime, initial.front());
  const auto first = produce(runtime, transfer(1, initial));
  const auto encoded = runtime.monetaryLots().encode();
  verifyTip(runtime, encoded);
  rejectRebalancedSnapshot(runtime);
  const auto &lots = runtime.monetaryLots();
  const auto change = lots.availableIds(sender.address());
  const auto paid = lots.availableIds(recipient.address());
  const auto locked = runtime.stakingRegistry().registrationLot(key.address().value());
  require(change.size() == 1 && paid.size() == 1 && locked &&
              change.front() != initial.front() && paid.front() != change.front() &&
              lots.availableBalance(recipient.address()) == Amount{1'000'000} &&
              lots.availableBalance(sender.address()) + lots.availableBalance(recipient.address()) +
                  locked->lockedAmount() == genesis.initialSupply() - fee,
          "Finalized change, recipient, locked principal and fee failed to reconcile");

  for (const bool interrupt : {false, true})
    checkReplacementPreservesNamedChange(initial.front(), change.front(), interrupt);
  auto next = runtime;
  const auto second = produce(next, transfer(2, change));
  checkPreviewBase(runtime, second.block());
  require(next.supplyState().latestSupply() == genesis.initialSupply() - fee - fee,
          "Explicit transfer failed to burn the offered fee exactly once");
  checkNamedSubset(next);
  const auto spent = invalidSpend(runtime, second.block(), initial.front(), "Spent lot");
  const auto foreign = invalidSpend(runtime, second.block(), paid.front(), "Wrong-owner lot");
  const auto missing = invalidSpend(runtime, second.block(), crypto::sha256("absent input"), "Missing lot");
  invalidSpend(runtime, second.block(), locked->lotId, "Stake lot");
  for (const auto *block : {&spent, &foreign, &missing})
    rejectRewrittenHistory(next, second.block(), *block);
  require(runtime.monetaryLots().encode() == encoded && runtime.mempool().empty(),
          "A rejected spend changed the parent's registry or mempool");
  checkPeerImport(first, spent, encoded, "spent");
  checkPeerImport(first, foreign, encoded, "foreign");
  checkPeerImport(first, missing, encoded, "missing");
  checkCheckpoint(first, encoded, initial.front());
}

} // namespace

int main() {
  try {
    testMonetaryLots();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Monetary lot pipeline failed. " << error.what() << '\n';
    return 1;
  }
}
