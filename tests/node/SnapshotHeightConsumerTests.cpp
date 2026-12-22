#include "../common/HistoryChainFixture.hpp"
#include "config/ProtocolVersion.hpp"
#include "consensus/BftTime.hpp"
#include "consensus/ForkChoice.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "storage/AtomicFile.hpp"
#include "node/FinalizedArtifactGossipAdmission.hpp"
#include "node/FinalizedBlockRecordStore.hpp"
#include "node/LightClientService.hpp"
#include "node/NodeDaemon.hpp"
#include "node/NodeRpcServer.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SyncRecoveryPolicy.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/history/HistoryStore.hpp"
#include "p2p/LocalNodeSync.hpp"

#include <asio.hpp>
#include <nlohmann/json.hpp>

#include <iostream>
#include <mutex>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::HistoryChainFixture;
using test::require;
using asio::ip::tcp;
using consensus::ForkChoicePolicy;
using Json = nlohmann::json;

constexpr std::uint64_t kBase = 8;
constexpr std::uint64_t kNext = kBase + 1;

std::uint16_t availablePort() {
  asio::io_context io;
  for (;;) {
    tcp::acceptor probe(io, {asio::ip::address_v4::loopback(), 0});
    const auto port = probe.local_endpoint().port();
    if (port < 65535) return port;
  }
}

Json request(std::uint16_t port, const std::string &path, const std::string &body = {}) {
  tcp::iostream socket;
  socket.expires_after(std::chrono::seconds(10));
  socket.connect("127.0.0.1", std::to_string(port));
  socket << (body.empty() ? "GET " : "POST ") << path
         << " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
         << "Content-Type: application/json\r\nContent-Length: " << body.size()
         << "\r\n\r\n" << body << std::flush;
  std::string line;
  while (std::getline(socket, line) && line != "\r") {}
  require(socket.good(), "Missing HTTP response for " + path);
  return Json::parse(socket);
}

void checkRpc(NodeRuntime &runtime, const NodeDataDirectoryConfig &directory,
              bool hasSuccessor) {
  std::mutex mutex;
  NodeRpcServer server(runtime, mutex, nullptr, 0);
  server.attachDataDirectory(&directory);
  server.start();
  const auto port = server.port();
  const auto &chain = runtime.blockchain();
  const auto status = request(port, "/status");
  require(status.at("baseHeight") == kBase && status.at("snapshotBase") == true &&
              status.at("authenticatedCheckpointHeight") == kBase &&
              status.at("baseHash") == chain.baseHash().toHex() &&
              status.at("height") == chain.tipHeight() &&
              status.at("finalizedHeight") == chain.tipHeight() &&
              status.at("finalizedHash") == chain.tipHash().toHex(),
          "RPC must distinguish the fast-sync checkpoint from the finalized tip");
  const Json query{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "nodo_getCheckpoint"},
                   {"params", {{"height", kBase}}}};
  const auto pinned = request(port, "/rpc", query.dump()).at("result");
  require(pinned.at("checkpoint").at("height") == kBase &&
              pinned.at("checkpoint").at("blockHash") == chain.baseHash().toHex() &&
              pinned.at("snapshotAvailable") == true,
          "RPC must expose the pinned proof separately from available bodies");
  const auto byHash = [&](const crypto::Hash256 &hash) {
    const Json query{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "nodo_getBlockByHash"},
                     {"params", {{"hash", hash.toHex()}}}};
    return request(port, "/rpc", query.dump()).at("result");
  };
  require(request(port, "/block/0").contains("error") &&
              request(port, "/block/1").contains("error") &&
              request(port, "/block/8").contains("error") &&
              byHash(chain.baseHash()).contains("error"),
          "RPC must never return a checkpoint placeholder or substitute a local offset");
  const auto first = status.at("firstAvailableBlockHeight");
  const auto block = request(port, "/block/9");
  if (hasSuccessor) {
    require(first == kNext && block.at("height") == kNext &&
                block.at("hash") == chain.tipHash().toHex() &&
                byHash(chain.tipHash()) == block,
            "RPC must locate the first available body by its real height and hash");
  } else {
    require(first.is_null() && block.contains("error"), "No bodies available at install");
  }
}

void produceThroughDaemon(const HistoryChainFixture &target, const p2p::PeerInfo &peer,
                          std::int64_t now) {
  const auto genesis = target.genesis();
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  NodeDaemonConfig config;
  config.orchestratorConfig = NodeOrchestratorConfig(
      genesis, target.directory(), peer, validator.address().value(), 0, "127.0.0.1",
      1000, genesis.networkParameters().maxTransactionsPerBlock(), false);
  NodeDaemon daemon(config, policy, provider);
  daemon.setLocalSigner(crypto::Signer(validator, provider));
  daemon.setLocalNodeIdentity(
      crypto::KeyPair::createDeterministicEd25519KeyPair("snapshot-consumer-peer"));
  const auto started = daemon.start();
  require(started.running(), started.reason);
  const auto &runtime = daemon.orchestrator().runtime();
  require(runtime.consensusRoundManager().currentState().height() == kNext,
          "Restart must resume consensus at the checkpoint successor");
  target.run({"tx", "submit", "--data-dir", target.path().string(),
              "--timestamp", std::to_string(now)}, "post-checkpoint transaction");
  for (int i = 0; i < 5 && runtime.blockchain().tipHeight() == kBase; ++i) {
    daemon.tick(now + i);
  }
  require(runtime.blockchain().tipHeight() == kNext &&
              runtime.finalizationRegistry().highestFinalizedHeight() == kNext &&
              runtime.consensusRoundManager().currentState().height() == kNext + 1,
          "Daemon must produce and finalize the real successor of the checkpoint");
  for (const auto type : {NodeEventType::BLOCK_FINALIZED, NodeEventType::LIGHT_CLIENT_CHECKPOINT}) {
    const auto events = daemon.orchestrator().eventBus().recent(0, 10, type);
    require(events.size() == 1 && events.front().blockHeight() == kNext &&
                events.front().blockHash() == runtime.blockchain().latestBlock().hash().toHex(),
            "Orchestrator callback must publish the actual finalized body");
  }
  daemon.stop();
}

void testConsumers() {
  HistoryChainFixture source("height-consumers-source");
  HistoryChainFixture target("height-consumers-target");
  source.produce(kBase);
  const HistoryStore history(source.directory());
  const auto checkpoint = history.loadCheckpoint(kBase).value();
  const auto snapshot = history.loadSnapshotBytes(
      kBase, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  const auto now = checkpoint.fields().blockTimestamp + 1;
  const auto genesis = source.genesis();
  const auto &network = genesis.networkParameters();
  const p2p::PeerInfo peer(source.peerId(), "127.0.0.1:" + std::to_string(availablePort()),
                           config::kProtocolVersion, kBase, now);
  const NodeRuntimeConfig config(genesis, peer, 16);
  const TrustedCheckpointAnchor pin{kBase, checkpoint.checkpointId()};
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  const auto full = RuntimeStateLoader::loadFromDataDirectory(source.directory(), genesis, peer);
  require(full.loaded(), full.reason());
  const auto header = source.artifact(kBase).block().header();
  AuthenticatedReplayBase::Ptr base;
  {
    auto runtime = AuthenticatedReplayBase::install(target.directory(), config, pin,
                                                   checkpoint, snapshot, now, header);
    const auto &chain = runtime.blockchain();
    const auto &registry = runtime.finalizationRegistry();
    base = chain.replayBase();
    require(!chain.empty() && chain.size() == 0 && chain.tipIsCheckpoint() &&
                chain.checkpointHeader() && chain.checkpointHeader()->blockHeader() == header &&
                chain.checkpointHeader()->quorumCertificate().encode() ==
                    checkpoint.quorumCertificate().encode() &&
                registry.size() == 0 && registry.hasFinalizedHeight(kBase) &&
                registry.isFinalizedBlock(kBase, header.blockId()) &&
                !registry.findRecordForHeight(kBase) &&
                !registry.canRegister(source.artifact(kBase).finalizedRecord()),
            "The authenticated parent must not fabricate or accept a local finality record");
    checkRpc(runtime, target.directory(), false);
    const auto summary = ForkChoicePolicy::summarizeChain(runtime.blockchain(),
                                                         runtime.finalizationRegistry());
    require(summary.isValid() && summary.chainSize() == 0 && summary.baseHeight() == kBase &&
                summary.finalizedHeight() == kBase && !summary.hasFinalizedCheckpoint() &&
                summary.finalizedHash() == checkpoint.fields().blockHash &&
                p2p::LocalNodeSynchronizer::firstSafeRequestHeight(summary) == kNext,
            "Snapshot finality precedes the first locally stored QC");
    const auto time = [&](const auto &parent) {
      return consensus::BftTime::expectedChildTime(
          parent, network.targetBlockTimeSeconds(), &checkpoint.quorumCertificate(),
          &runtime.validatorSetHistory(), policy, provider);
    };
    const auto expected = time(full.runtime().blockchain().latestBlock());
    const auto storedTime = [&](const consensus::QuorumCertificate *certificate) {
      return consensus::BftTime::expectedChildTime(
          chain, network.targetBlockTimeSeconds(), certificate,
          &runtime.validatorSetHistory(), policy, provider);
    };
    const auto previous = source.artifact(kBase - 1);
    const consensus::QuorumCertificate malformed;
    require(expected && time(chain) == expected && storedTime(nullptr) == expected &&
                !storedTime(&previous.quorumCertificate()) && !storedTime(&malformed),
            "BFT time must use the authenticated header and its exact parent certificate");

    const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
        "nodo-localnet-validator-seed");
    const auto round = checkpoint.quorumCertificate().round();
    const auto sign = [&](std::uint64_t value) {
      const auto time = checkpoint.quorumCertificate().voteTimestamps().front() + 1;
      const auto vote = crypto::Signer(key, provider).signValidatorVote(
          kBase, header.blockId(), header.parentId, value,
          consensus::ValidatorVoteDecision::PRECOMMIT, time);
      const auto signedQc = consensus::QuorumCertificateBuilder::buildFromVotes(
          kBase, header.blockId(), header.parentId, value, {vote},
          runtime.validatorSetHistory().setAt(kBase), policy, provider);
      require(signedQc.certified(), signedQc.reason());
      return signedQc;
    };
    // The snapshot binds the round and bitmap. Timestamps remain bound
    // separately by the exact local proof used to calculate BFT time.
    const FinalizedStateCheckpoint changedRound(checkpoint.fields(), sign(round + 1).certificate());
    bool rejected = false;
    try {
      AuthenticatedReplayBase::verify(genesis, pin, changedRound, snapshot, now, header);
    } catch (const std::invalid_argument &) {
      rejected = true;
    }
    require(rejected, "A replacement round contradicted the pinned participation.");
    const auto alternate = sign(round);
    const FinalizedStateCheckpoint samePin(checkpoint.fields(), alternate.certificate());
    const auto other = AuthenticatedReplayBase::verify(
        genesis, pin, samePin, snapshot, now, header);
    require(!storedTime(&alternate.certificate()) &&
                !registry.matchesBase(core::Blockchain::fromCheckpoint(other->header())),
            "A valid alternate QC must not silently replace the local finality proof");
    {
      std::mutex writer;
      auto active = base->start(config);
      NodeRpcServer rpc(active, writer, nullptr, 0);
      std::lock_guard lock(writer);
      require(rpc.publishCommittedView(), "RPC could not publish the authenticated parent");
      active = other->start(config);
      require(!rpc.publishCommittedView(false),
              "RPC reused a checkpoint view after its exact certificate changed");
    }
    const HistoryStore proof(NodeDataDirectoryConfig(
        target.directory().checkpointDirectoryPath(pin.checkpointId)));
    const auto path = proof.checkpointPath(kBase);
    const auto original = storage::AtomicFile::readTextFile(path);
    const auto changed = samePin.encode();
    storage::AtomicFile::writeTextFile(path, std::string(changed.begin(), changed.end()));
    for (const bool fullReplay : {false, true}) {
      const auto reloaded = RuntimeStateLoader::loadFromDataDirectory(
          target.directory(), genesis, peer, fullReplay);
      require(!reloaded.loaded() &&
                  reloaded.reason().find("differs from the installed proof") != std::string::npos,
              "restart changed the locally accepted certificate: " + reloaded.reason());
    }
    storage::AtomicFile::writeTextFile(path, original);
  }

  produceThroughDaemon(target, peer, now + 1);
  const auto loaded = RuntimeStateLoader::loadFromDataDirectory(target.directory(), genesis, peer);
  require(loaded.loaded(), loaded.reason());
  NodeRuntime runtime = loaded.runtime();
  checkRpc(runtime, target.directory(), true);
  const auto &chain = runtime.blockchain();
  const auto &tip = chain.latestBlock();
  require(!LightClientService::headerAt(runtime, kBase) &&
              LightClientService::headerAt(runtime, kNext).has_value(),
          "Light client must expose only locally available certified bodies");
  const NetworkBlockSyncRequest request("peer-b", BlockLocator(kNext, 16,
                                         {checkpoint.fields().blockHash}), now + 5);
  const auto serve = SyncRecoveryPolicy::evaluateServeRequest(request, "peer-b", chain, 16);
  require(serve.accepted() && serve.fromHeight() == kNext && serve.maxItems() == 1 &&
              SyncRecoveryPolicy::targetReached(chain, kBase, checkpoint.fields().blockHash),
          "Sync must accept the checkpoint as an ancestor without serving a placeholder");
  const NetworkBlockSyncRequest missing("peer-b", BlockLocator(kBase, 16,
                                         {checkpoint.fields().previousBlockHash}), now + 5);
  require(SyncRecoveryPolicy::evaluateServeRequest(missing, "peer-b", chain, 16).stale(),
          "The checkpoint is a hash anchor, never a sync payload");

  auto partial = base->start(config);
  const auto item = [&](const FinalizedBlockArtifact &artifact) {
    const auto &block = artifact.block();
    return PersistentBlockSyncItem(block.index(), block.hash(), block.previousHash(),
                                   block.encode(), *block.stateRoot(), now + 5,
                                   artifact.finalizedRecord().encode());
  };
  const PersistentBlockSyncBatch overlap("peer-b", kBase, kBase,
      {item(source.artifact(kBase))}, now + 5);
  const PersistentBlockSyncBatch batch("peer-b", kNext, kNext,
      {item(target.artifact(kNext))}, now + 5);
  const PersistentSyncCheckpoint localCheckpoint(
      PersistentSyncCheckpoint::SCHEMA_VERSION, kBase, checkpoint.fields().blockHash,
      checkpoint.fields().stateRoot, PersistentSyncStatus::COMPLETE, peer.peerId(), now);
  require(SyncRecoveryPolicy::evaluateResponseBatch(
              overlap, "peer-b", localCheckpoint, partial.blockchain()).stale(),
          "A one-item batch matching the authenticated checkpoint is already finalized");
  const auto successor = SyncRecoveryPolicy::evaluateResponseBatch(
      batch, "peer-b", localCheckpoint, partial.blockchain());
  require(successor.accepted() && successor.firstNewItemIndex() == 0,
          "The successor batch must resume at its first item: " + successor.reason());
  const PersistentSyncCheckpoint wrongState(
      PersistentSyncCheckpoint::SCHEMA_VERSION, kBase, checkpoint.fields().blockHash,
      crypto::sha256("unrelated state"), PersistentSyncStatus::COMPLETE, peer.peerId(), now);
  require(SyncRecoveryPolicy::evaluateResponseBatch(
              batch, "peer-b", wrongState, partial.blockchain()).rejected(),
          "Sync must reject a local checkpoint with a conflicting state root");

  // Two independent pins may authenticate the same block but differ on
  // archive commitments. Mixing their chains and finality must fail closed.
  auto otherFields = checkpoint.fields();
  const auto limits = config::HistoryParameters::developmentLocal();
  const auto originalSnapshot = FullProtocolStateSnapshot::decode(snapshot, limits.maxSnapshotBytes());
  auto frontier = originalSnapshot.archive().encode();
  frontier.back() ^= 1;
  const FullProtocolStateSnapshot otherSnapshot(originalSnapshot.state(),
      originalSnapshot.consensusWindow(), originalSnapshot.epoch(), ArchiveFrontier::decode(frontier));
  otherFields.archiveIndexRoot = otherSnapshot.archive().root();
  otherFields.snapshotDigest = otherSnapshot.digest(limits.snapshotChunkBytes());
  const FinalizedStateCheckpoint otherPin(otherFields, checkpoint.quorumCertificate());
  auto unrelated = AuthenticatedReplayBase::verify(
      genesis, {kBase, otherPin.checkpointId()}, otherPin, otherSnapshot.encode(), now, header)->start(config);
  require(!ForkChoicePolicy::summarizeChain(
              partial.blockchain(), unrelated.finalizationRegistry()).isValid() &&
              ForkChoicePolicy::chooseBestChain(
                  partial.blockchain(), partial.finalizationRegistry(),
                  unrelated.blockchain(), unrelated.finalizationRegistry()).rejected(),
          "A pin mismatch must reject both mixed registries and conflicting candidates");
  unrelated.mutableFinalizationRegistry() = partial.finalizationRegistry();
  require(!consensus::isActiveConsensusHeight(unrelated, kNext),
          "A registry from a different pin must not authorize the next round");
  partial.mutableBlockchain().addBlock(tip);
  const auto status = ChainStatusMessage::fromRuntime(partial);
  require(status.isValid() && status.latestHeight() == kNext &&
              status.latestBlockHash() == tip.hash() && status.finalizedHeight() == kBase &&
              status.finalizedBlockHash() == checkpoint.fields().blockHash,
          "Network status must not assign the unfinalized tip hash to the checkpoint");
  const auto &local = full.runtime();
  const auto choice = ForkChoicePolicy::chooseBestChain(
      local.blockchain(), local.finalizationRegistry(), partial.blockchain(),
      partial.finalizationRegistry());
  require(choice.shouldAdoptCandidate(), "Higher tip must win despite fewer retained bodies");
  const auto remote = ForkChoicePolicy::summarizeChain(partial.blockchain(),
                                                        partial.finalizationRegistry());
  const p2p::PeerInfo other("peer-b", "127.0.0.1:9922", config::kProtocolVersion,
                             kNext, now);
  const auto plan = p2p::LocalNodeSynchronizer::evaluatePeerSummary(
      peer, other, local.blockchain(), local.finalizationRegistry(), remote, now + 5);
  require(plan.shouldRequestBlocks() && plan.fromHeight() == kNext && plan.toHeight() == kNext,
          "Local sync must request the higher tip independently of retained length");
  const FinalizedBlockRecordStore store(target.path());
  const auto admit = [&](const FinalizedBlockArtifact &artifact) {
    const p2p::NetworkEnvelope envelope(
        network.networkName(), network.chainId(), config::kProtocolVersion,
        p2p::NetworkMessageType::FINALIZED_BLOCK_ARTIFACT, other.peerId(), now + 5,
        60, artifact.finalizedRecord().encode());
    return FinalizedArtifactGossipAdmission::admit(envelope, partial, policy, provider, store);
  };
  require(admit(source.artifact(kBase)).status() ==
              FinalizedArtifactGossipAdmissionStatus::BLOCK_UNAVAILABLE &&
              admit(target.artifact(kNext)).acceptedRecord() &&
              admit(target.artifact(kNext)).duplicateRecord(),
          "Gossip requires a real body and persists its QC at the correct height");
}
} // namespace

int main() {
  try {
    testConsumers();
    std::cout << "Snapshot height consumers passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Snapshot height consumers failed: " << error.what() << '\n';
    return 1;
  }
}
