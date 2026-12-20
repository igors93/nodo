// Drives NodeRpcServer over real TCP connections: HTTP framing and status
// codes, connection and rate limits, slow-client deadlines, the WebSocket
// event stream, and start/stop behaviour. Uses an Asio client so it runs on
// every platform, Windows included.

#include "node/NodeRpcServer.hpp"

#include "../common/HistoryChainFixture.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/history/HistoryStore.hpp"

#include "config/GenesisRegistry.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/BlockCapacity.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "p2p/PeerMessage.hpp"

#include <asio.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using asio::ip::tcp;
using nodo::node::NodeRpcServer;
using nodo::node::NodeRuntime;
using Clock = std::chrono::steady_clock;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

NodeRuntime startRuntime() {
  const auto started = nodo::node::NodeRuntimeFactory::startFromGenesis(
      nodo::node::NodeRuntimeConfig(
          nodo::config::GenesisRegistry::get("localnet").genesis(),
          nodo::p2p::PeerInfo("rpc-http-test", "127.0.0.1:29990", nodo::config::kProtocolVersion, 0,
                              1900000000),
          16));
  requireCondition(started.started(), "Runtime must start from genesis.");
  return started.runtime();
}

// A runtime plus a server bound to an ephemeral loopback port.
struct Node {
  NodeRuntime runtime;
  std::mutex runtimeMutex;
  NodeRpcServer server;

  explicit Node(const NodeRpcServer::Limits &limits = NodeRpcServer::Limits{},
                const std::string &bindAddress = "127.0.0.1")
      : runtime(startRuntime()), runtimeMutex(),
        server(runtime, runtimeMutex, nullptr, 0, bindAddress) {
    server.setLimits(limits);
    server.start();
    requireCondition(server.port() != 0, "Port 0 must bind an ephemeral port.");
  }
};

// Sends raw bytes and collects everything the server returns until it closes
// the connection or the timeout passes.
struct Exchange {
  std::string response;
  bool closedByServer = false;
  std::chrono::milliseconds elapsed{0};
};

Exchange roundTrip(std::uint16_t port, const std::string &request,
                  std::chrono::milliseconds timeout = std::chrono::seconds(10),
                  const std::string &host = "127.0.0.1") {
  asio::io_context io;
  tcp::socket socket(io);
  Exchange result;
  std::array<char, 4096> buffer{};

  std::function<void()> readMore = [&] {
    socket.async_read_some(
        asio::buffer(buffer),
        [&](const asio::error_code &error, std::size_t received) {
          result.response.append(buffer.data(), received);
          if (error) {
            result.closedByServer = true;
            return;
          }
          readMore();
        });
  };

  tcp::resolver resolver(io);
  const auto endpoints = resolver.resolve(host, std::to_string(port));
  asio::async_connect(socket, endpoints,
                      [&](const asio::error_code &error, const tcp::endpoint &) {
                        if (error) {
                          return;
                        }
                        if (!request.empty()) {
                          asio::async_write(
                              socket, asio::buffer(request),
                              [](const asio::error_code &, std::size_t) {});
                        }
                        readMore();
                      });

  const auto started = Clock::now();
  io.run_for(timeout);
  result.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
      Clock::now() - started);
  return result;
}

int statusOf(const std::string &response) {
  if (response.rfind("HTTP/1.", 0) != 0 || response.size() < 12) {
    return 0;
  }
  return std::stoi(response.substr(9, 3));
}

std::string bodyOf(const std::string &response) {
  const std::size_t start = response.find("\r\n\r\n");
  return start == std::string::npos ? "" : response.substr(start + 4);
}

std::string get(const std::string &path, const std::string &version = "1.1") {
  return "GET " + path + " HTTP/" + version + "\r\nHost: localhost\r\n\r\n";
}

std::string post(const std::string &path, const std::string &body) {
  return "POST " + path + " HTTP/1.1\r\nHost: localhost\r\nContent-Length: " +
         std::to_string(body.size()) + "\r\n\r\n" + body;
}

void testServesRestAndJsonRpc() {
  Node node;
  const std::uint16_t port = node.server.port();

  const Exchange status = roundTrip(port, get("/status"));
  requireCondition(statusOf(status.response) == 200 &&
                       bodyOf(status.response).find("\"height\"") !=
                           std::string::npos &&
                       status.closedByServer,
                   "GET /status must answer 200 and close: " + status.response);

  const Exchange http10 = roundTrip(port, get("/status", "1.0"));
  requireCondition(statusOf(http10.response) == 200,
                   "HTTP/1.0 clients must still be served.");

  const Exchange rpc = roundTrip(
      port, post("/rpc", R"({"jsonrpc":"2.0","method":"nodo_getChainInfo","id":1})"));
  requireCondition(statusOf(rpc.response) == 200 &&
                       rpc.response.find("\"chainId\"") != std::string::npos &&
                       rpc.response.find("\"id\":1") != std::string::npos,
                   "POST /rpc must dispatch JSON-RPC: " + rpc.response);

  const auto quote = [&](const nlohmann::json &params) {
    const nlohmann::json req = {{"jsonrpc", "2.0"}, {"id", 2},
                                {"method", "nodo_estimateFee"}, {"params", params}};
    return nlohmann::json::parse(bodyOf(roundTrip(port, post("/rpc", req.dump())).response));
  };
  const auto bound = quote({{"urgency", "low"}}).at("result");
  const auto price = node.runtime.nextBaseFeePerUnit();
  const auto base = node.runtime.effectiveMinimumFeeRawUnits();
  requireCondition(bound.at("upperBound") == true && bound.at("baseFeePerUnit") == price &&
                   bound.at("parentHash") == node.runtime.blockchain().tipHash().toHex() &&
                   bound.at("minimumFeeRawUnits") ==
                       base + price * nodo::core::BlockCapacity::limits.maxTxUnits,
                   "An estimate without a transaction must quote the configured ceiling.");
  using namespace nodo;
  const auto signer = crypto::KeyPair::createDeterministicEd25519KeyPair("rpc-fee-quote");
  const crypto::Ed25519SignatureProvider ed;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", utils::Amount(1), utils::Amount(1), 1, 1900000000},
      crypto::Signer(signer, ed), node.runtime.config().genesisConfig().networkParameters().chainId());
  using Envelope = serialization::KeyValueFileCodec;
  const auto payload = Envelope::serialize("NODO_RPC_TRANSACTION_SUBMISSION_V2",
                                          {{"transaction", Envelope::bytesText(tx.encode())}});
  const auto exact = quote({{"urgency", "MEDIUM"}, {"tx", payload}}).at("result");
  const auto units = core::BlockCapacity::estimate(tx).value();
  requireCondition(exact.at("upperBound") == false && exact.at("resourceUnits") == units &&
                   exact.at("minimumFeeRawUnits") == base + price * units &&
                   exact.at("estimatedFeeRawUnits") == 2 * (base + price * units) &&
                   node.runtime.mempool().empty(), "Transaction quote changed the pool or mispriced units.");
  requireCondition(quote({{"urgency", "LOW"}, {"tx", nullptr}}).contains("error") &&
                   quote({{"urgency", "LOW"}, {"tx", "invalid"}}).at("result").contains("error"),
                   "Invalid fee inputs must not silently select the ceiling.");
  requireCondition(statusOf(roundTrip(port, get("/rpc")).response) == 405,
                   "GET /rpc must answer 405.");
  requireCondition(statusOf(roundTrip(port, get("/no-such-route")).response) ==
                       404,
                   "Unknown routes must answer 404.");

  // Many sequential requests: the old thread-per-connection server kept every
  // finished thread until stop(); this must keep working without growth.
  for (int index = 0; index < 100; ++index) {
    requireCondition(statusOf(roundTrip(port, get("/status")).response) == 200,
                     "Sequential request " + std::to_string(index) + " failed.");
  }
}

void testFrozenVotesAfterRotation() {
  using namespace nodo;
  constexpr std::int64_t start = 1900000000;
  constexpr std::uint64_t stake = 1'000'000;
  const auto oldKey = crypto::KeyPair::createDeterministicBls12381KeyPair("rpc-old-validator");
  const auto newKey = crypto::KeyPair::createDeterministicBls12381KeyPair("rpc-new-validator");
  const auto owner = crypto::KeyPair::createDeterministicEd25519KeyPair("rpc-validator-owner");
  const auto oldAddress = oldKey.address().value();
  const auto newAddress = newKey.address().value();
  const auto network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis(
      network, start, {config::BootstrapValidatorConfig::funded(
                          oldKey, 1, stake, "validator", owner.address().value())},
      {config::GenesisAccountConfig(owner.address().value(), utils::Amount{1'000'000}, 0)},
      "rpc-rotation");
  const auto started = node::NodeRuntimeFactory::startFromGenesis(node::NodeRuntimeConfig(
      genesis, p2p::PeerInfo("rpc-rotation", "127.0.0.1:29990", config::kProtocolVersion, 0, start), 16));
  requireCondition(started.started(), started.reason());
  auto runtime = started.runtime();
  std::mutex runtimeMutex;
  NodeRpcServer server(runtime, runtimeMutex, nullptr, 0);
  server.start();
  const auto query = [&](const std::string &request) {
    const auto response = roundTrip(server.port(), request).response;
    requireCondition(statusOf(response) == 200, "Voting set request failed.");
    return nlohmann::json::parse(bodyOf(response));
  };
  const auto initial = query(get("/validators"));
  requireCondition(initial.at("height") == 0 && initial.at("votingSet").at("height") == 1 &&
                       initial.at("validatorSetRoot") == initial.at("votingSet").at("validatorSetRoot"),
                   "Genesis must expose the voting set for height one.");
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const auto rotation = core::TransactionBuilder::buildSignedValidatorKeyRotation(
      core::TransactionBuildRequest(oldAddress, utils::Amount{}, utils::Amount{10'000}, 1, start + 1),
      newKey.publicKey(), core::ValidatorMetadataId{"new-key"},
      node::ValidatorSetSchedule::activationEpoch(1), core::RotationReasonId{"routine-rotation"},
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          newKey.publicKey(), newKey.privateKeyForSigningOnly()),
      crypto::Signer(owner, ed), network.chainId());
  {
    std::lock_guard lock(runtimeMutex);
    const auto admitted = runtime.mutableMempool().admitTransaction(
        rotation, crypto::CryptoPolicy::developmentPolicy(),
        crypto::SecurityContext::USER_TRANSACTION, rotation.timestamp());
    requireCondition(admitted.accepted(), admitted.reason());
    const auto result = node::RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, node::RuntimeBlockPipelineConfig(1, 1, 1, start + 2), crypto::Signer(oldKey, bls));
    requireCondition(result.finalized(), result.reason());
    requireCondition(server.publishCommittedView(), "Failed to publish the rotated registry.");
  }
  const auto validators = query(get("/validators"));
  const auto &votes = validators.at("votingSet");
  requireCondition(validators == query(post("/rpc",
                       R"({"jsonrpc":"2.0","method":"nodo_getValidators","id":1})")).at("result") &&
                       validators.at("height") == 1 &&
                       validators.at("blockHash") == runtime.blockchain().tipHash().toHex() &&
                       validators.at("validators").at(0) == newAddress &&
                       validators.at("validatorSetRoot") == runtime.validatorRegistry().validatorSetRoot().toHex() &&
                       votes.at("height") == 2 &&
                       votes.at("validatorSetRoot") == initial.at("validatorSetRoot") &&
                       votes.at("totalConsensusWeight") == stake && votes.at("members").size() == 1 &&
                       votes.at("members").at(0).at("address") == oldAddress &&
                       votes.at("members").at(0).at("consensusWeight") == stake,
                   "The successor owns the stake while the old key still holds the frozen vote.");
  const auto oldStatus = query(get("/stake/status/" + oldAddress));
  const auto newStatus = query(get("/stake/validator/" + newAddress));
  requireCondition(oldStatus.at("consensusWeight") == 0 && newStatus.at("consensusWeight") == stake &&
                       oldStatus.at("blockHash") == validators.at("blockHash") &&
                       newStatus.at("blockHash") == validators.at("blockHash") &&
                       oldStatus.at("votingSet").at("height") == 2 &&
                       newStatus.at("votingSet").at("height") == 2 &&
                       oldStatus.at("votingSet").at("consensusWeight") == stake &&
                       newStatus.at("votingSet").at("consensusWeight") == 0,
                   "The same stake must never appear as voting power for both keys.");
}

void testCheckpointSuffixAfterRestart() {
  using namespace nodo;
  using test::HistoryChainFixture;
  using Json = nlohmann::json;
  HistoryChainFixture target("rpc-suffix-target");
  const auto directory = target.directory();
  const auto genesis = HistoryChainFixture::genesis();
  const auto &network = genesis.networkParameters();
  const p2p::PeerInfo peer(HistoryChainFixture::peerId(), "127.0.0.1:9911",
                           network.protocolVersion(), 0, HistoryChainFixture::kBaseTimestamp);
  const node::NodeRuntimeConfig runtimeConfig(genesis, peer, network.maxPeerCount());
  std::vector<node::BootstrapFinalizedBlock> suffix;
  crypto::Hash256 baseHash;
  {
    // Leave only the target directory available to the restarted RPC server.
    HistoryChainFixture source("rpc-suffix-source");
    source.produce(10);
    const node::HistoryStore store(source.directory());
    const auto checkpoint = store.loadCheckpoint(8).value();
    const auto snapshot = store.loadSnapshotBytes(
        8, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
    const auto header = source.artifact(8).block().header();
    baseHash = header.blockId();
    for (std::uint64_t height : {9U, 10U}) {
      const auto artifact = source.artifact(height);
      suffix.push_back({artifact.block(), artifact.finalizedRecord()});
    }
    const auto installed = node::AuthenticatedReplayBase::install(
        directory, runtimeConfig, {8, checkpoint.checkpointId()}, checkpoint, snapshot,
        HistoryChainFixture::timestampFor(10) + 1, header, suffix);
    requireCondition(installed.blockchain().tipHeight() == 10 && target.height() == 10,
                     "Installing a certified range must publish its final height.");
  }
  const auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(
      directory, genesis, peer, false, node::RuntimeStorageCacheConfig{1, 1, 1, 1, 1, 1});
  requireCondition(loaded.loaded(), loaded.reason());
  auto runtime = loaded.runtime();
  requireCondition(runtime.isDiskBacked(), "Expected a persistent suffix after restart.");
  std::mutex runtimeMutex;
  NodeRpcServer server(runtime, runtimeMutex, nullptr, 0);
  server.attachDataDirectory(&directory);
  server.start();
  const auto query = [&](const std::string &request) {
    const auto reply = roundTrip(server.port(), request);
    requireCondition(statusOf(reply.response) == 200 && reply.closedByServer,
                     "Checkpoint HTTP request failed: " + reply.response);
    return Json::parse(bodyOf(reply.response));
  };
  const auto &tip = suffix.back().block;
  const auto status = query(get("/status"));
  requireCondition(status.at("height") == 10 && status.at("finalizedHeight") == 10 &&
                       status.at("latestHash") == tip.hash().toHex() &&
                       status.at("finalizedHash") == tip.hash().toHex() &&
                       status.at("stateRoot") == tip.stateRoot().value().toHex() &&
                       status.at("baseHeight") == 8 && status.at("baseHash") == baseHash.toHex() &&
                       status.at("authenticatedCheckpointHeight") == 8 &&
                       status.at("firstAvailableBlockHeight") == 9,
                   "RPC did not retain the authenticated base and finalized suffix.");
  const auto &first = suffix.front().block;
  const auto block = query(get("/block/9"));
  requireCondition(block.at("height") == 9 && block.at("hash") == first.hash().toHex() &&
                       block == query(get("/block/hash/" + first.hash().toHex())) &&
                       query(get("/block/10")).at("hash") == tip.hash().toHex(),
                   "Checkpoint suffix block lookup disagrees with its hash index.");
  const auto &records = first.records();
  const auto transfer = std::find_if(records.begin(), records.end(),
      [](const auto &record) { return record.sourceTransactionId().has_value(); });
  requireCondition(transfer != records.end(), "Expected a transfer at height nine.");
  const auto id = transfer->sourceId().toHex();
  const Json rpc = {{"jsonrpc", "2.0"}, {"method", "nodo_getTransactionById"},
                    {"id", 1}, {"params", {{"id", id}}}};
  const auto tx = query(post("/rpc", rpc.dump())).at("result");
  requireCondition(tx.at("blockHeight") == 9 && tx.at("sourceId") == id &&
                       tx.at("id") == transfer->id().toHex() && tx == query(get("/tx/" + id)),
                   "RPC lost the transaction index across checkpoint restart.");
  for (const auto &path : {std::string("/block/7"), std::string("/block/8"),
                           "/block/hash/" + baseHash.toHex()}) {
    requireCondition(query(get(path)).at("status") == "UNAVAILABLE",
                     "RPC exposed an unavailable body at " + path);
  }
  const auto &validator = genesis.bootstrapValidators().front();
  const auto stake = query(get("/stake/status/" + validator.validatorAddress()));
  requireCondition(stake.at("registered") == true && stake.at("height") == 10 &&
                       stake.at("blockHash") == tip.hash().toHex() &&
                       stake.at("activeRawUnits") == validator.stakeRaw() &&
                       stake.at("votingSet").at("height") == 11 &&
                       stake.at("votingSet").at("consensusWeight") == validator.stakeRaw(),
                   "RPC stake and next voting weight disagree with the restarted chain.");
}

void testGovernanceViews() {
  using namespace nodo;
  using Payload = core::GovernanceProposalPayload;
  constexpr std::int64_t start = 1900000000;
  const auto validator = crypto::KeyPair::createDeterministicBls12381KeyPair("rpc-governance-validator");
  const auto owner = crypto::KeyPair::createDeterministicEd25519KeyPair("rpc-governance-owner");
  const auto network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis(
      network, start, {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "validator", owner.address().value())},
      {config::GenesisAccountConfig(owner.address().value(), utils::Amount::fromRawUnits(1000000000000), 0)},
      "rpc-governance");
  const auto started = node::NodeRuntimeFactory::startFromGenesis(node::NodeRuntimeConfig(
      genesis, p2p::PeerInfo("rpc-gov", "127.0.0.1:29990", config::kProtocolVersion, 0, start), 16));
  requireCondition(started.started(), started.reason());
  auto runtime = started.runtime();
  std::mutex runtimeMutex;
  NodeRpcServer server(runtime, runtimeMutex, nullptr, 0);
  server.start();
  const auto query = [&](const std::string &request) {
    const auto response = roundTrip(server.port(), request).response;
    requireCondition(statusOf(response) == 200 &&
                         response.find("motion committed by ID") == std::string::npos,
                     "Governance view failed or exposed the motion body.");
    return nlohmann::json::parse(bodyOf(response));
  };

  // The funded owner signs the proposals and votes. Only a certified block
  // can publish the changed governance domain to the RPC workers.
  const crypto::Ed25519SignatureProvider ed;
  const crypto::Bls12381SignatureProvider bls;
  const crypto::Signer user(owner, ed);
  const crypto::Signer signer(validator, bls);
  const auto fee = utils::Amount::fromRawUnits(10'000);
  const auto admit = [&](const core::Transaction &tx) {
    const auto admitted = runtime.mutableMempool().admitTransaction(
        tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
        tx.timestamp());
    requireCondition(admitted.accepted(), admitted.reason());
    return tx.id();
  };
  const auto propose = [&](const Payload &payload, std::uint64_t nonce) {
    return admit(core::TransactionBuilder::buildSignedGovernanceProposal(
        payload.encode(), fee, nonce, start + 1, user, network.chainId()));
  };
  const auto finalize = [&](std::int64_t timestamp) {
    const auto result = node::RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, node::RuntimeBlockPipelineConfig(3, 3, 1, timestamp), signer);
    requireCondition(result.finalized(), result.reason());
    requireCondition(server.publishCommittedView(), "Failed to publish finalized governance.");
  };
  const auto motion = Payload::motion(
      crypto::taggedHash("GOVERNANCE-MOTION", "motion committed by ID"), 1, 1);
  crypto::Hash256 id, parameterId, treasuryId;
  {
    std::lock_guard lock(runtimeMutex);
    id = propose(motion, 1);
    parameterId = propose(Payload::parameterChange(
        core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 220, 3, 1, 1), 2);
    treasuryId = propose(Payload::treasurySpend("recipient", 20, 1, 1), 3);
    finalize(start + 2);
  }
  requireCondition(query(get("/governance/proposal/" + id.toHex())).at("status") == "ACTIVE",
                   "The first committed view must show voting open.");
  const auto beforeVotes = query(get("/governance/status"));
  requireCondition(beforeVotes.at("activeProposalCount") == 3 &&
                       beforeVotes.at("effectiveMinimumFeeRawUnits") == network.minimumFeeRawUnits(),
                   "An active proposal must not change the published fee.");
  crypto::Hash256 original;
  {
    std::lock_guard lock(runtimeMutex);
    std::uint64_t nonce = 4;
    for (const auto &target : {id, parameterId, treasuryId}) {
      const core::GovernanceVotePayload vote(
          target, validator.address().value(), core::GovernanceVoteChoice::YES);
      admit(core::TransactionBuilder::buildSignedGovernanceVote(
          target, vote, fee, nonce++, start + 3, user, network.chainId()));
    }
    finalize(start + 4);
    original = runtime.governanceExecutor().digest();
  }
  const auto proposal = query(get("/governance/proposal/" + id.toHex()));
  const auto votes = query(get("/governance/votes/" + id.toHex()));
  const auto execution = query(get("/governance/execution/" + id.toHex()));
  const auto rpc = query(post("/rpc", R"({"jsonrpc":"2.0","method":"governance_getExecution",)"
                                      R"("params":{"proposalId":")" + id.toHex() + R"("},"id":10})"));
  requireCondition(proposal.at("motionId") == motion.motionId().toHex() &&
                       proposal.at("status") == "EXECUTED" &&
                       proposal.at("outcomeCode") == 3 &&
                       proposal.at("executedAtHeight") == 3 &&
                       votes.at("votes").get<std::string>().find("choice=YES") != std::string::npos &&
                       execution.at("detail").get<std::string>().find(motion.motionId().toHex()) !=
                           std::string::npos &&
                       execution == rpc.at("result"),
                   "REST and JSON-RPC must expose the same typed governance decision.");
  const auto parameter = query(get("/governance/proposal/" + parameterId.toHex()));
  const auto treasury = query(get("/governance/execution/" + treasuryId.toHex()));
  const auto afterVotes = query(get("/governance/status"));
  requireCondition(afterVotes.at("activeProposalCount") == 0 &&
                       afterVotes.at("effectiveMinimumFeeRawUnits") == 220,
                   "Executed proposals and the effective fee must advance together.");
  requireCondition(parameter.at("parameterTag") == 5 && parameter.at("parameterValue") == 220 &&
                       parameter.at("parameterEffectiveHeight") == 3 &&
                       parameter.at("outcomeCode") == 5 && !parameter.contains("motionId") &&
                       treasury.at("treasuryRecipient") == "recipient" &&
                       treasury.at("treasuryAmountRaw") == 20 &&
                       treasury.at("treasuryExecutableAtHeight") == 3 + network.treasuryTimelockBlocks() &&
                       treasury.at("outcomeCode") == 6 && !treasury.contains("parameterValue"),
                   "Governance actions must expose only their applicable structured fields.");
  const auto uncommitted = crypto::sha256("rpc-uncommitted-proposal");
  {
    std::lock_guard lock(runtimeMutex);
    auto &gov = runtime.mutableGovernanceExecutor();
    requireCondition(original == gov.digest(), "RPC reads changed authenticated state.");
    std::string reason;
    requireCondition(gov.submitProposal(uncommitted, "proposer", motion.encode(), 3,
                                        start + 5, 1, reason), reason);
    requireCondition(gov.digest() != original, "Expected a changed local governance domain.");
    // A same-height operational refresh must keep the committed domain.
    server.publishCommittedView();
  }
  requireCondition(query(get("/governance/proposal/" + uncommitted.toHex())).contains("error") &&
                       query(get("/governance/proposals")).at("count") == 3 &&
                       query(get("/governance/status")) == afterVotes &&
                       query(get("/governance/proposal/" + id.toHex())) == proposal,
                   "A same-height mutation leaked into the published governance view.");
}

void testMalformedRequestsGetStatusCodes() {
  Node node;
  const std::uint16_t port = node.server.port();

  const std::vector<std::pair<std::string, int>> cases{
      {"GARBAGE\r\n\r\n", 400},
      {"GET /status HTTP/2.0\r\n\r\n", 400},
      {"GET status HTTP/1.1\r\n\r\n", 400},
      {"GET /status HTTP/1.1\r\nNoColonHere\r\n\r\n", 400},
      {"GET /status HTTP/1.1\r\nContent-Length : 0\r\n\r\n", 400},
      {"GET /status HTTP/1.1\r\n folded: header\r\n\r\n", 400},
      {"POST /rpc HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
       400},
      {"POST /rpc HTTP/1.1\r\nContent-Length: -1\r\n\r\n", 400},
      {"POST /rpc HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501},
      {"POST /rpc HTTP/1.1\r\nContent-Length: 70000\r\n\r\n", 413},
      {"GET /status HTTP/1.1\r\nX-Big: " + std::string(20000, 'a') + "\r\n\r\n",
       431},
      {"GET /status HTTP/1.1\r\nX-Big: " + std::string(20000, 'a'), 431},
  };

  for (const auto &[request, expected] : cases) {
    const Exchange result = roundTrip(port, request);
    requireCondition(statusOf(result.response) == expected,
                     "Expected HTTP " + std::to_string(expected) + " for '" +
                         request.substr(0, 60) +
                         "', got: " + result.response.substr(0, 80));
  }
}

// A client that never finishes its request is dropped at the deadline.
void testSlowClientIsDisconnected() {
  NodeRpcServer::Limits limits;
  limits.requestTimeout = std::chrono::milliseconds(300);
  Node node(limits);

  const Exchange result = roundTrip(node.server.port(),
                                   "GET /status HTTP/1.1\r\nHost: x\r\n",
                                   std::chrono::seconds(5));
  requireCondition(result.closedByServer && result.response.empty() &&
                       result.elapsed < std::chrono::seconds(3),
                   "An incomplete request must be closed at the deadline.");
}

void testConnectionCapAndRelease() {
  NodeRpcServer::Limits limits;
  limits.maxConnections = 2;
  limits.maxWebSocketSessions = 1;
  Node node(limits);
  const std::uint16_t port = node.server.port();

  asio::io_context io;
  const tcp::endpoint endpoint(asio::ip::make_address("127.0.0.1"), port);
  std::vector<std::unique_ptr<tcp::socket>> idle;
  for (int index = 0; index < 2; ++index) {
    idle.push_back(std::make_unique<tcp::socket>(io));
    idle.back()->connect(endpoint);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(200));

  const Exchange refused = roundTrip(port, get("/status"), std::chrono::seconds(5));
  requireCondition(refused.closedByServer && refused.response.empty(),
                   "A connection beyond the cap must be closed unanswered.");

  idle.clear(); // closing the idle connections frees their slots
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  requireCondition(statusOf(roundTrip(port, get("/status")).response) == 200,
                   "Released connection slots must be reusable.");
}

void testRateLimit() {
  NodeRpcServer::Limits limits;
  limits.maxRequestsPerWindow = 2;
  Node node(limits);
  const std::uint16_t port = node.server.port();

  requireCondition(statusOf(roundTrip(port, get("/status")).response) == 200 &&
                       statusOf(roundTrip(port, get("/status")).response) == 200,
                   "Requests within the budget must be served.");
  requireCondition(statusOf(roundTrip(port, get("/status")).response) == 429,
                   "Requests over the budget must get 429.");
}

std::string maskedFrame(std::uint8_t opcode, const std::string &payload) {
  std::string frame;
  frame += static_cast<char>(0x80 | opcode);
  frame += static_cast<char>(0x80 | payload.size());
  const std::array<char, 4> mask{0x11, 0x22, 0x33, 0x44};
  frame.append(mask.data(), mask.size());
  for (std::size_t index = 0; index < payload.size(); ++index) {
    frame += static_cast<char>(payload[index] ^ mask[index % 4]);
  }
  return frame;
}

std::string upgradeRequest(const std::string &key) {
  return "GET /events HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
         "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
         "Sec-WebSocket-Key: " +
         key + "\r\n\r\n";
}

void testWebSocketEventStream() {
  Node node;
  const std::uint16_t port = node.server.port();

  // RFC 6455 section 1.3 example key and its expected accept value. The
  // handshake, a ping and a close frame all arrive in one write.
  const Exchange session = roundTrip(
      port,
      upgradeRequest("dGhlIHNhbXBsZSBub25jZQ==") +
          maskedFrame(0x9, "hi") + maskedFrame(0x8, ""),
      std::chrono::seconds(5));
  requireCondition(
      statusOf(session.response) == 101 &&
          session.response.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") !=
              std::string::npos &&
          session.response.find("rpc_subscription") != std::string::npos,
      "Upgrade must answer 101 with the RFC accept key and a hello event: " +
          session.response.substr(0, 400));
  requireCondition(session.response.find(std::string("\x8a\x02hi")) !=
                           std::string::npos &&
                       session.response.find(std::string("\x88")) !=
                           std::string::npos &&
                       session.closedByServer,
                   "Ping must be answered with pong, and close with close.");

  // RFC 6455 section 5.1: an unmasked client frame closes the connection.
  const Exchange unmasked = roundTrip(
      port, upgradeRequest("dGhlIHNhbXBsZSBub25jZQ==") + std::string("\x89\x00", 2),
      std::chrono::seconds(5));
  requireCondition(unmasked.closedByServer &&
                       unmasked.response.find(std::string("\x88")) !=
                           std::string::npos,
                   "An unmasked client frame must close the stream.");

  requireCondition(
      statusOf(roundTrip(port, upgradeRequest("short")).response) == 400,
      "A malformed Sec-WebSocket-Key must be rejected.");
}

void testWebSocketCapAndPromptStop() {
  NodeRpcServer::Limits limits;
  limits.maxWebSocketSessions = 1;
  auto node = std::make_unique<Node>(limits);
  const std::uint16_t port = node->server.port();

  asio::io_context io;
  tcp::socket subscriber(io);
  subscriber.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  asio::write(subscriber, asio::buffer(upgradeRequest("dGhlIHNhbXBsZSBub25jZQ==")));
  std::array<char, 512> buffer{};
  const std::size_t received = subscriber.read_some(asio::buffer(buffer));
  requireCondition(std::string(buffer.data(), received).rfind("HTTP/1.1 101", 0) ==
                       0,
                   "The first subscriber must be upgraded.");

  requireCondition(
      statusOf(roundTrip(port, upgradeRequest("dGhlIHNhbXBsZSBub25jZQ==")).response) ==
          503,
      "Subscribers beyond the WebSocket cap must get 503.");

  // The old server needed a receive timeout plus a sleep (up to three
  // seconds) before a WebSocket thread noticed stop().
  const auto started = Clock::now();
  node->server.stop();
  requireCondition(Clock::now() - started < std::chrono::seconds(1),
                   "stop() must return promptly with a subscriber connected.");
  requireCondition(!node->server.isRunning(), "stop() must stop the server.");
}

void testBindingAndLifecycle() {
  Node node(NodeRpcServer::Limits{}, "localhost");
  requireCondition(
      statusOf(roundTrip(node.server.port(), get("/status"), std::chrono::seconds(10),
                        "localhost")
                   .response) == 200,
      "A host-name bind address must resolve and serve.");

  bool threw = false;
  try {
    node.server.setLimits(NodeRpcServer::Limits{});
  } catch (const std::logic_error &) {
    threw = true;
  }
  requireCondition(threw, "Limits must not change while running.");

  node.server.stop();
  node.server.stop(); // idempotent
  node.server.start();
  requireCondition(node.server.isRunning() &&
                       statusOf(roundTrip(node.server.port(), get("/status"),
                                         std::chrono::seconds(10), "localhost")
                                    .response) == 200,
                   "A stopped server must be restartable.");

  NodeRuntime runtime = startRuntime();
  std::mutex mutex;
  NodeRpcServer invalid(runtime, mutex, nullptr, 0, "not a valid host!");
  threw = false;
  try {
    invalid.start();
  } catch (const std::runtime_error &) {
    threw = true;
  }
  requireCondition(threw && !invalid.isRunning(),
                   "An unresolvable bind address must fail start().");
}

} // namespace

int main() {
  try {
    testServesRestAndJsonRpc();
    testFrozenVotesAfterRotation();
    testCheckpointSuffixAfterRestart();
    testGovernanceViews();
    testMalformedRequestsGetStatusCodes();
    testSlowClientIsDisconnected();
    testConnectionCapAndRelease();
    testRateLimit();
    testWebSocketEventStream();
    testWebSocketCapAndPromptStop();
    testBindingAndLifecycle();

    std::cout << "Nodo NodeRpcServer HTTP tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo NodeRpcServer HTTP tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
