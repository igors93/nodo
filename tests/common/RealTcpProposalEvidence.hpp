#ifndef NODO_TESTS_COMMON_REAL_TCP_PROPOSAL_EVIDENCE_HPP
#define NODO_TESTS_COMMON_REAL_TCP_PROPOSAL_EVIDENCE_HPP

#include "ConsensusPhaseTestFixtures.hpp"
#include "ProposerEquivocationFixtures.hpp"
#include "TestFramework.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "node/NodeOrchestrator.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/consensus/BlockProductionPhase.hpp"

#include <asio.hpp>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <future>
#include <mutex>
#include <thread>

namespace nodo::test {
namespace proposal_tcp {

using namespace std::chrono_literals;
using Node = node::NodeOrchestrator;
using Type = p2p::NetworkMessageType;
using Evidence = consensus::ProposerEquivocationEvidence;
using Proposal = node::SignedBlockProposalMessage;
using Clock = std::chrono::steady_clock;

inline std::uint16_t freePort() {
  asio::io_context io;
  for (int attempt = 0; attempt < 16; ++attempt) {
    asio::ip::tcp::acceptor probe(io, {asio::ip::address_v4::loopback(), 0});
    const auto port = probe.local_endpoint().port();
    if (port != 65535) return port;
  }
  throw std::runtime_error("No loopback port available.");
}

inline node::NodeOrchestratorConfig settings(
    const config::GenesisConfig &genesis, const node::NodeDataDirectoryConfig &dir,
    const std::string &id, const std::string &validator) {
  const auto &network = genesis.networkParameters();
  return {genesis, dir, p2p::PeerInfo(id, "127.0.0.1:" + std::to_string(freePort()),
          network.protocolVersion(), 0, genesis.genesisTimestamp()),
          validator, 0, "127.0.0.1", 1000, network.maxTransactionsPerBlock(), false};
}

inline void start(Node &peer) {
  const auto &id = peer.config().localPeer().peerId();
  peer.setLocalNodeIdentity(crypto::KeyPair::createDeterministicEd25519KeyPair(id));
  const auto result = peer.start();
  require(result.running(), id + " startup failed: " + result.reason);
}

template <typename Predicate>
void drive(Node &a, Node &b, std::int64_t now, Predicate done, const char *error) {
  const auto deadline = Clock::now() + 30s;
  do {
    a.tick(now);
    b.tick(now);
    if (done()) return;
    std::this_thread::sleep_for(5ms);
  } while (Clock::now() < deadline);
  throw std::runtime_error(error);
}

inline void connect(Node &server, Node &client, std::int64_t now) {
  const auto &a = server.config().localPeer().peerId();
  const auto &b = client.config().localPeer().peerId();
  {
    std::lock_guard<std::mutex> lock(client.runtimeMutex());
    client.registerBootstrapPeer(p2p::PeerMetadata(a,
        server.tcpRuntime().transport().localEndpoint(), crypto::Hash256(),
        now, now, 0, false), now);
  }
  drive(server, client, now, [&] {
    return server.tcpRuntime().hasAuthenticatedSession(b) &&
           client.tcpRuntime().hasAuthenticatedSession(a);
  }, "Authenticated TCP session failed.");
  require(server.tcpRuntime().transport().connectedInboundCount() == 1 &&
          client.tcpRuntime().transport().connectedOutboundCount() == 1,
          "Expected a direct TCP connection.");
}

inline void send(Node &from, Type type, const std::string &payload, std::int64_t now) {
  std::lock_guard<std::mutex> lock(from.runtimeMutex());
  const auto queued = from.gossipBroadcast(type, payload, now);
  require(queued.acceptedCount() == 1 && queued.rejectedCount() == 0,
          "Authenticated peer did not accept an outbound message.");
}

// Sending a full proposal can exceed the OS socket buffer. Drive the receiver
// concurrently so completion never depends on platform-specific buffer sizes.
inline void deliver(Node &sender, Node &receiver, const Proposal &proposal,
                    std::int64_t now) {
  send(sender, Type::BLOCK_PROPOSAL, proposal.encode(), now);
  auto outbound = std::async(std::launch::async, [&] { sender.tick(now); });
  do {
    receiver.tick(now);
  } while (outbound.wait_for(2ms) != std::future_status::ready);
  outbound.get();
}

inline consensus::ProposalJustification certify(
    const core::Block &block, const core::ValidatorRegistry &set,
    const std::vector<crypto::KeyPair> &keys, const crypto::SignatureProvider &provider,
    std::int64_t now) {
  constexpr auto step = consensus::ValidatorVoteDecision::PREVOTE;
  std::vector<consensus::ValidatorVoteRecord> votes;
  for (const auto &key : keys) {
    votes.push_back(crypto::Signer(key, provider).signValidatorVote(
        block.index(), block.hash(), block.previousHash(), 1, step, now));
  }
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), 1, votes, set,
      crypto::CryptoPolicy::developmentPolicy(), provider, 2, 3, step);
  require(qc.certified(), qc.reason());
  return consensus::ProposalJustification::unlockQuorumCertificate(qc.certificate());
}

inline Proposal propose(const config::GenesisConfig &genesis, const core::Block &block,
                        const crypto::KeyPair &key, const crypto::SignatureProvider &provider,
                        std::int64_t now, const consensus::ProposalJustification &proof) {
  return Proposal::sign(block, key.address().value(), key.publicKey(),
                        key.privateKeyForSigningOnly(), 2, now, provider,
                        genesis.deterministicId(), proof);
}

struct Directory {
  std::filesystem::path root = std::filesystem::temp_directory_path() /
      ("nodo-proposal-tcp-" + std::to_string(Clock::now().time_since_epoch().count()));
  ~Directory() {
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
  }
};

} // namespace proposal_tcp

inline consensus::ProposerEquivocationEvidence receiveTcpProposalEvidence(
    const config::GenesisConfig &genesis, const std::vector<crypto::KeyPair> &keys,
    const crypto::KeyPair &owner) {
  using namespace proposal_tcp;
  const auto now = genesis.genesisTimestamp() + 1;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  Directory dir;
  const node::NodeDataDirectoryConfig sourceDir(dir.root / "source");
  const node::NodeDataDirectoryConfig detectorDir(dir.root / "detector");
  Node source(settings(genesis, sourceDir, "tcp-proposal-sender", keys.front().address().value()),
              policy, provider);
  source.setLocalSigner(crypto::Signer(keys.front(), provider));
  start(source);
  Node detector(settings(genesis, detectorDir, "tcp-proposal-detector", ""), policy, provider);
  start(detector);
  connect(source, detector, now);

  const auto &set = detector.runtime().validatorSetHistory().setAt(1);
  const auto expected = consensus::ProposerSchedule::selectProposer(
      set, genesis.networkParameters().chainId(), 1, 2);
  const auto key = std::find_if(keys.begin(), keys.end(), [&](const auto &k) {
    return k.address().value() == expected;
  });
  require(key != keys.end(), "No scheduled proposer in the test fixture.");
  const auto parent = detector.runtime().blockchain().latestBlock().hash();
  const auto a = maxSizeProposalBlock(parent, now, 'a');
  const auto b = maxSizeProposalBlock(parent, now, 'b');
  require(a.encode().size() == core::Block::MAX_SERIALIZED_BYTES &&
          b.encode().size() == core::Block::MAX_SERIALIZED_BYTES,
          "Both proposal bodies must exactly fill the block budget.");
  const auto qc = certify(b, set, keys, provider, now);
  const auto first = propose(genesis, a, *key, provider, now, qc);
  const auto second = propose(genesis, b, *key, provider, now, qc);
  require(first.signedHeader().verify(expected, set, policy, provider) &&
          !first.verify(expected, set, policy, provider) &&
          second.verify(expected, set, policy, provider),
          "The signed commitment must authenticate even an unrelated certificate.");
  deliver(source, detector, first, now);
  require(source.evidencePool().size() == 0 && detector.evidencePool().size() == 0,
          "One signed proposal cannot establish a conflict.");
  deliver(source, detector, second, now);
  drive(detector, source, now, [&] {
    return detector.evidencePool().size() == 1 && source.evidencePool().size() == 1;
  }, "Compact proposer evidence did not cross authenticated TCP.");
  const Evidence received = source.evidencePool().allProposerEquivocationEvidence().at(0);
  const Evidence expectedProof(first.signedHeader(), second.signedHeader(), now);
  require(received.encode().size() == Evidence::kEncodedBytes &&
          received.encode() == expectedProof.encode() &&
          detector.evidencePool().allProposerEquivocationEvidence().at(0).encode() ==
              received.encode(),
          "Detection and gossip must preserve the exact two-header proof.");

  // Neither maximum-size adversarial body is executable. Test voting on
  // independent, executable transaction blocks in the opposite direction.
  admitConsensusTestTransfer(detector.mutableRuntime(), owner, 1, now);
  const auto invalid = consensus::BlockProductionPhase::produce(
      detector.mutableRuntime(), node::RuntimeBlockPipelineConfig(16, 1, 1, now + 1));
  const auto valid = consensus::BlockProductionPhase::produce(
      detector.mutableRuntime(), node::RuntimeBlockPipelineConfig(16, 1, 1, now + 2));
  require(invalid.produced() && valid.produced(), invalid.reason() + valid.reason());
  const auto roundTwo = source.runtime().consensusRoundManager().roundTimeout().expiresAt();
  source.tick(roundTwo);
  detector.tick(roundTwo);
  require(source.runtime().consensusRoundManager().currentState().round() == 2,
          "The unlocked voter must enter round two.");
  const auto attachment = certify(valid.block(), set, keys, provider, now + 2);
  const auto bad = propose(genesis, invalid.block(), *key, provider, roundTwo, attachment);
  const auto good = propose(genesis, valid.block(), *key, provider, roundTwo, attachment);
  require(bad.blockHash() != good.blockHash() &&
          bad.signedHeader().verify(expected, set, policy, provider) &&
          !bad.verify(expected, set, policy, provider) && good.verify(expected, set, policy, provider),
          "Only the second executable body is certified.");
  deliver(detector, source, bad, roundTwo);
  deliver(detector, source, good, roundTwo);
  drive(detector, source, roundTwo, [&] {
    const auto recovery = consensus::ConsensusRecoveryStore::load(sourceDir.consensusRecoveryPath());
    if (!recovery || recovery->round() != 2 || !recovery->persistedPrevote()) return false;
    require(recovery->persistedPrevote()->blockHash() == good.blockHash(),
            "An unlocked validator voted for the proposal with an unrelated QC.");
    return true;
  }, "No persisted PREVOTE for the correctly certified proposal.");
  source.stop();
  detector.stop();

  Node restarted(settings(genesis, detectorDir, "tcp-proposal-detector", ""), policy, provider);
  start(restarted);
  const auto *restored = restarted.evidencePool().proposerEquivocationEvidenceById(
      received.evidenceId());
  require(restored && restored->encode() == received.encode(),
          "Persisted TCP evidence did not survive restart.");
  return *restored;
}

inline void syncTcpProposalEvidence(
    const config::GenesisConfig &genesis, const node::NodeDataDirectoryConfig &sourceDir,
    const node::NodeDataDirectoryConfig &destinationDir, std::uint64_t height) {
  using namespace proposal_tcp;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  Node source(settings(genesis, sourceDir, "proposal-source", ""), policy, provider);
  start(source);
  Node destination(settings(genesis, destinationDir, "proposal-replica", ""), policy, provider);
  start(destination);
  const auto &tip = source.runtime().blockchain().latestBlock();
  require(tip.index() == height && destination.runtime().blockchain().latestBlock().index() == 0,
          "Sync must start from a fresh genesis and the expected finalized source.");
  auto now = tip.timestamp() + 1;
  connect(source, destination, now);
  // Each round timeout announces the finalized tip. The replica requests one
  // block per announcement, exactly as between running nodes.
  for (std::uint64_t next = 1; next <= height; ++next) {
    now = std::max(now, source.runtime().consensusRoundManager().roundTimeout().expiresAt());
    drive(source, destination, now, [&] {
      return destination.runtime().blockchain().latestBlock().index() == next;
    }, "Replica failed to sync finalized evidence over TCP.");
  }
  require(destination.runtime().blockchain().latestBlock().hash() == tip.hash(),
          "Replica and source disagree on the finalized block.");
}

} // namespace nodo::test
#endif
