#ifndef NODO_TESTS_COMMON_REPROPOSAL_CLUSTER_HPP
#define NODO_TESTS_COMMON_REPROPOSAL_CLUSTER_HPP

// Four real ConsensusEventLoop instances on durable data directories for
// the roadmap 4.1 tests. Each node broadcasts into a private sink, and the
// test decides which node receives each proposal and vote and when. The
// directories can afterwards be opened by NodeDaemon instances.

#include "ConsensusPhaseTestFixtures.hpp"
#include "HashTestSupport.hpp"
#include "TestFramework.hpp"
#include "config/NetworkParameters.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposalJustification.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidValue.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/ConsensusEventLoop.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace nodo::test::reproposal {

using Decision = consensus::ValidatorVoteDecision;

inline constexpr std::int64_t kTimestamp = 1902000000;
inline constexpr std::size_t kValidators = 4;

inline const crypto::CryptoPolicy &developmentPolicy() {
  static const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  return policy;
}

inline const crypto::Bls12381SignatureProvider &provider() {
  static const crypto::Bls12381SignatureProvider instance;
  return instance;
}

inline crypto::KeyPair userKey() { return test::consensusTestUserKey("consensus-reproposal-user"); }

// Stakes stay within [1'000'000, 1'200'000), so any three validators hold
// a quorum (W - max >= floor(2W/3) + 1) and no two do.
inline config::GenesisConfig makeGenesis(const std::vector<crypto::KeyPair> &keys,
                                  const std::string &seed,
                                  const std::vector<std::uint64_t> &stakes = {}) {
  std::vector<config::BootstrapValidatorConfig> bootstrap;
  for (std::size_t index = 0; index < keys.size(); ++index) {
    bootstrap.push_back(config::BootstrapValidatorConfig::funded(
        keys[index], 1, stakes.empty() ? 1'000'000 : stakes.at(index),
        "reproposal-validator-" + std::to_string(index)));
  }
  return config::GenesisConfig(config::NetworkParameters::developmentLocal(), kTimestamp,
                               bootstrap, {test::fundedConsensusTestAccount(userKey())}, seed);
}

inline p2p::PeerMetadata peerMetadata(const std::string &nodeId, std::uint16_t port) {
  return p2p::PeerMetadata(nodeId, p2p::PeerEndpoint("127.0.0.1", port),
                           test::testHash(nodeId + "-identity"), kTimestamp, kTimestamp, 0,
                           false);
}

struct Message {
  p2p::NetworkMessageType type;
  std::string payload;
  std::size_t from;

  bool isVote() const { return type == p2p::NetworkMessageType::VALIDATOR_VOTE; }
  consensus::ValidatorVoteRecord vote() const {
    return consensus::ValidatorVoteRecord::decode(payload);
  }
};

// One validator process: a durable directory, the loaded runtime, its loop
// and a mesh whose only peer is a sink that records what the node sends.
class Node {
public:
  Node(const config::GenesisConfig &genesis, const crypto::KeyPair &key,
       const std::filesystem::path &root, std::size_t index, std::uint16_t port)
      : index(index), port(port), signer(key, provider()), directory(root),
        m_genesis(genesis), m_nodeId("reproposal-node-" + std::to_string(index)) {
    const auto initialized =
        node::NodeDataDirectory::initialize(directory, genesis, peer(), kTimestamp);
    require(initialized.initialized(), initialized.reason());
    start();
  }

  ~Node() { crash(); }

  // Rebuild every volatile object from the data directory, as a restarted
  // daemon does before NodeOrchestrator::startConsensus restores the slots.
  void start() {
    const auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(directory, m_genesis, peer());
    require(loaded.loaded(), "Restart failed: " + loaded.reason());
    m_runtime = std::make_unique<node::NodeRuntime>(loaded.runtime());
    const auto &network = m_genesis.networkParameters();
    const auto config = [&](const std::string &id) {
      return p2p::GossipMeshConfig(id, network.networkName(), network.chainId(), "nodo/test",
                                   m_genesis.deterministicId(), 60, 3, 1000, 50);
    };
    m_bus = std::make_shared<p2p::LoopbackTransportBus>();
    m_transport = std::make_unique<p2p::LoopbackTransport>(m_bus);
    m_sinkTransport = std::make_unique<p2p::LoopbackTransport>(m_bus);
    m_mesh = std::make_unique<p2p::GossipMesh>(config(m_nodeId), *m_transport);
    m_sink = std::make_unique<p2p::GossipMesh>(config(m_nodeId + "-sink"), *m_sinkTransport);
    require(m_mesh->registerPeer(peerMetadata(m_nodeId + "-sink", 33002)).success() &&
                m_sink->registerPeer(peerMetadata(m_nodeId, 33001)).success() &&
                m_mesh->connectPeer(m_nodeId + "-sink").success() &&
                m_sink->connectPeer(m_nodeId).success(),
            "Cannot connect the node to its sink");
    m_inbox = std::make_unique<p2p::GossipInbox>();
    m_loop = std::make_unique<consensus::ConsensusEventLoop>(
        *m_runtime, *m_mesh, *m_inbox, developmentPolicy(), provider());
    m_loop->setDataDirectoryConfig(&directory);
    m_loop->setRecoveryPath(directory.consensusRecoveryPath());
    m_loop->setLocalValidatorAddress(signer.address());
    m_loop->setLocalSigner(&signer);
    const auto stored = consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath());
    const auto &state = m_runtime->consensusRoundManager().currentState();
    require(stored && stored->height() == state.height() && stored->round() == state.round() &&
                stored->roundStartedAt() == state.roundStartedAt(),
            "Restart did not restore the durable round");
    m_loop->loadFromRecoveryState(*stored);
  }

  void crash() {
    m_loop.reset();
    m_inbox.reset();
    m_sink.reset();
    m_mesh.reset();
    m_sinkTransport.reset();
    m_transport.reset();
    m_bus.reset();
    m_runtime.reset();
  }

  std::vector<Message> collect(std::int64_t now) {
    m_mesh->flushOutbound(now);
    m_sink->receiveAvailable(now);
    std::vector<Message> sent;
    for (const auto &envelope : m_sink->drainAllInbox()) {
      const auto type = envelope.messageType();
      if (type == p2p::NetworkMessageType::BLOCK_PROPOSAL ||
          type == p2p::NetworkMessageType::VALIDATOR_VOTE) {
        sent.push_back({type, envelope.payload(), index});
      }
    }
    return sent;
  }

  void receive(const Message &message, std::int64_t now) {
    m_mesh->injectLocalMessage(message.type, message.payload, now);
    for (const auto &envelope : m_mesh->drainAllInbox()) m_inbox->add(envelope);
  }

  consensus::ConsensusTickResult tick(std::int64_t now) { return m_loop->tick(now); }

  consensus::ConsensusRoundState durable() const {
    const auto stored = consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath());
    require(stored.has_value(), "Durable round is unreadable");
    return *stored;
  }

  std::size_t proofFiles() const {
    std::size_t count = 0;
    const auto prefix = directory.consensusRecoveryPath().filename().string() + ".valid-";
    for (const auto &entry :
         std::filesystem::directory_iterator(directory.consensusRecoveryPath().parent_path())) {
      count += entry.path().filename().string().starts_with(prefix) ? 1 : 0;
    }
    return count;
  }

  node::NodeRuntime &runtime() { return *m_runtime; }
  consensus::ConsensusEventLoop &loop() { return *m_loop; }
  p2p::GossipMesh &mesh() { return *m_mesh; }

  // The scheduled proposer path of NodeDaemon::maybeProposeBlock.
  consensus::BlockProposalResult proposeRound(std::uint64_t round, std::int64_t now) {
    const auto height = m_runtime->consensusRoundManager().currentState().height();
    return consensus::BlockProposalPhase::proposeRound(
        *m_runtime, m_loop->validValueForProposal(height, round),
        [&]() -> std::optional<core::Block> { return produceFresh(round, now); },
        signer.address(), round, now, signer, *m_mesh, provider(), &directory);
  }

  std::optional<core::Block> produceFresh(std::uint64_t round, std::int64_t now) {
    test::admitConsensusTestTransfer(*m_runtime, userKey(), 1, now - 1);
    const auto candidate = consensus::BlockProductionPhase::produce(
        *m_runtime, node::RuntimeBlockPipelineConfig(16, 1, round, now));
    return candidate.produced() ? std::optional(candidate.block()) : std::nullopt;
  }

  // The identity a NodeDaemon must use to open the same directory.
  p2p::PeerInfo peer() const {
    return p2p::PeerInfo(m_nodeId, "127.0.0.1:" + std::to_string(port),
                         m_genesis.networkParameters().protocolVersion(), 0, kTimestamp);
  }
  const std::string &nodeId() const { return m_nodeId; }

  const std::size_t index;
  const std::uint16_t port;
  const crypto::Signer signer;
  const node::NodeDataDirectoryConfig directory;

private:
  const config::GenesisConfig m_genesis;
  const std::string m_nodeId;
  std::unique_ptr<node::NodeRuntime> m_runtime;
  std::shared_ptr<p2p::LoopbackTransportBus> m_bus;
  std::unique_ptr<p2p::LoopbackTransport> m_transport;
  std::unique_ptr<p2p::LoopbackTransport> m_sinkTransport;
  std::unique_ptr<p2p::GossipMesh> m_mesh;
  std::unique_ptr<p2p::GossipMesh> m_sink;
  std::unique_ptr<p2p::GossipInbox> m_inbox;
  std::unique_ptr<consensus::ConsensusEventLoop> m_loop;
};

using Schedule = std::vector<std::size_t>; // Schedule[r] is the proposer of round r.

class Cluster {
public:
  // With equal stakes the scheduled position depends only on the chain,
  // height and round. Stakes are varied until the schedule satisfies
  // `wanted`, so each scenario has the roles it names.
  // `ports` are the peer ports recorded in each directory. A daemon test
  // passes free loopback ports. The event-loop tests never listen on them.
  Cluster(const std::string &name, const std::function<bool(const Schedule &)> &wanted,
          std::vector<std::uint16_t> ports = {})
      : m_root(std::filesystem::temp_directory_path() /
               ("nodo-reproposal-" + name + "-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
    for (unsigned attempt = 0;; ++attempt) {
      require(attempt < 64, "No validator keys give the requested proposer schedule");
      keys.clear();
      std::vector<std::uint64_t> stakes;
      for (std::size_t index = 0; index < kValidators; ++index) {
        keys.push_back(crypto::KeyPair::createDeterministicBls12381KeyPair(
            "reproposal-" + name + "-" + std::to_string(attempt) + "-" + std::to_string(index)));
        stakes.push_back(1'000'000 + (attempt * 7'919 + index * 104'729) % 200'000);
      }
      genesis.emplace(makeGenesis(keys, "reproposal-" + name, stakes));
      schedule = computeSchedule();
      if (wanted(schedule)) break;
    }
    for (std::size_t index = 0; index < kValidators; ++index) {
      const auto port = ports.empty() ? static_cast<std::uint16_t>(33100 + index) : ports.at(index);
      nodes.push_back(std::make_unique<Node>(
          *genesis, keys[index], m_root / ("node-" + std::to_string(index)), index, port));
    }
  }

  ~Cluster() {
    nodes.clear();
    std::error_code ignored;
    std::filesystem::remove_all(m_root, ignored);
  }

  Node &operator[](std::size_t index) { return *nodes.at(index); }

  // Stop every loop and runtime. The directories stay for a restart.
  void crashAll() {
    for (auto &node : nodes) node->crash();
  }

  std::vector<Message> collect(std::int64_t now) {
    std::vector<Message> all;
    for (auto &node : nodes) {
      auto sent = node->collect(now);
      all.insert(all.end(), sent.begin(), sent.end());
    }
    return all;
  }

  void deliver(const std::vector<Message> &messages, std::int64_t now,
               const std::function<bool(const Message &, std::size_t)> &to =
                   [](const Message &, std::size_t) { return true; }) {
    for (const auto &message : messages) {
      for (auto &node : nodes) {
        if (to(message, node->index)) node->receive(message, now);
      }
    }
  }

  void tick(std::int64_t now, const std::set<std::size_t> &only = {}) {
    for (auto &node : nodes) {
      if (!only.empty() && !only.count(node->index)) continue;
      const auto result = node->tick(now);
      require(!result.hasError() && node->runtime().isRunning(),
              "Node " + std::to_string(node->index) + " failed: " + result.errorMessage);
    }
  }

  std::int64_t roundStart() {
    const auto start = nodes.front()->runtime().consensusRoundManager().currentState().roundStartedAt();
    for (auto &node : nodes) {
      require(node->runtime().consensusRoundManager().currentState().roundStartedAt() == start,
              "Nodes entered the round at different times");
    }
    return start;
  }

  std::uint64_t round() {
    const auto value = nodes.front()->runtime().consensusRoundManager().currentState().round();
    for (auto &node : nodes) {
      require(node->runtime().consensusRoundManager().currentState().round() == value,
              "Nodes are in different rounds");
    }
    return value;
  }

  // Every node times out together, signing its nil votes first.
  void timeout() {
    const auto expires = nodes.front()->runtime().consensusRoundManager().roundTimeout().expiresAt();
    const auto before = round();
    tick(expires);
    require(round() == before + 1, "The round timeout did not advance every node");
  }

  // Deliver a proposal and both vote steps to everyone and expect a decision.
  void decide(std::int64_t now, const crypto::Hash256 &expected) {
    deliver(collect(now), now);
    tick(now);
    deliver(collect(now), now);
    tick(now);
    deliver(collect(now), now);
    tick(now);
    for (auto &node : nodes) {
      require(node->runtime().finalizationRegistry().isFinalizedBlock(1, expected) &&
                  node->runtime().blockchain().tipHash() == expected,
              "Node " + std::to_string(node->index) + " did not decide the expected block");
      const auto stored = node->durable();
      require(stored.height() == 2 && !stored.lockedBlockHash() && !stored.validValue() &&
                  !node->loop().validValue(),
              "A decided height kept its lock or valid value");
    }
  }

  // A real certificate for any value, signed by the first three keys.
  consensus::QuorumCertificate prevoteCertificate(const core::Block &block, std::uint64_t round) {
    std::vector<consensus::ValidatorVoteRecord> votes;
    for (std::size_t index = 0; index + 1 < kValidators; ++index) {
      votes.push_back(crypto::Signer(keys[index], provider())
                          .signValidatorVote(block.index(), block.hash(), block.previousHash(),
                                             round, Decision::PREVOTE, block.timestamp()));
    }
    const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
        block.index(), block.hash(), block.previousHash(), round, votes,
        nodes.front()->runtime().validatorSetHistory().setAt(block.index()),
        developmentPolicy(), provider(), 2, 3, Decision::PREVOTE);
    require(built.certified(), built.reason());
    return built.certificate();
  }

  std::vector<crypto::KeyPair> keys;
  std::optional<config::GenesisConfig> genesis;
  Schedule schedule;
  std::vector<std::unique_ptr<Node>> nodes;

private:
  Schedule computeSchedule() const {
    const p2p::PeerInfo peer("reproposal-schedule", "127.0.0.1:33099",
                             genesis->networkParameters().protocolVersion(), 0, kTimestamp);
    const auto started = node::NodeRuntimeFactory::startFromGenesis(
        node::NodeRuntimeConfig(*genesis, peer, 16));
    require(started.started(), started.reason());
    const auto runtime = started.runtime();
    const auto &set = runtime.validatorSetHistory().setAt(1);
    Schedule result(8, kValidators);
    for (std::uint64_t round = 1; round < result.size(); ++round) {
      const auto address = consensus::ProposerSchedule::selectProposer(
          set, genesis->networkParameters().chainId(), 1, round);
      for (std::size_t index = 0; index < keys.size(); ++index) {
        if (keys[index].address().value() == address) result[round] = index;
      }
    }
    return result;
  }

  std::filesystem::path m_root;
};

inline node::SignedBlockProposalMessage onlyProposal(const std::vector<Message> &messages) {
  std::optional<node::SignedBlockProposalMessage> found;
  for (const auto &message : messages) {
    if (message.type != p2p::NetworkMessageType::BLOCK_PROPOSAL) continue;
    require(!found, "More than one proposal was sent");
    found = node::SignedBlockProposalMessage::decode(message.payload);
  }
  require(found.has_value(), "No proposal was sent");
  return *found;
}

inline std::vector<Message> votes(const std::vector<Message> &messages, Decision decision) {
  std::vector<Message> selected;
  for (const auto &message : messages) {
    if (message.isVote() && message.vote().decision() == decision) selected.push_back(message);
  }
  return selected;
}

// All four validators lock the round-one proposal A and every PRECOMMIT is
// lost. One replacement per node recorded the lock, the certificate and
// the PRECOMMIT. Round one is still open.
inline core::Block lockAllInRoundOne(Cluster &cluster) {
  const auto first = cluster.schedule[1];
  const auto now = cluster.roundStart() + 2;
  const auto created = cluster[first].proposeRound(1, now);
  require(created.proposed(), "Round-one proposal failed: " + created.reason());
  const auto proposal = onlyProposal(cluster.collect(now));
  const auto block = proposal.block();
  require(!proposal.justification().hasUnlockCertificate(),
          "Without a valid value the first proposal must be fresh");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), first}}, now);
  cluster.tick(now);
  cluster.deliver(votes(cluster.collect(now), Decision::PREVOTE), now);
  cluster.tick(now);
  const auto lost = cluster.collect(now);
  require(votes(lost, Decision::PRECOMMIT).size() == kValidators, "Expected four PRECOMMITs");
  for (auto &node : cluster.nodes) {
    const auto stored = node->durable();
    require(stored.votedPrecommit() && stored.lockedBlockHash() == block.hash() &&
                stored.lockedRound() == 1 && stored.validValue() &&
                stored.validValue()->round == 1 && stored.validValue()->blockHash == block.hash() &&
                node->proofFiles() == 1,
            "The PRECOMMIT reservation did not record the lock and valid value together");
    const auto proof = consensus::ConsensusRecoveryStore::loadValidValue(
        node->directory.consensusRecoveryPath(), 1, *stored.validValue());
    require(proof && proof->block.encode() == block.encode() &&
                proof->verify(node->runtime().validatorSetHistory().setAt(1),
                              developmentPolicy(), provider()),
            "The proof file does not hold the certified block");
  }
  return block;
}

struct SwitchSetup {
  core::Block blockA;
  core::Block blockB;
  std::size_t locked;
};

// Needs distinct proposers for rounds 1, 2 and 3. Only the round-three
// proposer locks A in round one. In round two the other three certify a
// fresh B and lose every PRECOMMIT. The locked validator learns B as its
// valid value without moving its lock. Round two is still open.
inline SwitchSetup lockOneCertifyAnother(Cluster &cluster) {
  const auto locked = cluster.schedule[3];
  const auto second = cluster.schedule[2];

  auto now = cluster.roundStart() + 2;
  require(cluster[cluster.schedule[1]].proposeRound(1, now).proposed(), "Round-one proposal failed");
  const auto proposalA = onlyProposal(cluster.collect(now));
  const auto blockA = proposalA.block();
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposalA.encode(),
                           cluster.schedule[1]}}, now);
  cluster.tick(now);
  // Only the future round-three proposer sees the full PREVOTE quorum.
  // Every other node sees its own PREVOTE and that one validator's.
  cluster.deliver(votes(cluster.collect(now), Decision::PREVOTE), now,
                  [&](const Message &message, std::size_t to) {
                    return to == locked || message.from == locked;
                  });
  cluster.tick(now);
  (void)cluster.collect(now); // The single PRECOMMIT is lost.
  for (auto &node : cluster.nodes) {
    const auto stored = node->durable();
    require((node->index == locked) == (stored.lockedBlockHash() == blockA.hash()) &&
                (node->index == locked) == stored.validValue().has_value(),
            "Exactly one validator must lock in round one");
  }
  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Round two: no valid value, so the proposer builds a fresh block. The
  // three unlocked validators certify it. The locked one waits.
  now = cluster.roundStart() + 2;
  require(!cluster[second].loop().validValueForProposal(1, 2), "Unexpected valid value");
  require(cluster[second].proposeRound(2, now).proposed(), "Round-two proposal failed");
  const auto proposalB = onlyProposal(cluster.collect(now));
  const auto blockB = proposalB.block();
  require(blockB.hash() != blockA.hash(), "Round two must propose a different block");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposalB.encode(), second}},
                  now);
  cluster.tick(now);
  const auto prevotesB = votes(cluster.collect(now), Decision::PREVOTE);
  require(prevotesB.size() == kValidators - 1,
          "The locked validator voted for a conflicting block without a certificate");
  for (const auto &message : prevotesB) {
    require(message.from != locked && message.vote().blockHash() == blockB.hash(),
            "Unexpected round-two PREVOTE");
  }
  cluster.deliver(prevotesB, now);
  cluster.tick(now);
  (void)cluster.collect(now); // Every PRECOMMIT for B is lost.
  const auto learned = cluster[locked].durable();
  require(learned.lockedBlockHash() == blockA.hash() && learned.lockedRound() == 1 &&
              learned.validValue() && learned.validValue()->round == 2 &&
              learned.validValue()->blockHash == blockB.hash() && !learned.votedPrevote(),
          "A newer PREVOTE quorum must raise the valid value without moving the lock");
  return {blockA, blockB, locked};
}

} // namespace nodo::test::reproposal

#endif
