#ifndef NODO_TESTS_COMMON_REPROPOSAL_DAEMONS_HPP
#define NODO_TESTS_COMMON_REPROPOSAL_DAEMONS_HPP

// Four NodeDaemon instances on the directories of a ReproposalCluster,
// connected over loopback TCP. Every daemon is ticked on the same protocol
// clock, so rounds advance only when a test chooses.

#include "ReproposalCluster.hpp"
#include "node/NodeDaemon.hpp"
#include "node/NodeOrchestrator.hpp"

#include <asio.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace nodo::test::reproposal {

using namespace std::chrono_literals;

// Holding every probe open at once keeps the ports distinct.
inline std::vector<std::uint16_t> freePorts(std::size_t count) {
  asio::io_context io;
  std::vector<std::unique_ptr<asio::ip::tcp::acceptor>> held;
  std::vector<std::uint16_t> ports;
  while (ports.size() < count) {
    auto probe = std::make_unique<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    const auto port = probe->local_endpoint().port();
    require(held.size() < 64, "No loopback ports available");
    if (port != 65535 && std::find(ports.begin(), ports.end(), port) == ports.end()) {
      ports.push_back(port);
    }
    held.push_back(std::move(probe));
  }
  return ports;
}

// Remove every validator's journaled proposal. A restarted proposer resends
// its journaled proposal, and its peers then resend their durable votes for
// it, which can decide the height in that round. Tests of the reproposal in
// a later round call this before the daemons start.
inline void forgetOwnProposals(Cluster &cluster) {
  for (auto &node : cluster.nodes) {
    std::filesystem::remove(consensus::BlockProposalPhase::ownProposalPath(node->directory));
  }
}

// Four daemons on the cluster's directories, each dialing the lower-indexed
// peers so no pair opens two connections at once. NodeDaemon registers
// configured static peers at the wall-clock time, so its first HELLO would
// expire against this test's protocol clock. connect() instead registers
// each peer through the orchestrator at the protocol time.
class Daemons {
public:
  explicit Daemons(Cluster &cluster) : m_cluster(cluster), m_daemons(kValidators) {
    cluster.crashAll();
    for (std::size_t index = 0; index < kValidators; ++index) open(index);
  }

  ~Daemons() {
    for (auto &daemon : m_daemons) {
      if (daemon) daemon->stop();
    }
  }

  const node::NodeOrchestrator &operator[](std::size_t index) const {
    return m_daemons.at(index)->orchestrator();
  }

  // The daemon owns a mutable orchestrator and exposes a const view. Tests
  // use it to register peers and admit transactions at the protocol time.
  node::NodeOrchestrator &mutableAt(std::size_t index) {
    return const_cast<node::NodeOrchestrator &>((*this)[index]);
  }

  // Stop one process and start a new daemon on the same directory. Every
  // volatile object is rebuilt from disk by NodeOrchestrator::start.
  void restart(std::size_t index) {
    m_daemons.at(index)->stop();
    m_daemons.at(index).reset();
    open(index);
  }

  void admitTransfer(std::size_t index, std::uint64_t nonce, std::int64_t timestamp) {
    auto &orchestrator = mutableAt(index);
    const std::lock_guard<std::mutex> lock(orchestrator.runtimeMutex());
    test::admitConsensusTestTransfer(orchestrator.mutableRuntime(), userKey(), nonce, timestamp);
  }

  // One daemon iteration. A broadcast it queues leaves on its next tick.
  void tickOne(std::size_t index, std::int64_t now) { m_daemons.at(index)->tick(now); }

  std::size_t proposerEvidence() const {
    std::size_t count = 0;
    for (std::size_t index = 0; index < kValidators; ++index) {
      count += (*this)[index].evidencePool().allProposerEquivocationEvidence().size();
    }
    return count;
  }

  std::size_t doubleVoteEvidence() const {
    std::size_t count = 0;
    for (std::size_t index = 0; index < kValidators; ++index) {
      count += (*this)[index].evidencePool().allDoubleVoteEvidence().size();
    }
    return count;
  }

  template <typename Done, typename Error>
  void drive(std::int64_t now, Done done, Error error) {
    const auto deadline = std::chrono::steady_clock::now() + 20s;
    do {
      for (auto &daemon : m_daemons) daemon->tick(now);
      if (done()) return;
      std::this_thread::sleep_for(5ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error(error());
  }

  // Each daemon holds an authenticated session with every other one. By
  // default each daemon dials the lower-indexed ones. After a restart the
  // survivors hold a reconnection backoff that a fixed protocol clock never
  // ends, so the restarted daemon dials every peer instead. A pair still
  // unconnected after a few seconds is dialed again from its other end,
  // whose own backoff for that peer has not started.
  void connect(std::int64_t now, std::optional<std::size_t> restarted = std::nullopt) {
    const auto dial = [&](std::size_t from, std::size_t to) {
      auto &dialer = mutableAt(from);
      const std::lock_guard<std::mutex> lock(dialer.runtimeMutex());
      dialer.registerBootstrapPeer(
          p2p::PeerMetadata(m_cluster[to].nodeId(),
                            (*this)[to].tcpRuntime().transport().localEndpoint(),
                            crypto::Hash256(), now, now, 0, false),
          now);
    };
    const auto linked = [&](std::size_t a, std::size_t b) {
      return (*this)[a].tcpRuntime().hasAuthenticatedSession(m_cluster[b].nodeId()) &&
             (*this)[b].tcpRuntime().hasAuthenticatedSession(m_cluster[a].nodeId());
    };
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (restarted ? index != *restarted : index == 0) continue;
      for (std::size_t peer = 0; peer < kValidators; ++peer) {
        if (peer != index && (restarted || peer < index)) dial(index, peer);
      }
    }
    const auto fallback = std::chrono::steady_clock::now() + 5s;
    bool redialed = false;
    drive(now, [&] {
      bool all = true;
      for (std::size_t a = 0; a < kValidators; ++a) {
        for (std::size_t b = a + 1; b < kValidators; ++b) {
          if (linked(a, b)) continue;
          all = false;
          if (!redialed && std::chrono::steady_clock::now() >= fallback) {
            const bool aDialed = restarted ? a == *restarted : a > b;
            dial(aDialed ? b : a, aDialed ? a : b);
          }
        }
      }
      if (!all && std::chrono::steady_clock::now() >= fallback) redialed = true;
      return all;
    }, [&] {
      std::string state = "The restarted daemons did not connect over TCP:";
      for (std::size_t a = 0; a < kValidators; ++a) {
        const auto &transport = (*this)[a].tcpRuntime().transport();
        state += " [" + std::to_string(a) + " in=" + std::to_string(transport.connectedInboundCount()) +
                 " out=" + std::to_string(transport.connectedOutboundCount()) + " auth=";
        for (std::size_t b = 0; b < kValidators; ++b) {
          if (a != b) state += (*this)[a].tcpRuntime().hasAuthenticatedSession(m_cluster[b].nodeId()) ? "1" : "0";
        }
        state += "]";
      }
      return state;
    });
  }

  // A line 0-1-2-3: each daemon dials only its predecessor, so a message
  // reaches the far end only through relays.
  void connectLine(std::int64_t now) {
    for (std::size_t index = 1; index < kValidators; ++index) {
      auto &dialer = mutableAt(index);
      const std::lock_guard<std::mutex> lock(dialer.runtimeMutex());
      dialer.registerBootstrapPeer(
          p2p::PeerMetadata(m_cluster[index - 1].nodeId(),
                            (*this)[index - 1].tcpRuntime().transport().localEndpoint(),
                            crypto::Hash256(), now, now, 0, false),
          now);
    }
    drive(now, [&] {
      for (std::size_t index = 1; index < kValidators; ++index) {
        if (!(*this)[index].tcpRuntime().hasAuthenticatedSession(m_cluster[index - 1].nodeId()) ||
            !(*this)[index - 1].tcpRuntime().hasAuthenticatedSession(m_cluster[index].nodeId())) {
          return false;
        }
      }
      return true;
    }, [] { return std::string("The daemons did not form a line"); });
  }

  // Drive the daemons past the round timeout and expect one decision.
  void decide(std::int64_t now, const crypto::Hash256 &expected, std::uint64_t round) {
    require(decideAny(now, round) == expected, "The daemons decided another block");
  }

  // The same, for a fresh block whose ID the test does not know in advance.
  crypto::Hash256 decideAny(std::int64_t now, std::uint64_t round) {
    drive(now, [&] {
      return std::all_of(m_daemons.begin(), m_daemons.end(), [](const auto &daemon) {
        return daemon->orchestrator().runtime().finalizationRegistry().hasFinalizedHeight(1);
      });
    }, [] { return std::string("The daemons did not decide height one"); });
    const auto decided = (*this)[0].runtime().blockchain().tipHash();
    for (std::size_t index = 0; index < kValidators; ++index) {
      const auto &runtime = (*this)[index].runtime();
      const auto record = runtime.finalizationRegistry().findRecordForHeight(1);
      require(runtime.isRunning() && runtime.finalizationRegistry().isFinalizedBlock(1, decided) &&
                  record && record->round() == round,
              "Daemon " + std::to_string(index) + " decided another block or round");
      const auto stored = consensus::ConsensusRecoveryStore::load(
          m_cluster[index].directory.consensusRecoveryPath());
      require(stored && stored->height() == 2 && !stored->lockedBlockHash() &&
                  !stored->validValue(),
              "A decided height kept its durable lock or valid value");
    }
    require(doubleVoteEvidence() == 0, "An honest validator produced conflicting votes");
    return decided;
  }

private:
  void open(std::size_t index) {
    const auto &genesis = *m_cluster.genesis;
    auto &validator = m_cluster[index];
    node::NodeDaemonConfig config;
    config.orchestratorConfig = node::NodeOrchestratorConfig(
        genesis, validator.directory, validator.peer(), validator.signer.address(), 0,
        "127.0.0.1", 1000,
        static_cast<std::size_t>(genesis.networkParameters().maxTransactionsPerBlock()), false);
    config.maxFractionPerSubnet = 1.0;
    auto daemon = std::make_unique<node::NodeDaemon>(config, developmentPolicy(), provider());
    daemon->setLocalSigner(crypto::Signer(m_cluster.keys[index], provider()));
    daemon->setLocalNodeIdentity(
        crypto::KeyPair::createDeterministicEd25519KeyPair(validator.nodeId()));
    const auto started = daemon->start();
    require(started.running(), "Daemon restart failed: " + started.reason);
    m_daemons.at(index) = std::move(daemon);
  }

  Cluster &m_cluster;
  std::vector<std::unique_ptr<node::NodeDaemon>> m_daemons;
};

} // namespace nodo::test::reproposal

#endif
