// Signer fencing through the running node (roadmap 4.3).
//
// Validators run as NodeDaemon instances over loopback TCP. Each daemon's
// signer passes the persistent signing guard that NodeOrchestrator attaches
// at start, so these tests exercise the guard on the node's real paths.
//
//   1. The proposer signs and journals its proposal, then stops before the
//      broadcast leaves. After a restart with an empty mempool it signs the
//      same journaled header again, and the network decides that block
//      without proposer evidence.
//   2. A second daemon runs with the same validator key on its own data
//      directory and shares only the primary's guard file. The two
//      instances sign at different times, so their votes differ. Exactly
//      one signs the slot and the other halts. No conflicting vote appears
//      and the network still decides.

#include "../common/ReproposalDaemons.hpp"
#include "crypto/SigningGuard.hpp"
#include "storage/AtomicFile.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

crypto::SignerWatermarks guardState(Cluster &cluster, std::size_t index) {
  return crypto::SignerWatermarks::fromFileContents(
      storage::AtomicFile::readTextFile(cluster[index].directory.signingGuardPath()));
}

void testProposerRestartResendsJournaledProposal() {
  Cluster cluster("fence-restart", [](const Schedule &s) { return s[1] != s[2]; },
                  freePorts(kValidators));
  const auto start = cluster.roundStart();
  const auto proposer = cluster.schedule[1];
  Daemons daemons(cluster);
  daemons.connect(start + 1);
  daemons.admitTransfer(proposer, 1, start + 1);

  // One iteration journals and signs the proposal. Its broadcast is still
  // queued when the process stops.
  daemons.tickOne(proposer, start + 2);
  const auto journal = consensus::BlockProposalPhase::loadOwnProposal(cluster[proposer].directory);
  require(journal && journal->round == 1 && journal->proposedAt == start + 2,
          "The proposal was not journaled before signing");
  const auto signedMark = guardState(cluster, proposer).proposal;
  require(signedMark.height == 1 && signedMark.round == 1 &&
              signedMark.target == journal->block.hash() && signedMark.digest,
          "The guard did not record the proposal before it left");

  daemons.restart(proposer);
  require(daemons[proposer].runtime().mempool().empty() &&
              daemons[proposer].localSigner()->signingGuard(),
          "The restarted proposer must have no transaction and a guarded signer");
  // Its first resend can leave before any session exists. The daemon sends
  // the same journaled proposal again in the next second.
  daemons.connect(start + 1, proposer);
  daemons.decide(start + 2, journal->block.hash(), 1);
  require(guardState(cluster, proposer).proposal == signedMark && daemons.proposerEvidence() == 0,
          "The restarted proposer signed a different proposal");
}

void testStandbyInstanceSharingTheGuard() {
  auto ports = freePorts(kValidators + 1);
  const auto standbyPort = ports.back();
  ports.pop_back();
  Cluster cluster("fence-standby", [](const Schedule &s) { return s[1] != s[2]; }, ports);
  const auto start = cluster.roundStart();
  const auto proposer = cluster.schedule[1];
  const auto twin = (proposer + 1) % kValidators;
  Daemons daemons(cluster);

  // The standby has its own directory and identity, the twin's key and
  // the twin's guard file.
  const auto &genesis = *cluster.genesis;
  const node::NodeDataDirectoryConfig directory(
      cluster[twin].directory.rootPath().parent_path() / "standby");
  const p2p::PeerInfo peer("reproposal-standby", "127.0.0.1:" + std::to_string(standbyPort),
                           genesis.networkParameters().protocolVersion(), 0, kTimestamp);
  require(node::NodeDataDirectory::initialize(directory, genesis, peer, kTimestamp).initialized(),
          "Cannot initialize the standby directory");
  node::NodeDaemonConfig config;
  config.orchestratorConfig = node::NodeOrchestratorConfig(
      genesis, directory, peer, cluster[twin].signer.address(), 0, "127.0.0.1", 1000,
      static_cast<std::size_t>(genesis.networkParameters().maxTransactionsPerBlock()), false);
  config.maxFractionPerSubnet = 1.0;
  auto standby = std::make_unique<node::NodeDaemon>(config, developmentPolicy(), provider());
  crypto::Signer signer(cluster.keys[twin], provider());
  signer.setSigningGuard(std::make_shared<crypto::SigningGuard>(
      cluster[twin].directory.signingGuardPath(), cluster.keys[twin].publicKey(),
      crypto::SigningNetwork{genesis.networkParameters().chainId(), genesis.deterministicId()}));
  standby->setLocalSigner(signer);
  standby->setLocalNodeIdentity(crypto::KeyPair::createDeterministicEd25519KeyPair("standby"));
  require(standby->start().running(), "The standby daemon did not start");
  const auto &view = standby->orchestrator();
  require(view.localSigner()->signingGuard()->path() == cluster[twin].directory.signingGuardPath(),
          "The standby must keep its configured shared guard");

  daemons.connect(start + 1);
  {
    auto &dialer = const_cast<node::NodeOrchestrator &>(view);
    const std::lock_guard<std::mutex> lock(dialer.runtimeMutex());
    for (std::size_t index = 0; index < kValidators; ++index) {
      dialer.registerBootstrapPeer(
          p2p::PeerMetadata(cluster[index].nodeId(),
                            daemons[index].tcpRuntime().transport().localEndpoint(),
                            crypto::Hash256(), start + 1, start + 1, 0, false),
          start + 1);
    }
  }
  daemons.drive(start + 1, [&] {
    standby->tick(start + 1);
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (!view.tcpRuntime().hasAuthenticatedSession(cluster[index].nodeId())) return false;
    }
    return true;
  }, [] { return std::string("The standby did not connect"); });

  // The primary acts at start + 2 and the standby at start + 3, so their
  // votes for the twin's slot have different digests.
  daemons.admitTransfer(proposer, 1, start + 1);
  const auto &primary = daemons[twin];
  daemons.drive(start + 2, [&] {
    standby->tick(start + 3);
    bool decided = true;
    for (std::size_t index = 0; index < kValidators; ++index) {
      const auto &runtime = daemons[index].runtime();
      if (runtime.isRunning() && !runtime.finalizationRegistry().hasFinalizedHeight(1)) {
        decided = false;
      }
    }
    return decided && (primary.runtime().isHalted() || view.runtime().isHalted());
  }, [&] {
    return std::string("The twins did not settle: primary ") +
           (primary.runtime().isHalted() ? "halted" : "running") + ", standby " +
           (view.runtime().isHalted() ? "halted" : "running");
  });

  require(primary.runtime().isHalted() != view.runtime().isHalted(),
          "Exactly one instance of the key must sign the contested slot");
  std::size_t evidence = daemons.doubleVoteEvidence();
  evidence += view.evidencePool().allDoubleVoteEvidence().size();
  require(evidence == 0, "Two instances of one key produced conflicting votes");
  const auto marks = guardState(cluster, twin);
  require(marks.prevote.height == 1 && marks.prevote.round == 1 && marks.prevote.digest,
          "The shared guard does not hold the contested PREVOTE");
  standby->stop();
}

} // namespace

int main() {
  try {
    testProposerRestartResendsJournaledProposal();
    testStandbyInstanceSharingTheGuard();
    std::cout << "Signer fencing daemon tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Signer fencing daemon tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
