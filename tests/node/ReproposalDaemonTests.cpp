// Reproposal through the running daemon (roadmap 4.1).
//
// The event-loop harness prepares a durable lock with every PRECOMMIT lost.
// All four validators then restart as NodeDaemon instances on the same
// directories, connected over loopback TCP. NodeOrchestrator::startConsensus
// must restore the valid value from its proof file, and
// NodeDaemon::maybeProposeBlock must sign that block again with its PREVOTE
// certificate. The restarted mempools are empty, so a fresh block cannot be
// built and only a reproposal can decide the height.
//
//   1. Every validator locked A in round one. The round-two proposer, not
//      the creator, proposes A again and the network decides it.
//   2. The round-three proposer is locked on A from round one while B was
//      certified in round two. Its daemon leaves the lock only through B's
//      certificate (lockedRound 1 < validRound 2 < proposalRound 3).

#include "../common/ReproposalDaemons.hpp"

#include <iostream>
#include <stdexcept>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

void testDaemonReproposesAfterLostPrecommits() {
  Cluster cluster("daemon-lost", [](const Schedule &s) { return s[1] != s[2]; },
                  freePorts(kValidators));
  const auto block = lockAllInRoundOne(cluster);
  const auto start = cluster.roundStart();

  // Without its journal the creator cannot resend A in round one, so only
  // the round-two proposer's reproposal can decide.
  forgetOwnProposals(cluster);
  Daemons daemons(cluster);
  for (std::size_t index = 0; index < kValidators; ++index) {
    require(daemons[index].validValueForProposal(1, 2) &&
                daemons[index].validValueForProposal(1, 2)->block.hash() == block.hash(),
            "startConsensus did not restore the valid value");
    require(daemons[index].runtime().mempool().empty(), "A restarted mempool kept a transaction");
  }
  // Round one stays open while the sessions form. Nothing is resent: the
  // durable PRECOMMITs have no candidate to accompany after the restart.
  daemons.connect(start + 7);
  require(!daemons[0].runtime().finalizationRegistry().hasFinalizedHeight(1),
          "The lost PRECOMMITs were delivered");
  daemons.decide(start + 9, block.hash(), 2);
}

void testDaemonSwitchesOnlyForNewerCertificate() {
  Cluster cluster("daemon-switch", [](const Schedule &s) {
    return s[1] != s[2] && s[2] != s[3] && s[3] != s[1];
  }, freePorts(kValidators));
  const auto setup = lockOneCertifyAnother(cluster);
  const auto start = cluster.roundStart();

  // Round two's proposer cannot resend B in round two, so only the locked
  // validator's reproposal in round three can decide.
  forgetOwnProposals(cluster);
  Daemons daemons(cluster);
  const auto &proposer = daemons[setup.locked];
  const auto valid = proposer.validValueForProposal(1, 3);
  require(valid && valid->round == 2 && valid->block.hash() == setup.blockB.hash(),
          "The locked proposer lost its newer valid value");
  daemons.connect(start + 7);
  daemons.decide(start + 9, setup.blockB.hash(), 3);
}

} // namespace

int main() {
  try {
    testDaemonReproposesAfterLostPrecommits();
    testDaemonSwitchesOnlyForNewerCertificate();
    std::cout << "Reproposal daemon tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Reproposal daemon tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
