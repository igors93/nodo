// Nil quorums through the running node (roadmap 4.4).
//
// Validators run as NodeDaemon instances over loopback TCP with empty
// mempools, so round one has no proposal.
//
//   1. In a line 0-1-2-3 every nil vote reaches the far end only through
//      relays. The nil PREVOTE quorum makes each validator sign its nil
//      PRECOMMIT at the proposal timeout. The PRECOMMIT quorum ends the
//      round three seconds later instead of at the fixed nine-second timer,
//      and round two decides a block.
//   2. A validator restarts after both nil votes. It restores them and
//      signs nothing new. It lost its peers' PRECOMMITs, so it keeps the
//      fixed timer while the others start round two early and decide. It
//      then catches up and finalizes the same block.

#include "../common/ReproposalDaemons.hpp"
#include "storage/AtomicFile.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

std::size_t nilCount(const node::NodeOrchestrator &node, Decision step) {
  const auto votes = node.runtime().consensusRoundManager().voteCollector().votePool()
                         .votesForBlock(1, std::nullopt, 1);
  return static_cast<std::size_t>(std::count_if(
      votes.begin(), votes.end(), [&](const auto &vote) { return vote.decision() == step; }));
}

std::uint64_t round(const node::NodeOrchestrator &node) {
  return node.runtime().consensusRoundManager().currentState().round();
}

std::int64_t roundStart(const node::NodeOrchestrator &node) {
  return node.runtime().consensusRoundManager().currentState().roundStartedAt();
}

void testNilQuorumAcrossRelaysEndsTheRoundEarly() {
  Cluster cluster("daemon-nil-line", [](const Schedule &s) { return s[1] != s[2]; },
                  freePorts(kValidators));
  const auto start = cluster.roundStart();
  Daemons daemons(cluster);
  daemons.connectLine(start + 1);
  require(!daemons[0].tcpRuntime().hasAuthenticatedSession(cluster[3].nodeId()),
          "The ends of the line must not share a session");

  // Every node must hold all four nil PRECOMMITs while the clock still
  // reads the proposal timeout. Only the quorum rule can sign them now.
  daemons.drive(start + 3, [&] {
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (nilCount(daemons[index], Decision::PRECOMMIT) != kValidators) return false;
    }
    return true;
  }, [] { return std::string("Nil votes did not cross the line"); });
  for (std::size_t index = 0; index < kValidators; ++index) {
    const auto stored = cluster[index].durable();
    require(stored.persistedPrevote()->isNil() && stored.persistedPrecommit()->isNil() &&
                stored.persistedPrecommit()->createdAt() == start + 3,
            "A nil PRECOMMIT did not come from the nil PREVOTE quorum");
  }

  daemons.drive(start + 5, [] { return true; }, [] { return std::string(); });
  for (std::size_t index = 0; index < kValidators; ++index) {
    require(round(daemons[index]) == 1, "A round ended before its precommit timeout");
  }
  daemons.drive(start + 6, [&] {
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (round(daemons[index]) != 2) return false;
    }
    return true;
  }, [] { return std::string("The PRECOMMIT quorum did not end round one"); });
  for (std::size_t index = 0; index < kValidators; ++index) {
    require(roundStart(daemons[index]) == start + 6,
            "Round two must start at the precommit timeout, before the fixed timer");
  }

  daemons.admitTransfer(cluster.schedule[2], 1, start + 6);
  const auto decided = daemons.decideAny(start + 8, 2);
  require(!decided.isZero(), "Round two did not decide a block");
}

void testRestartedValidatorCatchesUp() {
  Cluster cluster("daemon-nil-restart", [](const Schedule &s) { return s[1] != s[2]; },
                  freePorts(kValidators));
  const auto start = cluster.roundStart();
  const auto proposer = cluster.schedule[2];
  const auto restarted = (proposer + 1) % kValidators;
  Daemons daemons(cluster);
  daemons.connect(start + 1);
  daemons.drive(start + 3, [&] {
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (nilCount(daemons[index], Decision::PRECOMMIT) != kValidators) return false;
    }
    return true;
  }, [] { return std::string("Nil votes did not reach every validator"); });

  const auto before = storage::AtomicFile::readTextFile(
      cluster[restarted].directory.consensusRecoveryPath());
  daemons.restart(restarted);
  daemons.connect(start + 4, restarted);
  daemons.drive(start + 4, [&] {
    return nilCount(daemons[restarted], Decision::PREVOTE) >= 1 &&
           nilCount(daemons[restarted], Decision::PRECOMMIT) >= 1;
  }, [] { return std::string("The restart did not restore both nil votes"); });
  require(storage::AtomicFile::readTextFile(
              cluster[restarted].directory.consensusRecoveryPath()) == before,
          "The restarted validator signed or rewrote a vote");

  // The others start round two at start + 6. The restarted validator lost
  // their PRECOMMITs and stays in round one until the fixed timer.
  daemons.drive(start + 6, [&] {
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (index != restarted && round(daemons[index]) != 2) return false;
    }
    return round(daemons[restarted]) == 1;
  }, [] { return std::string("Rounds did not diverge as expected"); });

  // Round two decides without the restarted validator. It keeps the
  // next-round proposal and votes until its own round two begins.
  daemons.admitTransfer(proposer, 1, start + 6);
  daemons.drive(start + 8, [&] {
    for (std::size_t index = 0; index < kValidators; ++index) {
      if (index != restarted &&
          !daemons[index].runtime().finalizationRegistry().hasFinalizedHeight(1)) {
        return false;
      }
    }
    return true;
  }, [] { return std::string("Three validators did not decide round two"); });
  const auto decided = daemons.decideAny(start + 9, 2);
  require(!decided.isZero() && daemons.doubleVoteEvidence() == 0,
          "The restarted validator did not catch up cleanly");
}

} // namespace

int main() {
  try {
    testNilQuorumAcrossRelaysEndsTheRoundEarly();
    testRestartedValidatorCatchesUp();
    std::cout << "Nil quorum daemon tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nil quorum daemon tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
