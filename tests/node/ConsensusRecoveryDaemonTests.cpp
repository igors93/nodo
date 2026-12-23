// Vote, lock and valid-value recovery through the running node (roadmap
// 4.2) and nil votes across a real restart (roadmap 4.10).
//
// Validators run as NodeDaemon instances over loopback TCP on durable data
// directories. A restart stops one daemon and builds a new one from its
// directory, so NodeOrchestrator::start replays the chain and
// startConsensus verifies and restores the durable slots.
//
//   1. Every validator signs a nil PREVOTE and a nil PRECOMMIT in the same
//      round. Each restart restores both exact votes, signs nothing new in
//      that round and creates no evidence. The next round decides a block.
//   2. One validator stops at each durable transition of round one: before
//      its PREVOTE reservation, with only that reservation, after its
//      PREVOTE, and with only its PRECOMMIT reservation, which already
//      holds the lock and certificate. The others lose every PRECOMMIT. All
//      four restart as daemons and the round-two proposer's reproposal
//      decides the original block without a conflicting signature.

#include "../common/ReproposalDaemons.hpp"
#include "storage/AtomicFile.hpp"

#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

const consensus::VotePool &pool(const node::NodeOrchestrator &node) {
  return node.runtime().consensusRoundManager().voteCollector().votePool();
}

std::string durableBytes(Cluster &cluster, std::size_t index) {
  return storage::AtomicFile::readTextFile(cluster[index].directory.consensusRecoveryPath());
}

// ---------------------------------------------------------------------------
// 1. Nil votes in both steps across a real restart (4.10).
// ---------------------------------------------------------------------------
void testNilStepsSurviveRestart() {
  Cluster cluster("daemon-nil", [](const Schedule &s) { return s[1] != s[2]; },
                  freePorts(kValidators));
  const auto start = cluster.roundStart();
  Daemons daemons(cluster);
  daemons.connect(start + 1);

  // No mempool holds a transaction, so round one has no proposal. Each
  // validator signs a nil PREVOTE at the proposal timeout, then a nil
  // PRECOMMIT at the prevote timeout, and the votes reach every peer.
  const auto nilVotes = [&](Decision step) {
    for (std::size_t node = 0; node < kValidators; ++node) {
      const auto votes = pool(daemons[node]).votesForBlock(1, std::nullopt, 1);
      if (std::count_if(votes.begin(), votes.end(), [&](const auto &vote) {
            return vote.decision() == step;
          }) != static_cast<long>(kValidators)) {
        return false;
      }
    }
    return true;
  };
  daemons.drive(start + 3, [&] { return nilVotes(Decision::PREVOTE); },
                [] { return std::string("Nil PREVOTEs did not cross TCP"); });
  daemons.drive(start + 6, [&] { return nilVotes(Decision::PRECOMMIT); },
                [] { return std::string("Nil PRECOMMITs did not cross TCP"); });

  std::map<std::size_t, std::string> before;
  for (std::size_t index = 0; index < kValidators; ++index) {
    const auto stored = cluster[index].durable();
    require(stored.round() == 1 && stored.persistedPrevote() && stored.persistedPrecommit() &&
                stored.persistedPrevote()->isNil() && stored.persistedPrecommit()->isNil() &&
                !stored.lockedBlockHash() && !stored.validValue(),
            "Both nil votes must be durable before broadcast");
    before[index] = durableBytes(cluster, index);
  }
  require(daemons.doubleVoteEvidence() == 0, "Honest nil PREVOTE and PRECOMMIT formed evidence");

  // Restart every validator in turn. Each must restore its own two votes,
  // resubmit them and sign nothing else in round one.
  for (std::size_t index = 0; index < kValidators; ++index) {
    daemons.restart(index);
    daemons.connect(start + 7, index);
    daemons.drive(start + 7, [&] {
      const auto &restored = pool(daemons[index]);
      const auto address = cluster[index].signer.address();
      const auto *prevote = restored.firstVoteForValidator(address, 1, 1, Decision::PREVOTE);
      const auto *precommit = restored.firstVoteForValidator(address, 1, 1, Decision::PRECOMMIT);
      return prevote && precommit && prevote->isNil() && precommit->isNil();
    }, [] { return std::string("A restart did not restore both nil votes"); });
    for (std::size_t other = 0; other < kValidators; ++other) {
      require(durableBytes(cluster, other) == before[other],
              "A restart signed or rewrote a vote in the same round");
    }
  }
  require(daemons.doubleVoteEvidence() == 0, "A restart produced conflicting nil votes");

  // A failed nil round does not finalize. The next proposer, once it has a
  // transaction, decides a block in round two.
  daemons.admitTransfer(cluster.schedule[2], 1, start + 7);
  const auto decided = daemons.decideAny(start + 9, 2);
  require(!decided.isZero(), "Expected a decided block");
}

// ---------------------------------------------------------------------------
// 2. A crash at each durable transition, then a real restart (4.2).
// ---------------------------------------------------------------------------
std::filesystem::path g_faultPath;
unsigned g_faultWrites = 0;
unsigned g_faultStop = 0;

void interruptRoundFile(std::string_view step, const std::filesystem::path &path) {
  if (step == "atomic.write" && path == g_faultPath && ++g_faultWrites == g_faultStop) {
    throw std::runtime_error("Interrupted consensus round write");
  }
}

struct FaultGuard {
  ~FaultGuard() { storage::AtomicFile::setFaultHookForTesting(nullptr); }
};

// `stop` is the round-file write that fails: 1 the PREVOTE reservation,
// 2 the signed PREVOTE, 3 the PRECOMMIT reservation, 4 the signed PRECOMMIT.
void testRestartAtTransition(unsigned stop) {
  Cluster cluster("daemon-transition-" + std::to_string(stop),
                  [](const Schedule &s) { return s[1] != s[2]; }, freePorts(kValidators));
  const auto crashed = cluster.schedule[1];
  const auto second = cluster.schedule[2];
  std::set<std::size_t> others;
  for (std::size_t index = 0; index < kValidators; ++index) {
    if (index != crashed) others.insert(index);
  }

  const auto start = cluster.roundStart();
  const auto now = start + 2;
  require(cluster[crashed].proposeRound(1, now).proposed(), "Round-one proposal failed");
  const auto proposal = onlyProposal(cluster.collect(now));
  const auto block = proposal.block();
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), crashed}},
                  now);

  FaultGuard guard;
  g_faultPath = cluster[crashed].directory.consensusRecoveryPath();
  g_faultWrites = 0;
  g_faultStop = stop;
  storage::AtomicFile::setFaultHookForTesting(interruptRoundFile);
  const auto stepCrashed = [&] {
    if (!cluster[crashed].runtime().isRunning()) return;
    const auto result = cluster[crashed].tick(now);
    require(result.hasError() == !cluster[crashed].runtime().isRunning(),
            "A failed write must halt the validator");
  };
  stepCrashed();
  cluster.tick(now, others);
  cluster.deliver(votes(cluster.collect(now), Decision::PREVOTE), now);
  stepCrashed();
  cluster.tick(now, others);
  storage::AtomicFile::setFaultHookForTesting(nullptr);
  require(cluster[crashed].runtime().isHalted(), "The interrupted validator kept signing");
  (void)cluster.collect(now); // Every PRECOMMIT is lost.

  std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
  const auto stored = consensus::ConsensusRecoveryStore::load(
      cluster[crashed].directory.consensusRecoveryPath(), &intent);
  require(stored && stored->round() == 1 && stored->votedPrevote() == (stop >= 3) &&
              !stored->votedPrecommit() && intent.has_value() == (stop == 2 || stop == 4) &&
              (stored->lockedBlockHash() == block.hash()) == (stop == 4) &&
              stored->validValue().has_value() == (stop == 4),
          "The interrupted validator left an unexpected durable state");
  for (const auto index : others) {
    const auto peer = cluster[index].durable();
    require(peer.lockedBlockHash() == block.hash() && peer.validValue() &&
                peer.validValue()->round == 1,
            "The other validators must lock with a certificate");
  }

  // All four restart. An outstanding reservation binds its validator: the
  // round-one timeout cannot sign a different digest in its place.
  const auto reserved = durableBytes(cluster, crashed);
  // The crashed validator proposed A. Without its journal it cannot resend
  // A in round one, so the decision comes from the round-two reproposal.
  forgetOwnProposals(cluster);
  Daemons daemons(cluster);
  daemons.connect(start + 7);
  daemons.drive(start + 7, [] { return true; }, [] { return std::string(); });
  if (intent) {
    require(durableBytes(cluster, crashed) == reserved,
            "A pending reservation was replaced by another vote");
  }
  daemons.decide(start + 9, block.hash(), 2);
}

} // namespace

int main() {
  try {
    testNilStepsSurviveRestart();
    for (unsigned stop = 1; stop <= 4; ++stop) testRestartAtTransition(stop);
    std::cout << "Consensus recovery daemon tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Consensus recovery daemon tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
