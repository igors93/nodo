// Nil quorums and the precommit timeout (roadmap 4.4).
//
// Four real ConsensusEventLoop instances on durable data directories, with
// the test deciding which node receives each vote and when:
//
//   1. With no proposal, a quorum of verified nil PREVOTEs makes each
//      validator sign its nil PRECOMMIT at once, not at the timeout. A
//      quorum of PRECOMMITs of any value then ends the round one precommit
//      timeout later, before the fixed round timer, and the next round
//      decides a block.
//   2. A validator signs a nil PRECOMMIT only after its own PREVOTE, and a
//      locked validator keeps its lock.
//   3. Forged votes that the development pool admits count toward neither
//      rule.
//   4. A late PRECOMMIT quorum cannot delay the fixed round timer.

#include "../common/ReproposalCluster.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

std::vector<Message> nilVotes(const std::vector<Message> &messages, Decision step) {
  std::vector<Message> selected;
  for (const auto &message : votes(messages, step)) {
    if (message.vote().isNil()) selected.push_back(message);
  }
  return selected;
}

// The victim's genuine signature reused under another timestamp: well
// formed and admitted by the development pool, but not a signature over
// these bytes.
Message forged(const Message &genuine) {
  const auto vote = genuine.vote();
  const consensus::ValidatorVoteRecord copy(
      vote.validatorAddress(), vote.validatorPublicKey(), vote.blockIndex(), vote.blockHash(),
      vote.previousHash(), vote.round(), vote.decision(), vote.reason(), vote.createdAt() + 1,
      vote.signatureBundle());
  require(copy.isStructurallyValid(developmentPolicy()) &&
              !copy.verify(developmentPolicy(), provider()),
          "The forged vote must be well formed but unverifiable");
  return {genuine.type, copy.encode(), genuine.from};
}

std::uint64_t round(Node &node) {
  return node.runtime().consensusRoundManager().currentState().round();
}

// 1. The nil round ends early and the next round decides.
void testNilQuorumEndsTheRoundEarly() {
  Cluster cluster("nil-quorum", [](const Schedule &s) { return s[1] != s[2]; });
  const auto start = cluster.roundStart();

  // No proposal arrives. Every validator signs a nil PREVOTE at the
  // proposal timeout.
  cluster.tick(start + 3);
  const auto prevotes = nilVotes(cluster.collect(start + 3), Decision::PREVOTE);
  require(prevotes.size() == kValidators, "Expected four nil PREVOTEs");
  for (auto &node : cluster.nodes) {
    require(!node->durable().votedPrecommit(), "A PRECOMMIT was signed before the quorum");
  }

  // The quorum, not the timeout at start + 6, triggers the nil PRECOMMIT.
  cluster.deliver(prevotes, start + 3);
  cluster.tick(start + 3);
  const auto precommits = nilVotes(cluster.collect(start + 3), Decision::PRECOMMIT);
  require(precommits.size() == kValidators, "A nil PREVOTE quorum did not yield nil PRECOMMITs");
  for (auto &node : cluster.nodes) {
    const auto stored = node->durable();
    require(stored.persistedPrecommit() && stored.persistedPrecommit()->isNil() &&
                stored.persistedPrecommit()->createdAt() == start + 3,
            "The nil PRECOMMIT must be durable and signed at the quorum");
  }

  // Four nil PRECOMMITs are a quorum of PRECOMMITs. The round ends one
  // precommit timeout later, at start + 6, not at the fixed start + 9.
  cluster.deliver(precommits, start + 3);
  cluster.tick(start + 3);
  cluster.tick(start + 5);
  require(cluster.round() == 1, "The round ended before the precommit timeout");
  cluster.tick(start + 6);
  require(cluster.round() == 2 && cluster.roundStart() == start + 6,
          "A PRECOMMIT quorum did not end the round at its precommit timeout");
  require(cluster[0].runtime().finalizationRegistry().highestFinalizedHeight() == 0,
          "A nil round must not finalize");

  // The next proposer has a transaction and the network decides.
  const auto now = cluster.roundStart() + 2;
  const auto second = cluster.schedule[2];
  require(cluster[second].proposeRound(2, now).proposed(), "Round-two proposal failed");
  const auto proposal = onlyProposal(cluster.collect(now));
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), second}},
                  now);
  cluster.decide(now, proposal.blockHash());
  for (auto &node : cluster.nodes) {
    require(node->runtime().finalizationRegistry().findRecordForHeight(1)->round() == 2,
            "The decision must come from round two");
  }
}

// 2. Order and locks.
void testNilPrecommitFollowsOwnPrevote() {
  Cluster cluster("nil-order", [](const Schedule &) { return true; });
  const auto start = cluster.roundStart();
  const auto late = cluster.schedule[3];
  std::set<std::size_t> others;
  for (std::size_t index = 0; index < kValidators; ++index) {
    if (index != late) others.insert(index);
  }

  // Three validators reach their proposal timeout first.
  cluster.tick(start + 3, others);
  const auto early = nilVotes(cluster.collect(start + 3), Decision::PREVOTE);
  require(early.size() == kValidators - 1, "Expected three nil PREVOTEs");
  cluster.deliver(early, start + 2, [&](const Message &, std::size_t to) { return to == late; });
  // The late validator sees their quorum before its own timeout. It may
  // not skip its PREVOTE.
  cluster.tick(start + 2, {late});
  require(!cluster[late].durable().votedPrevote() && cluster[late].collect(start + 2).empty(),
          "A validator signed before its own PREVOTE step");
  cluster.tick(start + 3, {late});
  const auto stored = cluster[late].durable();
  require(stored.persistedPrevote() && stored.persistedPrevote()->isNil() &&
              stored.persistedPrecommit() && stored.persistedPrecommit()->isNil() &&
              stored.persistedPrecommit()->createdAt() == start + 3,
          "After its own nil PREVOTE the validator must sign the nil PRECOMMIT at once");
}

void testNilQuorumKeepsLock() {
  Cluster cluster("nil-lock", [](const Schedule &s) {
    return s[1] != s[2] && s[2] != s[3] && s[3] != s[1];
  });
  // Only the round-three proposer locks A in round one. Round two certifies
  // a fresh B among the other three, so all four have a lock afterwards.
  const auto setup = lockOneCertifyAnother(cluster);
  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Round three has no proposal. All four sign nil PREVOTEs, reach the nil
  // quorum and sign nil PRECOMMITs without releasing any lock.
  const auto start = cluster.roundStart();
  cluster.tick(start + 3);
  cluster.deliver(nilVotes(cluster.collect(start + 3), Decision::PREVOTE), start + 3);
  cluster.tick(start + 3);
  require(nilVotes(cluster.collect(start + 3), Decision::PRECOMMIT).size() == kValidators,
          "Locked validators did not follow the nil quorum");
  for (auto &node : cluster.nodes) {
    const auto durable = node->durable();
    const auto expected = node->index == setup.locked ? setup.blockA.hash() : setup.blockB.hash();
    require(durable.persistedPrecommit()->isNil() && durable.lockedBlockHash() == expected &&
                durable.lockedRound() == (node->index == setup.locked ? 1U : 2U),
            "A nil PRECOMMIT released or moved a lock");
  }
}

// 3. Only individually verified votes count.
void testForgedVotesTriggerNeitherRule() {
  Cluster cluster("nil-forged", [](const Schedule &) { return true; });
  const auto start = cluster.roundStart();
  const std::size_t target = 0;
  cluster.tick(start + 3);
  const auto prevotes = nilVotes(cluster.collect(start + 3), Decision::PREVOTE);

  // The target holds its own nil PREVOTE, one genuine nil PREVOTE and two
  // forged ones: four in the pool, two verified.
  for (const auto &message : prevotes) {
    if (message.from == target) continue;
    cluster[target].receive(message.from == 1 ? message : forged(message), start + 3);
  }
  cluster.tick(start + 3, {target});
  require(!cluster[target].durable().votedPrecommit() &&
              nilVotes(cluster[target].collect(start + 3), Decision::PRECOMMIT).empty(),
          "Forged nil PREVOTEs triggered a nil PRECOMMIT");

  // At the precommit timeout the target signs its nil PRECOMMIT anyway.
  cluster.tick(start + 6, {target});
  const auto own = nilVotes(cluster[target].collect(start + 6), Decision::PRECOMMIT);
  require(own.size() == 1 && own.front().vote().createdAt() == start + 6,
          "The timeout must still produce the nil PRECOMMIT");

  // Forged PRECOMMITs cannot start the precommit timeout either.
  std::vector<Message> commits{own.front()};
  for (std::size_t index = 1; index < kValidators; ++index) {
    auto signer = crypto::Signer(cluster.keys[index], provider());
    const auto vote = signer.signValidatorVote(1, std::nullopt, std::nullopt, 1,
                                               Decision::PRECOMMIT, start + 6);
    Message message{p2p::NetworkMessageType::VALIDATOR_VOTE, vote.encode(), index};
    cluster[target].receive(index == 1 ? message : forged(message), start + 6);
  }
  cluster.tick(start + 6, {target});
  cluster.tick(start + 8, {target});
  require(round(cluster[target]) == 1, "Forged PRECOMMITs started the precommit timeout");
  cluster.tick(start + 9, {target});
  require(round(cluster[target]) == 2 &&
              cluster[target].runtime().consensusRoundManager().currentState().roundStartedAt() ==
                  start + 9,
          "The fixed round timer must still end the round");
}

// 3b. PRECOMMITs for different values, nil included, still form the
//     quorum that starts the precommit timeout.
void testMixedPrecommitsStartTheTimer() {
  Cluster cluster("nil-mixed", [](const Schedule &) { return true; });
  const auto start = cluster.roundStart();
  const std::size_t target = 0;
  cluster.tick(start + 3, {target});
  const auto parent = cluster[target].runtime().blockchain().tipHash();
  for (std::size_t index = 1; index < kValidators; ++index) {
    const crypto::Signer signer(cluster.keys[index], provider());
    const auto vote =
        index == 1 ? signer.signValidatorVote(1, test::testHash("some-block"), parent, 1,
                                              Decision::PRECOMMIT, start + 3)
                   : signer.signValidatorVote(1, std::nullopt, std::nullopt, 1,
                                              Decision::PRECOMMIT, start + 3);
    cluster[target].receive({p2p::NetworkMessageType::VALIDATOR_VOTE, vote.encode(), index},
                            start + 3);
  }
  cluster.tick(start + 3, {target});
  cluster.tick(start + 5, {target});
  require(round(cluster[target]) == 1, "The round ended before the precommit timeout");
  cluster.tick(start + 6, {target});
  const auto &state = cluster[target].runtime().consensusRoundManager().currentState();
  require(state.round() == 2 && state.roundStartedAt() == start + 6,
          "Mixed PRECOMMITs did not start the precommit timeout");
}

// 4. A quorum that arrives late never extends the round.
void testLateQuorumKeepsTheFixedTimer() {
  Cluster cluster("nil-late", [](const Schedule &) { return true; });
  const auto start = cluster.roundStart();
  cluster.tick(start + 3);
  const auto prevotes = nilVotes(cluster.collect(start + 3), Decision::PREVOTE);
  // The PREVOTEs are delayed past the precommit timeout, so every nil
  // PRECOMMIT comes from the timeout.
  cluster.tick(start + 6);
  const auto precommits = nilVotes(cluster.collect(start + 6), Decision::PRECOMMIT);
  require(precommits.size() == kValidators, "Expected nil PRECOMMITs at the timeout");
  for (const auto &message : precommits) {
    require(message.vote().createdAt() == start + 6, "Unexpected nil PRECOMMIT time");
  }
  cluster.deliver(prevotes, start + 7);
  cluster.deliver(precommits, start + 7);
  cluster.tick(start + 7);
  cluster.tick(start + 8);
  require(cluster.round() == 1, "A late quorum ended the round early");
  // The quorum seen at start + 7 would end the round at start + 10. The
  // fixed timer still ends it at start + 9.
  cluster.tick(start + 9);
  require(cluster.round() == 2 && cluster.roundStart() == start + 9,
          "A late quorum delayed the fixed round timer");
}

} // namespace

int main() {
  try {
    testNilQuorumEndsTheRoundEarly();
    testNilPrecommitFollowsOwnPrevote();
    testNilQuorumKeepsLock();
    testForgedVotesTriggerNeitherRule();
    testMixedPrecommitsStartTheTimer();
    testLateQuorumKeepsTheFixedTimer();
    std::cout << "Nil quorum tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nil quorum tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
