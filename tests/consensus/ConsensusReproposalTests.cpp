// Reproposal of locked and valid values (roadmap 4.1, ADR 0015).
//
// Four real ConsensusEventLoop instances run on durable data directories.
// Each node broadcasts into a private sink, and the test decides which
// node receives each proposal and vote and when. This lets one scenario
// lose every PRECOMMIT, deliver a PREVOTE after its round ended, restart a
// proposer, or let only one validator lock, and then follow the height to
// a decision.
//
// Covered:
//   1. Lost PRECOMMITs: every validator locks, a new proposer restarts and
//      proposes the same block again with its PREVOTE certificate.
//   2. A locked validator switches only for a certificate with
//      lockedRound < validRound < proposalRound, at the proposer and at the
//      recipient. A certificate from the lock's round is refused.
//   3. A delayed PREVOTE quorum for an earlier proposal still becomes the
//      valid value that the next proposer reuses.
//   4. Recovery files: the round state names an exact proof file. A missing
//      or altered file stops recovery, and the V2 bytes are unchanged
//      without a valid value.

#include "../common/ReproposalCluster.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace {

using namespace nodo;
using namespace nodo::test::reproposal;
using nodo::test::require;

// ---------------------------------------------------------------------------
// 1. Every validator locks, all PRECOMMITs are lost and a different proposer
//    restarts before its round. It must propose the locked block again.
// ---------------------------------------------------------------------------
void testLostPrecommitsAndRestartedNewProposer() {
  Cluster cluster("lost-precommits", [](const Schedule &s) { return s[1] != s[2]; });
  const auto second = cluster.schedule[2];
  const auto block = lockAllInRoundOne(cluster);

  // Nothing is delivered. Every node times out with the same lock.
  cluster.timeout();
  require(cluster.round() == 2, "Expected round two");

  // A fresh block from the new proposer could never gather the locked votes.
  const auto fresh = cluster[second].produceFresh(2, cluster.roundStart() + 1);
  require(fresh && fresh->hash() != block.hash(), "Expected a different fresh block");
  const auto refused = consensus::BlockProposalPhase::propose(
      cluster[second].runtime(), *fresh, cluster[second].signer.address(), 2,
      cluster.roundStart() + 1, cluster[second].signer, cluster[second].mesh(), provider(),
      consensus::ProposalJustification::none(), &cluster[second].directory);
  require(!refused.proposed() && !refused.recoveryRequired(),
          "A locked proposer signed a fresh conflicting block");
  require(cluster[second].collect(cluster.roundStart() + 1).empty(), "A refused proposal was sent");

  // The new proposer crashes before its turn and recovers the proof file.
  cluster[second].crash();
  cluster[second].start();
  const auto valid = cluster[second].loop().validValueForProposal(1, 2);
  require(valid && valid->round == 1 && valid->block.hash() == block.hash(),
          "Restart lost the valid value");

  const auto now = cluster.roundStart() + 2;
  const auto repeated = cluster[second].proposeRound(2, now);
  require(repeated.proposed(), "Reproposal failed: " + repeated.reason());
  const auto again = onlyProposal(cluster[second].collect(now));
  require(again.block().hash() == block.hash() && again.round() == 2 &&
              again.proposerAddress() == cluster[second].signer.address() &&
              again.signedHeader().validRound == std::optional<std::uint64_t>(1) &&
              again.justification().hasUnlockCertificate() &&
              again.justification().unlockCertificate().round() == 1,
          "The new proposer did not sign the locked block with its round-one certificate");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, again.encode(), second}}, now);
  cluster.decide(now, block.hash());
  for (auto &node : cluster.nodes) {
    const auto record = node->runtime().finalizationRegistry().findRecordForHeight(1);
    require(record && record->round() == 2, "The decision must come from round two");
    require(node->proofFiles() <= 1, "Proof files accumulated");
  }
}

// ---------------------------------------------------------------------------
// 2. One validator locks in round one. A different block is certified in
//    round two, and that validator becomes the round-three proposer.
// ---------------------------------------------------------------------------
void testSwitchRequiresNewerCertificate() {
  Cluster cluster("switch", [](const Schedule &s) {
    return s[1] != s[2] && s[2] != s[3] && s[3] != s[1];
  });
  const auto setup = lockOneCertifyAnother(cluster);
  const auto &blockA = setup.blockA;
  const auto &blockB = setup.blockB;
  const auto locked = setup.locked;

  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Round three: the locked validator proposes. Neither a fresh block nor
  // a certificate from its own lock's round can replace its lock.
  const auto now = cluster.roundStart() + 2;
  auto &proposer = cluster[locked];
  const auto blockC = proposer.produceFresh(3, now);
  require(blockC && blockC->hash() != blockA.hash() && blockC->hash() != blockB.hash(),
          "Expected a third block");
  for (const auto &justification :
       {consensus::ProposalJustification::none(),
        consensus::ProposalJustification::unlockQuorumCertificate(
            cluster.prevoteCertificate(*blockC, 1))}) {
    const auto refused = consensus::BlockProposalPhase::propose(
        proposer.runtime(), *blockC, proposer.signer.address(), 3, now, proposer.signer,
        proposer.mesh(), provider(), justification, &proposer.directory);
    require(!refused.proposed(), "A locked proposer left its lock without a newer certificate");
  }
  require(proposer.collect(now).empty(), "A refused proposal was sent");

  // lockedRound 1 < validRound 2 < proposalRound 3.
  require(proposer.proposeRound(3, now).proposed(), "Justified reproposal failed");
  const auto proposalB3 = onlyProposal(cluster.collect(now));
  require(proposalB3.block().hash() == blockB.hash() &&
              proposalB3.justification().unlockCertificate().round() == 2,
          "The locked proposer must sign B again with its round-two certificate");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposalB3.encode(), locked}},
                  now);
  cluster.decide(now, blockB.hash());
}

// ---------------------------------------------------------------------------
// 2b. At a recipient, a certificate from the lock's own round or from the
//     proposal's round never unlocks, and does not replace the valid value.
// ---------------------------------------------------------------------------
void testEqualRoundCertificatesAreRefused() {
  Cluster cluster("equal-round", [](const Schedule &s) {
    return s[1] != s[2] && s[2] != s[3] && s[3] != s[1];
  });
  const auto first = cluster.schedule[1];
  const auto second = cluster.schedule[2];
  const auto third = cluster.schedule[3];

  auto now = cluster.roundStart() + 2;
  require(cluster[first].proposeRound(1, now).proposed(), "Round-one proposal failed");
  const auto proposalA = onlyProposal(cluster.collect(now));
  const auto blockA = proposalA.block();
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposalA.encode(), first}}, now);
  cluster.tick(now);
  cluster.deliver(votes(cluster.collect(now), Decision::PREVOTE), now);
  cluster.tick(now);
  (void)cluster.collect(now);
  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Round two: a conflicting block whose certificate is from round one, the
  // round of every lock. Such a certificate needs equivocating signers.
  now = cluster.roundStart() + 2;
  const auto blockC = cluster[second].produceFresh(2, now);
  require(blockC && blockC->hash() != blockA.hash(), "Expected a conflicting block");
  const auto key = cluster.keys[second];
  const auto sameRound = node::SignedBlockProposalMessage::sign(
      *blockC, key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(), 2, now,
      provider(), cluster.genesis->deterministicId(),
      consensus::ProposalJustification::unlockQuorumCertificate(
          cluster.prevoteCertificate(*blockC, 1)));
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, sameRound.encode(), second}},
                  now);
  cluster.tick(now);
  require(votes(cluster.collect(now), Decision::PREVOTE).empty(),
          "A certificate from the lock's round unlocked a validator");
  for (auto &node : cluster.nodes) {
    const auto stored = node->durable();
    require(stored.lockedBlockHash() == blockA.hash() && stored.validValue() &&
                stored.validValue()->round == 1 && stored.validValue()->blockHash == blockA.hash(),
            "A same-round certificate replaced the lock or the valid value");
  }
  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Round three: a certificate from round three itself fails the shared
  // check, and the proposal constructor used by decode() refuses it, so such
  // bytes are never retained. The honest reproposal of A then succeeds.
  now = cluster.roundStart() + 2;
  const auto currentRound = consensus::ProposalJustification::unlockQuorumCertificate(
      cluster.prevoteCertificate(*blockC, 3));
  require(!currentRound.validFor(blockC->header(), 3,
                                 cluster[third].runtime().validatorSetHistory().setAt(1),
                                 developmentPolicy(), provider()),
          "A certificate from the proposal's own round was accepted");
  const auto thirdKey = cluster.keys[third];
  bool unrepresentable = false;
  try {
    (void)node::SignedBlockProposalMessage::sign(
        *blockC, thirdKey.address().value(), thirdKey.publicKey(),
        thirdKey.privateKeyForSigningOnly(), 3, now, provider(),
        cluster.genesis->deterministicId(), currentRound);
  } catch (const std::invalid_argument &) {
    unrepresentable = true;
  }
  require(unrepresentable, "A proposal carried a certificate from its own round");
  require(cluster[third].proposeRound(3, now).proposed(), "Honest reproposal failed");
  const auto honest = onlyProposal(cluster[third].collect(now));
  require(honest.block().hash() == blockA.hash(), "The honest proposer must reuse A");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, honest.encode(), third}}, now);
  cluster.decide(now, blockA.hash());
}

// ---------------------------------------------------------------------------
// 3. The next proposer misses one round-one PREVOTE until after its timeout.
//    The delayed vote completes the certificate for the retained proposal.
// ---------------------------------------------------------------------------
void testDelayedPrevoteQuorumBecomesValidValue() {
  Cluster cluster("delayed", [](const Schedule &s) { return s[1] != s[2]; });
  const auto first = cluster.schedule[1];
  const auto second = cluster.schedule[2];

  auto now = cluster.roundStart() + 2;
  require(cluster[first].proposeRound(1, now).proposed(), "Round-one proposal failed");
  const auto proposal = onlyProposal(cluster.collect(now));
  const auto block = proposal.block();
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), first}}, now);
  cluster.tick(now);
  const auto prevotes = votes(cluster.collect(now), Decision::PREVOTE);
  require(prevotes.size() == kValidators, "Expected four PREVOTEs");
  std::vector<Message> delayed;
  std::size_t kept = 0;
  for (const auto &message : prevotes) {
    // The next proposer gets one PREVOTE besides its own before the timeout.
    for (auto &node : cluster.nodes) {
      const bool late = node->index == second && message.from != second && kept++ > 0;
      if (late) delayed.push_back(message);
      else node->receive(message, now);
    }
  }
  require(delayed.size() == 2, "Expected two delayed PREVOTEs");
  cluster.tick(now);
  (void)cluster.collect(now); // Every PRECOMMIT is lost.
  require(!cluster[second].durable().lockedBlockHash() && !cluster[second].loop().validValue(),
          "The next proposer must not have a PREVOTE quorum in round one");
  cluster.timeout();
  (void)cluster.collect(cluster.roundStart());

  // Without the delayed votes it would build a fresh block the three
  // locked validators could only refuse.
  require(!cluster[second].loop().validValueForProposal(1, 2), "Valid value arrived too early");
  now = cluster.roundStart() + 1;
  cluster.deliver(delayed, now, [&](const Message &, std::size_t to) { return to == second; });
  cluster.tick(now, {second});
  const auto valid = cluster[second].loop().validValueForProposal(1, 2);
  require(valid && valid->round == 1 && valid->block.hash() == block.hash(),
          "A delayed PREVOTE quorum did not raise the valid value");
  const auto stored = cluster[second].durable();
  require(stored.validValue() && stored.validValue()->round == 1 && !stored.lockedBlockHash(),
          "A delayed certificate must be durable before use and must not lock");
  require(cluster.collect(now).empty(), "Late PREVOTEs were relayed or caused a vote");

  // The certificate saved without a vote also survives a restart.
  cluster[second].crash();
  cluster[second].start();
  require(cluster[second].loop().validValueForProposal(1, 2) &&
              cluster[second].loop().validValue()->block.hash() == block.hash(),
          "Restart lost a valid value saved without a vote");

  now = cluster.roundStart() + 2;
  require(cluster[second].proposeRound(2, now).proposed(), "Reproposal failed");
  const auto again = onlyProposal(cluster[second].collect(now));
  require(again.block().hash() == block.hash() &&
              again.justification().unlockCertificate().round() == 1,
          "The proposer must reuse the block certified by the delayed PREVOTE");
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, again.encode(), second}}, now);
  cluster.decide(now, block.hash());
}

// ---------------------------------------------------------------------------
// 3b. The development policy admits PREVOTEs to the pool unverified. Their
//     raw weight can reach the threshold, but a lock, a PRECOMMIT and a
//     valid value need a quorum of individually verified signatures.
// ---------------------------------------------------------------------------
void testForgedPrevotesCannotLock() {
  Cluster cluster("forged", [](const Schedule &) { return true; });
  const auto first = cluster.schedule[1];
  const std::size_t target = 0;
  const std::size_t honest = 1;
  const std::size_t forged = 2;
  const std::size_t late = 3;

  const auto now = cluster.roundStart() + 2;
  require(cluster[first].proposeRound(1, now).proposed(), "Round-one proposal failed");
  const auto proposal = onlyProposal(cluster.collect(now));
  const auto block = proposal.block();
  cluster.deliver({Message{p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), first}}, now);
  cluster.tick(now);
  const auto prevotes = votes(cluster.collect(now), Decision::PREVOTE);

  // The victim's genuine signature reused for a different timestamp: well
  // formed, with the right key, but not a signature over these bytes.
  const auto &victim = cluster.keys[forged];
  const auto genuine = std::find_if(prevotes.begin(), prevotes.end(),
                                    [&](const Message &message) { return message.from == forged; });
  require(genuine != prevotes.end(), "Missing the victim's PREVOTE");
  const auto signedVote = genuine->vote();
  const consensus::ValidatorVoteRecord forgery(
      victim.address().value(), victim.publicKey(), 1, block.hash(), block.previousHash(), 1,
      Decision::PREVOTE, consensus::VoteReason::prevote(), signedVote.createdAt() + 1,
      signedVote.signatureBundle());
  require(forgery.isStructurallyValid(developmentPolicy()) &&
              !forgery.verify(developmentPolicy(), provider()),
          "The fixture must be a well-formed but unverifiable vote");

  for (const auto &message : prevotes) {
    if (message.from == honest) cluster[target].receive(message, now);
  }
  cluster[target].receive({p2p::NetworkMessageType::VALIDATOR_VOTE, forgery.encode(), forged}, now);
  cluster.tick(now, {target});
  const auto &pool = cluster[target].runtime().consensusRoundManager().voteCollector().votePool();
  const auto pooled = pool.votesForBlock(1, block.hash(), 1);
  require(std::count_if(pooled.begin(), pooled.end(), [](const auto &vote) {
            return vote.decision() == Decision::PREVOTE;
          }) == 3,
          "The development pool must hold the forged PREVOTE for this check");
  auto stored = cluster[target].durable();
  require(!stored.lockedBlockHash() && !stored.votedPrecommit() && !stored.validValue() &&
              !cluster[target].loop().validValue() &&
              votes(cluster[target].collect(now), Decision::PRECOMMIT).empty(),
          "Unverified PREVOTE weight produced a lock, a PRECOMMIT or a valid value");

  for (const auto &message : prevotes) {
    if (message.from == late) cluster[target].receive(message, now);
  }
  cluster.tick(now, {target});
  stored = cluster[target].durable();
  require(stored.lockedBlockHash() == block.hash() && stored.votedPrecommit() &&
              stored.validValue() && stored.validValue()->round == 1,
          "A verified quorum must lock and record the valid value");
  const auto signers = cluster[target].loop().validValue()->certificate.resolveSigners(
      cluster[target].runtime().validatorSetHistory().setAt(1));
  require(signers && signers->size() == 3 &&
              std::none_of(signers->begin(), signers->end(),
                           [&](const auto &signer) { return signer == victim.address().value(); }),
          "The certificate counted the forged signer");
}

// ---------------------------------------------------------------------------
// 4. Recovery files.
// ---------------------------------------------------------------------------
void testValidValueRecoveryFiles() {
  using consensus::ConsensusRecoveryStore;
  using consensus::ConsensusRoundState;
  using consensus::ValidValueReference;
  Cluster cluster("files", [](const Schedule &) { return true; });
  auto &node = cluster[0];
  const auto path = node.directory.consensusRecoveryPath();

  // Without a valid value the existing V2 bytes are unchanged.
  const auto plain = storage::AtomicFile::readTextFile(path);
  require(plain.starts_with("NODO_CONSENSUS_RECOVERY_STATE_V2\n") &&
              plain.find("valid") == std::string::npos,
          "A round without a valid value changed format");

  const auto now = cluster.roundStart() + 2;
  const auto block = node.produceFresh(1, now);
  require(block.has_value(), "Cannot build a block");
  const consensus::ValidValue value{1, *block, cluster.prevoteCertificate(*block, 1)};
  require(value.isConsistent() &&
              value.verify(node.runtime().validatorSetHistory().setAt(1), developmentPolicy(),
                           provider()),
          "Fixture certificate is invalid");
  const auto reference = ConsensusRecoveryStore::saveValidValue(path, 1, value);
  require(reference.proofDigest == ConsensusRecoveryStore::validValueDigest(1, value) &&
              ConsensusRecoveryStore::loadValidValue(path, 1, reference),
          "Cannot read back the proof file");
  require(!ConsensusRecoveryStore::loadValidValue(path, 2, reference) &&
              !ConsensusRecoveryStore::loadValidValue(
                  path, 1, ValidValueReference{2, reference.blockHash, reference.proofDigest}) &&
              !ConsensusRecoveryStore::loadValidValue(
                  path, 1, ValidValueReference{1, test::testHash("other"), reference.proofDigest}),
          "A proof file was accepted for another height, round or block");

  const auto base = node.durable();
  const auto named = base.withValidValue(reference);
  require(named.isValid() && ConsensusRecoveryStore::save(path, named), "Cannot save V3");
  const auto encoded = storage::AtomicFile::readTextFile(path);
  require(encoded.starts_with("NODO_CONSENSUS_RECOVERY_STATE_V3\n") &&
              ConsensusRecoveryStore::load(path)->serialize() == named.serialize() &&
              ConsensusRoundState::deserialize(named.serialize()).serialize() == named.serialize(),
          "The V3 round file does not round-trip");

  // The valid round never exceeds the round and never falls below the lock.
  // At the lock's round it must name the locked block.
  const auto state = [&](std::optional<crypto::Hash256> lock, std::uint64_t lockRound,
                         std::uint64_t validRound, const crypto::Hash256 &validBlock) {
    return ConsensusRoundState(1, 2, base.proposerAddress(), base.roundStartedAt(), lock,
                               lockRound, false, false, std::nullopt, std::nullopt,
                               ValidValueReference{validRound, validBlock, reference.proofDigest});
  };
  require(state(std::nullopt, 0, 2, block->hash()).isValid() &&
              state(block->hash(), 1, 1, block->hash()).isValid() &&
              state(test::testHash("lock"), 1, 2, block->hash()).isValid(),
          "A legal valid value was refused");
  require(!state(std::nullopt, 0, 3, block->hash()).isValid() &&
              !state(std::nullopt, 0, 0, block->hash()).isValid() &&
              !state(test::testHash("lock"), 2, 1, block->hash()).isValid() &&
              !state(test::testHash("lock"), 1, 1, block->hash()).isValid() &&
              !ConsensusRecoveryStore::save(std::filesystem::path(path.string() + ".bad"),
                                            state(test::testHash("lock"), 2, 1, block->hash())),
          "An inconsistent valid value was accepted");

  // A restart reads the exact proof file named by the round.
  node.crash();
  node.start();
  require(node.loop().validValue() && node.loop().validValue()->block.hash() == block->hash(),
          "Restart did not load the named proof file");

  // An altered or missing proof file stops recovery instead of being ignored.
  const auto proofPath = ConsensusRecoveryStore::validValuePath(path, reference.proofDigest);
  const auto original = storage::AtomicFile::readTextFile(proofPath);
  auto altered = original;
  altered[altered.size() - 2] = altered[altered.size() - 2] == '0' ? '1' : '0';
  for (const auto &contents : {altered, std::string()}) {
    node.crash();
    if (contents.empty()) std::filesystem::remove(proofPath);
    else storage::AtomicFile::writeTextFile(proofPath, contents);
    bool refused = false;
    try {
      node.start();
    } catch (const std::exception &) {
      refused = true;
    }
    require(refused, "Recovery ignored a damaged or missing proof file");
  }
  storage::AtomicFile::writeTextFile(proofPath, original);

  // A certificate from another electorate is refused even when intact.
  const auto otherKeys = std::vector<crypto::KeyPair>{
      crypto::KeyPair::createDeterministicBls12381KeyPair("reproposal-other-0"),
      crypto::KeyPair::createDeterministicBls12381KeyPair("reproposal-other-1"),
      crypto::KeyPair::createDeterministicBls12381KeyPair("reproposal-other-2"),
      crypto::KeyPair::createDeterministicBls12381KeyPair("reproposal-other-3")};
  const auto otherGenesis = makeGenesis(otherKeys, "reproposal-files");
  const auto otherRuntime = node::NodeRuntimeFactory::startFromGenesis(node::NodeRuntimeConfig(
      otherGenesis, p2p::PeerInfo("other", "127.0.0.1:33098", "nodo/test", 0, kTimestamp), 16));
  require(otherRuntime.started(), otherRuntime.reason());
  std::vector<consensus::ValidatorVoteRecord> otherVotes;
  for (std::size_t index = 0; index + 1 < otherKeys.size(); ++index) {
    otherVotes.push_back(crypto::Signer(otherKeys[index], provider())
                             .signValidatorVote(1, block->hash(), block->previousHash(), 1,
                                                Decision::PREVOTE, now));
  }
  const auto foreign = consensus::QuorumCertificateBuilder::buildFromVotes(
      1, block->hash(), block->previousHash(), 1, otherVotes,
      otherRuntime.runtime().validatorSetHistory().setAt(1), developmentPolicy(), provider(), 2,
      3, Decision::PREVOTE);
  require(foreign.certified(), foreign.reason());
  const consensus::ValidValue foreignValue{1, *block, foreign.certificate()};
  const auto foreignReference = ConsensusRecoveryStore::saveValidValue(path, 1, foreignValue);
  node.crash();
  require(ConsensusRecoveryStore::save(path, base.withValidValue(foreignReference)),
          "Cannot name the foreign proof");
  bool refused = false;
  try {
    node.start();
  } catch (const std::exception &) {
    refused = true;
  }
  require(refused, "Recovery accepted a certificate from another validator set");
  require(ConsensusRecoveryStore::save(path, base), "Cannot restore the plain round");
  node.start();
  ConsensusRecoveryStore::pruneValidValues(path, std::nullopt);
  require(node.proofFiles() == 0, "Unreferenced proof files were not removed");
}

} // namespace

int main() {
  try {
    testValidValueRecoveryFiles();
    testLostPrecommitsAndRestartedNewProposer();
    testSwitchRequiresNewerCertificate();
    testEqualRoundCertificatesAreRefused();
    testDelayedPrevoteQuorumBecomesValidValue();
    testForgedPrevotesCannotLock();
    std::cout << "Consensus reproposal tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Consensus reproposal tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
