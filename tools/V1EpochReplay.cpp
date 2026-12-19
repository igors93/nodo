// Long-running integration check. Generate the signed chain with
// scripts/generate_v1_node_vectors.py --check --chain-dir <directory>.
#include "../tests/common/V1AuthenticatedPeer.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/V1ArtifactStream.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using Store = nodo::node::FinalizedBlockStore;
using Import = nodo::node::PersistentBlockStateSyncApplier;
using Pipeline = nodo::node::RuntimeBlockPipeline;
using Produce = nodo::consensus::BlockProductionPhase;
using Vote = nodo::consensus::BlockVotingPhase;
using nodo::test::Bytes;
using nodo::test::require;
using nodo::test::VectorFile;
using nodo::test::VectorRecord;
using nodo::test::v1::Codec;
using nodo::test::v1::Receiver;

void checkTip(const Receiver &node, const VectorRecord &expected) {
  const auto height = expected.number("height");
  const auto *header = node.chain.finalizedHeader(height);
  const auto *set = node.chain.validatorsAt(height);
  require(node.chain.nextHeight() == height + 1 && header && set &&
              Codec::encodeHeader(*header) == expected.bytes("header_hex") &&
              Codec::encodeValidatorSet(*set) == expected.bytes("set_hex") &&
              node.chain.stateRoot() == expected.array<Codec::Digest>("state_root"),
          "wrong authenticated tip at height " + std::to_string(height));
}

void checkProposal(Receiver &node, const VectorRecord &row) {
  const auto bytes = row.bytes("proposal_hex");
  require(Produce::produce(node.chain, bytes) == row.bytes("header_hex") &&
              Vote::validateForPrevote(node.chain, bytes) &&
              node.admit(Codec::ProposalMessage{Codec::decodeProposal(bytes)}),
          "production and voting must authenticate the same value");
}

void delayedDecision(Receiver &node, const VectorRecord &row) {
  const auto creation = row.bytes("creation_proposal_hex");
  const auto qc = row.bytes("certificate_hex");
  const auto original = Codec::decodeProposal(creation);
  const auto again = Codec::decodeProposal(row.bytes("proposal_hex"));
  require(original.header == again.header && original.body == again.body &&
              original.round < again.round &&
              Codec::decodeQuorumCertificate(qc).round == again.round,
          "expected the same value certified in a later round");
  checkProposal(node, row);
  require(Produce::produce(node.chain, creation) == row.bytes("header_hex") &&
              Vote::validateForPrevote(node.chain, creation) &&
              Pipeline::commitCertifiedBlock(node.chain, creation, qc),
          "a later PRECOMMIT proof decides a retained creation envelope");
  checkTip(node, row);
}

void rotation(Receiver &node, const VectorRecord &before,
              const VectorRecord &boundary, const VectorRecord &after) {
  auto &chain = node.chain;
  const auto height = boundary.number("height");
  const auto current = Codec::decodeFinalizedArtifact(boundary.bytes("artifact_hex"));
  const auto stale = Codec::decodeFinalizedArtifact(after.bytes("stale_artifact_hex"));
  const auto candidate = after.bytes("proposal_hex");
  const auto badProposal = after.bytes("stale_proposal_hex");
  const auto validQc = after.bytes("certificate_hex");
  const auto badQc = after.bytes("stale_certificate_hex");
  const auto badVote = Codec::decodeVote(after.bytes("stale_vote_hex"));
  const auto oldVote = Codec::decodeVote(boundary.bytes("precommit_hex"));
  const auto newVote = Codec::decodeVote(after.bytes("precommit_hex"));
  require(oldVote.validatorId == badVote.validatorId &&
              badVote.validatorId == newVote.validatorId &&
              oldVote.height == height && newVote.height == height + 1,
          "rotated key must preserve the validator ID");

  // A peer cannot partially advance the tip or retain an unauthenticated set
  // by appending an expired signature to a genuine boundary.
  require(node.wire.expectRange({1, height, 2}) &&
              !node.admit(Codec::BlockRangeResponseMessage{1, {current, stale}}) &&
              chain.validatorsAt(height + 1) == nullptr,
          "bad range tail must roll back the epoch transition");
  checkTip(node, before);
  checkProposal(node, boundary);
  require(Pipeline::commitCertifiedBlock(chain, boundary.bytes("proposal_hex"),
                                         boundary.bytes("certificate_hex")),
          "valid boundary rejected");
  checkTip(node, boundary);
  const auto *oldSet = chain.validatorsAt(height);
  const auto *newSet = chain.validatorsAt(height + 1);
  require(oldSet && newSet && *oldSet != *newSet &&
              Codec::encodeValidatorSet(*newSet) == after.bytes("set_hex"),
          "boundary must install a distinct active set");
  const auto member = [&](const Codec::ValidatorSet &set) {
    const auto it = std::find_if(set.entries.begin(), set.entries.end(),
        [&](const auto &v) { return v.validatorId == newVote.validatorId; });
    require(it != set.entries.end(), "missing rotating member");
    return *it;
  };
  const auto oldSigner = member(*oldSet);
  const auto newSigner = member(*newSet);
  require(oldSigner.consensusKey != newSigner.consensusKey &&
              Codec::verifyVoteSignature(badVote, oldSigner) &&
              !Codec::verifyVoteSignature(badVote, newSigner) &&
              Codec::verifySignedProposalHeader(
                  Codec::signedProposalHeader(Codec::decodeProposal(badProposal)), oldSigner) &&
              Codec::verifyQuorumCertificate(current.finalQc, *oldSet) &&
              !Codec::verifyQuorumCertificate(current.finalQc, *newSet) &&
              stale.finalQc.setRoot == Codec::hashValidatorSet(*newSet),
          "stale fixtures must carry genuine historical signatures");

  require(node.admit(Codec::VoteMessage{oldVote}) &&
              node.admit(Codec::QcMessage{current.finalQc}) &&
              node.admit(Codec::VoteMessage{newVote}) &&
              node.admit(Codec::QcMessage{Codec::decodeQuorumCertificate(validQc)}),
          "both historical and active proofs must be usable after rotation");
  require(!node.admit(Codec::VoteMessage{badVote}) &&
              !node.admit(Codec::QcMessage{stale.finalQc}) &&
              !node.admit(Codec::ProposalMessage{Codec::decodeProposal(badProposal)}) &&
              !node.admit(Codec::FinalizedMessage{stale}),
          "authenticated peer cannot authorize the expired key");
  require(Produce::produce(chain, badProposal).empty() &&
              !Vote::validateForPrevote(chain, badProposal) &&
              !Pipeline::commitCertifiedBlock(chain, badProposal, validQc) &&
              !Pipeline::commitCertifiedBlock(chain, candidate, badQc) &&
              !Store::persist(chain, after.bytes("stale_artifact_hex")) &&
              !Import::importFinalizedBatch(chain, {after.bytes("stale_artifact_hex")}) &&
              !chain.sync({after.bytes("stale_artifact_hex")}) &&
              !Import::verifySnapshot(chain, after.bytes("snapshot_hex")),
          "all node entry points must reject unauthenticated history");
  checkTip(node, boundary);

  const auto proof = Codec::decodeEvidence(after.bytes("evidence_hex"));
  require(node.wire.expectEvidence(2, {Codec::hashEvidence(proof)}) &&
              node.admit(Codec::EvidenceBodyMessage{2, {proof}}),
          "evidence from before the boundary requires the historical signer");
  checkProposal(node, after);
  require(Pipeline::commitCertifiedBlock(chain, candidate, validQc) &&
              Import::verifySnapshot(chain, after.bytes("snapshot_hex")) &&
              Import::verifySnapshot(chain, before.bytes("snapshot_hex")) &&
              !chain.verifyEvidence(proof),
          "finality must authenticate both roots and consume the offense once");
  checkTip(node, after);
}

void replay(const fs::path &input, const fs::path &directory) {
  const VectorFile vectors(nodo::test::readSpecFile("v1-node-vectors.json"));
  const auto &genesis = vectors.section("genesis", 1).front();
  const auto &blocks = vectors.section("blocks", 3);
  const auto &before = vectors.section("checkpoint", 1).front();
  const auto &epoch = vectors.section("epoch", 2);
  const auto chain = nodo::node::readV1Frames(input, 2881);
  require(chain.size() == 2881 && before.number("height") == 2879 &&
              epoch[0].number("height") == 2880 && epoch[1].number("height") == 2881,
          "expected the complete two-epoch reference chain");
  {
    Receiver node(genesis);
    require(!Store::persist(node.chain, chain.front()) && node.chain.nextHeight() == 1,
            "detached storage must never report a durable commit");
    Store::reload(node.chain, directory);
    bool locked = false;
    try {
      Receiver competing(genesis);
      Store::reload(competing.chain, directory);
    } catch (const std::runtime_error &) {
      locked = true;
    }
    require(locked, "concurrent history writers must not overwrite each other");
    node.authenticate();
    require(Store::persist(node.chain, chain.front()), "height one rejected");
    checkTip(node, blocks.front());
    delayedDecision(node, blocks.at(1));
    require(Import::importFinalizedBatch(node.chain, {chain.begin() + 2, chain.end() - 2}),
            "replaying the signed prefix failed");
    checkTip(node, before);
    rotation(node, before, epoch[0], epoch[1]);
    require(nodo::node::readV1Frames(directory / "history.v1", chain.size()) == chain,
            "stored artifacts must exactly match the independent encoder");
  }
  Receiver restarted(genesis);
  Store::reload(restarted.chain, directory);
  checkTip(restarted, epoch[1]);
  restarted.authenticate();
  require(restarted.admit(Codec::VoteMessage{
              Codec::decodeVote(epoch[0].bytes("precommit_hex"))}) &&
              !restarted.admit(Codec::VoteMessage{
                  Codec::decodeVote(epoch[1].bytes("stale_vote_hex"))}) &&
              !restarted.chain.verifyEvidence(
                  Codec::decodeEvidence(epoch[1].bytes("evidence_hex"))),
          "restart must retain key history and penalty deduplication");
}

} // namespace

int main(int argc, char **argv) {
  try {
    require(argc == 2 || argc == 3, "expected chain.bin [work parent]");
    const auto input = fs::absolute(argv[1]);
    const auto parent = argc == 3 ? fs::absolute(argv[2]) : input.parent_path();
    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto work = parent / ("nodo-v1-epoch-" + std::to_string(nonce));
    require(fs::create_directory(work), "expected a fresh test directory");
    replay(input, work);
    fs::remove(work / "writer.v1.lock");
    fs::remove(work / "history.v1");
    fs::remove(work);
    std::cout << "V1 replayed 2,881 certified heights across key rotation and restart.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 epoch replay failed: " << error.what() << '\n';
    return 1;
  }
}
