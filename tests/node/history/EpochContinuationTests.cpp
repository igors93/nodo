#include "../../common/AuthenticatedCheckpointFixture.hpp"
#include "../../common/TestFramework.hpp"
#include "crypto/AddressDerivation.hpp"
#include "node/EpochParticipation.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using node::EpochCheckpoint;
using test::require;

template <class Action>
void expectInvalid(Action action, const char *reason) {
  try {
    action();
  } catch (const std::invalid_argument &) {
    return;
  }
  throw std::runtime_error(reason);
}

consensus::QuorumCertificate signedFixture(
    const core::Block &block, std::uint64_t round,
    const core::ValidatorRegistry &validators, const crypto::KeyPair &key) {
  const crypto::Bls12381SignatureProvider provider;
  const auto vote = crypto::Signer(key, provider).signValidatorVote(
      block.index(), block.hash(), block.previousHash(), round,
      consensus::ValidatorVoteDecision::PRECOMMIT, block.timestamp());
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), round, {vote}, validators,
      crypto::CryptoPolicy::developmentPolicy(), provider);
  require(qc.certified(), qc.reason());
  return qc.certificate();
}

void checkContinuationFromPin() {
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto &chainId = genesis.networkParameters().chainId();
  const auto &network = genesis.networkParameters().networkName();
  const auto header = test::authenticatedHeader(128, genesis);
  auto chain = core::Blockchain::fromCheckpoint(header);
  auto history = header.replayBase()->state().validatorSetHistory;
  const auto validators = history.setAt(header.height());
  const auto address = validators.eligibleValidatorAddresses().at(0);
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  consensus::BlockFinalizationRegistry finality;
  finality.resetFromCheckpoint(header);
  auto invalidHistory = finality;
  const auto resume = [&](const std::optional<storage::EpochCursor> &saved) {
    return EpochCheckpoint::resume(chainId, network, chain, history, finality, saved);
  };
  const auto &pin = header.replayBase()->epoch();
  const auto pinnedBytes = pin.encode();
  auto continued = pin;
  auto restarted = EpochCheckpoint::decode(pinnedBytes);
  auto resumed = resume(pin.cursor());
  require(resumed.encode() == pinnedBytes && resume(std::nullopt).cursor() == pin.cursor(),
          "A restart at the pin lost the authenticated epoch");
  auto wrongPin = pin.cursor();
  wrongPin.digest = test::testHash("other-pin");
  expectInvalid([&] { (void)resume(wrongPin); }, "The pin accepted another cursor");

  // The signed pin ends on a full page. The first row below has its
  // predecessor on another page, the second shares a partial tail.
  for (const auto round : {3U, 1U}) {
    const auto height = chain.nextHeight();
    const auto now = chain.tipTimestamp() + 1;
    const economics::ValidationWorkRecord work(
        address, 1, economics::ValidationWorkType::CONSENSUS_VOTE,
        economics::ValidationWorkResult::ACCEPTED, chain.tipHash(),
        test::testHash("participation-" + std::to_string(height)), 1, now);
    const core::Block block(height, core::BlockParent::block(chain.tipHash()),
                            {core::LedgerRecord::fromValidationWorkRecord(work, now)},
                            now, test::testHash("state"), test::testHash("receipts"));
    const auto qc = signedFixture(block, round, validators, key);
    const auto before = continued;
    const auto bytes = before.encode();
    expectInvalid([&] { continued.append(chainId, block, validators, header.quorumCertificate()); },
                  "An unrelated certificate extended the epoch");
    require(continued.encode() == bytes, "A failed append changed the serialized epoch");
    continued.append(chainId, block, validators, qc);
    restarted.append(chainId, block, validators, qc);
    resumed.append(chainId, block, validators, qc);
    require(before.encode() == bytes && pin.encode() == pinnedBytes,
            "An append changed an earlier epoch version");
    chain.addBlock(block);
    require(history.recordSet(height, validators), "Missing fixture validator set");
    require(finality.registerFinalizedBlock(consensus::FinalizedBlockRecord(
                height, block.hash(), block.previousHash(), round, now, qc)).success(),
            "Could not register fixture finality");
    // A correct tip and identical bitmap/round projections must not hide a
    // signature from another height when the retained prefix is read.
    const auto &signature = height == 129 ? header.quorumCertificate().aggregateSignature()
                                          : qc.aggregateSignature();
    const consensus::QuorumCertificate stored(
        height, block.hash(), block.previousHash(), round, qc.requiredVotingWeight(),
        qc.totalVotingWeight(), qc.signedVotingWeight(), qc.validatorSetRoot(),
        qc.signerBitmap(), qc.voteTimestamps(), qc.voteReason(), signature);
    require(invalidHistory.registerFinalizedBlock(consensus::FinalizedBlockRecord(
                height, block.hash(), block.previousHash(), round, now, stored)).success(),
            "Could not stage damaged historical finality");
    const auto replay = EpochCheckpoint::capture(chainId, chain, history, finality, height);
    const auto checkpoint = continued.encode();
    const auto saved = continued.cursor();
    const auto legacy = resume(std::nullopt);
    require(checkpoint == replay.encode() && checkpoint == restarted.encode() &&
                checkpoint == resumed.encode() && checkpoint == legacy.encode(),
            "Incremental, restarted and historical participation differ");
    require(saved.parent == before.cursor().digest && saved == replay.cursor() &&
                saved == resumed.cursor() && saved == legacy.cursor(),
            "The saved epoch cursor differs from historical replay");
    expectInvalid([&] { (void)resume(before.cursor()); }, "A cursor from another tip was accepted");
    auto damaged = saved;
    damaged.digest = test::testHash("other-tip");
    expectInvalid([&] { (void)resume(damaged); }, "A corrupt cursor digest was accepted");
    damaged = saved;
    damaged.parent = test::testHash("other-prefix");
    expectInvalid([&] { (void)resume(damaged); }, "A corrupt cursor parent was accepted");
    // Leave the prefix at 129 unread until after appending the next row.
    resumed = resume(saved);
    require(resumed.cursor() == saved && resumed.matchesTip(height, block.hash(), qc),
            "The saved epoch cursor lost its finalized tip");
    restarted = EpochCheckpoint::decode(checkpoint);
    require(restarted.cursor() == saved, "Portable decoding changed the epoch cursor");
    restarted.verify(height, block.hash(), history, qc);
    require(restarted.matchesTip(height, block.hash(), qc), "Lost the finalized tip");

    serialization::CanonicalWriter parent;
    parent.writeHash(block.previousHash());
    auto altered = checkpoint;
    const auto offset = altered.find(parent.byteString());
    require(offset != std::string::npos, "Missing parent hash in the epoch transcript");
    altered[offset] ^= 1;
    const auto otherFork = EpochCheckpoint::decode(altered);
    require(!otherFork.matchesTip(height, block.hash(), qc),
            "Tip check ignored the preceding row");
    expectInvalid([&] { otherFork.verify(height, block.hash(), history, qc); },
                  "A mismatched parent was accepted after restart");
    expectInvalid([&] { (void)resume(otherFork.cursor()).encode(); },
                  "The stored history disagreed with a self-consistent cursor");
    serialization::CanonicalWriter suffix;
    suffix.writeUInt64(qc.round() + 1);
    suffix.writeBytes(qc.signerBitmap());
    const auto wrongRound = suffix.byteString();
    altered = checkpoint.substr(0, checkpoint.size() - wrongRound.size()) + wrongRound;
    require(!EpochCheckpoint::decode(altered).matchesTip(height, block.hash(), qc),
            "Tip check ignored the finalized round");
    altered = checkpoint;
    altered.back() ^= 3;
    require(!EpochCheckpoint::decode(altered).matchesTip(height, block.hash(), qc),
            "Tip check ignored the signer bitmap");
  }

  require(resumed.encode() == continued.encode(), "Restoring the full prefix changed its bytes");
  for (const auto &saved : {std::optional{continued.cursor()}, std::optional<storage::EpochCursor>{}}) {
    expectInvalid([&] {
      (void)EpochCheckpoint::resume(chainId, network, chain, history, invalidHistory, saved).encode();
    }, "An invalid historical signature survived cursor recovery");
  }
  const auto window = node::EpochParticipation::build(
      1, 128, 130, chainId, chain, history, finality, chain.tipTimestamp() + 1);
  require(window.targetWorkWeight() == 8 && window.acceptedWorkWeight() == 6,
          "The interval spanning a page boundary lost or repeated a round");
}

void checkSettlementRetryAndRotation() {
  // This independent history changes keys at the epoch boundary. Its old
  // validator has a settled score of 72 in the V1 checkpoint fixture.
  constexpr auto boundary = 2 * node::NODO_VALIDATOR_EPOCH_BLOCKS;
  constexpr auto height = boundary + 1;
  constexpr std::int64_t now = 1900000001;
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto &chainId = genesis.networkParameters().chainId();
  const auto original = node::ProtocolStateTransition::initialReplayState(genesis)
                            .validatorSetHistory.setAt(1);
  const auto address = original.eligibleValidatorAddresses().at(0);
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("continuation-rotation");
  const auto nextAddress = crypto::AddressDerivation::deriveFromPublicKey(key.publicKey()).value();
  auto rotated = original;
  require(rotated.rotateValidatorKey(address, {nextAddress, key, 3, "rotated", now}, now).success(),
          "Cannot rotate fixture validator");
  const auto sets = core::ValidatorSetHistory::restore(
      1, height, {{1, original}, {height, rotated}}).value();
  const core::BlockHeader end{boundary, test::testHash("epoch-parent"), now - 1, 1,
                              test::testHash("records"), test::testHash("state"),
                              test::testHash("receipts"), {1, 2762, 0}};
  const auto previous = test::fixtureEpoch(end, address);
  const auto bytes = previous.encode();
  auto current = previous;
  const auto settlement = [&](std::int32_t prior) {
    const economics::ValidatorScoreRecord score(
        address, 2, prior, 100, economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
        test::testHash("settled-uptime"), now);
    return core::Block(height, core::BlockParent::block(end.blockId()),
                       {core::LedgerRecord::fromValidatorScoreRecord(score, now)}, now,
                       test::testHash("state"), test::testHash("receipts"));
  };
  const auto stale = settlement(71);
  const auto staleQc = signedFixture(stale, 1, rotated, key);
  expectInvalid([&] { current.append(chainId, stale, rotated, staleQc); },
                "A stale prior score reset the epoch");
  const auto valid = settlement(72);
  const auto qc = signedFixture(valid, 2, rotated, key);
  expectInvalid([&] { current.append(chainId, valid, original, qc); },
                "The previous validator set accepted the rotated certificate");
  require(current.encode() == bytes, "A failed settlement discarded the old epoch");
  current.append(chainId, valid, rotated, qc);
  require(previous.encode() == bytes, "Settlement mutated an earlier score snapshot");

  // Independent V1 encoding must retain the old key's score, with exactly
  // one participation row for the newly eligible key.
  serialization::CanonicalWriter scores;
  serialization::writeAccount(scores, address);
  scores.writeUInt8(100);
  scores.writeUInt64(2);
  serialization::CanonicalWriter expected;
  expected.writeUInt8(1);
  expected.writeUInt64(height);
  expected.writeUInt32(1);
  expected.writeRaw(scores.byteString());
  expected.writeUInt32(1);
  expected.writeHash(valid.hash());
  expected.writeUInt64(qc.round());
  expected.writeBytes({1});
  require(current.encode() == expected.byteString(),
          "Rollover lost a score or retained previous participation");
  const auto reopened = EpochCheckpoint::decode(current.encode());
  require(reopened.cursor() == current.cursor() &&
              current.cursor().parent == crypto::taggedHash("LOCAL/EPOCH/SCORES/1", scores.byteString()),
          "The new epoch did not restart its cursor from the settled scores");
  reopened.verify(height, valid.hash(), sets, qc);
}
} // namespace

int main() {
  try {
    checkContinuationFromPin();
    checkSettlementRetryAndRotation();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
