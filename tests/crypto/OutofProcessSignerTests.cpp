#include "../common/VectorFile.hpp"
#include "consensus/SignedProposalHeader.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/Signer.hpp"
#include "storage/AtomicFile.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using test::require;
using crypto::Hash256;
using crypto::OutofProcessSigner;
using crypto::SignatureBundle;
using crypto::SignerWatermarks;
using crypto::ValidatorVoteRequest;
using Step = consensus::ValidatorVoteDecision;
using Header = consensus::SignedProposalHeader;
using File = storage::AtomicFile;

constexpr std::string_view kPassword = "signer test password";

template <typename T>
void reject(T operation, const char *message) {
  try {
    operation();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

std::string raw(const test::VectorRecord &record, const std::string &field) {
  const auto bytes = record.bytes(field);
  return std::string(bytes.begin(), bytes.end());
}

std::string envelope(const std::string &id, const crypto::KeyPair &key) {
  return crypto::KeyEncryptionService::encrypt(
      id, key.privateKeyForSigningOnly().hexForKeyStorageOnly().view(), kPassword);
}

std::filesystem::path pathFor(const std::string &name) {
  const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
  return std::filesystem::temp_directory_path() /
         ("nodo-oop-signer-" + name + "-" + std::to_string(now) + ".state");
}

struct Fixture {
  const test::VectorFile vectors{test::readSpecFile("runtime-profile-vectors.json")};
  const crypto::KeyPair key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      vectors.section("bls_validators", 4).front().text("seed"));
  const std::string encrypted = envelope("validator", key);
  const crypto::Bls12381SignatureProvider provider;

  Header proposal(std::size_t index = 0) const {
    return Header::decode(raw(vectors.section("bls_proposals", 2).at(index), "header_hex"));
  }
  consensus::ValidatorVoteRecord vote(std::size_t index) const {
    return consensus::ValidatorVoteRecord::decode(
        raw(vectors.section("bls_votes", 6).at(index), "bytes_hex"));
  }
};

ValidatorVoteRequest request(const consensus::ValidatorVoteRecord &vote) {
  return {vote.blockIndex(), vote.blockHash(), vote.previousHash(), vote.round(),
          vote.decision(), vote.createdAt()};
}

Header unsignedHeader(Header header) {
  header.signature = {};
  return header;
}

void testSignedBytesAndRetries(const Fixture &f) {
  const auto path = pathFor("persist");
  const auto proposal = unsignedHeader(f.proposal());
  const auto prevote = request(f.vote(0));
  const auto precommit = request(f.vote(3));
  {
    OutofProcessSigner external("validator", f.encrypted, kPassword, path);
    crypto::Signer signer(f.key, f.provider);
    const auto local = signer.signValidatorProposal(proposal);
    signer.setOutofProcessSigner(&external);
    const auto remote = signer.signValidatorProposal(proposal);
    require(local == remote && remote == f.proposal().signature,
            "Both paths reproduce the independent proposal signature");
    for (const auto index : {0, 3}) {
      const auto expected = f.vote(index);
      const auto signedVote = signer.signValidatorVote(
          expected.blockIndex(), expected.blockHash(), expected.previousHash(),
          expected.round(), expected.decision(), expected.createdAt());
      require(signedVote.encode() == expected.encode() &&
                  signedVote.verify(crypto::CryptoPolicy::developmentPolicy(), f.provider),
              "Both vote steps reproduce independent signed bytes");
    }
    const auto state = SignerWatermarks::fromFileContents(File::readTextFile(path));
    require(state.validatorKeyId == f.key.publicKey().fingerprint() &&
                state.proposal.target == proposal.header.blockId() &&
                state.proposal.digest == crypto::signingDigest(
                    crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL, proposal.signingPayload()) &&
                state.prevote.target == prevote.blockHash &&
                state.precommit.target == precommit.blockHash &&
                state.prevote.digest != state.precommit.digest,
            "Persist the exact signed target and phase digest");
    auto other = crypto::KeyPair::createDeterministicBls12381KeyPair("different");
    crypto::Signer unrelated(other, f.provider);
    reject([&] { unrelated.setOutofProcessSigner(&external); }, "Signer key mismatch");
    reject([&] { unrelated.signValidatorProposal(proposal); }, "Proposer key mismatch");
  }

  SignatureBundle sig;
  OutofProcessSigner reopened("validator", f.encrypted, kPassword, path);
  require(reopened.signBlockProposal(proposal, sig) && sig == f.proposal().signature &&
              !reopened.signVote(prevote, sig) && sig.empty() &&
              reopened.signVote(precommit, sig) && sig == f.vote(3).signatureBundle(),
          "Retry only at the latest coordinate after restart");
  require(!reopened.signBlockProposal(unsignedHeader(f.proposal(1)), sig) && sig.empty(),
          "Reject a different block at the same coordinate");
  auto modified = proposal;
  ++modified.proposedAt;
  require(!reopened.signBlockProposal(modified, sig), "Reject timestamp substitution");
  modified = proposal;
  modified.genesisId = crypto::sha256("different network");
  require(!reopened.signBlockProposal(modified, sig), "Reject network substitution");
  modified = proposal;
  modified.prevoteQcHash = crypto::sha256("different QC");
  require(!reopened.signBlockProposal(modified, sig), "Reject a different certificate digest");
  auto changed = precommit;
  changed.previousHash = crypto::sha256("different parent");
  require(!reopened.signVote(changed, sig), "Reject a different signed parent");
  changed = precommit;
  ++changed.createdAt;
  require(!reopened.signVote(changed, sig), "Reject a different signed timestamp");
  changed = precommit;
  changed.blockHash = crypto::sha256("different value");
  require(!reopened.signVote(changed, sig), "Reject a different target");
  const auto other = crypto::KeyPair::createDeterministicBls12381KeyPair("other");
  reject([&] { OutofProcessSigner wrong("other", envelope("other", other), kPassword, path); },
         "Do not reuse state for another key");

  const ValidatorVoteRequest nilVote{prevote.height + 1, {}, {}, 1, Step::PREVOTE,
                                      prevote.createdAt + 1};
  auto nilCommit = nilVote;
  nilCommit.decision = Step::PRECOMMIT;
  SignatureBundle otherStep;
  require(reopened.signVote(nilVote, sig) && reopened.signVote(nilCommit, otherStep) &&
              sig != otherStep && !reopened.signVote(precommit, sig) && sig.empty(),
          "Nil votes preserve their phase and cannot roll back the watermark");
  changed = prevote;
  changed.height = nilVote.height;
  changed.round = nilVote.round;
  require(!reopened.signVote(changed, sig), "Nil and a block are distinct targets");
  require(!SignerWatermarks::fromFileContents(File::readTextFile(path)).prevote.target,
          "Nil has no block digest");
  std::filesystem::remove(path);
}

void testRejectInvalidRequests(const Fixture &f) {
  OutofProcessSigner signer("validator", f.encrypted, kPassword, {}, true);
  SignatureBundle signature;
  auto header = unsignedHeader(f.proposal());
  header.proposerAddress = "operator label";
  require(!signer.signBlockProposal(header, signature), "Reject display labels");
  require(!signer.signBlockProposal(f.proposal(), signature), "Require unsigned header");
  header = f.proposal();
  require(!signer.signBlockProposal(header, header.signature) && header.signature.empty(),
          "Reject an already signed input even if the output aliases its signature");
  header = unsignedHeader(f.proposal());
  header.validRound = header.round;
  require(!signer.signBlockProposal(header, signature), "Reject equal valid round");
  auto vote = request(f.vote(0));
  vote.decision = Step::REJECT;
  require(!signer.signVote(vote, signature), "A new vote requires a phase");
  vote = request(f.vote(0));
  vote.blockHash = Hash256{};
  require(!signer.signVote(vote, signature), "Zero must never encode nil");
  vote.blockHash.reset();
  require(!signer.signVote(vote, signature), "Nil cannot carry a parent");
  vote.previousHash.reset();
  vote.round = std::numeric_limits<std::uint64_t>::max();
  require(signer.signVote(vote, signature), "Signing preserves a 64-bit round");
  vote.round = 1;
  require(!signer.signVote(vote, signature), "Reject a lower round at the same height");
  const auto proposal = unsignedHeader(f.proposal());
  require(signer.signBlockProposal(proposal, signature) &&
              !signer.signBlockProposal(unsignedHeader(f.proposal(1)), signature),
          "In-memory proposal guard");
  header = proposal;
  ++header.round;
  require(signer.signBlockProposal(header, signature), "Higher proposal round");
  ++header.header.height;
  header.round = 1;
  header.validRound.reset();
  header.prevoteQcHash = {};
  require(signer.signBlockProposal(header, signature), "Higher proposal height");
}

void testLegacyMetadata(const Fixture &f) {
  const auto path = pathFor("legacy");
  const auto proposal = unsignedHeader(f.proposal());
  const auto vote = request(f.vote(0));
  const auto legacy = [&](const std::string &round, const std::string &target) {
    return "NODO_OUT_OF_PROCESS_SIGNER_STATE_V1\nproposalHeight=" +
        std::to_string(proposal.header.height) + "\nproposalRound=" +
        std::to_string(proposal.round) + "\nproposalHash=" +
        proposal.header.blockId().toHex() + "\nvoteHeight=" +
        std::to_string(vote.height) + "\nvoteRound=" + round +
        "\nvoteHash=" + target + "\n";
  };
  const auto valid = legacy(std::to_string(vote.round), vote.blockHash->toHex());
  File::writeTextFile(path, valid);
  OutofProcessSigner migrated("validator", f.encrypted, kPassword, path);
  SignatureBundle sig;
  auto sameRound = vote;
  sameRound.decision = Step::PRECOMMIT;
  require(!migrated.signVote(vote, sig) && !migrated.signVote(sameRound, sig) &&
              !migrated.signBlockProposal(proposal, sig) && File::readTextFile(path) == valid,
          "V1 has no signed digest or phase, so fence every occupied coordinate");
  auto advanced = vote;
  ++advanced.round;
  require(migrated.signVote(advanced, sig), "Advance beyond the old watermark");
  const auto saved = File::readTextFile(path);
  require(saved.starts_with("NODO_OUT_OF_PROCESS_SIGNER_STATE_V2\n") &&
              SignerWatermarks::fromFileContents(saved).toFileContents() == saved,
          "First successful advance atomically writes canonical V2");
  OutofProcessSigner restarted("validator", f.encrypted, kPassword, path);
  require(!restarted.signBlockProposal(proposal, sig) && restarted.signVote(advanced, sig),
          "Keep the other legacy fence across a V2 restart");
  std::filesystem::remove(path);

  const auto nil = SignerWatermarks::fromFileContents(legacy("1", "nil"));
  require(!nil.prevote.target && !nil.precommit.target && nil.prevote.height == vote.height,
          "Explicit legacy nil is distinct from an empty slot");
  for (const auto &bad : {legacy("1", "pretty name"), legacy("1", "NONE"),
                          legacy("1", std::string(64, 'F')), legacy("4294967296", "nil"),
                          legacy("2x", "nil"), legacy("-1", "nil"), legacy("01", "nil"),
                          saved.substr(0, saved.size() - 1), saved + "x"}) {
    reject([&] { SignerWatermarks::fromFileContents(bad); }, "Malformed signer state accepted");
  }
  auto altered = saved;
  altered.back() ^= 1;
  reject([&] { SignerWatermarks::fromFileContents(altered); }, "Damaged checksum accepted");
}

void testWriteFailure(const Fixture &f) {
  const auto path = pathFor("write-error");
  OutofProcessSigner signer("validator", f.encrypted, kPassword, path);
  std::filesystem::create_directory(path);
  SignatureBundle sig;
  require(!signer.signVote(request(f.vote(0)), sig) && sig.empty(),
          "Failed persistence must not release the signature");
  std::filesystem::remove(path);
  require(!signer.signVote(request(f.vote(0)), sig) && sig.empty(),
          "A failed durable write requires reopening the signing state");
}

} // namespace

int main() {
  try {
    const Fixture f;
    testSignedBytesAndRetries(f);
    testRejectInvalidRequests(f);
    testLegacyMetadata(f);
    testWriteFailure(f);
    std::cout << "Nodo out-of-process signer tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo out-of-process signer tests failed: " << error.what() << '\n';
    return 1;
  }
}
