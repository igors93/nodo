// The persistent double-sign guard shared by local and external validator
// signers (roadmap 4.3). Every check uses real BLS signatures and real
// files. Separate SigningGuard instances on one file stand in for separate
// signer processes, because each holds its own OS lock handle.

#include "../common/TestFramework.hpp"
#include "consensus/SignedProposalHeader.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/Signer.hpp"
#include "crypto/SigningGuard.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/ExclusiveFileLock.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace nodo;
using crypto::SigningGuard;
using crypto::SigningGuardRefusal;
using crypto::SigningNetwork;
using Step = consensus::ValidatorVoteDecision;
using test::require;

const crypto::Bls12381SignatureProvider &provider() {
  static const crypto::Bls12381SignatureProvider instance;
  return instance;
}

const crypto::KeyPair &validatorKey() {
  static const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("signing-guard-key");
  return key;
}

const SigningNetwork &network() {
  static const SigningNetwork value{"nodo-localnet-1", crypto::sha256("signing-guard-genesis")};
  return value;
}

struct TempDir {
  std::filesystem::path root = std::filesystem::temp_directory_path() /
      ("nodo-signing-guard-" +
       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  TempDir() { std::filesystem::create_directories(root); }
  ~TempDir() {
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
  }
  std::filesystem::path file() const { return root / "signing_guard.nodo"; }
};

crypto::Signer guarded(const std::filesystem::path &file,
                       std::optional<SigningNetwork> bound = network()) {
  crypto::Signer signer(validatorKey(), provider());
  signer.setSigningGuard(
      std::make_shared<SigningGuard>(file, validatorKey().publicKey(), std::move(bound)));
  return signer;
}

consensus::ValidatorVoteRecord vote(const crypto::Signer &signer, std::uint64_t height,
                                    std::uint64_t round, Step step, const std::string &target,
                                    std::int64_t time) {
  return signer.signValidatorVote(height, crypto::sha256(target), crypto::sha256("parent"),
                                  round, step, time);
}

template <typename Operation>
bool refused(Operation operation) {
  try {
    operation();
  } catch (const SigningGuardRefusal &) {
    return true;
  }
  return false;
}

consensus::SignedProposalHeader proposal(std::uint64_t round, const std::string &body,
                                         std::int64_t time,
                                         const crypto::Hash256 &genesis = network().genesisId) {
  consensus::SignedProposalHeader header;
  header.header.height = 1;
  header.header.parentId = crypto::sha256("parent");
  header.header.timestamp = time;
  header.header.recordCount = 1;
  header.header.recordsRoot = crypto::sha256(body);
  header.genesisId = genesis;
  header.proposerAddress = validatorKey().address().value();
  header.round = round;
  header.proposedAt = time;
  return header;
}

// The rules for one step, one coordinate and the order between steps.
void testRulesAndExactRetries() {
  TempDir dir;
  const auto signer = guarded(dir.file());
  const auto first = vote(signer, 1, 1, Step::PREVOTE, "a", 100);
  require(vote(signer, 1, 1, Step::PREVOTE, "a", 100).encode() == first.encode(),
          "An exact retry must return the same signed vote");
  require(refused([&] { vote(signer, 1, 1, Step::PREVOTE, "a", 101); }) &&
              refused([&] { vote(signer, 1, 1, Step::PREVOTE, "b", 100); }) &&
              refused([&] {
                signer.signValidatorVote(1, std::nullopt, std::nullopt, 1, Step::PREVOTE, 100);
              }),
          "A changed timestamp, target or nil at the same step and round was signed");
  (void)vote(signer, 1, 1, Step::PRECOMMIT, "a", 102);
  require(refused([&] { vote(signer, 1, 1, Step::PREVOTE, "c", 103); }) &&
              refused([&] { vote(signer, 1, 1, Step::PRECOMMIT, "c", 103); }),
          "A vote followed a PRECOMMIT in its round");
  (void)vote(signer, 1, 2, Step::PREVOTE, "c", 104);
  require(refused([&] { vote(signer, 1, 1, Step::PRECOMMIT, "a", 102); }),
          "A vote fell below the latest vote coordinate");

  const auto header = proposal(2, "x", 200);
  const auto signedHeader = signer.signValidatorProposal(header);
  require(signer.signValidatorProposal(header) == signedHeader,
          "An exact proposal retry must return the same signature");
  require(refused([&] { signer.signValidatorProposal(proposal(2, "y", 200)); }) &&
              refused([&] { signer.signValidatorProposal(proposal(2, "x", 201)); }) &&
              refused([&] { signer.signValidatorProposal(proposal(1, "z", 202)); }),
          "A second proposal at the same or an earlier round was signed");
  require(refused([&] {
            signer.signValidatorProposal(proposal(3, "x", 203, crypto::sha256("other-genesis")));
          }),
          "A proposal for another network was signed");
  auto foreign = proposal(3, "x", 204);
  foreign.proposerAddress =
      crypto::KeyPair::createDeterministicBls12381KeyPair("signing-guard-other").address().value();
  bool rejected = false;
  try {
    (void)signer.signValidatorProposal(foreign);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected, "A proposal for another proposer was signed");
  require(!signer.signingGuard()->fenced(), "A refused request must not fence the guard");

  const auto saved = storage::AtomicFile::readTextFile(dir.file());
  const auto marks = crypto::SignerWatermarks::fromFileContents(saved);
  require(saved.starts_with("NODO_SIGNING_GUARD_V3\n") && marks.network == network() &&
              marks.validatorKeyId == validatorKey().publicKey().fingerprint() &&
              marks.prevote.height == 1 && marks.prevote.round == 2 &&
              marks.proposal.round == 2 && marks.toFileContents() == saved,
          "The guard file must record the network, key and every watermark");
}

// A guard file belongs to one key and one network. Doubt never signs.
void testOwnershipAndDoubt() {
  TempDir dir;
  (void)vote(guarded(dir.file()), 4, 1, Step::PREVOTE, "a", 300);
  const auto other = crypto::KeyPair::createDeterministicBls12381KeyPair("signing-guard-other");
  const auto opens = [](const auto &operation) {
    try {
      operation();
    } catch (const std::exception &) {
      return false;
    }
    return true;
  };
  require(!opens([&] { SigningGuard guard(dir.file(), other.publicKey(), network()); }) &&
              !opens([&] {
                SigningGuard guard(dir.file(), validatorKey().publicKey(),
                                   SigningNetwork{"nodo-testnet-1", network().genesisId});
              }),
          "A guard opened for another key or network");
  {
    // An unbound opener, such as an external signer without a configured
    // network, inherits the file's network.
    SigningGuard unbound(dir.file(), validatorKey().publicKey());
    require(unbound.network() == network(), "An unbound opener lost the file's network");
  }

  // A file that disappears after use is never replaced by an empty one.
  const auto signer = guarded(dir.file());
  (void)vote(signer, 4, 2, Step::PREVOTE, "a", 301);
  const auto saved = storage::AtomicFile::readTextFile(dir.file());
  std::filesystem::remove(dir.file());
  require(refused([&] { vote(signer, 4, 3, Step::PREVOTE, "a", 302); }) &&
              signer.signingGuard()->fenced() && !std::filesystem::exists(dir.file()),
          "A deleted guard was recreated");

  // An altered file stops both a new instance and a running one.
  auto altered = saved;
  altered[altered.size() - 1] = static_cast<char>(altered.back() ^ 1);
  storage::AtomicFile::writeTextFile(dir.file(), altered);
  require(!opens([&] { SigningGuard guard(dir.file(), validatorKey().publicKey(), network()); }),
          "An altered guard opened");
  storage::AtomicFile::writeTextFile(dir.file(), saved);
  const auto running = guarded(dir.file());
  storage::AtomicFile::writeTextFile(dir.file(), altered);
  require(refused([&] { vote(running, 4, 3, Step::PREVOTE, "a", 303); }) &&
              running.signingGuard()->fenced(),
          "A running guard signed over an altered file");
}

std::filesystem::path g_faultFile;
const char *g_faultStage = "";

void failGuardWrite(std::string_view step, const std::filesystem::path &path) {
  if (step == g_faultStage && path == g_faultFile) {
    throw std::runtime_error("Interrupted guard write");
  }
}

// A failed or uncertain write releases nothing and fences the instance. A
// reopened guard sees whatever became durable and accepts the exact retry.
void testPersistenceFailures() {
  for (const auto *stage : {"atomic.write", "atomic.rename"}) {
    TempDir dir;
    const auto signer = guarded(dir.file());
    (void)vote(signer, 7, 1, Step::PREVOTE, "a", 400);
    g_faultFile = dir.file();
    g_faultStage = stage;
    storage::AtomicFile::setFaultHookForTesting(failGuardWrite);
    const bool failed = refused([&] { vote(signer, 7, 1, Step::PRECOMMIT, "a", 401); });
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    require(failed && signer.signingGuard()->fenced() &&
                refused([&] { vote(signer, 7, 2, Step::PREVOTE, "b", 402); }),
            "A failed guard write released a signature or kept signing");
    const auto reopened = guarded(dir.file());
    const auto marks = reopened.signingGuard()->watermarks();
    require(marks.precommit.height == (std::string(stage) == "atomic.rename" ? 7U : 0U),
            "The reopened guard does not show the durable state");
    const auto retried = vote(reopened, 7, 1, Step::PRECOMMIT, "a", 401);
    require(retried.verify(crypto::CryptoPolicy::developmentPolicy(), provider()) &&
                refused([&] { vote(reopened, 7, 1, Step::PRECOMMIT, "b", 401); }),
            "The reopened guard must sign the exact retry and refuse a conflict");
  }
}

// Instances race on one coordinate. Exactly one digest is ever signed.
void testConcurrentInstances() {
  TempDir dir;
  constexpr int kInstances = 8;
  std::vector<crypto::Signer> signers;
  for (int index = 0; index < kInstances; ++index) signers.push_back(guarded(dir.file()));
  std::atomic<int> ready{0};
  std::vector<std::string> signedVotes(kInstances);
  std::vector<std::thread> threads;
  const auto race = [&](bool sameDigest) {
    ready = 0;
    threads.clear();
    for (int index = 0; index < kInstances; ++index) {
      threads.emplace_back([&, index] {
        ++ready;
        while (ready < kInstances) std::this_thread::yield();
        try {
          signedVotes[index] = vote(signers[index], 9, sameDigest ? 2 : 1, Step::PREVOTE, "a",
                                    sameDigest ? 600 : 500 + index)
                                   .encode();
        } catch (const SigningGuardRefusal &) {
          signedVotes[index].clear();
        }
      });
    }
    for (auto &thread : threads) thread.join();
  };

  race(false);
  std::set<std::string> distinct;
  for (const auto &signedVote : signedVotes) {
    if (!signedVote.empty()) distinct.insert(signedVote);
  }
  const auto marks = guarded(dir.file()).signingGuard()->watermarks();
  require(distinct.size() == 1 && marks.prevote.height == 9 && marks.prevote.round == 1,
          "Concurrent instances signed conflicting votes");
  const auto winner = consensus::ValidatorVoteRecord::decode(*distinct.begin());
  require(marks.prevote.digest ==
              crypto::signingDigest(crypto::SigningDomain::VALIDATOR_VOTE, winner.signingPayload()),
          "The guard does not record the signed digest");
  for (const auto &signer : signers) {
    require(!signer.signingGuard()->fenced(), "A refused instance was fenced");
  }

  // Identical requests are retries, not conflicts: every instance gets
  // the same signature.
  race(true);
  distinct.clear();
  for (const auto &signedVote : signedVotes) {
    require(!signedVote.empty(), "An exact concurrent retry was refused");
    distinct.insert(signedVote);
  }
  require(distinct.size() == 1, "Exact concurrent retries returned different signatures");
}

// A lost reply moves the work to another signer that shares the guard: a
// second local instance, then the external signer adapter.
void testFailoverAfterLostReply() {
  TempDir dir;
  std::string lost;
  {
    const auto primary = guarded(dir.file());
    lost = vote(primary, 11, 1, Step::PRECOMMIT, "a", 700).encode();
    // The primary stops here and its reply never reaches the node.
  }
  const auto standby = guarded(dir.file());
  require(vote(standby, 11, 1, Step::PRECOMMIT, "a", 700).encode() == lost &&
              refused([&] { vote(standby, 11, 1, Step::PRECOMMIT, "b", 700); }),
          "The standby must repeat only the exact lost signature");

  constexpr std::string_view password = "signing guard password";
  const auto envelope = crypto::KeyEncryptionService::encrypt(
      "validator", validatorKey().privateKeyForSigningOnly().hexForKeyStorageOnly().view(),
      password);
  crypto::OutofProcessSigner external("validator", envelope, password, dir.file());
  crypto::Signer remote(validatorKey(), provider());
  remote.setOutofProcessSigner(&external);
  const auto decoded = consensus::ValidatorVoteRecord::decode(lost);
  require(remote.signValidatorVote(11, decoded.blockHash(), decoded.previousHash(), 1,
                                   Step::PRECOMMIT, 700)
                  .encode() == lost,
          "The external signer must repeat the lost signature from the shared guard");
  crypto::SignatureBundle conflict;
  require(!external.signVote({11, crypto::sha256("b"), crypto::sha256("parent"), 1,
                              Step::PRECOMMIT, 700},
                             conflict) &&
              conflict.empty(),
          "The external signer signed a conflict recorded by a local signer");
  // Fences written through the adapter bind back to the local signer.
  crypto::SignatureBundle advanced;
  require(external.signVote({11, crypto::sha256("c"), crypto::sha256("parent"), 2,
                             Step::PREVOTE, 701},
                            advanced),
          "The external signer could not advance the shared guard");
  require(refused([&] { vote(standby, 11, 2, Step::PREVOTE, "d", 702); }) &&
              storage::AtomicFile::readTextFile(dir.file()).starts_with("NODO_SIGNING_GUARD_V3\n"),
          "A local signer ignored a fence written by the external signer");
}

// A guard held by another signer beyond the wait refuses without fencing.
void testUnavailableGuard() {
  TempDir dir;
  const auto signer = guarded(dir.file());
  (void)vote(signer, 12, 1, Step::PREVOTE, "a", 800);
  {
    const storage::ExclusiveFileLock held(std::filesystem::path(dir.file().string() + ".lock"),
                                          "test", "busy");
    const auto started = std::chrono::steady_clock::now();
    require(refused([&] { vote(signer, 12, 1, Step::PRECOMMIT, "a", 801); }) &&
                std::chrono::steady_clock::now() - started >= std::chrono::seconds(1) &&
                !signer.signingGuard()->fenced(),
            "A busy guard must wait briefly, refuse and stay usable");
  }
  require(vote(signer, 12, 1, Step::PRECOMMIT, "a", 801)
              .verify(crypto::CryptoPolicy::developmentPolicy(), provider()),
          "The guard did not recover once the lock was released");
}

// V2 files from the external signer gain the network on their next write.
void testUnboundFilesBindOnWrite() {
  TempDir dir;
  {
    crypto::Signer signer(validatorKey(), provider());
    signer.setSigningGuard(std::make_shared<SigningGuard>(dir.file(), validatorKey().publicKey()));
    (void)vote(signer, 13, 1, Step::PREVOTE, "a", 900);
  }
  require(storage::AtomicFile::readTextFile(dir.file())
              .starts_with("NODO_OUT_OF_PROCESS_SIGNER_STATE_V2\n"),
          "An unbound guard must keep the V2 bytes");
  const auto bound = guarded(dir.file());
  require(refused([&] { vote(bound, 13, 1, Step::PREVOTE, "b", 900); }),
          "Binding a network dropped an earlier fence");
  (void)vote(bound, 13, 2, Step::PREVOTE, "b", 901);
  require(crypto::SignerWatermarks::fromFileContents(storage::AtomicFile::readTextFile(dir.file()))
                  .network == network(),
          "The first bound write must record the network");
}

} // namespace

int main() {
  try {
    testRulesAndExactRetries();
    testOwnershipAndDoubt();
    testPersistenceFailures();
    testConcurrentInstances();
    testFailoverAfterLostReply();
    testUnavailableGuard();
    testUnboundFilesBindOnWrite();
    std::cout << "Signing guard tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Signing guard tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
