#include "../common/VectorFile.hpp"

#include "economics/GovernanceLifecycleVerifier.hpp"
#include "node/GovernanceLifecycleCodec.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistedTipState.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <stdexcept>

namespace {
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using test::require;
using storage::AtomicFile;

struct Fixture {
  const fs::path root = fs::temp_directory_path() / ("nodo-historical-projection-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  Fixture() {
    const auto seed = fs::path(NODO_TEST_SPEC_DIRECTORY).parent_path().parent_path() /
                      "tests/fixtures/storage/schema-4";
    require(fs::create_directory(root), "Cannot create historical projection fixture");
    fs::copy(seed, root, fs::copy_options::recursive);
  }
  ~Fixture() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

auto files(const fs::path& root) {
  std::map<fs::path, crypto::Hash256> hashes;
  for (const auto& entry : fs::recursive_directory_iterator(root)) {
    hashes.emplace(entry.path(), entry.is_directory() ? crypto::Hash256{}
        : crypto::sha256(AtomicFile::readTextFile(entry.path())));
  }
  return hashes;
}

auto verify(const NodeDataDirectoryConfig& directory) {
  return RuntimeStateLoader::verifyHistorical(directory, crypto::Hash256::parseHex(
      "68ab3d70b3f42ff514aa3f4ccbebfed8cf4d4b6884872b50b4c079f7e1c265d1"),
      crypto::Hash256::parseHex("1e296a0e803b29f67330e30f07b3dcbf9a22e40856574523e0406e8c1949c647"));
}

void requireRejection(const NodeDataDirectoryConfig& directory, const fs::path& path) {
  const auto before = files(directory.rootPath());
  bool rejected = false;
  try {
    (void)verify(directory);
  } catch (const std::exception&) {
    rejected = true;
  }
  require(rejected, "Accepted unexpected historical entry " + path.string());
  require(files(directory.rootPath()) == before, "Audit modified the rejected source");
}

void rejectExtra(const NodeDataDirectoryConfig& directory, const fs::path& path,
                 const std::string& bytes) {
  AtomicFile::writeTextFile(path, bytes);
  requireRejection(directory, path);
  fs::remove(path);
}

void run() {
  const Fixture fixture;
  const NodeDataDirectoryConfig directory(fixture.root);
  const auto before = files(fixture.root);
  const auto a = verify(directory);
  const auto b = verify(directory);
  // Pinned independently from the original file bytes, including the QC.
  require(a.historyHash.toHex() == "6f805bd0685d214a8c714907d54823b2f58d44d346b261f76422679362fb0c24" &&
          a.historyHash == b.historyHash && a.chainId == "nodo-localnet-1" &&
          a.historicalState == b.historicalState &&
          a.typedState == b.typedState && a.historicalState != a.typedState,
          "Historical commitment or canonical images changed");
  require(files(fixture.root) == before, "Read-only historical audit wrote to disk");

  const auto manifest = AtomicFile::readTextFile(directory.manifestPath());
  auto altered = manifest;
  altered.at(altered.find("validatorCount=1") + std::string("validatorCount=").size()) = '2';
  AtomicFile::writeTextFile(directory.manifestPath(), altered);
  requireRejection(directory, directory.manifestPath());
  AtomicFile::writeTextFile(directory.manifestPath(), manifest);

  const auto blocks = directory.blocksDirectoryPath();
  const auto file = blocks / "block_1.nodo";
  const auto block = AtomicFile::readTextFile(file);
  rejectExtra(directory, blocks / "block_2.nodo", block);
  rejectExtra(directory, blocks / "block_01.nodo", block);
  const auto original = fixture.root / "original.nodo";
  fs::rename(file, original);
  std::error_code error;
  fs::create_symlink(original, file, error);
  if (!error) {
    requireRejection(directory, file);
    fs::remove(file);
  }
  fs::rename(original, file);
  fs::create_hard_link(file, original, error);
  if (!error) {
    requireRejection(directory, file);
    fs::remove(original);
  }
  fs::resize_file(file, storage::PersistedTipState::kMaxEncodedBytes + 1);
  bool bounded = false;
  try {
    (void)verify(directory);
  } catch (const std::exception& ex) {
    bounded = std::string(ex.what()).find("Invalid historical file size") != std::string::npos;
  }
  require(bounded, "Missing historical block read bound");
  AtomicFile::writeTextFile(file, block);
  rejectExtra(directory, fixture.root / "finalization.commit.pending", "pending");
  rejectExtra(directory, fixture.root / "history.v1.pending", "pending");
  fs::create_directories(directory.governanceLifecycleDirectoryPath());
  rejectExtra(directory, directory.governanceLifecyclePath(std::string(64, 'a')), "invalid");

  // An authentic historical decision from a different chain must still fail.
  const test::VectorFile vectors(test::readSpecFile("governance-profile-vectors.json"));
  const auto bytes = vectors.section("states", 16).at(7).bytes("governance");
  const auto governance = GovernanceExecutor::decodeHistorical(std::string(bytes.begin(), bytes.end()));
  const auto id = governance.allProposalRecords().at(0).proposalId;
  const auto proof = GovernanceLifecycleRecordBuilder::buildDecided(governance.proposalSnapshot(id));
  require(proof && economics::GovernanceLifecycleVerifier::verify(*proof).verified(),
          "Expected a valid policy-1 treasury decision");
  rejectExtra(directory, directory.governanceLifecyclePath(id.toHex()), GovernanceLifecycleCodec::encode(*proof));
  require(verify(directory).historyHash == a.historyHash, "Source no longer verifiable after cleanup");
}
} // namespace

int main() {
  try {
    run();
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
