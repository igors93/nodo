#include "../common/HashTestSupport.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodePruningManifest.hpp"
#include "node/NodePruningService.hpp"
#include "storage/AtomicFile.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <filesystem>
#include <string>

namespace {

const std::string HASH_A =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const nodo::crypto::Hash256 HASH_B =
    nodo::test::hexHash("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const nodo::crypto::Hash256 HASH_C =
    nodo::test::hexHash("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
const nodo::crypto::Hash256 HASH_D =
    nodo::test::hexHash("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");

std::filesystem::path tempDir(const std::string &name) {
  return std::filesystem::temp_directory_path() /
         ("nodo-pruning-tests-" + name);
}

nodo::core::AccountStateView accounts() {
  nodo::core::AccountStateView view;
  assert(view.putAccount(nodo::core::AccountState(
      "alice", nodo::utils::Amount::fromRawUnits(1000), 1)));
  return view;
}

nodo::node::FastSyncSnapshot snapshotAt(std::uint64_t height) {
  const auto view = accounts();
  const nodo::crypto::Hash256 accountRoot =
      nodo::core::StateRootCalculator::calculateAccountStateRoot(view).value();
  return nodo::node::FastSyncSnapshot(
      nodo::test::testHash(HASH_A), "chain-a", "localnet", height, HASH_B, HASH_C, accountRoot,
      HASH_D, view.accounts(), 1900000000 + static_cast<std::int64_t>(height));
}

nodo::node::NodeRuntimeManifest runtimeManifest(std::uint64_t height) {
  return nodo::node::NodeRuntimeManifest(
      "chain-a", "localnet", "nodo/0.11", nodo::test::testHash(HASH_A), height, HASH_B, HASH_C, 1, 0,
      1900000000, 1900000000 + static_cast<std::int64_t>(height));
}

void touch(const std::filesystem::path &path) {
  std::filesystem::create_directories(path.parent_path());
  nodo::storage::AtomicFile::writeTextFile(path, "test\n");
}

void clean(const std::filesystem::path &path) {
  std::error_code ec;
  std::filesystem::remove_all(path, ec);
}

void testManifestRoundTrip() {
  const nodo::node::NodeRuntimeManifest runtime = runtimeManifest(9);
  const nodo::node::NodePruningManifest manifest(
      nodo::node::NodePruningConfig::lightMode(), runtime.chainId(),
      runtime.genesisConfigId(), runtime.latestBlockHeight(),
      runtime.latestBlockHash(), runtime.latestStateRoot(), 9, 9, HASH_D, 2, 3,
      1900000100);
  assert(manifest.isValid());
  const std::string serialized = manifest.toFileContents();
  const auto decoded =
      nodo::node::NodePruningManifest::fromFileContents(serialized);
  assert(decoded.toFileContents() == serialized);
  assert(decoded.config().mode() == nodo::node::NodePruningMode::LIGHT);
}

void testPruningRequiresTheHistoryLayout() {
  // Pruning is planned by HistoryPruningEngine, which refuses a directory
  // without the storage schema v2 history layout instead of guessing.
  const std::filesystem::path dir = tempDir("full");
  clean(dir);
  const nodo::node::NodeDataDirectoryConfig config(dir);
  std::filesystem::create_directories(config.blocksDirectoryPath());
  std::filesystem::create_directories(config.fastSyncSnapshotsDirectoryPath());

  nodo::node::FastSyncSnapshotStore store(
      config.fastSyncSnapshotsDirectoryPath());
  assert(store.save(snapshotAt(100)));
  assert(store.save(snapshotAt(1005)));
  // The legacy per-block snapshot cache keeps only the newest snapshot.
  assert(!std::filesystem::exists(store.snapshotPath(100)));
  touch(config.blocksDirectoryPath() / ("block_1_" + HASH_B.toHex() + ".nodo"));

  const auto result = nodo::node::NodePruningService::apply(
      config, runtimeManifest(2005), nodo::node::NodePruningConfig::fullMode(1),
      1900000300);

  assert(!result.success());
  assert(std::filesystem::exists(store.snapshotPath(1005)));
  assert(std::filesystem::exists(config.blocksDirectoryPath() /
                                 ("block_1_" + HASH_B.toHex() + ".nodo")));
  clean(dir);
}

void testLegacyLightManifestNeverDeletesBlocks() {
  // Legacy LIGHT pruning removed finalized block files that the replay-based
  // reload still needs, leaving a node unable to restart. A legacy manifest
  // is now never re-applied.
  const std::filesystem::path dir = tempDir("light");
  clean(dir);
  const nodo::node::NodeDataDirectoryConfig config(dir);
  std::filesystem::create_directories(config.blocksDirectoryPath());
  std::filesystem::create_directories(config.fastSyncSnapshotsDirectoryPath());

  nodo::node::FastSyncSnapshotStore store(
      config.fastSyncSnapshotsDirectoryPath());
  assert(store.save(snapshotAt(12)));

  const std::filesystem::path oldBlock =
      config.blocksDirectoryPath() / ("block_1_" + HASH_B.toHex() + ".nodo");
  touch(oldBlock);

  const nodo::node::NodeRuntimeManifest runtime = runtimeManifest(12);
  const nodo::node::NodePruningManifest legacy(
      nodo::node::NodePruningConfig::lightMode(), runtime.chainId(),
      runtime.genesisConfigId(), runtime.latestBlockHeight(),
      runtime.latestBlockHash(), runtime.latestStateRoot(), 12, 12, HASH_D, 0,
      0, 1900000100);
  nodo::storage::AtomicFile::writeTextFile(config.pruningManifestPath(),
                                           legacy.toFileContents());

  const auto result = nodo::node::NodePruningService::applyConfiguredPolicy(
      config, runtime, 1900000400);

  assert(result.success());
  assert(result.status() == nodo::node::NodePruningStatus::NOOP);
  assert(std::filesystem::exists(oldBlock));
  assert(!std::filesystem::exists(config.prunedBlocksDirectoryPath() /
                                  "1.pruned"));
  clean(dir);
}

void testFastSyncCachePreservesLegacyRestartBoundary() {
  using namespace nodo::node;
  const auto dir = tempDir("pinned-fast-sync");
  clean(dir);
  const NodeDataDirectoryConfig config(dir);
  const auto path = config.fastSyncSnapshotsDirectoryPath();
  std::filesystem::create_directories(path);
  const auto boundary = snapshotAt(12);
  const FastSyncSnapshotStore store(path);
  assert(store.save(boundary));
  const auto tip = runtimeManifest(12);
  const NodePruningManifest legacy(
      NodePruningConfig::lightMode(), tip.chainId(), tip.genesisConfigId(),
      tip.latestBlockHeight(), tip.latestBlockHash(), tip.latestStateRoot(),
      12, 12, boundary.digest(), 0, 0, tip.updatedAt());
  nodo::storage::AtomicFile::writeTextFile(config.pruningManifestPath(),
                                          legacy.toFileContents());
  assert(store.save(snapshotAt(13)));
  assert(store.save(snapshotAt(15)));
  assert(!store.exists(13));
  assert(store.save(snapshotAt(14)));
  assert(store.exists(15));
  assert(store.latestHeight() == 14);
  const FastSyncSnapshot conflicting(
      boundary.genesisConfigId(), boundary.chainId(), boundary.networkName(),
      12, boundary.blockHash(), boundary.stateRoot(), boundary.accountRoot(),
      boundary.protocolDomainDigest(), boundary.accounts(), boundary.createdAt() + 1);
  assert(conflicting.isValid());
  assert(!store.save(conflicting));
  const FastSyncSnapshotStore reopened(path);
  const auto pinned = reopened.load(12);
  assert(pinned && pinned->digest() == boundary.digest());
  std::string reason;
  assert(NodePruningService::validateManifestAgainstRuntime(
      config, runtimeManifest(15), reason));

  // An unreadable policy cannot grant permission to discard the boundary.
  nodo::storage::AtomicFile::writeTextFile(config.pruningManifestPath(), "broken");
  assert(!reopened.save(snapshotAt(16)));
  assert(reopened.exists(12) && reopened.latestHeight() == 14 && !reopened.exists(16));
  nodo::storage::AtomicFile::writeTextFile(
      config.pruningManifestPath(),
      NodePruningManifest::archive(runtimeManifest(15), 1900000100).toFileContents());
  assert(reopened.save(snapshotAt(16)));
  assert(!reopened.exists(12) && !reopened.exists(14) && !reopened.exists(15));
  assert(reopened.latestHeight() == 16);
  clean(dir);
}

} // namespace

int main() {
  testManifestRoundTrip();
  testPruningRequiresTheHistoryLayout();
  testLegacyLightManifestNeverDeletesBlocks();
  testFastSyncCachePreservesLegacyRestartBoundary();
  return 0;
}
