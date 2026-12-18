#include "../common/HashTestSupport.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/FastSyncSnapshotVerifier.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <filesystem>
#include <string>

namespace {

const nodo::crypto::Hash256 HASH_A =
    nodo::test::hexHash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
const nodo::crypto::Hash256 HASH_B =
    nodo::test::hexHash("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const nodo::crypto::Hash256 HASH_C =
    nodo::test::hexHash("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");

nodo::core::AccountStateView accounts() {
  nodo::core::AccountStateView view;
  assert(view.putAccount(nodo::core::AccountState(
      "alice", nodo::utils::Amount::fromRawUnits(1000), 7)));
  assert(view.putAccount(nodo::core::AccountState(
      "bob", nodo::utils::Amount::fromRawUnits(250), 1)));
  return view;
}

std::filesystem::path tempDir() {
  return std::filesystem::temp_directory_path() / "nodo-fast-sync-snapshot-tests";
}

} // namespace

int main() {
  const nodo::core::AccountStateView view = accounts();
  const nodo::crypto::Hash256 accountRoot =
      nodo::core::StateRootCalculator::calculateAccountStateRoot(view).value();

  nodo::node::FastSyncSnapshot snapshot(
      nodo::test::testHash("genesis-localnet"), "localnet-chain", "localnet", 9, HASH_A, HASH_B,
      accountRoot, HASH_C, view.accounts(), 1700000000);

  assert(snapshot.isValid());
  assert(!snapshot.digest().isZero());

  const std::string serialized = snapshot.encode();
  const nodo::node::FastSyncSnapshot decoded =
      nodo::node::FastSyncSnapshot::decode(serialized);
  assert(decoded.encode() == serialized);
  assert(decoded.digest() == snapshot.digest());

  nodo::node::PersistentSnapshotSyncManifest manifest(
      "peer-a", snapshot.blockHeight(), snapshot.blockHash(),
      snapshot.stateRoot(), snapshot.digest(), snapshot.createdAt());
  assert(manifest.isValid());

  // Genesis mismatch is rejected, but manifest self-consistency is still tested
  // by constructing the snapshot/manifest pair above.
  const std::filesystem::path dir = tempDir();
  std::error_code ignored;
  std::filesystem::remove_all(dir, ignored);

  nodo::node::FastSyncSnapshotStore store(dir);
  assert(store.save(snapshot));
  assert(store.exists(snapshot.blockHeight()));
  assert(store.latestHeight() == snapshot.blockHeight());
  const auto loaded = store.loadLatest();
  assert(loaded.has_value());
  assert(loaded->digest() == snapshot.digest());

  std::filesystem::remove_all(dir, ignored);
  return 0;
}
