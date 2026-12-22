#include "../../common/AuthenticatedCheckpointFixture.hpp"
#include "../../common/TestFramework.hpp"
#include "../../common/TemporaryTree.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using namespace nodo::node;
using test::require;
using Atomic = storage::AtomicFile;
using Bytes = std::vector<unsigned char>;
namespace fs = std::filesystem;

struct Scratch {
  fs::path root = fs::temp_directory_path() /
      ("nodo-pages-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  fs::path cleanup = test::temporaryTreeCleanupPath(root);
  Scratch() { require(fs::create_directory(root), "Cannot create test directory"); }
  ~Scratch() {
    Atomic::setFaultHookForTesting(nullptr);
    std::error_code ec;
    fs::remove_all(cleanup, ec);
  }
  HistoryStore store(const std::string &name) const {
    return HistoryStore(NodeDataDirectoryConfig(root / name));
  }
};

void reject(auto action, const char *message) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

Bytes fixture(const config::GenesisConfig &genesis, std::uint64_t height) {
  const auto header = test::authenticatedHeader(height, genesis);
  const auto base = header.replayBase();
  const auto snapshot = FullProtocolStateSnapshot::fromReplayState(
      genesis, height, header.hash(), header.timestamp(), base->state(), base->epoch(), base->archive());
  require(snapshot.digest(config::HistoryParameters::developmentLocal().snapshotChunkBytes()) ==
              base->checkpoint().fields().snapshotDigest,
          "Fixture differs from the pinned portable bytes");
  return snapshot.encode();
}

std::set<fs::path> pages(const HistoryStore &store) {
  std::set<fs::path> names;
  for (const auto &entry : fs::directory_iterator(store.snapshotPagesDirectory()))
    if (entry.path().extension() == ".page") names.insert(entry.path().filename());
  return names;
}

void exportAndLimits(const HistoryStore &store, std::uint64_t height, const Bytes &expected) {
  const auto n = expected.size();
  require(store.snapshotByteSize(height, n) == n, "Incorrect logical length");
  std::size_t offset = 0;
  require(store.streamSnapshot(height, n, [&](auto part) {
    require(!part.empty() && part.size() <= 65536 && part.size() <= n - offset &&
                std::equal(part.begin(), part.end(), expected.data() + offset),
            "Portable stream is out of order or contains a noncanonical page");
    offset += part.size();
  }) && offset == n, "Incomplete snapshot export");
  require(store.loadSnapshot(height, n)->encode() == expected, "Snapshot decode changed bytes");
  for (const auto chunk : {4096U, 16384U, 262144U})
    require(store.snapshotDigest(height, n, chunk) ==
                FullProtocolStateSnapshot::digestOfEncoding(expected, chunk),
            "The page layout changed a portable snapshot digest");
  bool exposed = false;
  reject([&] { store.streamSnapshot(height, n - 1, [&](auto) { exposed = true; }); },
         "Oversized snapshot exported");
  require(!exposed, "The size cap was checked after streaming began");
  reject([&] { (void)store.snapshotDigest(height, n, 0); }, "Accepted a zero-sized chunk");
  reject([&] { (void)store.snapshotDigest(height, n, 262145); }, "Accepted oversized chunk");
  reject([&] { (void)store.loadSnapshotBytes(height, n - 1); }, "Read over the portable cap");
}

std::string stopAt;
void interrupt(std::string_view step, const fs::path &path) {
  if (std::string(step) + path.extension().string() == stopAt) {
    Atomic::setFaultHookForTesting(nullptr);
    throw std::runtime_error("interrupted page transaction");
  }
}

void testRecovery(const Scratch &scratch, const Bytes &first, const Bytes &second) {
  const auto baseline = scratch.store("survivors");
  require(baseline.saveSnapshot(16, second).stored(), "Cannot save survivor");
  const auto survivors = pages(baseline);
  const auto folder = baseline.snapshotPagesDirectory();
  const auto orphan = folder / "publishing.tmp.1.2.3.tmp.4.5.6";
  const auto unrelated = folder / "publishing.tmp.1.2.3.notes";
  Atomic::writeTextFile(orphan, "16.snapshot");
  Atomic::writeTextFile(unrelated, "keep");
  baseline.recoverSnapshotPages(false, true);
  require(!fs::exists(orphan) && Atomic::readTextFile(unrelated) == "keep" &&
              pages(baseline) == survivors && baseline.loadSnapshotBytes(16, second.size()) == second,
          "Explicit recovery must remove only retired publication markers");
  for (const auto *step : {"atomic.write.page", "atomic.sync.page", "atomic.rename.page",
                           "atomic.write.snapshot", "atomic.sync.snapshot", "atomic.rename.snapshot"}) {
    const auto store = scratch.store(step);
    require(store.saveSnapshot(8, first).stored(), "Cannot save original snapshot");
    const auto original = pages(store);
    stopAt = step;
    Atomic::setFaultHookForTesting(interrupt);
    const auto result = store.saveSnapshot(16, second);
    Atomic::setFaultHookForTesting(nullptr);
    require(result.status == HistoryWriteStatus::IO_ERROR, "Publication interruption missed");
    const auto recovered = scratch.store(step);
    recovered.recoverSnapshotPages();
    recovered.recoverSnapshotPages();
    require(recovered.loadSnapshotBytes(8, first.size()) == first,
            "Interrupted publication damaged a shared page");
    const auto saved = recovered.loadSnapshotBytes(16, second.size());
    if (stopAt == "atomic.rename.snapshot") {
      require(saved == second, "A published snapshot was lost on restart");
    } else {
      require(!saved && pages(recovered) == original, "Unpublished pages leaked after recovery");
    }
    require(recovered.saveSnapshot(16, second).stored(), "Cannot retry publication");
    // The retention journal owns the release decision. Exercise the page
    // pass after removal of the released manifest, including a failed unlink.
    require(Atomic::removeDurable(recovered.snapshotPath(8)), "Fixture release failed");
    stopAt = "atomic.remove.page";
    Atomic::setFaultHookForTesting(interrupt);
    reject([&] { recovered.recoverSnapshotPages(true); }, "No page was released");
    Atomic::setFaultHookForTesting(nullptr);
    const auto reopened = scratch.store(step);
    reopened.recoverSnapshotPages(true);
    require(pages(reopened) == survivors && reopened.loadSnapshotBytes(16, second.size()) == second,
            "Page recovery removed shared data or left obsolete pages");
  }
}

void testPortability(const Scratch &scratch, const Bytes &first, const Bytes &second) {
  const auto store = scratch.store("shared");
  require(!store.saveSnapshot(8, first, first.size() - 1).stored() &&
              !fs::exists(store.snapshotPath(8)), "Published over the local limit");
  auto truncated = first;
  truncated.pop_back();
  require(!store.saveSnapshot(8, truncated).stored() &&
              !store.saveSnapshot(8, second).stored() && !fs::exists(store.snapshotPath(8)),
          "Truncated or misplaced snapshot was published");
  require(store.saveSnapshot(8, first, first.size()).stored(), "Cannot save first snapshot");
  exportAndLimits(store, 8, first);
  const auto initial = pages(store);
  require(!initial.empty(), "No reusable pages");
  const auto earlier = fs::file_time_type::clock::now() - std::chrono::hours(3);
  for (const auto &name : initial) fs::last_write_time(store.snapshotPagesDirectory() / name, earlier);
  require(store.saveSnapshot(16, second).stored(), "Cannot save overlapping snapshot");
  exportAndLimits(store, 16, second);
  const auto independent = scratch.store("independent");
  require(independent.saveSnapshot(16, second).stored(), "Cannot save independent snapshot");
  const auto later = pages(independent);
  require(pages(store).size() < initial.size() + later.size(), "No immutable page was shared");
  for (const auto &name : initial)
    require(fs::last_write_time(store.snapshotPagesDirectory() / name) <
                fs::file_time_type::clock::now() - std::chrono::hours(2),
            "An immutable page was rewritten");
  require(store.saveSnapshot(8, first).status == HistoryWriteStatus::ALREADY_PRESENT &&
              store.saveSnapshot(8, second).status == HistoryWriteStatus::CONFLICT,
          "Publication retry or conflict handling changed");
  const auto page = store.snapshotPagesDirectory() / *initial.begin();
  const auto original = Atomic::readTextFile(page);
  auto changed = original;
  changed.front() ^= 1;
  Atomic::writeTextFile(page, changed);
  reject([&] { (void)store.loadSnapshotBytes(8, first.size()); }, "Corrupt page was served");
  require(!store.saveSnapshot(8, first).stored(), "A retry silently repaired a corrupt page");
  Atomic::removeDurable(page);
  reject([&] { (void)store.snapshotDigest(8, first.size(), 4096); }, "Missing page was ignored");
  Atomic::writeTextFile(page, original);
  const auto descriptor = Atomic::readTextFile(store.snapshotPath(8));
  Atomic::writeTextFile(store.snapshotPath(8), descriptor + "x");
  reject([&] { store.recoverSnapshotPages(true); }, "A damaged manifest authorized collection");
  Atomic::writeTextFile(store.snapshotPath(8), descriptor);

  const auto legacy = scratch.store("legacy");
  Atomic::writeTextFile(legacy.snapshotPath(8),
                        {reinterpret_cast<const char *>(first.data()), first.size()});
  exportAndLimits(legacy, 8, first);
  require(legacy.saveSnapshot(8, first).status == HistoryWriteStatus::ALREADY_PRESENT &&
              fs::file_size(legacy.snapshotPath(8)) == first.size(),
          "Retry rewrote a portable snapshot");
#ifdef _WIN32
  // An installed generation adds the checkpoint ID to the directory path.
  // The page name can cross MAX_PATH even when the manifest name does not.
  const auto length = scratch.store("x").snapshotPagesDirectory().native().size();
  if (length < 205) {
    const auto deep = scratch.store(std::string(206 - length, 'q'));
    require(deep.saveSnapshot(8, first).stored() &&
                deep.loadSnapshotBytes(8, first.size()) == first,
            "Cannot read long page names in a checkpoint generation");
    Atomic::removeDurable(deep.snapshotPath(8));
    deep.recoverSnapshotPages(true);
    require(pages(deep).empty(), "Long page names survived their release");
  }
#endif
}
} // namespace

int main() {
  try {
    const Scratch scratch;
    const auto local = config::GenesisRegistry::get("localnet").genesis();
    auto accounts = local.genesisAccounts();
    for (const auto name : {'a', 'b'})
      accounts.emplace_back(std::string(32768, name), utils::Amount::fromRawUnits(1), 0);
    const config::GenesisConfig enlarged(local.networkParameters(), local.genesisTimestamp(),
        local.bootstrapValidators(), std::move(accounts), local.genesisMemo());
    const auto first = fixture(enlarged, 8);
    const auto second = fixture(enlarged, 16);
    testPortability(scratch, first, second);
    testRecovery(scratch, first, second);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
