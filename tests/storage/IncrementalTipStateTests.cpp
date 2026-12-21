#include "../common/TestFramework.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using storage::AtomicFile;
using Tip = storage::PersistedTipState;
using Store = storage::PersistentChainStore;
using Tree = core::DomainTree;
using test::require;
namespace fs = std::filesystem;

struct Scratch {
  const fs::path path = fs::temp_directory_path() /
      ("nodo-tree-pages-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(path), "Tip fixture directory already exists."); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
  }
};

void rejects(auto operation) {
  try {
    operation();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error("Invalid or incomplete state was accepted.");
}

Tip initial() {
  Tip state;
  state.genesisConfigId = crypto::sha256("genesis");
  state.blockHash = crypto::sha256("block");
  state.accountRoot = crypto::sha256("accounts");
  state.stateRoot = crypto::sha256("root");
  return state;
}

void seal(Tip &tip) {
  tip.protocolDomains["burns"] = tip.trees.at("burns").summary("burns");
  tip.stateRoot = crypto::sha256(tip.protocolDomains.at("burns"));
  tip.blockHash = crypto::sha256(tip.stateRoot.toBytes() + std::to_string(tip.height));
}

void boundaries() {
  static_assert(Tree::kMaxValueBytes == 16 * 1024 * 1024);
  static_assert(Tip::kMaxEncodedBytes == 64 * 1024 * 1024);
  Tip tip = initial();
  const auto cap = Tree::kMaxValueBytes;
  auto &field = tip.protocolDomains["a"];
  field.assign(cap - 1, '1');
  require(Tip::decode(tip.encode()).protocolDomains == tip.protocolDomains, "Limit minus one.");
  field.push_back('2');
  {
    auto wire = tip.encode();
    require(Tip::decode(wire).protocolDomains == tip.protocolDomains, "Exact object limit.");
    wire.at(wire.size() - cap - 1) = 1; // u32 length 0x01000001
    wire.push_back('!');
    rejects([&] { (void)Tip::decode(wire); });
  }
  field.push_back('3');
  rejects([&] { (void)tip.encode(); });
  field.pop_back();
  tip.protocolDomains["b"].assign(cap, 'b');
  tip.protocolDomains["c"].assign(cap, 'c');
  // Five 32-byte digests, a u64 height, two u32 counts and four
  // one-character keys, each prefixed by key and value lengths.
  auto &last = tip.protocolDomains["d"];
  last.assign(cap - (5 * 32 + 8 + 8 + 4 * 9) - 1, 'd');
  require(tip.encode().size() == Tip::kMaxEncodedBytes - 1, "Wrong tip framing.");
  last.push_back('d');
  {
    auto wire = tip.encode();
    require(wire.size() == Tip::kMaxEncodedBytes &&
                Tip::decode(wire).protocolDomains == tip.protocolDomains, "Exact tip limit.");
    wire.push_back('!');
    rejects([&] { (void)Tip::decode(wire); });
  }
  last.push_back('d');
  rejects([&] { (void)tip.encode(); });
}

void beyondPortableImage() {
  Scratch scratch;
  auto tip = initial();
  auto &tree = tip.trees["burns"];
  const auto key = std::string(Tree::kMaxKeyBytes, 'K');
  tree.set(key, std::string(Tree::kMaxValueBytes, 'A'));
  rejects([&] { tree.set(key, std::string(Tree::kMaxValueBytes + 1, 'B')); });
  // The aggregate may grow past 64 MiB. Each row still fits its own
  // decoder, and only physical roots go into the double-buffered slot.
  for (int i = 0; i < 3; ++i)
    tree.set(std::to_string(i), std::string(Tree::kMaxValueBytes, static_cast<char>('B' + i)));
  tree.set("extra", "x");
  seal(tip);
  rejects([&] { (void)tip.encode(); });
  {
    Store store(scratch.path);
    store.putTipState(tip);
    require(store.loadLatestTipState()->sameCommitments(tip), "Large checkpoint readback failed.");
  }
  const auto root = tree.root();
  tip = {};
  Store reopened(scratch.path);
  const auto restored = reopened.loadLatestTipState();
  require(restored && restored->trees.at("burns").root() == root &&
              fs::file_size(scratch.path / "tipstate.a") < 1024, "Large state did not reopen.");
  std::size_t count = 0;
  restored->trees.at("burns").forEach([&](const auto &name, const auto &value) {
    if (name == "extra") require(value == "x", "Missing overflow row.");
    else require(value.size() == Tree::kMaxValueBytes, "Large row was truncated.");
    ++count;
  });
  require(count == 5, "Omitted large row.");
}

void incremental() {
  Scratch scratch;
  Scratch second;
  auto tip = initial();
  auto &tree = tip.trees["burns"];
  tip.trees["accounts"].set("alice", "100");
  tip.trees["@aux"] = Tree{};
  tip.protocolDomains["supply"] = "100";
  for (unsigned i = 0; i < 2048; ++i)
    tree.set("burn-" + std::to_string(i), std::string(256, 'x'));
  seal(tip);
  const auto portable = tip.encode();
  require(Tip::decode(portable).encode() == portable, "Portable image changed.");
  rejects([&] { (void)Tip::decode(portable.substr(0, portable.size() - 1)); });

  const auto pages = scratch.path / "tipstate.pages";
  std::uintmax_t base = 0;
  const auto put = [&](Store &store, Tip &value) {
    const auto before = fs::file_size(pages);
    store.putTipState(value);
    const auto growth = fs::file_size(pages) - before;
    require(growth > 0 && growth < 80 * 1024 && growth < base / 8,
            "An insertion rewrote unchanged historical rows.");
    store.putTipState(value);
    require(fs::file_size(pages) == before + growth, "An exact retry appended more domain pages.");
  };
  {
    Store writer(scratch.path);
    writer.putTipState(tip);
    base = fs::file_size(pages);
    require(base > 1024 * 1024, "Insufficient fixture history.");
    tree.set("!before", "first");
    ++tip.height;
    seal(tip);
    tip.epochCursor = storage::EpochCursor{crypto::sha256("scores"), crypto::sha256("round1")};
    require(Tip::decode(tip.encode()).sameCommitments(tip), "Portable cursor changed.");
    put(writer, tip);
    require(writer.loadTipState(0)->encode() == portable, "Old tip changed after append.");
  }
  {
    Store reopened(scratch.path);
    auto state = reopened.loadLatestTipState().value();
    require(state.height == 1 && state.protocolDomains == tip.protocolDomains, "Wrong tip on restart.");
    require(state.epochCursor && state.epochCursor == tip.epochCursor, "Lost epoch cursor.");
    state.epochCursor->digest = {};
    rejects([&] { reopened.putTipState(state); });
    state.epochCursor = storage::EpochCursor{tip.epochCursor->digest, crypto::sha256("round2")};
    require(!state.sameCommitments(tip), "A different epoch cursor matched the old slot.");
    state.trees.at("burns").set("~after", "last");
    ++state.height;
    seal(state);
    put(reopened, state);
    auto forged = state;
    forged.trees.at("burns").erase("!before");
    rejects([&] { reopened.putTipState(forged); });
    // Cross-directory publication must resolve the old file's pages.
    Store other(second.path);
    other.putTipState(state);
    require(fs::file_size(second.path / "tipstate.pages") >= base &&
                other.loadTipState(2)->encode() == state.encode(), "Cross-store page alias.");
    reopened.recoverToCommittedHeight(1);
    require(!reopened.loadTipState(2) && reopened.loadTipState(1)->encode() == tip.encode(),
            "Rollback lost or changed a committed tip.");
  }
  Store reopened(scratch.path);
  // A damaged historical leaf need not be touched by a root-only load.
  // Reading all rows must detect it, regardless of a valid slot checksum.
  {
    std::fstream file(pages, std::ios::binary | std::ios::in | std::ios::out);
    file.put(static_cast<char>(42));
    require(file.good(), "Could not modify a stored page.");
  }
  rejects([&] { (void)reopened.loadLatestTipState()->encode(); });
  reopened.repairTipStateAfterReplay(tip);
  require(reopened.loadLatestTipState()->encode() == tip.encode(), "Page repair did not replace damage.");
  fs::resize_file(pages, fs::file_size(pages) - 1);
  rejects([&] { (void)reopened.loadTipState(1); });
}

void retainedReaders() {
  Scratch directory;
  const auto previous = directory.path / "previous";
  const auto next = directory.path / "current";
  auto tip = initial();
  auto &tree = tip.trees["burns"];
  for (int i = 0; i < 100; ++i) tree.set(std::to_string(i), std::to_string(i + 1));
  seal(tip);
  Tip old;
  {
    Store store(previous);
    store.putTipState(tip);
    old = store.loadLatestTipState().value();
  }
  // Switching checkpoint generations must not redirect an existing reader
  // to a newly created file with the same path and different contents.
  AtomicFile::retireDirectory(previous, next);
  Store replacement(previous);
  auto newer = tip;
  newer.trees.at("burns").set("0", "changed");
  seal(newer);
  replacement.putTipState(newer);
  require(!old.sameCommitments(newer) && old.encode() == tip.encode(),
          "Relocating the old generation broke its pinned reader.");
  auto held = replacement.loadLatestTipState().value();
  replacement.clearTipState();
  replacement.putTipState(held);
  require(replacement.loadLatestTipState()->encode() == newer.encode(),
          "Clearing a slot invalidated a retained immutable version.");
}

void fileIdentity() {
  Scratch scratch;
  Store store(scratch.path);
  auto tip = initial();
  tip.trees["burns"].set("first", "100");
  seal(tip);
  store.putTipState(tip);

  // Simulate restoring a same-size unrelated file while the writer still
  // has a warm path cache. A timestamp-preserving copy is not a generation.
  const auto file = scratch.path / "tipstate.pages";
  const auto stamp = fs::last_write_time(file);
  const auto size = fs::file_size(file);
  fs::rename(file, scratch.path / "replaced.pages");
  {
    std::ofstream out(file, std::ios::binary);
    out << std::string(size, '!');
    require(out.good(), "Failed to replace page fixture.");
  }
  fs::last_write_time(file, stamp);
  store.putTipState(tip);
  require(fs::file_size(file) > size && store.loadLatestTipState()->encode() == tip.encode(),
          "Reused a stale physical page after a generation change.");
}

void restartAndRollback() {
  for (bool paged : {false, true}) {
    Scratch scratch;
    const auto pages = scratch.path / "tipstate.pages";
    auto parent = initial();
    if (paged) {
      parent.trees["burns"].set("base", "1");
      seal(parent);
    }
    auto batch = parent;
    for (unsigned i = 0; i < 3; ++i)
      batch.trees["burns"].set("event" + std::to_string(i), "2");
    batch.height = 3;
    seal(batch);
    std::string undo;
    std::uintmax_t originalSize = 0;
    {
      Store store(scratch.path);
      store.putTipState(parent);
      if (paged) originalSize = fs::file_size(pages);
      undo = Store::captureAppendUndo(scratch.path, 0);
      store.setDurableSync(false);
      if (!paged) {
        // A retry may observe an empty file after losing the first parent
        // fsync. Check that the retry establishes both barriers in order.
        AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &path) {
          if (event == "atomic.rename" && path.filename() == "tipstate.pages")
            throw std::runtime_error("Lost namespace barrier.");
        });
        rejects([&] { store.putTipState(batch); });
        AtomicFile::setFaultHookForTesting(nullptr);
        require(fs::file_size(pages) == 0 && !store.loadTipState(3), "Early slot publication.");
      }
      static bool nameSynced, bytesSynced, published;
      nameSynced = paged;
      bytesSynced = published = false;
      AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &path) {
        if (path.filename() == "tipstate.pages") {
          if (event == "atomic.sync-parent") nameSynced = true;
          if (event == "store.sync") bytesSynced = nameSynced;
        }
        if (event == "store.rename" && path.filename() == "tipstate.b") published = bytesSynced;
      });
      store.putTipState(batch);
      store.setDurableSync(true);
      store.sync();
      AtomicFile::setFaultHookForTesting(nullptr);
      require(published && store.loadTipState(3)->encode() == batch.encode(),
              "Deferred publication referenced a generation before both barriers.");
    }
    // Simulate restart with the old manifest, then another interruption
    // midway through undo, with no surviving in-process store or token.
    static bool cut;
    cut = false;
    AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &path) {
      if ((event == "store.truncate" || event == "atomic.remove") &&
          path.filename() == "tipstate.pages") {
        cut = true;
        throw std::runtime_error("Power loss while restoring page frontier.");
      }
    });
    rejects([&] { Store::restoreAppendUndo(scratch.path, 0, undo); });
    AtomicFile::setFaultHookForTesting(nullptr);
    require(cut, "Missing page rollback fault.");
    Store::restoreAppendUndo(scratch.path, 0, undo);
    Store::restoreAppendUndo(scratch.path, 0, undo);
    Store reopened(scratch.path);
    require(!reopened.loadTipState(3) && reopened.loadTipState(0)->encode() == parent.encode() &&
                (paged ? fs::file_size(pages) == originalSize : !fs::exists(pages)),
            "Restarted rollback retained pages outside the committed prefix.");
    reopened.putTipState(batch);
    require(reopened.loadTipState(3)->encode() == batch.encode(), "Batch retry lost a row.");
  }
}

void faults() {
  for (const auto &name : {"store.write", "store.flush", "store.sync", "store.rename"}) {
    Scratch scratch;
    Store store(scratch.path);
    auto tip = initial();
    tip.trees["burns"].set("first", "100");
    seal(tip);
    store.putTipState(tip);
    const auto previous = tip.encode();
    const auto undo = Store::captureAppendUndo(scratch.path, 0);
    const auto pages = scratch.path / "tipstate.pages";
    const auto frontier = fs::file_size(pages);
    tip.height = 1;
    tip.trees.at("burns").set("second", "50");
    seal(tip);
    static bool hit;
    static std::string_view step;
    step = name;
    hit = false;
    AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &path) {
      if (event == step && path.filename() == (step == "store.rename" ? "tipstate.b" : "tipstate.pages")) {
        hit = true;
        throw std::runtime_error("Power cut during page publication.");
      }
    });
    rejects([&] { store.putTipState(tip); });
    AtomicFile::setFaultHookForTesting(nullptr);
    require(hit, "Expected publication boundary was not reached.");
    store.rollbackAppend(0, undo);
    store.rollbackAppend(0, undo);
    require(fs::file_size(pages) == frontier && !store.loadTipState(1) &&
                store.loadTipState(0)->encode() == previous, "Recovery failed to restore prior tip.");
    store.putTipState(tip);
    require(store.loadTipState(1)->encode() == tip.encode(), "Retry referenced discarded pages.");
  }
}
} // namespace

int main() {
  try {
    boundaries();
    beyondPortableImage();
    incremental();
    retainedReaders();
    fileIdentity();
    restartAndRollback();
    faults();
    std::cout << "Incremental domain pages, limits and recovery verified.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
