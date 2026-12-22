// Storage-only measurement. The linked, encoded block fixtures exercise
// the node's disk indices and cache path. They are never submitted as
// finalized history or used to authorize pruning.
#include "app/CommandLineInterface.hpp"
#include "config/GenesisRegistry.hpp"
#include "core/Blockchain.hpp"
#include "economics/MintRecord.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/PersistentChainStore.hpp"
#include "../tests/common/TemporaryTree.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

namespace {
using namespace nodo;
namespace fs = std::filesystem;
using Store = storage::PersistentChainStore;
using Base = std::optional<core::AuthenticatedCheckpointHeader>;
using Clock = std::chrono::steady_clock;
constexpr std::uint64_t batchLimit = 256;
constexpr std::size_t bodyLimit = 8;
constexpr std::size_t hashLimit = 16;

void require(bool ok, const char *message) {
  if (!ok) throw std::runtime_error(message);
}

std::uint64_t peakBytes() {
#ifdef _WIN32
  PROCESS_MEMORY_COUNTERS counters{};
  require(GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)),
          "Cannot measure peak working set.");
  return counters.PeakWorkingSetSize;
#else
  rusage usage{};
  require(getrusage(RUSAGE_SELF, &usage) == 0, "Cannot measure peak RSS.");
#ifdef __APPLE__
  return usage.ru_maxrss;
#else
  return static_cast<std::uint64_t>(usage.ru_maxrss) * 1024;
#endif
#endif
}

// No command-line path is accepted. Never adopt an existing directory.
class TemporaryStore {
public:
  const fs::path path = fs::canonical(fs::temp_directory_path()) /
      ("nodo-bounded-benchmark-" + std::to_string(Clock::now().time_since_epoch().count()));
  const fs::path cleanup = test::temporaryTreeCleanupPath(path);
  TemporaryStore() {
    require(fs::create_directory(path), "Cannot create a private benchmark directory.");
  }
  ~TemporaryStore() {
    std::error_code error;
    fs::remove_all(cleanup, error);
    if (error) std::cerr << "Temporary store remains at " << path << '\n';
  }
};

core::AuthenticatedCheckpointHeader loadAnchor(const fs::path &root) {
  const node::NodeDataDirectoryConfig directory(root / "anchor");
  const auto manifest = node::NodeDataDirectory::loadManifest(directory);
  if (!manifest.loaded()) throw std::runtime_error(manifest.reason());
  const auto base = node::AuthenticatedReplayBase::load(
      directory, config::GenesisRegistry::get("localnet").genesis(), manifest.manifest());
  require(base && base->blockHeader().height == 8, "Missing installed checkpoint.");
  return base->header();
}

// Keep the measured suffix out of both published directories. Only the
// localnet producer builds the blocks and QC that supply the trusted pin.
core::AuthenticatedCheckpointHeader installAnchor(const fs::path &root) {
  const auto path = (root / "producer").string();
  const auto execute = [](const std::vector<std::string> &args) {
    const auto result = app::CommandLineInterface::execute(args);
    if (!result.success()) throw std::runtime_error(result.message());
  };
  constexpr std::int64_t start = 1'900'000'000;
  const std::string peerId = "benchmark-peer", endpoint = "127.0.0.1:9911";
  execute({"init", "--data-dir", path, "--peer-id", peerId, "--endpoint", endpoint,
           "--timestamp", std::to_string(start)});
  execute({"keys", "create", "--data-dir", path, "--timestamp", std::to_string(start + 1)});
  for (int i = 1; i <= 8; ++i) {
    const auto timestamp = start + 100 + i * 10;
    execute({"tx", "submit", "--data-dir", path, "--timestamp", std::to_string(timestamp - 5)});
    execute({"block", "produce", "--data-dir", path, "--peer-id", peerId,
             "--endpoint", endpoint, "--timestamp", std::to_string(timestamp)});
  }
  const node::HistoryStore history{node::NodeDataDirectoryConfig(path)};
  const auto checkpoint = history.loadCheckpoint(8).value();
  const auto bytes = history.loadSnapshotBytes(
      8, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto &network = genesis.networkParameters();
  const p2p::PeerInfo peer(peerId, endpoint, network.protocolVersion(), 0, start);
  const node::NodeDataDirectoryConfig target(root / "anchor");
  const auto init = node::NodeDataDirectory::initialize(target, genesis, peer, start);
  if (!init.initialized()) throw std::runtime_error(init.reason());
  node::AuthenticatedReplayBase::install(
      target, node::NodeRuntimeConfig(genesis, peer, network.maxPeerCount()),
      {8, checkpoint.checkpointId()}, checkpoint, bytes, checkpoint.fields().blockTimestamp + 1,
      checkpoint.fields().blockHeader.value());
  return loadAnchor(root);
}

core::Block fixture(std::uint64_t height, const crypto::Hash256 &parent,
                    std::int64_t startTime) {
  const auto timestamp = startTime + static_cast<std::int64_t>(height);
  const auto id = std::to_string(height);
  const auto root = crypto::sha256("state-" + id);
  const economics::MintRecord mint(
      crypto::sha256("mint-" + id), crypto::sha256("authorization-" + id),
      "validator-1", utils::Amount::fromRawUnits(100),
      economics::MintReason::GENESIS_ALLOCATION, 1, height,
      crypto::sha256("source-" + id), timestamp);
  const std::vector<core::LedgerRecord> records = {
      core::LedgerRecord::fromMintRecord(mint, timestamp)};
  if (!height) return core::Block::createGenesisBlock(records, timestamp, root);
  return core::Block(height, core::BlockParent::block(parent), records,
                     timestamp, root, crypto::sha256("receipts-" + id));
}

std::uint64_t reopen(const fs::path &path, const Base &base, std::uint64_t tip,
                     const crypto::Hash256 &hash, Clock::time_point start) {
  const auto first = base ? base->height() + 1 : 0;
  const auto before = Clock::now();
  auto reader = std::make_shared<Store>(path, false);
  require(reader->usedCleanOpen() && reader->openingReadCount() < 64 &&
              reader->storedBlockCount() == tip - first + 1 &&
              reader->lowestStoredBlockHeight() == first,
          "The store failed bounded clean reopening.");
  Base proof;
  if (base) {
    proof = loadAnchor(path.parent_path());
    require(proof->checkpointId() == base->checkpointId(), "Reopened checkpoint identity changed.");
  }
  auto chain = core::Blockchain::openFromBackingStore(reader, tip, bodyLimit, hashLimit, proof);
  require(chain && chain->isDiskBacked() && chain->tipHash() == hash,
          "The reopened chain lost the written tip.");
  if (base) {
    require(chain->baseHeight() == base->height() &&
                chain->hashAtHeight(base->height()) == base->hash() &&
                !chain->blockByHeight(base->height()) && !chain->blockByHeight(0),
            "The replay base must remain a header with no synthetic body.");
  }
  const auto opened = Clock::now();
  // Deterministic samples span the complete range and force LRU evictions.
  for (std::uint64_t i = 0; i <= 64; ++i) {
    const auto h = first + (tip - first) * i / 64;
    const auto block = chain->blockByHeight(h);
    require(block && block->index() == h && block->records().size() == 1,
            "Missing block or record.");
    const auto previous = h ? chain->hashAtHeight(h - 1) : std::optional<crypto::Hash256>{};
    require(!h || (previous && block->previousHash() == *previous), "Broken parent link.");
    require(chain->indexedBlockHeight(block->hash()) == h, "Incorrect hash index.");
    const auto record = chain->recordById(block->records().front().id());
    require(record && record->height == h && record->index == 0, "Incorrect record index.");
    require(chain->cachedBlockCount() <= bodyLimit && chain->cachedHashCount() <= hashLimit &&
                chain->inMemoryBlockCount() <= bodyLimit + 3 && !chain->uncommittedBlockCount(),
            "The reopened view exceeded its cache budget.");
  }
  require(!chain->blockByHeight(tip + 1), "Unwritten height visible.");
  std::uint64_t bytes = 0;
  for (const auto &item : fs::directory_iterator(path))
    if (item.is_regular_file()) bytes += item.file_size();
  const auto peak = peakBytes();
  std::cout << chain->baseHeight() << ',' << tip << ',' << reader->storedBlockCount() << ','
            << bytes << ',' << peak << ',' << chain->cachedBlockCount() << ',' << chain->cachedHashCount()
            << ',' << chain->inMemoryBlockCount() << ',' << reader->openingReadCount() << ','
            << std::chrono::duration_cast<std::chrono::microseconds>(opened - before).count() << ','
            << std::chrono::duration<double>(Clock::now() - start).count() << std::endl;
  return peak;
}

void run(std::uint64_t count, bool anchored) {
  const TemporaryStore directory;
  // Include index growth and temporary resize files in the space budget.
  require(fs::space(directory.path).available >= 4096 * (count + 1) + (128ULL << 20),
          "Insufficient temporary disk space.");
  std::cout << "base_height,height,stored_bodies,file_bytes,peak_rss_bytes,body_cache,hash_cache,"
               "resident_bodies,opening_reads,open_us,elapsed_s" << std::endl;
  const auto start = Clock::now();
  const auto storePath = directory.path / "suffix";
  Base base;
  if (anchored) base = installAnchor(directory.path);
  const auto offset = base ? base->height() : 0;
  const auto timestamp = base ? base->timestamp() : 1'700'000'000;
  auto parent = base ? base->hash() : crypto::Hash256{};
  auto next = base ? offset + 1 : 0;
  std::optional<std::uint64_t> warmPeak;
  std::vector<core::Block> batch;
  batch.reserve(batchLimit);
  for (std::uint64_t cutoff = std::min<std::uint64_t>(1'000, count);;) {
    const auto tip = cutoff + offset;
    {
      // Same bulk-write mode as a history rebuild. The clean marker and
      // durability barrier are required before each independent reopen.
      Store store(storePath, false);
      while (next <= tip) {
        batch.clear();
        while (next <= tip && batch.size() < batchLimit) {
          batch.push_back(fixture(next++, parent, timestamp));
          parent = batch.back().hash();
        }
        store.putBlocks(batch);
      }
      batch.clear();
      store.sync();
      store.close();
    }
    const auto peak = reopen(storePath, base, tip, parent, start);
    if (cutoff == 10'000) warmPeak = peak;
    // Supplemental process-level regression guard. The precise per-cache
    // budgets above apply at every milestone, independently of the allocator.
    if (warmPeak) require(peak <= *warmPeak + (16ULL << 20), "Peak RSS grew by more than 16 MiB.");
    if (cutoff == count) break;
    cutoff = std::min(count, cutoff + std::min<std::uint64_t>(cutoff * 9, 100'000));
  }
}
} // namespace

int main(int argc, char **argv) {
  try {
    std::uint64_t count = 1'000'000;
    const bool anchored = argc >= 2 && std::string_view(argv[1]) == "--checkpoint";
    const auto index = anchored ? 2 : 1;
    if (argc == index + 1) {
      const std::string_view arg(argv[index]);
      const auto end = arg.data() + arg.size();
      const auto parsed = std::from_chars(arg.data(), end, count);
      require(parsed.ec == std::errc{} && parsed.ptr == end && count && count <= 1'000'000,
              "Expected a block count from 1 to 1000000.");
    } else {
      require(argc == index, "Usage: nodo_bounded_history_benchmark [--checkpoint] [blocks]");
    }
    run(count, anchored);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
