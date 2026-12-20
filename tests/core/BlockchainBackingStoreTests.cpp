#include "../common/TestFramework.hpp"

#include "core/Blockchain.hpp"
#include "core/LedgerRecord.hpp"
#include "economics/ValidationWorkRecord.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using core::Block;
using core::Blockchain;
using test::require;

class Store final : public core::BlockBackingStore {
public:
  std::map<std::uint64_t, Block> rows;
  std::map<crypto::Hash256, std::uint64_t> index;
  mutable std::size_t reads = 0;
  std::size_t largestBatch = 0;
  std::optional<std::uint64_t> failHeight;

  std::optional<Block> loadBlockByHeight(std::uint64_t height) const override {
    ++reads;
    auto it = rows.find(height);
    if (it == rows.end()) {
      return std::nullopt;
    }
    return it->second;
  }
  std::optional<std::uint64_t>
  findBlockHeightByHash(const crypto::Hash256 &hash) const override {
    auto it = index.find(hash);
    if (it == index.end()) {
      return std::nullopt;
    }
    return it->second;
  }
  void putBlock(const Block &block) override {
    if (failHeight == block.index()) {
      throw std::runtime_error("Simulated write interruption.");
    }
    const auto [it, added] = rows.emplace(block.index(), block);
    if (!added && it->second.hash() != block.hash()) {
      throw std::runtime_error("Conflicting block.");
    }
    index.emplace(block.hash(), block.index());
  }
  void putBlocks(const std::vector<Block> &blocks) override {
    largestBatch = std::max(largestBatch, blocks.size());
    for (const auto &block : blocks) {
      putBlock(block);
    }
  }
  void truncateBlocksAfterHeight(std::uint64_t height) override {
    while (!rows.empty() && rows.rbegin()->first > height) {
      index.erase(rows.rbegin()->second.hash());
      rows.erase(std::prev(rows.end()));
    }
  }
  void clearBlocks() override {
    rows.clear();
    index.clear();
  }
  std::uint64_t storedBlockCount() const override { return rows.size(); }
  std::optional<std::uint64_t> lowestStoredBlockHeight() const override {
    if (rows.empty()) {
      return std::nullopt;
    }
    return rows.begin()->first;
  }
  std::optional<std::uint64_t> highestStoredBlockHeight() const override {
    if (rows.empty()) {
      return std::nullopt;
    }
    return rows.rbegin()->first;
  }
};

core::LedgerRecord record() {
  constexpr std::int64_t time = 1900000000;
  return core::LedgerRecord::fromValidationWorkRecord(
      economics::ValidationWorkRecord(
          "disk-validator", 1, economics::ValidationWorkType::VALIDATE_BLOCK,
          economics::ValidationWorkResult::ACCEPTED, crypto::sha256("target"),
          crypto::sha256("result"), 1, time),
      time);
}

Block child(const Blockchain &chain, const std::string &state = "state") {
  const auto &tip = chain.latestBlock();
  return Block(chain.nextHeight(), tip.hash(), {record()}, tip.timestamp() + 1,
               crypto::sha256(state), crypto::sha256("receipts"));
}

Blockchain makeChain(std::uint64_t height) {
  Blockchain chain;
  chain.addGenesisBlock(Block::createGenesisBlock({record()}, 1900000000));
  for (std::uint64_t i = 0; i < height; ++i) {
    chain.addBlock(child(chain));
  }
  return chain;
}

bool throws(const auto &operation) {
  try {
    operation();
  } catch (const std::exception &) {
    return true;
  }
  return false;
}

void testBoundedMigrationAndLazyRead() {
  auto store = std::make_shared<Store>();
  auto chain = makeChain(72);
  const auto tip = chain.latestBlock().hash();
  chain.attachBackingStore(store, 2, 3);
  require(store->rows.empty() && chain.uncommittedBlockCount() == 73,
          "Attachment must leave the whole prefix staged.");
  store->failHeight = 26;
  require(throws([&] { chain.flushToBackingStore(); }) &&
              chain.uncommittedBlockCount() == 73 && chain.isValid(),
          "Interrupted flush must retain all entries for retry.");
  store->failHeight.reset();
  chain.flushToBackingStore();
  require(store->largestBatch <= 8 && chain.uncommittedBlockCount() == 0 &&
              store->rows.size() == 73 && chain.inMemoryBlockCount() <= 5,
          "Migration must bound copied blocks and release the overlay.");
  const auto reads = store->reads;
  const auto view = chain.blocks();
  require(view.size() == 73 && view.back().hash() == tip &&
              store->reads == reads,
          "Creating a view must not load historical blocks.");
  const Block &saved = view.at(5);
  const auto savedHash = saved.hash();
  std::uint64_t expected = 0;
  for (const Block &block : view) {
    require(block.index() == expected++, "The view must visit blocks in order.");
  }
  require(saved.hash() == savedHash && expected == 73 &&
              chain.cachedBlockCount() <= 2 && chain.cachedHashCount() <= 3,
          "A read must outlive eviction without pinning the whole chain.");
  std::uint64_t visits = 0;
  chain.forEachBlock([&](const Block &) {
    if (!visits++) {
      chain.addBlock(child(chain));
    }
    return true;
  });
  require(visits == 73 && view.back().hash() == tip && chain.size() == 74,
          "Iteration must stay on the version it started with.");
}

void testIsolationAndSnapshotBoundary() {
  auto store = std::make_shared<Store>();
  auto chain = makeChain(12);
  chain.attachBackingStore(store, 2, 2);
  chain.flushToBackingStore();
  auto staged = chain;
  staged.attachBackingStore(store, 0, 0);
  require(chain.maxCachedBlocks() == 2 && staged.maxCachedBlocks() == 0 &&
              staged.inMemoryBlockCount() == 3,
          "Disabling caches in a copy must preserve the original capacities.");
  require(throws([&] { staged.attachBackingStore(std::make_shared<Store>()); }) &&
              staged.blockByHeight(1)->hash() == store->rows.at(1).hash(),
          "Reattaching to an unrelated store must not lose the prefix.");
  const auto extension = child(staged);
  staged.addBlock(extension);
  require(!chain.blockByHash(extension.hash()) && store->rows.size() == 13,
          "An unflushed extension must be private.");
  staged.flushToBackingStore();
  require(!chain.blockByHash(extension.hash()) && !chain.blockByHeight(13),
          "An older version must hide later committed heights.");
  const auto anchor = crypto::sha256("anchor");
  require(throws([&] { staged.resetFromSnapshot(50, {}, anchor); }) && staged.isValid(),
          "An invalid snapshot must preserve the current chain.");
  staged.resetFromSnapshot(50, anchor, crypto::sha256("root"));
  staged.addBlock(child(staged));
  const auto oldHash = chain.blockByHeight(1)->hash();
  require(staged.blocks().front().isSnapshotBase() &&
              staged.blocks().at(1).index() == 51 &&
              !staged.blockByHeight(49) && !staged.blockByHash(oldHash) &&
              staged.blockByHash(anchor)->index() == 50 && chain.isValid(),
          "Snapshot positions are relative to the anchor and isolated until flush.");
  staged.flushToBackingStore();
  require(store->rows.size() == 2 && staged.isValid() && !chain.isValid() &&
              throws([&] { (void)chain.blockByHeight(1); }),
          "A replaced store must never serve another history to old versions.");
}

void testAuditReadsTheStoredPrefix() {
  auto store = std::make_shared<Store>();
  auto chain = makeChain(9);
  chain.attachBackingStore(store, 16, 16);
  chain.flushToBackingStore();
  require(chain.isValid(), "The complete chain must validate.");
  const auto tip = chain.latestBlock();
  store->rows.erase(tip.index());
  require(!chain.isValid(), "Pinned tip metadata must not hide a missing block.");
  store->putBlock(tip);
  store->index.erase(store->rows.at(3).hash());
  require(!chain.isValid(), "An audit must verify the on-disk hash index.");
  store->putBlock(store->rows.at(3));
  chain.attachBackingStore(store, 0, 0);
  store->rows.at(4) = store->rows.at(3);
  require(throws([&] { (void)chain.blockByHeight(4); }) && !chain.isValid(),
          "A store must return exactly the requested height.");
  store->rows.erase(5);
  require(throws([&] { (void)chain.blockByHeight(5); }) &&
              !chain.blockByHeight(10),
          "An internal hole must be distinguished from a height outside the chain.");
}

void testRealHeightsAcrossSnapshotRestart() {
  auto store = std::make_shared<Store>();
  Blockchain chain;
  require(!chain.firstAvailableBlockHeight() && throws([&] { chain.nextHeight(); }),
          "An empty chain must not predict a successor.");
  chain = makeChain(1);
  require(!chain.hasSnapshotBase() && chain.firstAvailableBlockHeight() == 0 &&
              chain.blockByHeight(0)->hash() == chain.genesisBlock().hash() &&
              chain.nextHeight() == 2,
          "A retained genesis is an available block at height zero.");

  constexpr auto base = (std::uint64_t{1} << 61) + 7;
  constexpr auto time = 1'900'000'000;
  const auto anchor = crypto::sha256("checkpoint");
  const auto root = crypto::sha256("checkpoint-root");
  require(throws([&] { chain.resetFromSnapshot(base, anchor, root, 0); }) &&
              chain.tipHeight() == 1,
          "An invalid timestamp must leave the old history intact.");
  chain.resetFromSnapshot(base, anchor, root, time);
  require(chain.hasSnapshotBase() && chain.baseBlock().timestamp() == time &&
              !chain.replayBase() && !chain.snapshotPreviousHash() &&
              !chain.firstAvailableBlockHeight() &&
              !chain.isBlockAvailable(base) && !chain.blockByHeight(base) &&
              !chain.blockBodyByHash(anchor) && chain.hashAtHeight(base) == anchor &&
              chain.blockByHash(anchor)->isSnapshotBase() &&
              throws([&] { (void)chain.genesisBlock(); }),
          "A checkpoint identifies a parent without supplying a body or replay credentials.");
  require(!chain.canAppendBlock(Block(base + 1, anchor, {record()}, time)),
          "The first successor must respect the real checkpoint timestamp.");
  for (int i = 0; i < 7; ++i) {
    chain.addBlock(child(chain));
  }
  chain.attachBackingStore(store, 0, 0);
  chain.flushToBackingStore();
  const auto reads = store->reads;
  auto prefix = Blockchain::openFromBackingStore(store, base + 4, 0, 0, base);
  require(prefix && store->reads - reads <= 4 &&
              prefix->size() == 5 && prefix->tipHeight() == base + 4 &&
              prefix->nextHeight() == base + 5 &&
              prefix->firstAvailableBlockHeight() == base + 1 &&
              prefix->blockByHeight(base + 1)->index() == base + 1 &&
              prefix->blockBodyByHash(store->rows.at(base + 2).hash())->index() == base + 2 &&
              !prefix->blockByHeight(1) && !prefix->hashAtHeight(base - 1) &&
              !prefix->blockByHeight(base + 5) &&
              !prefix->blockByHash(store->rows.at(base + 5).hash()) && prefix->isValid(),
          "A restarted view must expose exactly its retained interval at absolute heights.");
  auto boundary = Blockchain::openFromBackingStore(store, base, 0, 0, base);
  require(boundary && boundary->isTipValid() && boundary->isValid() &&
              boundary->size() == 1 && !boundary->firstAvailableBlockHeight() &&
              !Blockchain::openFromBackingStore(store, base - 1, 0, 0, base) &&
              !Blockchain::openFromBackingStore(store, base + 1) &&
              !Blockchain::openFromBackingStore(store, base + 7, 0, 0, base + 1),
          "A restart must reject an implicit genesis or a misdeclared checkpoint.");
  store->rows.at(base) = Block::createSnapshotBase(base, anchor, root, time - 1);
  require(!prefix->isValid(), "The durable anchor timestamp must match the pinned version.");
  store->rows.at(base) = chain.baseBlock();
  const auto first = store->rows.at(base + 1);
  store->rows.at(base + 1) = Block(base + 1, crypto::sha256("wrong parent"), {record()},
                                   time + 1, root, crypto::sha256("receipts"));
  require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, base),
          "A valid tip pair cannot conceal a broken checkpoint link.");
  store->rows.at(base + 1) = first;
  store->rows.erase(base + 2);
  require(!prefix->isValid() && !Blockchain::openFromBackingStore(store, base + 7, 0, 0, base),
          "An interior gap cannot be hidden by a valid tip.");
  store->putBlock(makeChain(0).genesisBlock());
  require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, base),
          "A pre-checkpoint row cannot compensate for a missing body.");

  chain.resetFromSnapshot(std::numeric_limits<std::uint64_t>::max(), anchor, root);
  require(!chain.firstAvailableBlockHeight() && throws([&] { chain.nextHeight(); }),
          "A maximum-height checkpoint must never wrap to zero.");
}

} // namespace

int main() {
  try {
    testBoundedMigrationAndLazyRead();
    testIsolationAndSnapshotBoundary();
    testAuditReadsTheStoredPrefix();
    testRealHeightsAcrossSnapshotRestart();
    std::cout << "Blockchain backing store tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Blockchain backing store tests failed: " << error.what() << '\n';
    return 1;
  }
}
