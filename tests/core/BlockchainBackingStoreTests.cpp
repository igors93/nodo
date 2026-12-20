#include "../common/AuthenticatedCheckpointFixture.hpp"
#include "../common/RawLedgerRecord.hpp"
#include "../common/TestFramework.hpp"

#include "core/Blockchain.hpp"
#include "core/LedgerRecord.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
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
  std::map<std::pair<crypto::Hash256, bool>, core::RecordLocation> records;
  mutable std::size_t reads = 0;
  mutable std::size_t recordProbes = 0;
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
  std::optional<core::RecordLocation>
  findRecordLocation(const crypto::Hash256 &id, bool includeSourceIds,
                     std::uint64_t firstHeight) const override {
    ++recordProbes;
    const auto it = records.find({id, includeSourceIds});
    if (it == records.end()) return std::nullopt;
    if (it->second.height < firstHeight) {
      for (auto body = rows.lower_bound(firstHeight); body != rows.end(); ++body) {
        const auto &entries = body->second.records();
        for (std::uint32_t i = 0; i < entries.size(); ++i)
          if (core::matchesRecordId(entries[i], id, includeSourceIds))
            return core::RecordLocation{body->first, i};
      }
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
    for (std::uint32_t i = 0; i < block.records().size(); ++i) {
      const auto &item = block.records()[i];
      const core::RecordLocation location{block.index(), i};
      for (const bool all : {false, true}) {
        records.try_emplace({item.id(), all}, location);
        if (all || item.sourceTransactionId()) {
          records.try_emplace({item.sourceId(), all}, location);
        }
      }
    }
  }
  void putBlocks(const std::vector<Block> &blocks) override {
    largestBatch = std::max(largestBatch, blocks.size());
    for (const auto &block : blocks) {
      putBlock(block);
    }
  }
  void truncateBlocksAfterHeight(std::uint64_t height) override {
    std::erase_if(records, [&](const auto &entry) { return entry.second.height > height; });
    while (!rows.empty() && rows.rbegin()->first > height) {
      index.erase(rows.rbegin()->second.hash());
      rows.erase(std::prev(rows.end()));
    }
  }
  void clearBlocks() override {
    rows.clear();
    index.clear();
    records.clear();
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
  return Block(chain.nextHeight(), chain.tipHash(), {record()}, chain.tipTimestamp() + 1,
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

void testIndexedAliasesAndSnapshots() {
  const auto header = test::authenticatedHeader((std::uint64_t{1} << 61) + 8);
  const auto base = header.height();
  const auto key = crypto::KeyPair::createDeterministicEd25519KeyPair("indexed-transfer");
  const crypto::Ed25519SignatureProvider provider;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", utils::Amount::fromRawUnits(1000), utils::Amount::fromRawUnits(100),
       1, header.timestamp()}, crypto::Signer(key, provider), "indexed-localnet");
  const auto transfer = core::LedgerRecord::fromTransaction(
      tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
      header.timestamp() + 2);
  // Force a source-only alias before a later transaction with that ID.
  // The two query modes must retain their own earliest matching position.
  const auto alias = test::rawLedgerRecord(core::LedgerRecordType::VALIDATION_WORK,
                                          tx.id(), "alias", header.timestamp() + 1);
  auto chain = Blockchain::fromCheckpoint(header);
  require(!chain.recordById(tx.id()) && !chain.indexedBlockHeight(header.hash()),
          "An empty suffix must have no indexed records or checkpoint body.");
  const auto append = [](Blockchain &target, const core::LedgerRecord &item) {
    target.addBlock(Block(target.nextHeight(), target.tipHash(), {record(), item, item},
                          target.tipTimestamp() + 1, crypto::sha256("state"),
                          crypto::sha256("receipts")));
  };
  append(chain, alias);
  const auto prefix = chain;
  append(chain, transfer);
  const auto verify = [&](const Blockchain &view) {
    const auto broad = view.recordById(tx.id());
    const auto strict = view.recordById(tx.id(), false);
    const auto byRecord = view.recordById(transfer.id(), false);
    const auto retained = view.recordById(tx.id(), true, base + 2);
    require(broad && broad->height == base + 1 && broad->index == 1 &&
                broad->record().id() == alias.id() && strict && strict->height == base + 2 &&
                strict->index == 1 && strict->record().id() == transfer.id() &&
                byRecord && byRecord->height == strict->height && byRecord->index == strict->index &&
                byRecord->record().sourceTransactionId() == tx.id() &&
                retained && retained->record().id() == transfer.id() &&
                retained->height == base + 2 && retained->index == 1 &&
                view.indexedBlockHeight(retained->block->hash()) == retained->height &&
                !view.indexedRecordLocation(alias.id(), true, base + 2),
            "Lookup must preserve absolute heights, slot order and the proof namespace.");
  };
  verify(chain);
  require(!prefix.recordById(tx.id(), false) && !prefix.recordById(transfer.id()),
          "A pending index must remain private to its chain version.");
  auto store = std::make_shared<Store>();
  chain.attachBackingStore(store, 0, 0);
  store->failHeight = base + 2;
  require(throws([&] { chain.flushToBackingStore(); }), "Expected a partial write.");
  verify(chain);
  require(!store->recordProbes, "The complete staged version must hide partial writes.");
  store->failHeight.reset();
  chain.flushToBackingStore();
  auto restored = Blockchain::openFromBackingStore(store, base + 2, 0, 0, header);
  require(restored.has_value(), "Indexed chain failed to restart.");
  verify(*restored);
  const auto earlier = Blockchain::openFromBackingStore(store, base + 1, 0, 0, header);
  require(earlier && !earlier->recordById(tx.id(), false) &&
              !earlier->recordById(transfer.id()) && earlier->recordById(tx.id()),
          "A view must hide newer on-disk records.");
  auto fork = *earlier;
  fork.addBlock(child(fork, "alternate"));
  require(!fork.recordById(transfer.id()) && !fork.recordById(tx.id(), false),
          "The other branch must not leak a record from the same height.");
  append(*restored, transfer);
  verify(*restored);
  const auto tip = restored->tipHash();
  require(restored->indexedRecordLocation(tx.id(), false, base + 3) ==
              core::RecordLocation{base + 3, 1} &&
              restored->indexedBlockHeight(tip) == base + 3 &&
              !chain.indexedRecordLocation(tx.id(), true, base + 3) &&
              !chain.indexedBlockHeight(tip),
          "The retained suffix must find staged occurrences only in its own version.");
  restored->flushToBackingStore();
  verify(*restored);
  verify(chain);
  require(!chain.indexedRecordLocation(tx.id(), false, base + 3) &&
              !chain.indexedBlockHeight(tip) &&
              restored->indexedRecordLocation(tx.id(), true, base + 3) ==
                  core::RecordLocation{base + 3, 1},
          "A shared store extended an older reader's retention window.");
}

void testRecordLookupCostAndCorruption() {
  const auto genesisRecord = record();
  Blockchain chain = makeChain(0);
  const auto first = chain.recordById(genesisRecord.sourceId());
  require(first && first->height == 0 && first->index == 0 &&
              !chain.recordById(genesisRecord.sourceId(), false),
          "Genesis aliases must be indexed while proofs exclude economic source IDs.");
  auto store = std::make_shared<Store>();
  chain.attachBackingStore(store, 0, 0);
  const auto sample = test::rawLedgerRecord(core::LedgerRecordType::VALIDATION_WORK,
                                           crypto::sha256("rare"), "rare", 1900000002);
  chain.addBlock(child(chain));
  chain.addBlock(Block(2, chain.tipHash(), {genesisRecord, sample}, 1900000002,
                       crypto::sha256("state"), crypto::sha256("receipts")));
  for (const auto height : {8U, 64U, 512U}) {
    while (chain.tipHeight() < height) chain.addBlock(child(chain));
    chain.flushToBackingStore();
    store->reads = store->recordProbes = 0;
    const auto match = chain.recordById(sample.id());
    require(match && match->height == 2 && match->index == 1 &&
                store->reads == 1 && store->recordProbes == 1,
            "An uncached interior hit must read a single block regardless of chain length.");
    require(!chain.recordById(crypto::sha256("missing")) &&
                store->reads == 1 && store->recordProbes == 2,
            "A missing ID cannot trigger a history scan.");
  }
  auto &slot = store->records.at({sample.id(), true});
  for (const auto bad : {core::RecordLocation{2, 0}, core::RecordLocation{2, 2},
                         core::RecordLocation{3, 0}}) {
    slot = bad;
    require(throws([&] { (void)chain.recordById(sample.id()); }),
            "A wrong record or offset must be rejected.");
  }
  slot = {2, 1};
  store->rows.erase(2);
  require(throws([&] { (void)chain.recordById(sample.id()); }),
          "An indexed location cannot hide a missing interior body.");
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
  auto suffix = Blockchain::fromCheckpoint(test::authenticatedHeader(48));
  require(throws([&] { suffix.attachBackingStore(store); }) &&
              !suffix.isDiskBacked() && chain.isValid() && staged.isValid(),
          "An incompatible checkpoint must leave the existing store untouched.");
  auto fresh = std::make_shared<Store>();
  suffix.attachBackingStore(fresh);
  suffix.flushToBackingStore();
  require(fresh->rows.empty() && suffix.uncommittedBlockCount() == 0 &&
              suffix.inMemoryBlockCount() == 0,
          "A checkpoint is never staged or flushed as a block.");
  suffix.addBlock(child(suffix));
  suffix.flushToBackingStore();
  require(fresh->rows.size() == 1 && suffix.blocks().front().index() == 49 &&
              !suffix.blockByHash(suffix.baseHash()) && suffix.isValid() &&
              store->rows.size() == 14 && chain.isValid() && staged.isValid(),
          "Flushing the new suffix must preserve other histories.");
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

  constexpr auto base = (std::uint64_t{1} << 61) + 8;
  const auto header = test::authenticatedHeader(base);
  const auto time = header.timestamp();
  const auto anchor = header.hash();
  const auto root = header.stateRoot();
  const auto receipts = crypto::sha256("receipts");
  chain = Blockchain::fromCheckpoint(header);
  const auto bodies = chain.blocks();
  require(chain.hasSnapshotBase() && chain.tipIsCheckpoint() && !chain.empty() &&
              chain.baseHeight() == base && chain.baseHash() == anchor &&
              chain.tipHeight() == base && chain.tipTimestamp() == time &&
              chain.tipStateRoot() == root && chain.nextHeight() == base + 1 &&
              chain.replayBase() && chain.checkpointHeader()->previousHash() == header.previousHash() &&
              !chain.firstAvailableBlockHeight() && !chain.isBlockAvailable(base) &&
              !chain.blockByHeight(base) && !chain.blockBodyByHash(anchor) &&
              !chain.blockByHash(anchor) && chain.hashAtHeight(base) == anchor &&
              bodies.empty() && bodies.begin() == bodies.end() &&
              chain.forEachBlock([](const Block &) { return false; }) &&
              throws([&] { (void)bodies.front(); }) &&
              throws([&] { (void)chain.latestBlock(); }) &&
              throws([&] { (void)chain.genesisBlock(); }) &&
              throws([&] { chain.addGenesisBlock(makeChain(0).genesisBlock()); }),
          "A checkpoint provides a verified parent and no block body.");
  auto empty = Blockchain::openFromBackingStore(store, base, 0, 0, header);
  require(empty && empty->tipIsCheckpoint() && empty->isValid() &&
              !Blockchain::openFromBackingStore(store, base + 1, 0, 0, header),
          "An empty body store can only recover at the checkpoint itself.");
  for (const auto &invalid : {
           Block(base + 2, anchor, {record()}, time + 1, root, receipts),
           Block(base + 1, header.previousHash(), {record()}, time + 1, root, receipts),
           Block(base + 1, anchor, {record()}, time, root, receipts),
           Block(base + 1, anchor, {record()}, time + 1, root),
           Block(base + 1, anchor, {record()}, time + 1, root, crypto::Hash256::zero()),
           Block(base + 1, anchor, {record()}, time + 1, crypto::Hash256::zero(), receipts),
           Block(base + 1, anchor, {record()}, time + 1, std::nullopt, receipts)}) {
    require(!chain.canAppendBlock(invalid) && throws([&] { chain.addBlock(invalid); }) &&
                chain.tipIsCheckpoint() && chain.isValid(false),
            "An invalid successor must not change the authenticated tip.");
  }
  for (int i = 0; i < 7; ++i) {
    chain.addBlock(child(chain));
  }
  require(!chain.canAppendBlock(Block(chain.nextHeight(), chain.tipHash(),
                                     {record()}, chain.tipTimestamp() + 1)),
          "Every retained successor must commit its state and receipts.");
  chain.attachBackingStore(store, 0, 0);
  chain.flushToBackingStore();
  require(bodies.empty() && chain.blocks().at(0).index() == base + 1 &&
              store->rows.size() == 7 && store->index.size() == 7 &&
              !store->rows.contains(base) && !store->index.contains(anchor),
          "Only real successors enter the body and hash tables.");
  const auto reads = store->reads;
  auto prefix = Blockchain::openFromBackingStore(store, base + 4, 0, 0, header);
  require(prefix && store->reads - reads <= 4 &&
              prefix->size() == 4 && prefix->tipHeight() == base + 4 &&
              prefix->nextHeight() == base + 5 &&
              prefix->firstAvailableBlockHeight() == base + 1 &&
              prefix->blockByHeight(base + 1)->index() == base + 1 &&
              prefix->blockBodyByHash(store->rows.at(base + 2).hash())->index() == base + 2 &&
              !prefix->blockByHeight(1) && !prefix->hashAtHeight(base - 1) &&
              !prefix->blockByHeight(base + 5) &&
              !prefix->blockByHash(store->rows.at(base + 5).hash()) && prefix->isValid(),
          "A restarted view must expose exactly its retained interval at absolute heights.");
  auto boundary = Blockchain::openFromBackingStore(store, base, 0, 0, header);
  require(boundary && boundary->isTipValid() && boundary->isValid() &&
              !boundary->empty() && boundary->size() == 0 &&
              !boundary->firstAvailableBlockHeight() &&
              !Blockchain::openFromBackingStore(store, base - 1, 0, 0, header) &&
              !Blockchain::openFromBackingStore(store, base + 1) &&
              !Blockchain::openFromBackingStore(store, base + 7, 0, 0,
                                                 test::authenticatedHeader(base - 8)),
          "A restart must reject an implicit genesis or a misdeclared checkpoint.");
  store->index.emplace(anchor, base);
  require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, header) &&
              !prefix->isValid(false),
          "The checkpoint hash cannot name a body in the hash table.");
  store->index.erase(anchor);
  const auto first = store->rows.at(base + 1);
  store->index.erase(first.hash());
  require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, header) &&
              !prefix->isValid(false),
          "The first successor must have an intact hash index.");
  for (const auto &invalid : {
           Block(base + 1, anchor, {record()}, time + 1),
           Block(base + 1, anchor, {record()}, time, root, receipts),
           Block(base + 1, crypto::sha256("wrong parent"), {record()},
                 time + 1, root, receipts)}) {
    store->rows.erase(base + 1);
    store->putBlock(invalid);
    require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, header) &&
                !prefix->isValid(false),
            "A valid tip pair cannot conceal a broken checkpoint link.");
    store->index.erase(invalid.hash());
  }
  store->rows.erase(base + 1);
  store->putBlock(first);
  store->rows.erase(base + 2);
  require(!prefix->isValid() && !Blockchain::openFromBackingStore(store, base + 7, 0, 0, header),
          "An interior gap cannot be hidden by a valid tip.");
  store->putBlock(makeChain(0).genesisBlock());
  require(!Blockchain::openFromBackingStore(store, base + 7, 0, 0, header),
          "A pre-checkpoint row cannot compensate for a missing body.");

  const auto maximum = std::numeric_limits<std::uint64_t>::max();
  auto last = Blockchain::fromCheckpoint(test::authenticatedHeader(maximum - 7));
  for (int i = 0; i < 7; ++i) {
    last.addBlock(child(last));
  }
  require(last.tipHeight() == maximum && throws([&] { last.nextHeight(); }) &&
              last.blocks().toVector().size() == 7 && last.isValid(),
          "A maximum-height tip must never wrap to zero.");
}

} // namespace

int main() {
  try {
    testIndexedAliasesAndSnapshots();
    testRecordLookupCostAndCorruption();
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
