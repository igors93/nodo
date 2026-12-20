#include "../common/AuthenticatedCheckpointFixture.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "core/Block.hpp"
#include "core/Blockchain.hpp"
#include "core/StatePruner.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "economics/MintRecord.hpp"
#include "economics/SupplyDelta.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <array>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

using namespace nodo;

template <class Action>
void expectFailure(Action action) {
  bool failed = false;
  try {
    action();
  } catch (const std::exception &) {
    failed = true;
  }
  assert(failed);
}

std::filesystem::path makeTempStoreDir(const std::string &tag) {
  const auto suffix =
      std::chrono::steady_clock::now().time_since_epoch().count();
  const auto dir = std::filesystem::temp_directory_path() /
                   ("nodo-persistent-chain-store-test-" + tag + "-" +
                    std::to_string(suffix));
  std::filesystem::create_directories(dir);
  return dir;
}

core::Block makeChainBlock(std::uint64_t height,
                           const crypto::Hash256 &parentHash,
                           std::int64_t timestamp) {
  const crypto::Hash256 stateRoot =
      crypto::sha256("state-root-" + std::to_string(height));
  const crypto::Hash256 receiptsRoot =
      crypto::sha256("receipts-root-" + std::to_string(height));
  const economics::MintRecord mint(
      crypto::sha256("mint-" + std::to_string(height)),
      crypto::sha256("auth-" + std::to_string(height)),
      "validator-1",
      utils::Amount::fromRawUnits(100),
      economics::MintReason::GENESIS_ALLOCATION,
      1,
      height,
      crypto::sha256("src-" + std::to_string(height)),
      timestamp);
  const std::vector<core::LedgerRecord> records = {
      core::LedgerRecord::fromMintRecord(mint, timestamp)};
  if (height == 0) {
    return core::Block::createGenesisBlock(records, timestamp, stateRoot);
  }
  return core::Block(height, core::BlockParent::block(parentHash), records,
                     timestamp, stateRoot, receiptsRoot);
}

void testBlocksHeightAndHashIndexWithResizeAndReopen() {
  using Store = storage::PersistentChainStore;
  const auto dir = makeTempStoreDir("blocks-resize");
  constexpr std::uint64_t kCount = 2600; // Forces hash table resize 4096 -> 8192
  std::vector<crypto::Hash256> hashes, ids;
  hashes.reserve(kCount);
  ids.reserve(kCount);

  // Open a new view with both caches disabled. Measure probes and decoded
  // bodies, so OS file caching and machine speed cannot disguise a scan.
  const auto checkColdLookups = [&](std::uint64_t count) {
    auto reader = std::make_shared<Store>(dir, false);
    assert(reader->usedCleanOpen() && reader->openingReadCount() < 64);
    const auto chain = core::Blockchain::openFromBackingStore(reader, count - 1, 0, 0);
    assert(chain);
    const auto height = count / 2;
    const auto before = reader->lookupStats();
    const auto block = chain->blockByHash(hashes[height]);
    const auto byHash = reader->lookupStats();
    const auto found = chain->recordById(ids[height]);
    const auto byId = reader->lookupStats();
    assert(block && block->index() == height && found && found->height == height &&
           found->index == 0 && found->record().id() == ids[height]);
    assert(byHash.blockReads == before.blockReads + 1 &&
           byId.blockReads == byHash.blockReads + 1);
    assert(byHash.hashProbes > before.hashProbes && byHash.hashProbes - before.hashProbes <= 64);
    assert(byId.recordProbes > byHash.recordProbes && byId.recordProbes - byHash.recordProbes <= 64);
    const auto missing = crypto::sha256("not-in-retained-history");
    assert(!chain->blockByHash(missing) && !chain->recordById(missing));
    const auto after = reader->lookupStats();
    assert(after.blockReads == byId.blockReads);
    assert(after.hashProbes > byId.hashProbes && after.hashProbes - byId.hashProbes <= 64);
    assert(after.recordProbes > byId.recordProbes && after.recordProbes - byId.recordProbes <= 64);
    // A caller can classify known but hidden IDs without loading the body.
    assert(chain->indexedBlockHeight(hashes[height]) == height);
    assert(!chain->indexedRecordLocation(ids[height], false, height + 1));
    assert(chain->indexedRecordLocation(ids[height], false)->height == height);
    assert(!chain->indexedBlockHeight(missing) && !chain->indexedRecordLocation(missing));
    assert(reader->lookupStats().blockReads == after.blockReads);
    std::cout << count << " retained blocks used " << byHash.hashProbes - before.hashProbes
              << " hash probes and " << byId.recordProbes - byHash.recordProbes
              << " record probes for cold hits, " << after.hashProbes - byId.hashProbes
              << " and " << after.recordProbes - byId.recordProbes << " for misses.\n";
  };

  {
    storage::PersistentChainStore store(dir, /*durableSync=*/false);
    crypto::Hash256 parentHash = crypto::Hash256::zero();
    std::vector<core::Block> batch;
    batch.reserve(128);
    for (std::uint64_t h = 0; h < kCount; ++h) {
      const core::Block block =
          makeChainBlock(h, parentHash, 1700000000 + static_cast<std::int64_t>(h));
      hashes.push_back(block.hash());
      ids.push_back(block.records().front().id());
      parentHash = block.hash();
      if (h == 128) {
        // The height and block hash have already been written when the
        // first record-table resize fails. Retry through the bulk path.
        static bool interrupted;
        interrupted = false;
        storage::AtomicFile::setFaultHookForTesting([](std::string_view step, const auto &path) {
          if (step == "store.sync" && path.filename() == "records.hashidx.tmp") {
            interrupted = true;
            throw std::runtime_error("Interrupted record index growth.");
          }
        });
        expectFailure([&] { store.putBlock(block); });
        storage::AtomicFile::setFaultHookForTesting(nullptr);
        assert(interrupted);
        expectFailure([&] { store.sync(); });
        assert(!std::filesystem::exists(dir / "indices.clean"));
        store.putBlocks({block});
        assert((store.findRecordLocation(ids[h]) == core::RecordLocation{h, 0}));
        assert(store.verifyLookupIndexes());
      }
      batch.push_back(block);
      const auto count = h + 1;
      if (count == 8 || count % 128 == 0 || count == kCount) {
        if (h == 2047) {
          // Roll back across the 4096 -> 8192 resize while a second runtime
          // still has the old probe mask and logical prefix.
          store.sync();
          storage::PersistentChainStore other(dir);
          const auto oldHeight = h - batch.size();
          const auto undo = storage::PersistentChainStore::captureAppendUndo(dir, oldHeight);
          store.putBlocks(batch);
          assert(store.blockHashIndexBucketCount() == 8192);
          assert(other.findBlockHeightByHash(hashes[oldHeight]) == oldHeight);
          assert(!other.findBlockHeightByHash(hashes[h]) && !other.findRecordLocation(ids[h]));
          store.rollbackAppend(oldHeight, undo);
          assert(store.blockHashIndexBucketCount() == other.blockHashIndexBucketCount());
          assert(other.findBlockHeightByHash(hashes[oldHeight]) == oldHeight);
          assert(!other.findBlockHeightByHash(hashes[h]));
          assert((other.findRecordLocation(ids[oldHeight]) == core::RecordLocation{oldHeight, 0}));
          assert(!store.findRecordLocation(ids[h]) && !other.findRecordLocation(ids[h]));
          assert(store.highestStoredBlockHeight() == oldHeight);
          store.setDurableSync(false);
          // A second writer holding the same committed tip can audit and
          // change the layout. The original writer must use the new mask.
          other.rebuildLookupIndexes();
          assert(other.blockHashIndexBucketCount() > store.blockHashIndexBucketCount());
          assert(store.verifyLookupIndexes());
        }
        store.putBlocks(batch);
        batch.clear();
        if (count == 8 || count == 128 || count == 1024 || count == kCount) {
          store.sync();
          checkColdLookups(count);
        }
      }
    }
    store.setDurableSync(true);
    store.sync();
    assert(store.storedBlockCount() == kCount);
    assert(store.highestStoredBlockHeight() == kCount - 1);
    assert(store.blockHashIndexBucketCount() >= 8192);
  }

  // Reopen fresh instance and verify O(1) height and hash lookups across range.
  {
    storage::PersistentChainStore reopened(dir);
    assert(reopened.usedCleanOpen());
    assert(reopened.openingReadCount() < 64);
    assert(reopened.storedBlockCount() == kCount);
    assert(reopened.highestStoredBlockHeight() == kCount - 1);
    assert(reopened.blockHashIndexBucketCount() >= 8192);

    for (std::uint64_t h : std::array<std::uint64_t, 7>{
             0, 1, 17, 511, 1299, 2048, kCount - 1}) {
      const auto byHeight = reopened.loadBlockByHeight(h);
      assert(byHeight.has_value());
      assert(byHeight->index() == h);
      assert(byHeight->hash() == hashes[h]);

      const auto foundHeight = reopened.findBlockHeightByHash(hashes[h]);
      assert(foundHeight.has_value() && *foundHeight == h);
      const core::RecordLocation expected{h, 0};
      assert(reopened.findRecordLocation(ids[h], false) == expected);
      assert(reopened.findRecordLocation(byHeight->records()[0].sourceId()) == expected);
      assert(!reopened.findRecordLocation(byHeight->records()[0].sourceId(), false));
    }

    // Absent hash and out-of-range height return nullopt.
    assert(!reopened.loadBlockByHeight(kCount).has_value());
    assert(!reopened.findBlockHeightByHash(crypto::sha256("missing")).has_value());

    // Idempotent put succeeds; conflicting block at existing height throws.
    const auto b10 = reopened.loadBlockByHeight(10);
    assert(b10.has_value());
    reopened.putBlock(*b10);
    const core::Block draft(kCount, core::BlockParent::block(hashes.back()),
                            b10->records(), 1800000000);
    assert(!draft.isValid());
    expectFailure([&] { reopened.putBlock(draft); });
    assert(!reopened.findBlockHeightByHash(draft.hash()));
    assert(reopened.storedBlockCount() == kCount);

    const core::Block conflicting =
        makeChainBlock(10, hashes[9], 1800000000);
    assert(conflicting.hash() != hashes[10]);
    bool threwConflict = false;
    try {
      reopened.putBlock(conflicting);
    } catch (const std::runtime_error &) {
      threwConflict = true;
    }
    assert(threwConflict);

    // Truncate after height 100 and verify hash index purges truncated blocks.
    reopened.truncateBlocksAfterHeight(100);
    assert(reopened.storedBlockCount() == 101);
    assert(reopened.highestStoredBlockHeight() == 100);
    assert(reopened.loadBlockByHeight(100).has_value());
    assert(!reopened.loadBlockByHeight(101).has_value());
    assert(reopened.findBlockHeightByHash(hashes[100]) == 100);
    assert(!reopened.findBlockHeightByHash(hashes[101]).has_value());
    assert(!reopened.findBlockHeightByHash(hashes[kCount - 1]).has_value());
    assert((reopened.findRecordLocation(ids[100]) == core::RecordLocation{100, 0}));
    assert(!reopened.findRecordLocation(ids[101]) && !reopened.findRecordLocation(ids.back()));
    assert(reopened.verifyLookupIndexes());
  }

  std::filesystem::remove_all(dir);
}

void testSparseRecordAliasesAtMaximumHeight() {
  using Store = storage::PersistentChainStore;
  const auto dir = makeTempStoreDir("maximum-record-height");
  constexpr auto last = std::numeric_limits<std::uint64_t>::max();
  constexpr std::int64_t time = 1700000000;
  const auto key = crypto::KeyPair::createDeterministicEd25519KeyPair("store-transfer");
  const crypto::Ed25519SignatureProvider provider;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      {"recipient", utils::Amount::fromRawUnits(1000), utils::Amount::fromRawUnits(100),
       1, time}, crypto::Signer(key, provider), "indexed-localnet");
  const auto transfer = core::LedgerRecord::fromTransaction(
      tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
      time + 1);
  // A mint's source ID and the transaction ID deliberately coincide.
  // Proof queries must skip this alias even when backfilling older heights.
  const auto mint = core::LedgerRecord::fromMintRecord(
      economics::MintRecord(tx.id(), crypto::sha256("auth"), "validator-1",
                            utils::Amount::fromRawUnits(100),
                            economics::MintReason::GENESIS_ALLOCATION, 1, last - 3,
                            crypto::sha256("prior"), time), time);
  const auto state = crypto::sha256("state");
  const auto receipts = crypto::sha256("receipts");
  const core::Block first(last - 2, crypto::sha256("prior"), {mint}, time, state, receipts);
  const core::Block middle(last - 1, first.hash(), {mint, transfer, transfer},
                           time + 1, state, receipts);
  const core::Block tip(last, middle.hash(), {transfer, transfer}, time + 2, state, receipts);
  const auto check = [&](Store &store, core::RecordLocation proof) {
    const core::RecordLocation broad{last - 2, 0};
    assert(store.findRecordLocation(tx.id()) == broad);
    assert(store.findRecordLocation(mint.id(), false) == broad);
    assert(store.findRecordLocation(tx.id(), false) == proof);
    assert(store.findRecordLocation(transfer.id()) == proof);
    const core::RecordLocation finalMatch{last, 0};
    assert(store.findRecordLocation(tx.id(), false, last) == finalMatch);
    assert(store.findRecordLocation(tx.id(), true, last) == finalMatch);
    assert(store.findRecordLocation(tx.id(), false, last - 1) == proof);
    assert((store.findRecordLocation(tx.id(), true, last - 1) ==
            core::RecordLocation{proof.height, 0}));
    assert(!store.findRecordLocation(mint.id(), true, last));
    assert(store.findBlockHeightByHash(tip.hash()) == last);
    assert(store.loadBlockByHeight(last)->hash() == tip.hash());
    assert(store.verifyLookupIndexes());
  };
  {
    Store store(dir, false);
    store.putBlocks({first, tip});
    store.sync();
    assert(!store.loadBlockByHeight(last - 1));
    check(store, {last, 0});
  }
  {
    Store reopened(dir, false);
    assert(!reopened.usedCleanOpen() && reopened.storedBlockCount() == 2);
    check(reopened, {last, 0});
    reopened.rebuildLookupIndexes();
    check(reopened, {last, 0});
    reopened.putBlock(middle);
    reopened.putBlock(middle);
    check(reopened, {last - 1, 1});
    reopened.sync();
  }
  {
    Store audit(dir, false, Store::OpenMode::FULL_SCAN);
    check(audit, {last - 1, 1});
    audit.truncateBlocksAfterHeight(last - 2);
    assert(audit.findRecordLocation(tx.id()) && !audit.findRecordLocation(tx.id(), false));
    assert(!audit.findRecordLocation(transfer.id()) && !audit.findBlockHeightByHash(tip.hash()));
    audit.clearBlocks();
    assert(!audit.findRecordLocation(tx.id()) && audit.verifyLookupIndexes());
  }
  std::filesystem::remove_all(dir);
}

void testRetentionRangesAcrossRebuildAndRollback() {
  using Store = storage::PersistentChainStore;
  using Location = core::RecordLocation;
  const auto dir = makeTempStoreDir("retention-ranges");
  const auto path = dir / "records.hashidx";
  constexpr std::int64_t start = 1700000000;
  const auto genesis = makeChainBlock(0, {}, start);
  const auto record = genesis.records().front();
  const auto id = record.id();
  const auto body = [&](std::uint64_t height, const crypto::Hash256 &parent) {
    return core::Block(height, parent, {record, record}, start + height,
                       crypto::sha256("state"), crypto::sha256("receipts"));
  };
  constexpr std::uint64_t tip = 256;
  const auto check = [&](const Store &store) {
    for (std::uint64_t floor : {0U, 1U, 127U, 128U, 255U, 256U}) {
      const auto before = store.lookupStats();
      assert((store.findRecordLocation(id, false, floor) == Location{floor, 0}));
      const auto after = store.lookupStats();
      assert(after.blockReads == before.blockReads &&
             after.recordProbes - before.recordProbes < 64);
      assert((store.findRecordLocation(record.sourceId(), true, floor) == Location{floor, 0}));
      assert(!store.findRecordLocation(record.sourceId(), false, floor));
    }
    assert(!store.findRecordLocation(id, true, tip + 1) && store.verifyLookupIndexes());
  };
  {
    auto writer = std::make_shared<Store>(dir, false);
    std::vector<core::Block> batch{genesis};
    for (std::uint64_t h = 1; h <= tip; ++h) batch.push_back(body(h, batch.back().hash()));
    writer->putBlocks(batch);
    writer->sync();
    check(*writer);
    const auto old = core::Blockchain::openFromBackingStore(writer, tip, 0, 0);
    assert(old);
    const auto undo = Store::captureAppendUndo(dir, tip);
    const auto appended = body(tip + 1, old->tipHash());
    writer->putBlock(appended);
    assert(!old->indexedBlockHeight(appended.hash()) &&
           !old->indexedRecordLocation(id, false, tip + 1));
    assert((writer->findRecordLocation(id, false, tip + 1) == Location{tip + 1, 0}));
    writer->rollbackAppend(tip, undo);
    assert(!writer->findBlockHeightByHash(appended.hash()));
    check(*writer);
    // An old append journal stores the physical tables' frontiers and
    // the hash layout, never pointers into a particular record table.
    // Retry rollback with either derived table missing or obsolete.
    for (bool obsolete : {false, true}) {
      writer->putBlock(appended);
      writer->sync();
      assert(std::filesystem::remove(dir / "blocks.hashidx"));
      if (obsolete) {
        std::ofstream(path, std::ios::binary | std::ios::trunc) << "NODTXI01";
      } else {
        assert(std::filesystem::remove(path));
      }
      writer->rollbackAppend(tip, undo);
      Store::restoreAppendUndo(dir, tip, undo);
      assert(Store::captureAppendUndo(dir, tip) == undo);
      assert(!writer->findBlockHeightByHash(appended.hash()) &&
             !old->indexedRecordLocation(id, false, tip + 1));
      check(*writer);
    }
  }
  {
    // An old, first-only lookup table must be discarded on open.
    std::ofstream(path, std::ios::binary | std::ios::trunc) << "NODTXI01";
    Store migrated(dir, false);
    assert(migrated.lookupIndexesRebuilt());
    check(migrated);
    migrated.sync();
  }
  {
    Store reader(dir, false);
    // Corrupt a later occurrence while retaining a valid rank zero. A
    // damaged window lookup must never look like an excluded occurrence.
    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    const std::string bytes(std::istreambuf_iterator<char>(file), {});
    std::size_t damaged = 0;
    for (auto pos = bytes.find(reinterpret_cast<const char *>(id.data()), 0, id.SIZE);
         pos != std::string::npos;
         pos = bytes.find(reinterpret_cast<const char *>(id.data()), pos + id.SIZE, id.SIZE)) {
      // Nonzero rank, stored little endian at offset 56 of NODTXI02.
      if (bytes.at(pos + 56) || bytes.at(pos + 57)) {
        file.seekp(static_cast<std::streamoff>(pos));
        file.put(static_cast<char>(bytes[pos] ^ 1));
        ++damaged;
      }
    }
    file.close();
    assert(file.good() && damaged == 2 * tip);
    expectFailure([&] { (void)reader.findRecordLocation(id, true, 127); });
    assert(!reader.verifyLookupIndexes());
  }
  {
    Store recovered(dir, false, Store::OpenMode::FULL_SCAN);
    assert(recovered.lookupIndexesRebuilt());
    check(recovered);
  }
  std::filesystem::remove_all(dir);
}

void testBoundedCleanOpenAndFallback() {
  using Store = storage::PersistentChainStore;
  const auto dir = makeTempStoreDir("clean-open");
  const auto marker = dir / "indices.clean";
  const auto roots = dir / "stateroots.hidx";
  std::uint64_t openedReads = 0;
  crypto::Hash256 parent;
  // Count physical read calls rather than timing OS cache hits. The same
  // tables at 16 and 512 entries require a constant number of edge checks.
  for (const auto count : {16U, 512U}) {
    {
      Store store(dir, false);
      const auto base = store.storedBlockCount();
      for (auto h = base; h < count; ++h) {
        const auto block = makeChainBlock(h, parent, 1700000000 + h);
        store.putBlock(block);
        store.putStateRoot(h, *block.stateRoot());
        parent = block.hash();
        assert(!std::filesystem::exists(marker));
      }
      store.sync();
    }
    {
      Store store(dir, false);
      assert(store.usedCleanOpen());
      assert(store.openingReadCount() > 0 && store.openingReadCount() < 64);
      if (openedReads) {
        // Hash collisions may require a few additional probe reads.
        assert(store.openingReadCount() <= openedReads + 16);
      }
      openedReads = store.openingReadCount();
      assert(store.loadBlockByHeight(count / 2)->stateRoot() ==
             store.loadStateRoot(count / 2));
      store.recoverToCommittedHeight(count - 1);
    }
  }
  {
    Store audit(dir, false, Store::OpenMode::FULL_SCAN);
    assert(!audit.usedCleanOpen() && audit.openingReadCount() >= 1024);
    audit.sync();
  }
  // Unreadable summary data must fall back to scanning the tables.
  {
    std::ofstream(marker, std::ios::binary | std::ios::trunc) << "partial";
    Store store(dir, false);
    assert(!store.usedCleanOpen() && store.openingReadCount() >= 1024);
    store.sync();
  }
  {
    Store writer(dir, false);
    assert(writer.usedCleanOpen());
    writer.putStateRoot(512, crypto::sha256("next"));
    assert(!std::filesystem::exists(marker));
    // Simulate a process that closed its handles before the next barrier.
  }
  {
    Store recovered(dir, false);
    assert(!recovered.usedCleanOpen());
    assert(recovered.highestStoredStateRootHeight() == 512);
    recovered.recoverToCommittedHeight(511);
  }
  {
    Store clean(dir);
    assert(clean.usedCleanOpen());
    // Damage a cold slot after open. Reads still verify each index entry.
    std::fstream file(roots, std::ios::binary | std::ios::in | std::ios::out);
    file.seekp(24 + 160 * 48 + 8);
    file.write("corrupt", 7);
    file.close();
    expectFailure([&] { (void)clean.loadStateRoot(160); });
  }
  std::filesystem::last_write_time(
      roots, std::filesystem::last_write_time(roots) - std::chrono::seconds(3));
  expectFailure([&] { Store invalid(dir); });
  std::filesystem::remove_all(dir);
}

void testLookupIndexRepairAndInterruptedPublication() {
  using Store = storage::PersistentChainStore;
  using storage::AtomicFile;
  const auto dir = makeTempStoreDir("lookup-repair");
  const auto genesis = makeChainBlock(0, {}, 1700000000);
  const auto middle = makeChainBlock(1, genesis.hash(), 1700000001);
  const auto tip = makeChainBlock(2, middle.hash(), 1700000002);
  const auto &record = middle.records().front();
  const auto check = [&](Store &store) {
    const core::RecordLocation expected{1, 0};
    assert(store.verifyLookupIndexes());
    assert(store.findBlockHeightByHash(middle.hash()) == 1);
    assert(store.findRecordLocation(record.id(), false) == expected);
    assert(store.findRecordLocation(record.sourceId()) == expected);
    assert(store.loadBlockByHeight(1)->encode() == middle.encode());
  };
  {
    Store store(dir, false);
    store.putBlocks({genesis, middle, tip});
    store.sync();
  }
  for (const auto *name : {"blocks.hashidx", "records.hashidx"}) {
    const auto path = dir / name;
    const bool byHash = path.filename() == "blocks.hashidx";
    const auto &key = byHash ? middle.hash() : record.id();
    const auto damage = [&](Store &store) {
      // Flip one byte of an occupied interior key, leaving file size,
      // directory counts and tip checks intact.
      std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
      const std::string bytes(std::istreambuf_iterator<char>(file), {});
      const auto offset = bytes.find(reinterpret_cast<const char *>(key.data()), 0, key.SIZE);
      assert(offset != std::string::npos);
      file.seekp(static_cast<std::streamoff>(offset));
      file.put(static_cast<char>(bytes[offset] ^ 0x55));
      file.close();
      assert(file.good());
      expectFailure([&] {
        if (byHash) (void)store.findBlockHeightByHash(key);
        else (void)store.findRecordLocation(key);
      });
      assert(!store.verifyLookupIndexes());
    };

    {
      Store reader(dir, false);
      std::filesystem::remove(path);
      assert(!reader.verifyLookupIndexes());
    }
    {
      Store recovered(dir, false);
      assert(!recovered.usedCleanOpen() && recovered.lookupIndexesRebuilt());
      check(recovered);
      recovered.sync();
      damage(recovered);
      recovered.rebuildLookupIndexes();
      check(recovered);
    }

    // Before the rename, a retry must discard the private file and rebuild
    // the damaged table. After it, the published replacement must be valid.
    for (const bool published : {false, true}) {
      {
        Store writer(dir, false);
        damage(writer);
        static std::filesystem::path target;
        static std::string_view boundary;
        static bool interrupted;
        target = published ? path : dir / (std::string(name) + ".tmp");
        boundary = published ? "store.rename" : "store.sync";
        interrupted = false;
        AtomicFile::setFaultHookForTesting([](std::string_view step, const auto &file) {
          if (step == boundary && file == target) {
            interrupted = true;
            throw std::runtime_error("interrupted index publication");
          }
        });
        expectFailure([&] { writer.rebuildLookupIndexes(); });
        AtomicFile::setFaultHookForTesting(nullptr);
        assert(interrupted && !std::filesystem::exists(dir / "indices.clean"));
      }
      Store reopened(dir, false, Store::OpenMode::FULL_SCAN);
      assert(reopened.lookupIndexesRebuilt() == !published);
      check(reopened);
      reopened.sync();
    }
  }
  std::filesystem::remove_all(dir);
}

void testCorruptionDetection() {
  const auto dir = makeTempStoreDir("corruption");
  {
    storage::PersistentChainStore store(dir);
    const core::Block genesis = makeChainBlock(0, crypto::Hash256::zero(), 1700000000);
    const core::Block b1 = makeChainBlock(1, genesis.hash(), 1700000005);
    store.putBlocks({genesis, b1});
  }

  // Flip a byte at the end of blocks.dat (inside block 1 payload).
  {
    const auto dataPath = dir / "blocks.dat";
    std::fstream f(dataPath, std::ios::in | std::ios::out | std::ios::binary);
    assert(f.good());
    f.seekg(-1, std::ios::end);
    char byte = 0;
    f.read(&byte, 1);
    byte ^= 0x55;
    f.seekp(-1, std::ios::end);
    f.write(&byte, 1);
    f.flush();
  }

  {
    storage::PersistentChainStore reopened(dir);
    // Block 0 is still intact.
    assert(reopened.loadBlockByHeight(0).has_value());
    // Block 1 fails SHA-256 verification.
    bool threwCorrupt = false;
    try {
      (void)reopened.loadBlockByHeight(1);
    } catch (const std::runtime_error &) {
      threwCorrupt = true;
    }
    assert(threwCorrupt);
    const auto genesis = makeChainBlock(0, crypto::Hash256::zero(), 1700000000);
    const auto b1 = makeChainBlock(1, genesis.hash(), 1700000005);
    expectFailure([&] { reopened.putBlock(b1); });
    assert(!reopened.verifyLookupIndexes());
    expectFailure([&] { reopened.rebuildLookupIndexes(); });
    assert(!std::filesystem::exists(dir / "indices.clean"));
  }
  std::filesystem::remove(dir / "records.hashidx");
  expectFailure([&] { storage::PersistentChainStore invalid(dir); });
  assert(!std::filesystem::exists(dir / "records.hashidx"));

  std::filesystem::remove_all(dir);
}

void testRejectNoncanonicalBlockFrames() {
  using Store = storage::PersistentChainStore;
  const auto first = makeChainBlock(0, crypto::Hash256::zero(), 1700000000);
  const auto middle = makeChainBlock(1, first.hash(), 1700000001);
  const auto last = makeChainBlock(2, middle.hash(), 1700000002);
  constexpr std::streamoff firstFrame = 16;
  constexpr std::streamoff frameHeader = 56;
  const std::streamoff middleFrame = firstFrame + frameHeader + first.encode().size();

  // Exercise both the retired snapshot frame kind (2) and an unknown kind.
  for (const auto kind : {2, 255}) {
    for (const auto frame : {firstFrame, middleFrame}) {
      const auto dir = makeTempStoreDir("bad-kind");
      const auto data = dir / "blocks.dat";
      {
        Store store(dir, false);
        store.putBlocks({first, middle, last});
        store.sync();
      }
      const auto stamp = std::filesystem::last_write_time(data);
      {
        std::fstream file(data, std::ios::binary | std::ios::in | std::ios::out);
        file.seekp(frame + 4);
        file.put(static_cast<char>(kind));
        file.close();
        assert(file.good());
      }
      // Preserve clean-marker metadata to exercise the bounded read path.
      std::filesystem::last_write_time(data, stamp);
      if (frame == firstFrame) {
        expectFailure([&] { Store invalid(dir, false); });
      } else {
        Store store(dir, false);
        assert(store.usedCleanOpen());
        expectFailure([&] { (void)store.loadBlockByHeight(1); });
        expectFailure([&] { (void)store.findBlockHeightByHash(middle.hash()); });
      }
      expectFailure([&] { Store invalid(dir, false, Store::OpenMode::FULL_SCAN); });
      std::filesystem::remove_all(dir);
    }
  }
}

void testInterruptedWriteAndInvalidIndexes() {
  const auto dir = makeTempStoreDir("interrupted");
  const auto genesis = makeChainBlock(0, crypto::Hash256::zero(), 1700000000);
  const auto b1 = makeChainBlock(1, genesis.hash(), 1700000005);
  const auto data = dir / "blocks.dat";
  const auto heights = dir / "blocks.hidx";
  const auto hashes = dir / "blocks.hashidx";
  const auto roots = dir / "stateroots.hidx";
  {
    storage::PersistentChainStore store(dir, false);
    store.putBlocks({genesis, b1});
    store.putStateRoot(0, *genesis.stateRoot());
    store.putStateRoot(1, *b1.stateRoot());
    store.sync();
  }
  const auto expectedData = std::filesystem::file_size(data);
  const auto expectedIndex = std::filesystem::file_size(heights);
  {
    std::ofstream(data, std::ios::binary | std::ios::app) << "partial data";
    std::ofstream(heights, std::ios::binary | std::ios::app) << "partial slot";
    // A zeroed bucket array with an intact header must be rebuilt.
    const auto bytes = std::filesystem::file_size(hashes);
    std::filesystem::resize_file(hashes, 32);
    std::filesystem::resize_file(hashes, bytes);
  }
  {
    storage::PersistentChainStore store(dir);
    assert(std::filesystem::file_size(data) == expectedData);
    assert(std::filesystem::file_size(heights) == expectedIndex);
    assert(store.findBlockHeightByHash(genesis.hash()) == 0);
    assert(store.findBlockHeightByHash(b1.hash()) == 1);
    assert(store.storedBlockCount() == 2);
    // Multiplication by the slot width would wrap these lookups to height 0.
    constexpr auto large = std::uint64_t{1} << 62;
    assert(!store.loadStateRoot(large));
    assert(!store.loadBlockByHeight(large));
    expectFailure([&] { store.putStateRoot(large, *b1.stateRoot()); });
    assert(store.loadStateRoot(0) == genesis.stateRoot());
    store.recoverToCommittedHeight(std::numeric_limits<std::uint64_t>::max());
    assert(store.storedStateRootCount() == 2);
    assert(store.loadStateRoot(1) == b1.stateRoot());
  }
  // An occupied slot with a damaged presence flag is never a writable hole.
  {
    std::fstream index(roots, std::ios::binary | std::ios::in | std::ios::out);
    index.seekp(24);
    index.put(0);
  }
  expectFailure([&] { storage::PersistentChainStore invalid(dir); });
  assert(std::filesystem::file_size(data) == expectedData);
  std::filesystem::remove_all(dir);
}

void testFinalityValidatorSetsStateRootsSupplyAndRecovery() {
  const auto dir = makeTempStoreDir("all-tables");
  const crypto::Bls12381SignatureProvider provider;
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const auto valKey =
      crypto::KeyPair::createDeterministicBls12381KeyPair("store-test-val");
  const crypto::Signer signer(valKey, provider);

  std::vector<crypto::Hash256> roots;
  {
    storage::PersistentChainStore store(dir, /*durableSync=*/false);
    const core::Block genesis = makeChainBlock(0, crypto::Hash256::zero(), 1700000000);
    store.putBlock(genesis);

    const std::string valAddr =
        crypto::AddressDerivation::deriveFromPublicKey(valKey.publicKey()).value();
    auto makeValReg = [&](std::uint64_t stake, const std::string &meta) {
      core::ValidatorRegistrationRecord rec(valAddr, valKey, 1, meta, 1700000000);
      core::ValidatorRegistryEntry entry(
          rec, core::ValidatorRegistrationStatus::ACTIVE, 1700000000, stake, 0,
          0, valAddr);
      core::ValidatorRegistry reg;
      assert(reg.restoreEntry(entry));
      return reg;
    };

    // Insert a middle epoch last to exercise crash-safe index backfilling.
    for (std::uint64_t epoch = 0; epoch < 120; ++epoch) {
      if (epoch == 55) {
        continue;
      }
      core::ValidatorRegistry reg =
          makeValReg(1000000 + epoch * 1000, "v-" + std::to_string(epoch));
      store.putValidatorSetChange(epoch * 100 + 1, reg);
    }
    store.putValidatorSetChange(5501, makeValReg(1000000 + 55 * 1000, "v-55"));

    core::ValidatorRegistry activeSet = makeValReg(1000000, "v-0");

    crypto::Hash256 parent = genesis.hash();
    utils::Amount supply = utils::Amount::fromRawUnits(100000000);
    for (std::uint64_t h = 1; h <= 40; ++h) {
      const core::Block b =
          makeChainBlock(h, parent, 1700000000 + static_cast<std::int64_t>(h) * 5);
      parent = b.hash();
      store.putBlock(b);
      const auto vote = consensus::ValidatorVoteBuilder::buildPrecommit(
          activeSet, b, 1, b.timestamp() + 1, signer);
      const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
          h, b.hash(), b.previousHash(), 1, {vote}, activeSet, policy, provider,
          2, 3);
      assert(qc.certified());
      const consensus::FinalizedBlockRecord rec(h, b.hash(), b.previousHash(),
                                                1, b.timestamp() + 2,
                                                qc.certificate());
      store.putFinalizationRecord(rec);
      store.putStateRoot(h, *b.stateRoot());
      if (h == 1) {
        store.putFinalizationRecord(rec);
        store.putStateRoot(h, *b.stateRoot());
        const consensus::FinalizedBlockRecord conflicting(
            h, b.hash(), b.previousHash(), 1, b.timestamp() + 3, qc.certificate());
        expectFailure([&] { store.putFinalizationRecord(conflicting); });
        expectFailure([&] { store.putStateRoot(h, crypto::sha256("other")); });
        assert(store.loadFinalizationRecord(h)->encode() == rec.encode());
        assert(store.loadStateRoot(h) == b.stateRoot());
      }
      roots.push_back(*b.stateRoot());
      store.putSupplyDelta(
          economics::SupplyDelta::noOp(h, b.hash(), 0, supply));
    }
    store.setDurableSync(true);
    store.sync();
  }

  // Reopen, verify binary search on validator sets, streaming supply deltas,
  // and crash recovery truncation to height 20.
  {
    storage::PersistentChainStore reopened(dir);
    assert(reopened.usedCleanOpen() && reopened.openingReadCount() < 64);
    assert(reopened.storedBlockCount() == 41);
    assert(reopened.storedFinalizationRecordCount() == 40);
    assert(reopened.highestStoredFinalizationHeight() == 40);
    assert(reopened.storedValidatorSetChangeCount() == 120);
    assert(reopened.storedStateRootCount() == 40);
    assert(reopened.storedSupplyDeltaCount() == 40);
    assert(reopened.highestStoredStateRootHeight() == 40);
    assert(reopened.highestStoredSupplyHeight() == 40);
    assert(reopened.storedValidatorSetChangeCountThrough(0) == 0);
    assert(reopened.storedValidatorSetChangeCountThrough(5500) == 55);
    assert(reopened.storedValidatorSetChangeCountThrough(5501) == 56);
    assert(reopened.storedValidatorSetChangeCountThrough(12001) == 120);
    assert(reopened.storedValidatorSetChangeOffsetGcd() == 100);

    assert(reopened.findFloorValidatorSetChangeHeight(1) == 1);
    assert(reopened.findFloorValidatorSetChangeHeight(100) == 1);
    assert(reopened.findFloorValidatorSetChangeHeight(101) == 101);
    assert(reopened.findFloorValidatorSetChangeHeight(5550) == 5501);
    assert(reopened.findNextValidatorSetChangeHeight(5501) == 5601);
    const auto set5501 = reopened.loadValidatorSetChange(5501);
    assert(set5501.has_value());
    assert(set5501->totalConsensusWeight() ==
           core::ValidatorRegistry::consensusWeightFromStake(1000000 +
                                                             55 * 1000));

    std::uint64_t streamed = 0;
    reopened.forEachSupplyDelta([&](const economics::SupplyDelta &delta) {
      ++streamed;
      assert(delta.blockHeight() == streamed);
      assert(reopened.loadSupplyDelta(streamed)->encode() == delta.encode());
      return true;
    });
    assert(streamed == 40);
    assert(!reopened.forEachSupplyDelta([](const auto &) { return false; }));
    expectFailure([&] {
      reopened.forEachSupplyDelta([](const auto &) -> bool {
        throw std::runtime_error("stop the scan");
      });
    });
    assert(reopened.loadSupplyDelta(1));
    constexpr auto large = (std::uint64_t{1} << 62) + 1;
    assert(!reopened.loadFinalizationRecord(large));
    assert(!reopened.hasFinalizationRecord(large));
    assert(!reopened.loadSupplyDelta(large));

    // Recover back to committed height 20.
    const auto oldBlocks = std::filesystem::file_size(dir / "blocks.dat");
    const auto oldFinality = std::filesystem::file_size(dir / "finality.dat");
    const auto oldSupply = std::filesystem::file_size(dir / "supply.dat");
    const auto oldSets = std::filesystem::file_size(dir / "valsets.dat");
    reopened.recoverToCommittedHeight(20);
    assert(std::filesystem::file_size(dir / "blocks.dat") < oldBlocks);
    assert(std::filesystem::file_size(dir / "finality.dat") < oldFinality);
    assert(std::filesystem::file_size(dir / "supply.dat") < oldSupply);
    assert(std::filesystem::file_size(dir / "valsets.dat") < oldSets);
    assert(reopened.loadFinalizationRecord(20)->blockIndex() == 20);
    assert(reopened.loadSupplyDelta(20)->blockHeight() == 20);
    assert(reopened.loadValidatorSetChange(1));
    assert(reopened.storedBlockCount() == 21);
    assert(reopened.highestStoredBlockHeight() == 20);
    assert(reopened.storedFinalizationRecordCount() == 20);
    assert(reopened.highestStoredFinalizationHeight() == 20);
    assert(reopened.storedStateRootCount() == 20);
    assert(reopened.storedSupplyDeltaCount() == 20);
    assert(reopened.storedValidatorSetChangeCount() == 1); // Only height 1 <= 21
    assert(reopened.storedValidatorSetChangeOffsetGcd() == 0);
    assert(reopened.highestStoredStateRootHeight() == 20);
    assert(reopened.highestStoredSupplyHeight() == 20);
    assert(reopened.loadStateRoot(20) == roots[19]);
    assert(!reopened.loadStateRoot(21).has_value());
    assert(!reopened.loadFinalizationRecord(21).has_value());
    assert(!reopened.loadSupplyDelta(21).has_value());
  }

  {
    storage::PersistentChainStore store(dir);
    store.clearAll();
    assert(store.storedBlockCount() == 0 && !store.lowestStoredBlockHeight());
    assert(!store.highestStoredBlockHeight() && !store.loadBlockByHeight(0));
  }

  std::filesystem::remove_all(dir);
}

void testCheckpointIndexReopenAndRecovery() {
  const auto dir = makeTempStoreDir("checkpoint");
  constexpr auto base = 96 * node::NODO_VALIDATOR_EPOCH_BLOCKS + 40;
  const auto anchor = test::authenticatedHeader(base);
  const auto first = makeChainBlock(base + 1, anchor.hash(), anchor.timestamp() + 1);
  const auto second = makeChainBlock(base + 2, first.hash(), anchor.timestamp() + 2);
  {
    auto store = std::make_shared<storage::PersistentChainStore>(dir, false);
    auto chain = core::Blockchain::fromCheckpoint(anchor);
    chain.attachBackingStore(store, 0, 0);
    chain.flushToBackingStore();
    store->putStateRoot(base, anchor.stateRoot());
    store->sync();
    assert(!store->storedBlockCount() && !store->lowestStoredBlockHeight());
    assert(!store->highestStoredBlockHeight() && !store->loadBlockByHeight(base));
    assert(!store->findBlockHeightByHash(anchor.hash()));
  }
  {
    storage::PersistentChainStore store(dir, false);
    assert(store.usedCleanOpen() && store.storedBlockCount() == 0);
    assert(!store.findBlockHeightByHash(anchor.hash()));
    store.putBlocks({first, second});
    store.putStateRoot(base + 1, *first.stateRoot());
    store.putStateRoot(base + 2, *second.stateRoot());
    store.setDurableSync(true);
    store.sync();
  }
  // A large boundary must not allocate a genesis-sized prefix of empty slots.
  assert(std::filesystem::file_size(dir / "blocks.hidx") < 1024);
  assert(std::filesystem::file_size(dir / "stateroots.hidx") < 1024);
  {
    auto store = std::make_shared<storage::PersistentChainStore>(dir);
    assert(store->usedCleanOpen());
    assert(store->storedBlockCount() == 2 && store->lowestStoredBlockHeight() == base + 1);
    assert(!store->loadBlockByHeight(base) && !store->findBlockHeightByHash(anchor.hash()));
    assert(store->highestStoredBlockHeight() == base + 2);
    assert(store->lowestStoredStateRootHeight() == base);
    assert(store->findBlockHeightByHash(first.hash()) == base + 1);
    assert(!store->loadBlockByHeight(1));
    assert(!core::Blockchain::openFromBackingStore(store, base + 2));
    const auto chain = core::Blockchain::openFromBackingStore(store, base + 2, 0, 0, anchor);
    assert(chain && chain->isValid() && chain->size() == 2 && chain->tipHeight() == base + 2);
    assert(chain->checkpointHeader() && chain->checkpointHeader()->timestamp() == anchor.timestamp());
    assert(chain->checkpointHeader()->checkpointId() == anchor.checkpointId());
    assert(!chain->blockByHash(anchor.hash()) && !chain->blockBodyByHash(anchor.hash()));
    assert(chain->hashAtHeight(base) == anchor.hash() && !chain->blockByHeight(base));
    assert(chain->blockByHeight(base + 1)->hash() == first.hash());
    const auto roots = core::StatePruner::openFromBackingStore(store, base + 2, 0, 0, base);
    assert(roots && roots->cachedWindowSize() == 1 && roots->prunedCount() == 2);
    assert(roots->loadHistoricalStateRoot(base) == anchor.stateRoot());
    assert(!roots->loadHistoricalStateRoot(base - 1));
    store->recoverToCommittedHeight(base);
  }
  {
    auto store = std::make_shared<storage::PersistentChainStore>(dir);
    assert(store->usedCleanOpen() && store->storedBlockCount() == 0);
    assert(!store->lowestStoredBlockHeight() && !store->highestStoredBlockHeight());
    assert(!store->loadBlockByHeight(base) && !store->findBlockHeightByHash(anchor.hash()));
    const auto chain = core::Blockchain::openFromBackingStore(store, base, 0, 0, anchor);
    assert(chain && chain->size() == 0 && chain->tipIsCheckpoint());
    assert(chain->tipHash() == anchor.hash() && chain->tipStateRoot() == anchor.stateRoot());
    expectFailure([&] { (void)chain->latestBlock(); });
    assert(chain && chain->isValid() && chain->tipHeight() == base);
    assert(!chain->firstAvailableBlockHeight() && !store->findBlockHeightByHash(first.hash()));
    assert(store->storedStateRootCount() == 1 && store->loadStateRoot(base) == anchor.stateRoot());
    assert(!core::Blockchain::openFromBackingStore(store, base + 1, 0, 0, anchor));
    store->putBlock(second);
    store->putStateRoot(base + 2, *second.stateRoot());
    assert(!core::Blockchain::openFromBackingStore(store, base + 2, 0, 0, anchor));
    assert(!core::StatePruner::openFromBackingStore(store, base + 2, 0, 0, base));
  }
  std::filesystem::remove_all(dir);
}

void testAppendUndoRepairsTornTablesAndCanBeRetried() {
  using Store = storage::PersistentChainStore;
  const auto dir = makeTempStoreDir("append-undo");
  constexpr std::uint64_t base = (std::uint64_t{1} << 57) + 8;
  const auto checkpoint = test::authenticatedHeader(8);
  const auto first = makeChainBlock(base + 1, checkpoint.hash(), checkpoint.timestamp() + 1);
  const auto last = makeChainBlock(base + 2, first.hash(), first.timestamp() + 1);
  const auto &validators = checkpoint.replayBase()->state().execution.validators;
  const crypto::Bls12381SignatureProvider provider;
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const crypto::Signer signer(key, provider);
  auto persist = [&](Store &store, const core::Block &block) {
    const auto h = block.index();
    const auto vote = consensus::ValidatorVoteBuilder::buildPrecommit(
        validators, block, 1, block.timestamp() + 1, signer);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        h, block.hash(), block.previousHash(), 1, {vote}, validators, policy, provider);
    assert(qc.certified());
    store.putBlock(block);
    store.putFinalizationRecord({h, block.hash(), block.previousHash(), 1,
                                 block.timestamp() + 2, qc.certificate()});
    store.putStateRoot(h, *block.stateRoot());
    store.putValidatorSetChange(h + 1, validators);
    store.putSupplyDelta(economics::SupplyDelta::noOp(
        h, block.hash(), 0, utils::Amount::fromRawUnits(1000000)));
  };

  // Even a first store open can be interrupted while creating a file.
  const auto empty = Store::captureAppendUndo(dir, base);
  std::ofstream(dir / "blocks.dat", std::ios::binary) << "torn";
  Store::restoreAppendUndo(dir, base, empty);
  Store store(dir, false);
  store.putStateRoot(base, checkpoint.stateRoot());
  store.putValidatorSetChange(base + 1, validators);
  store.sync();
  const auto atBase = Store::captureAppendUndo(dir, base);
  persist(store, first);
  store.sync();
  const auto atFirst = Store::captureAppendUndo(dir, first.index());
  const auto proof = store.loadFinalizationRecord(first.index())->encode();
  persist(store, last);
  store.sync();
  // An incomplete index slot or frame, a torn validator count and a damaged
  // derived hash table must be recoverable before any ordinary open.
  for (const auto *name : {"blocks.hidx", "blocks.dat", "finality.hidx",
                           "finality.dat", "stateroots.hidx", "supply.dat",
                           "supply.hidx", "valsets.idx", "valsets.dat"}) {
    const auto path = dir / name;
    std::filesystem::resize_file(path, std::filesystem::file_size(path) - 3);
  }
  {
    std::fstream damaged(dir / "valsets.idx", std::ios::in | std::ios::out | std::ios::binary);
    damaged.seekp(13);
    damaged << "invalid";
  }
  std::ofstream(dir / "blocks.hashidx", std::ios::binary) << "truncated";
  std::ofstream(dir / "records.hashidx", std::ios::binary) << "truncated";
  const auto brokenSize = std::filesystem::file_size(dir / "blocks.dat");
  expectFailure([&] { Store::restoreAppendUndo(dir, base, atFirst); });
  expectFailure([&] { Store::restoreAppendUndo(dir, first.index(), atFirst + "ff"); });
  auto damaged = atFirst;
  damaged[damaged.size() / 2] = damaged[damaged.size() / 2] == 'a' ? 'b' : 'a';
  expectFailure([&] { Store::restoreAppendUndo(dir, first.index(), damaged); });
  assert(std::filesystem::file_size(dir / "blocks.dat") == brokenSize);

  // Interrupt recovery itself after shrinking one file. A retry must finish
  // the remaining tables and refresh the already-open store's cursors.
  storage::AtomicFile::setFaultHookForTesting([](std::string_view step, const auto &path) {
    if (step == "store.truncate" && path.filename() == "finality.dat") {
      throw std::runtime_error("interrupted rollback");
    }
  });
  expectFailure([&] { store.rollbackAppend(first.index(), atFirst); });
  storage::AtomicFile::setFaultHookForTesting(nullptr);
#ifdef _WIN32
  // A reader denying FILE_SHARE_DELETE may stall rollback. Retain the
  // original name until a second attempt can publish the whole new table.
  const auto hashPath = dir / "blocks.hashidx";
  const auto reader = ::CreateFileW(hashPath.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                    OPEN_EXISTING, 0, nullptr);
  assert(reader != INVALID_HANDLE_VALUE);
  expectFailure([&] { store.rollbackAppend(first.index(), atFirst); });
  assert(std::filesystem::exists(hashPath));
  ::CloseHandle(reader);
#endif
  store.rollbackAppend(first.index(), atFirst);
  Store::restoreAppendUndo(dir, first.index(), atFirst);
  assert(Store::captureAppendUndo(dir, first.index()) == atFirst);
  assert(store.storedBlockCount() == 1 && store.storedFinalizationRecordCount() == 1);
  assert(store.loadFinalizationRecord(first.index())->encode() == proof);
  assert(!store.loadFinalizationRecord(last.index()));
  assert(store.findBlockHeightByHash(first.hash()) == first.index());
  assert(!store.findBlockHeightByHash(last.hash()));
  assert(store.findRecordLocation(first.records()[0].id()));
  assert(!store.findRecordLocation(last.records()[0].id()) && store.verifyLookupIndexes());
  assert(store.storedStateRootCount() == 2 && store.storedSupplyDeltaCount() == 1);
  assert(store.storedValidatorSetChangeCount() == 2);
  persist(store, last);
  store.sync();
  store.rollbackAppend(base, atBase);
  assert(Store::captureAppendUndo(dir, base) == atBase);
  assert(store.storedBlockCount() == 0 && store.storedFinalizationRecordCount() == 0);
  assert(!store.findRecordLocation(first.records()[0].id()) && store.verifyLookupIndexes());
  assert(store.loadStateRoot(base) == checkpoint.stateRoot());
  assert(store.storedValidatorSetChangeCount() == 1 && store.storedSupplyDeltaCount() == 0);
  std::filesystem::remove_all(dir);
}

#ifdef _WIN32
void testWindowsNativeTableDurabilityAndContention() {
  using Store = storage::PersistentChainStore;
  using storage::AtomicFile;
  const auto dir = makeTempStoreDir("windows-native");
  const auto data = dir / "blocks.dat";
  const auto index = dir / "blocks.hidx";
  const auto genesis = makeChainBlock(0, {}, 1700000000);
  const auto first = makeChainBlock(1, genesis.hash(), 1700000001);
  const auto second = makeChainBlock(2, first.hash(), 1700000002);
  const auto third = makeChainBlock(3, second.hash(), 1700000003);
  static HANDLE reader;
  static std::filesystem::path busy;
  static unsigned retries;
  static unsigned releaseOn;
  static unsigned dataBarriers;
  static OVERLAPPED range{};
  static bool locked;
  const auto observe = [](std::string_view step, const auto &path) {
    if (step == "store.sync" && path.filename() == "blocks.dat") ++dataBarriers;
    if (step != "windows.retry" || path != busy || ++retries != releaseOn) return;
    if (locked) {
      const auto unlocked = ::UnlockFileEx(reader, 0, 1, 0, &range);
      assert(unlocked);
      locked = false;
    }
    ::CloseHandle(reader);
    reader = INVALID_HANDLE_VALUE;
  };
  {
    Store store(dir, false);
    store.putBlock(genesis);
    store.sync();

    // Drop an incompatible reader during a bounded retry, without relying
    // on the scheduling of an arbitrary timer or another thread.
    busy = index;
    reader = ::CreateFileW(index.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    assert(reader != INVALID_HANDLE_VALUE);
    releaseOn = 2;
    AtomicFile::setFaultHookForTesting(observe);
    store.putBlock(first);
    assert(retries == 2 && reader == INVALID_HANDLE_VALUE && !dataBarriers);

    // A byte-range lock beyond EOF allows open but rejects the append.
    // Only the failed WriteFile may be retried.
    retries = 0;
    busy = data;
    reader = ::CreateFileW(data.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    assert(reader != INVALID_HANDLE_VALUE);
    range.Offset = static_cast<DWORD>(std::filesystem::file_size(data));
    locked = ::LockFileEx(reader, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                          0, 1, 0, &range) != FALSE;
    assert(locked);
    store.putBlock(second);
    assert(!locked && retries == 2 && reader == INVALID_HANDLE_VALUE);
    // The original writer stays open until its own FlushFileBuffers.
    reader = ::CreateFileW(data.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    assert(reader == INVALID_HANDLE_VALUE && ::GetLastError() == ERROR_SHARING_VIOLATION);
    store.sync();
    assert(dataBarriers == 1 && store.storedBlockCount() == 3);

    // A permanent sharing conflict exhausts the retry budget and must not
    // remove the clean marker or alter the published height.
    retries = 0;
    releaseOn = 0;
    reader = ::CreateFileW(data.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    assert(reader != INVALID_HANDLE_VALUE);
    const auto expectNativeFailure = [&](int code) {
      try {
        store.putBlock(third);
        assert(false);
      } catch (const std::filesystem::filesystem_error &error) {
        assert(error.path1() == busy && error.code().value() == code);
      }
      assert(store.storedBlockCount() == 3 && std::filesystem::exists(dir / "indices.clean"));
    };
    expectNativeFailure(ERROR_SHARING_VIOLATION);
    assert(retries == 6);
    ::CloseHandle(reader);

    // A read-only attribute must fail immediately with the native error.
    retries = 0;
    const auto original = ::GetFileAttributesW(data.c_str());
    const auto changed = ::SetFileAttributesW(data.c_str(), original | FILE_ATTRIBUTE_READONLY);
    assert(changed);
    expectNativeFailure(ERROR_ACCESS_DENIED);
    const auto restored = ::SetFileAttributesW(data.c_str(), original);
    assert(restored && !retries);
    AtomicFile::setFaultHookForTesting(nullptr);
  }
  {
    Store reopened(dir, true, Store::OpenMode::FULL_SCAN);
    assert(reopened.storedBlockCount() == 3 && !reopened.loadBlockByHeight(3));
    assert(reopened.loadBlockByHeight(1)->hash() == first.hash());
    assert(reopened.findBlockHeightByHash(second.hash()) == 2);
    reopened.putBlock(third);
    reopened.sync();
  }
  assert(Store(dir).findBlockHeightByHash(third.hash()) == 3);
  std::filesystem::remove_all(dir);
}
#endif

void testPersistedTipStateSlotsRecoveryAndCorruption() {
  const auto dir = makeTempStoreDir("tipstate");
  auto makeState = [](std::uint64_t height) {
    storage::PersistedTipState s;
    s.genesisConfigId = crypto::sha256("tip-genesis");
    s.height = height;
    s.blockHash = crypto::sha256("tip-block-" + std::to_string(height));
    s.stateRoot = crypto::sha256("tip-state-" + std::to_string(height));
    s.accountRoot = crypto::sha256("tip-acct-" + std::to_string(height));
    s.tipArtifactFileHash =
        height == 0 ? crypto::Hash256{}
                    : crypto::sha256("tip-file-" + std::to_string(height));
    s.accounts.emplace_back("alice", utils::Amount::fromRawUnits(1000 + height),
                            height);
    s.accounts.emplace_back("bob", utils::Amount::fromRawUnits(2000), 0);
    s.protocolDomains.emplace("supply", "supply-" + std::to_string(height));
    s.protocolDomains.emplace("validators", "val-" + std::to_string(height));
    return s;
  };

  {
    storage::PersistentChainStore store(dir);
    assert(!store.loadLatestTipState().has_value());

    store.putTipState(makeState(0));
    store.putTipState(makeState(1));
    assert(store.loadTipState(0).has_value());
    assert(store.loadTipState(1).has_value());
    assert(store.loadLatestTipState()->height == 1);

#ifdef _WIN32
    // Failure to open a slot is not a damaged slot that replay can delete.
    const auto held = dir / "tipstate.b";
    const auto blocker = ::CreateFileW(held.c_str(), GENERIC_READ, 0, nullptr,
                                       OPEN_EXISTING, 0, nullptr);
    assert(blocker != INVALID_HANDLE_VALUE);
    expectFailure([&] { store.repairTipStateAfterReplay(makeState(2)); });
    ::CloseHandle(blocker);
    assert(store.loadTipState(0) && store.loadTipState(1) && !store.loadTipState(2));
#endif
    const auto undo = storage::PersistentChainStore::captureAppendUndo(dir, 1);
    // Writing height 2 replaces the older slot (0) and preserves committed 1.
    store.putTipState(makeState(2));
    assert(!store.loadTipState(0).has_value());
    assert(store.loadTipState(1).has_value());
    assert(store.loadTipState(2).has_value());
    assert(store.loadLatestTipState()->height == 2);

    store.rollbackAppend(1, undo);
    assert(!store.loadTipState(2));
    assert(store.loadTipState(1)->encode() == makeState(1).encode());
    store.putTipState(makeState(2));
    // Rollback to committed height 1 drops 2 and keeps 1 intact.
    store.recoverToCommittedHeight(1);
    assert(!store.loadTipState(2).has_value());
    const auto retained = store.loadTipState(1);
    assert(retained.has_value());
    assert(retained->blockHash == makeState(1).blockHash);
    assert(retained->accounts.size() == 2);
    assert(retained->protocolDomains.at("supply") == "supply-1");
  }

  // Flip a byte in the remaining tipstate slot -> load must fail closed.
  const auto slotA = dir / "tipstate.a";
  const auto slotB = dir / "tipstate.b";
  const auto activeSlot = std::filesystem::exists(slotA) ? slotA : slotB;
  assert(std::filesystem::exists(activeSlot));
  {
    std::string bytes;
    {
      std::ifstream in(activeSlot, std::ios::binary);
      bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    assert(bytes.size() > 64);
    bytes.back() ^= static_cast<char>(0x01);
    std::ofstream out(activeSlot, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  }
  {
    storage::PersistentChainStore reopened(dir);
    expectFailure([&] { (void)reopened.loadTipState(1); });
    expectFailure([&] { (void)reopened.loadLatestTipState(); });
    reopened.repairTipStateAfterReplay(makeState(1));
    assert(reopened.loadLatestTipState()->height == 1);
    reopened.putTipState(makeState(2));

    // The *secondary* slot can be damaged while the published one remains
    // valid. An ordinary write must not conceal this. Verified replay can heal
    // the pair, preserving strict reads and the next rollback.
    std::ofstream(slotA, std::ios::binary | std::ios::trunc) << "torn";
    expectFailure([&] { (void)reopened.loadTipState(2); });
    expectFailure([&] { reopened.putTipState(makeState(2)); });
    reopened.repairTipStateAfterReplay(makeState(2));
    assert(reopened.loadLatestTipState()->height == 2);
    assert(!reopened.loadTipState(1));
    reopened.putTipState(makeState(3));
    reopened.recoverToCommittedHeight(2);
    assert(reopened.loadLatestTipState()->height == 2);
    reopened.clearAll();
    assert(!reopened.loadLatestTipState().has_value());
  }

  std::filesystem::remove_all(dir);
}

} // namespace

int main() {
#ifdef _WIN32
  testWindowsNativeTableDurabilityAndContention();
#endif
  testBlocksHeightAndHashIndexWithResizeAndReopen();
  testSparseRecordAliasesAtMaximumHeight();
  testRetentionRangesAcrossRebuildAndRollback();
  testBoundedCleanOpenAndFallback();
  testLookupIndexRepairAndInterruptedPublication();
  testCorruptionDetection();
  testRejectNoncanonicalBlockFrames();
  testInterruptedWriteAndInvalidIndexes();
  testFinalityValidatorSetsStateRootsSupplyAndRecovery();
  testCheckpointIndexReopenAndRecovery();
  testAppendUndoRepairsTornTablesAndCanBeRetried();
  testPersistedTipStateSlotsRecoveryAndCorruption();
  std::cout << "PersistentChainStoreTests passed.\n";
  return 0;
}
