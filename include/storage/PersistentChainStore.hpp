#ifndef NODO_STORAGE_PERSISTENT_CHAIN_STORE_HPP
#define NODO_STORAGE_PERSISTENT_CHAIN_STORE_HPP

#include "consensus/BlockFinalizer.hpp"
#include "consensus/FinalizationBackingStore.hpp"
#include "core/Block.hpp"
#include "core/BlockBackingStore.hpp"
#include "core/StateRootBackingStore.hpp"
#include "core/ValidatorRegistry.hpp"
#include "core/ValidatorSetBackingStore.hpp"
#include "crypto/Hash256.hpp"
#include "economics/SupplyDelta.hpp"
#include "economics/SupplyDeltaBackingStore.hpp"
#include "storage/PersistedTipState.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nodo::node {
class CheckpointService;
class VerifiedArchivePrefix;
}

namespace nodo::storage {

/*
 * PersistentChainStore provides O(1)-RAM persistent, checksummed, indexed disk
 * storage for blockchain history:
 *
 *   - tipstate.a / tipstate.b + tipstate.pages (durable domain roots and pages)
 *   - blocks.dat + blocks.hidx + blocks.hashidx (height & hash indexed blocks)
 *   - records.hashidx                         (ID and occurrence to height and ordinal)
 *   - finality.dat + finality.hidx              (height-indexed QC records)
 *   - valsets.dat + valsets.idx                 (sorted disk binary-search set changes)
 *   - stateroots.hidx                           (height-indexed post-state roots)
 *   - supply.dat + supply.hidx                  (height-indexed SupplyDelta log)
 *
 * Height slots use direct seeks. Unique hash lookups take expected constant
 * time. Repeated aliases within a retention window use binary search.
 * Validator set changes use binary search. Payload reads verify their digest.
 * No per-block map or vector is retained in RAM.
 */
class PersistentChainStore final
    : public core::BlockBackingStore,
      public consensus::FinalizationBackingStore,
      public core::ValidatorSetBackingStore,
      public core::StateRootBackingStore,
      public economics::SupplyDeltaBackingStore {
public:
  enum class OpenMode { FAST_IF_CLEAN, FULL_SCAN };

  explicit PersistentChainStore(std::filesystem::path storeDirectory,
                                bool durableSync = true,
                                OpenMode mode = OpenMode::FAST_IF_CLEAN);
  ~PersistentChainStore() override;

  PersistentChainStore(const PersistentChainStore &) = delete;
  PersistentChainStore &operator=(const PersistentChainStore &) = delete;

  const std::filesystem::path &directory() const;

  // Flush OS buffers and sync modified files to storage.
  void sync();

  // Toggle per-write durability barriers (call sync() after bulk loads).
  void setDurableSync(bool enabled);

  // Flush and close all file handles cleanly.
  void close();

  // The finalization writer must hold the history lock throughout. Capture
  // the append frontier before the first write and include it in the durable
  // journal. Restore it only if the manifest still names the previous tip.
  // restoreAppendUndo runs before opening any table, including torn indices.
  // rollbackAppend also refreshes the live store's in-memory cursors.
  static std::string captureAppendUndo(const std::filesystem::path &storeDirectory,
                                       std::uint64_t height);
  static void restoreAppendUndo(const std::filesystem::path &storeDirectory,
                                std::uint64_t height, std::string_view undo);
  void rollbackAppend(std::uint64_t height, std::string_view undo);

  // Recover/truncate all indices so no uncommitted entries above
  // committedBlockHeight (or committedBlockHeight + 1 for next-height
  // validator sets) remain visible after an interrupted commit.
  // During reload defer publication of the clean marker until the selected
  // prefix has been authenticated and any missing suffix replayed.
  void recoverToCommittedHeight(std::uint64_t committedBlockHeight,
                                bool deferSync = false);

  // Clear every table in the store (e.g. before installing a snapshot base or
  // reinitializing genesis).
  void clearAll();

  // core::BlockBackingStore
  std::optional<core::Block>
  loadBlockByHeight(std::uint64_t height) const override;
  std::optional<std::uint64_t>
  findBlockHeightByHash(const crypto::Hash256 &hash) const override;
  std::optional<core::RecordLocation>
  findRecordLocation(const crypto::Hash256 &id, bool includeSourceIds = true,
                     std::uint64_t firstHeight = 0) const override;
  struct LookupStats {
    std::uint64_t blockReads = 0;
    std::uint64_t hashProbes = 0;
    std::uint64_t recordProbes = 0;
  };
  LookupStats lookupStats() const;
  void setLookupHookForTesting(std::function<void()> hook);
  // Audit against retained bodies, including first-match ordering and aliases.
  // Caller holds the directory writer lock during a rebuild.
  bool verifyLookupIndexes() const;
  void rebuildLookupIndexes();
  bool lookupIndexesRebuilt() const { return m_rebuiltOnOpen; }

  void putBlock(const core::Block &block) override;
  void putBlocks(const std::vector<core::Block> &blocks) override;
  void truncateBlocksAfterHeight(std::uint64_t height) override;
  void clearBlocks() override;
  std::uint64_t storedBlockCount() const override;
  std::optional<std::uint64_t> lowestStoredBlockHeight() const override;
  std::optional<std::uint64_t> highestStoredBlockHeight() const override;

  // consensus::FinalizationBackingStore
  std::optional<consensus::FinalizedBlockRecord>
  loadFinalizationRecord(std::uint64_t height) const override;
  bool hasFinalizationRecord(std::uint64_t height) const override;
  void putFinalizationRecord(
      const consensus::FinalizedBlockRecord &record) override;
  void putFinalizationRecords(
      const std::vector<consensus::FinalizedBlockRecord> &records) override;
  void truncateFinalizationRecordsAfterHeight(std::uint64_t height) override;
  void clearFinalizationRecords() override;
  std::uint64_t storedFinalizationRecordCount() const override;
  std::optional<std::uint64_t> lowestStoredFinalizationHeight() const override;
  std::uint64_t highestStoredFinalizationHeight() const override;

  // core::ValidatorSetBackingStore
  std::optional<core::ValidatorRegistry>
  loadValidatorSetChange(std::uint64_t changeHeight) const override;
  std::optional<std::uint64_t>
  findFloorValidatorSetChangeHeight(std::uint64_t height) const override;
  std::optional<std::uint64_t>
  findNextValidatorSetChangeHeight(std::uint64_t afterHeight) const override;
  void putValidatorSetChange(std::uint64_t changeHeight,
                             const core::ValidatorRegistry &registry) override;
  void truncateValidatorSetChangesAfterHeight(std::uint64_t height) override;
  void clearValidatorSetChanges() override;
  std::uint64_t storedValidatorSetChangeCount() const override;
  std::uint64_t storedValidatorSetChangeCountThrough(
      std::uint64_t height) const override;
  std::optional<std::uint64_t> storedValidatorSetChangeOffsetGcd() const override;

  // core::StateRootBackingStore
  std::optional<crypto::Hash256>
  loadStateRoot(std::uint64_t height) const override;
  void putStateRoot(std::uint64_t height,
                    const crypto::Hash256 &stateRoot) override;
  void truncateStateRootsAfterHeight(std::uint64_t height) override;
  void clearStateRoots() override;
  std::uint64_t storedStateRootCount() const override;
  std::optional<std::uint64_t> lowestStoredStateRootHeight() const override;
  std::optional<std::uint64_t> highestStoredStateRootHeight() const override;

  // economics::SupplyDeltaBackingStore
  std::optional<economics::SupplyDelta>
  loadSupplyDelta(std::uint64_t blockHeight) const override;
  void putSupplyDelta(const economics::SupplyDelta &delta) override;
  void putSupplyDeltas(
      const std::vector<economics::SupplyDelta> &deltas) override;
  void truncateSupplyDeltasAfterHeight(std::uint64_t height) override;
  void clearSupplyDeltas() override;
  std::uint64_t storedSupplyDeltaCount() const override;
  std::optional<std::uint64_t> lowestStoredSupplyHeight() const override;
  std::optional<std::uint64_t> highestStoredSupplyHeight() const override;
  bool forEachSupplyDelta(
      const std::function<bool(const economics::SupplyDelta &)> &visitor)
      const override;

  // Authenticated persisted tip state (crash-safe A/B double-buffered slots:
  // tipstate.a / tipstate.b). Writing height H never overwrites the previously
  // committed height H-1 slot; recoverToCommittedHeight() removes any slot
  // above the committed manifest height while keeping the prior committed slot.
  void putTipState(const PersistedTipState &state);
  // Only after full replay has matched the published manifest. Replace
  // damaged slots without discarding the last usable copy on write failure.
  void repairTipStateAfterReplay(const PersistedTipState &state);
  std::optional<PersistedTipState> loadTipState(std::uint64_t height) const;
  std::optional<PersistedTipState> loadLatestTipState(
      std::uint64_t maxHeight = std::numeric_limits<std::uint64_t>::max()) const;
  void truncateTipStatesAfterHeight(std::uint64_t height);
  void clearTipState();

  // On-disk hash table bucket count (for diagnostics and tests).
  std::uint64_t blockHashIndexBucketCount() const;
  bool usedCleanOpen() const { return m_usedCleanOpen; }
  std::uint64_t openingReadCount() const { return m_openingReadCount; }

private:
  friend class node::CheckpointService;
  // One verified archive frontier per open store, protected by m_mutex.
  std::shared_ptr<const node::VerifiedArchivePrefix> m_verifiedArchive;
  struct BinaryFile {
    std::filesystem::path path;
#ifdef _WIN32
    void *handle = nullptr; // HANDLE without exposing Windows macros to callers.
#else
    std::FILE *handle = nullptr;
#endif
    bool dirty = false;
    PersistentChainStore *owner = nullptr;

    BinaryFile() = default;
    ~BinaryFile();
    BinaryFile(const BinaryFile &) = delete;
    BinaryFile &operator=(const BinaryFile &) = delete;

    void setPath(const std::filesystem::path &filePath);
    void openOrCreate(const std::filesystem::path &filePath);
    void createTemporary(const std::filesystem::path &filePath);
    void ensureOpen(bool readOnly = false);
    bool release() noexcept;
    void close();
    bool isOpen() const;
    std::uint64_t size() const;
    void seek(std::uint64_t offset) const;
    void readExact(void *dest, std::size_t bytes) const;
    void writeExact(const void *src, std::size_t bytes);
    void truncate(std::uint64_t newSize);
    void flush(bool durableSync);
  };

  struct ScopedClose {
    const PersistentChainStore *store;
    ~ScopedClose() noexcept(false);
  };

  void closeAllHandlesLocked(bool includeDirty = true) const;

  void openAllLocked(OpenMode mode);
  void openTablesLocked();
  bool readCleanMarkerLocked();
  void writeCleanMarkerLocked();
  void invalidateCleanMarkerLocked();
  void putTipStateLocked(const PersistedTipState &state, bool afterReplay);
  void ensureBlockFilesLocked();
  void ensureRecordIndexLocked();
  void rebuildRecordIndexLocked();
  void indexBlockRecordsLocked(const core::Block &block);
  bool verifyLookupIndexesLocked() const;
  std::uint64_t verifiedHashBucketCountLocked() const;
  void rebuildLookupTablesLocked();
  void prepareBlockAppendLocked();
  void ensureFinalityFilesLocked();
  void ensureValidatorSetFilesLocked();
  void ensureStateRootFilesLocked();
  void ensureSupplyFilesLocked();

  std::unique_lock<std::mutex> lockForLookup() const;
  struct BlockFrame;
  struct FinalityFrame;
  std::optional<BlockFrame> readBlockFrameLocked(std::uint64_t height) const;
  std::optional<FinalityFrame> readFinalityFrameLocked(std::uint64_t height) const;

  void putBlockLocked(const core::Block &block);
  void insertHashIndexLocked(const crypto::Hash256 &hash, std::uint64_t height);
  void rebuildHashIndexLocked(std::uint64_t targetBucketCount);
  std::optional<std::uint64_t>
  findBlockHeightByHashLocked(const crypto::Hash256 &hash, std::uint64_t buckets = 0) const;
  std::optional<core::Block> loadBlockByHeightLocked(std::uint64_t height) const;

  void putFinalizationRecordLocked(const consensus::FinalizedBlockRecord &record);
  std::optional<consensus::FinalizedBlockRecord>
  loadFinalizationRecordLocked(std::uint64_t height) const;

  void putValidatorSetChangeLocked(std::uint64_t changeHeight,
                                   const core::ValidatorRegistry &registry);
  std::uint64_t validatorSetCountThroughLocked(std::uint64_t height) const;
  std::optional<core::ValidatorRegistry>
  loadValidatorSetChangeLocked(std::uint64_t changeHeight) const;

  void putSupplyDeltaLocked(const economics::SupplyDelta &delta);
  std::optional<economics::SupplyDelta>
  loadSupplyDeltaLocked(std::uint64_t blockHeight) const;

  void syncLocked();

  std::filesystem::path m_directory;
  bool m_durableSync = true;
  mutable std::mutex m_mutex;

  // DomainTree page references are reusable only for this file generation.
  // Rollback, replacement and failed writes rotate the token.
  using PageFileId = std::pair<std::uint64_t, std::uint64_t>;
  mutable std::shared_ptr<const PageFileId> m_pageToken;
  mutable std::uint64_t m_pageBytes = 0;
  mutable std::filesystem::file_time_type m_pageStamp{};
  std::shared_ptr<const void> pageTokenLocked(const BinaryFile &file) const;

  bool m_hasCleanMarker = false;
  bool m_usedCleanOpen = false;
  bool m_opening = true;
  std::uint64_t m_openingReadCount = 0;

  // Blocks
  mutable BinaryFile m_blocksData;
  mutable BinaryFile m_blocksHeightIdx;
  mutable BinaryFile m_blocksHashIdx;
  mutable BinaryFile m_recordIdx;
  mutable LookupStats m_lookupStats;
  std::function<void()> m_lookupHook;
  bool m_rebuiltOnOpen = false;
  std::uint64_t m_blocksBaseHeight = 0;
  bool m_blocksHasBase = false;
  std::uint64_t m_blocksCount = 0;
  std::uint64_t m_blocksHighestHeight = 0;
  std::uint64_t m_hashBucketCount = 0;
  std::uint64_t m_hashEntryCount = 0;
  bool m_lookupAppendPending = false;

  // Finalization records
  mutable BinaryFile m_finalityData;
  mutable BinaryFile m_finalityIdx;
  std::uint64_t m_finalityBaseHeight = 0;
  bool m_finalityHasBase = false;
  std::uint64_t m_finalityCount = 0;
  std::uint64_t m_finalityHighestHeight = 0;

  // Validator set changes
  mutable BinaryFile m_valsetsData;
  mutable BinaryFile m_valsetsIdx;
  std::uint64_t m_valsetsCount = 0;
  std::uint64_t m_valsetsOffsetGcd = 0;

  // State roots
  mutable BinaryFile m_stateRootsIdx;
  std::uint64_t m_stateRootsBaseHeight = 0;
  bool m_stateRootsHasBase = false;
  std::uint64_t m_stateRootsCount = 0;
  std::uint64_t m_stateRootsHighestHeight = 0;

  // Supply deltas
  mutable BinaryFile m_supplyData;
  mutable BinaryFile m_supplyIdx;
  std::uint64_t m_supplyBaseHeight = 0;
  bool m_supplyHasBase = false;
  std::uint64_t m_supplyCount = 0;
  std::uint64_t m_supplyHighestHeight = 0;
};

} // namespace nodo::storage

#endif
