#ifndef NODO_CORE_BLOCKCHAIN_HPP
#define NODO_CORE_BLOCKCHAIN_HPP

#include "core/Block.hpp"
#include "core/BlockBackingStore.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace nodo::core {

/*
 * Blockchain owns the ordered sequence of blocks.
 *
 * Security principle:
 * Blocks are not trusted individually. The entire chain must be validated
 * from genesis to the latest block.
 *
 * Stored blocks are immutable and every one was checked against its parent
 * before it was appended. Copies share them (or share the disk backing store
 * plus a small uncommitted transactional overlay), so a copy is an overlay
 * whose appends never reach the chain it started from or the on-disk store
 * until explicitly flushed.
 */
class Blockchain {
public:
  class Blocks;
  using BlockCache = utils::BoundedLruCache<std::uint64_t, std::shared_ptr<const Block>>;
  static constexpr std::size_t DEFAULT_BLOCK_CACHE_CAPACITY = 256;
  static constexpr std::size_t DEFAULT_HASH_CACHE_CAPACITY = 512;

  Blockchain();

  void addGenesisBlock(const Block &block);
  void addBlock(const Block &block);

  // Jump the chain directly to a fast-sync boundary without historical blocks.
  void resetFromSnapshot(std::uint64_t height, const crypto::Hash256 &hash,
                         const crypto::Hash256 &stateRoot);

  // Attach a persistent disk backing store and bounded LRU caches. Any blocks
  // already held in memory become uncommitted overlay entries until
  // flushToBackingStore() is called.
  void attachBackingStore(
      std::shared_ptr<BlockBackingStore> backingStore,
      std::size_t maxCachedBlocks = DEFAULT_BLOCK_CACHE_CAPACITY,
      std::size_t maxCachedHashes = DEFAULT_HASH_CACHE_CAPACITY);

  // Hydrate a disk-backed blockchain directly at `tipHeight` in O(1) without
  // scanning or replaying blocks 1..(tipHeight-1). Reads only genesis (0),
  // previous (tipHeight-1, if tipHeight >= 1), and tip (tipHeight).
  static std::optional<Blockchain> openFromBackingStore(
      std::shared_ptr<BlockBackingStore> backingStore,
      std::uint64_t tipHeight,
      std::size_t maxCachedBlocks = DEFAULT_BLOCK_CACHE_CAPACITY,
      std::size_t maxCachedHashes = DEFAULT_HASH_CACHE_CAPACITY);

  // Durably write all uncommitted overlay blocks into the attached backing
  // store and release them from the overlay into the bounded LRU cache.
  void flushToBackingStore();

  bool isDiskBacked() const;
  std::shared_ptr<BlockBackingStore> backingStore() const;
  std::uint64_t baseHeight() const;
  std::size_t cachedBlockCount() const;
  std::size_t maxCachedBlocks() const;
  std::size_t cachedHashCount() const;
  std::size_t maxCachedHashes() const;
  std::size_t uncommittedBlockCount() const;
  std::size_t inMemoryBlockCount() const;
  BlockCache::Stats blockCacheStats() const;

  bool empty() const;
  std::size_t size() const;

  const Block &genesisBlock() const;
  const Block &latestBlock() const;
  // Zero-based sequence relative to baseHeight(). Captures the current
  // version without pinning the historical contents of a disk-backed chain.
  Blocks blocks() const;

  // Stream blocks sequentially from startHeight (clamped to baseHeight)
  // without materializing the chain in memory. Stop early when visitor returns
  // false.
  bool forEachBlock(const std::function<bool(const Block &)> &visitor,
                    std::uint64_t startHeight = 0) const;

  std::optional<Block> blockByHash(const crypto::Hash256 &hash) const;
  std::optional<Block> blockByHeight(std::uint64_t height) const;

  // Audits every block again, for loading and chain audits.
  bool isValid() const;
  bool isValid(bool requireProtocolCommitments) const;

  // Audits the latest block and its link to the parent. With the checks
  // made by every append this covers the chain, at a cost that does not
  // depend on its length.
  bool isTipValid() const;

  /*
   * Returns true when the given block can be appended to the current chain.
   */
  bool canAppendBlock(const Block &block) const;

  /*
   * Deterministic serialization of the full chain.
   *
   * This will later help storage and chain audit.
   */
  std::string serialize() const;

private:
  using BlockPtr = std::shared_ptr<const Block>;
  using HashCache = utils::BoundedLruCache<crypto::Hash256, std::uint64_t>;

  // The full sequence for a standalone chain, or the contiguous suffix
  // awaiting persistence. Attaching a store needs no second copy of the chain.
  utils::PersistentVector<BlockPtr> m_blocks;
  utils::PersistentMap<crypto::Hash256, std::size_t> m_blockIndicesByHash;

  // Anchor, parent and tip stay available even with a zero-size cache.
  BlockPtr m_genesisBlock;
  BlockPtr m_previousBlock;
  BlockPtr m_latestBlock;
  std::uint64_t m_baseHeight = 0;
  std::uint64_t m_blockCount = 0;

  std::shared_ptr<BlockBackingStore> m_backingStore;
  std::shared_ptr<BlockCache> m_blockCache;
  std::shared_ptr<HashCache> m_hashCache;
  // A committed snapshot reset replaces the store contents. Copies from
  // the previous generation must fail rather than mix two histories.
  std::shared_ptr<std::atomic_bool> m_storeCurrent;
  bool m_snapshotResetPending = false;

  void appendChecked(const Block &block);
  void requireCurrentStore() const;
  bool isPending(std::uint64_t height) const;
  BlockPtr readBlock(std::uint64_t height, bool audit) const;

  bool isValidGenesisBlock(const Block &block) const;

  // requireProtocolCommitmentsForCurrentBlock: when false, validates the
  // current block structurally only (no canonical-root check). Used by
  // canAppendBlock so that StructuralOnly candidates are not rejected.
  bool
  isValidNextBlock(const Block &previousBlock, const Block &currentBlock,
                   bool requireProtocolCommitmentsForCurrentBlock = true) const;
};

class Blockchain::Blocks {
public:
  class const_iterator {
  public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = Block;
    using difference_type = std::ptrdiff_t;
    using pointer = std::shared_ptr<const Block>;
    using reference = Block;
    const_iterator() = default;
    Block operator*() const { return *operator->(); }
    pointer operator->() const;
    const_iterator &operator++() { ++m_index; return *this; }
    const_iterator operator++(int) { auto prior = *this; ++*this; return prior; }
    const_iterator &operator--() { --m_index; return *this; }
    const_iterator operator--(int) { auto prior = *this; --*this; return prior; }
    bool operator==(const const_iterator &other) const;

  private:
    friend class Blocks;
    const_iterator(std::shared_ptr<const Blockchain> chain, std::size_t index)
        : m_chain(std::move(chain)), m_index(index) {}
    std::shared_ptr<const Blockchain> m_chain;
    std::size_t m_index = 0;
  };

  std::size_t size() const { return m_chain->size(); }
  bool empty() const { return m_chain->empty(); }
  const Block &front() const { return m_chain->genesisBlock(); }
  const Block &back() const { return m_chain->latestBlock(); }
  Block at(std::size_t index) const { return *const_iterator(m_chain, index); }
  Block operator[](std::size_t index) const { return at(index); }
  const_iterator begin() const { return {m_chain, 0}; }
  const_iterator end() const { return {m_chain, size()}; }
  bool sharesWith(const Blocks &other) const;
  std::vector<Block> toVector() const { return {begin(), end()}; }

private:
  friend class Blockchain;
  explicit Blocks(const Blockchain &chain)
      : m_chain(std::make_shared<const Blockchain>(chain)) {}
  std::shared_ptr<const Blockchain> m_chain;
};

} // namespace nodo::core

#endif
