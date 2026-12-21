#ifndef NODO_CORE_BLOCKCHAIN_HPP
#define NODO_CORE_BLOCKCHAIN_HPP

#include "core/AuthenticatedCheckpointHeader.hpp"
#include "core/Block.hpp"
#include "core/BlockBackingStore.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace nodo::node {
class AuthenticatedAccountTip;
class AuthenticatedReplayBase;
}

namespace nodo::core {

// Pin the immutable body for the lifetime of a lookup or inclusion proof,
// even if the next request immediately evicts it from the shared cache.
struct LocatedRecord {
  std::uint64_t height;
  std::uint32_t index;
  std::shared_ptr<const Block> block;

  const LedgerRecord &record() const;
};

/*
 * Blockchain owns the ordered sequence of blocks.
 *
 * Security principle:
 * Blocks are not trusted individually. The entire chain must be validated
 * from genesis or an authenticated checkpoint to the latest block.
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

  // A checkpoint is an authenticated parent and carries no block body.
  static Blockchain fromCheckpoint(const AuthenticatedCheckpointHeader &header);
  const AuthenticatedCheckpointHeader *checkpointHeader() const;
  std::shared_ptr<const node::AuthenticatedReplayBase> replayBase() const;

  // Attach a persistent disk backing store and bounded LRU caches. Any blocks
  // already held in memory become uncommitted overlay entries until
  // flushToBackingStore() is called.
  void attachBackingStore(
      std::shared_ptr<BlockBackingStore> backingStore,
      std::size_t maxCachedBlocks = DEFAULT_BLOCK_CACHE_CAPACITY,
      std::size_t maxCachedHashes = DEFAULT_HASH_CACHE_CAPACITY);

  // Verify the first retained body and the tip pair. A suffix without
  // genesis must be opened with its independently authenticated header.
  static std::optional<Blockchain> openFromBackingStore(
      std::shared_ptr<BlockBackingStore> backingStore,
      std::uint64_t tipHeight,
      std::size_t maxCachedBlocks = DEFAULT_BLOCK_CACHE_CAPACITY,
      std::size_t maxCachedHashes = DEFAULT_HASH_CACHE_CAPACITY,
      std::optional<AuthenticatedCheckpointHeader> checkpoint = std::nullopt);

  // Durably write all uncommitted overlay blocks into the attached backing
  // store and release them from the overlay into the bounded LRU cache.
  void flushToBackingStore();

  bool isDiskBacked() const;
  std::shared_ptr<BlockBackingStore> backingStore() const;
  std::uint64_t baseHeight() const;
  const crypto::Hash256 &baseHash() const;
  bool hasSnapshotBase() const;
  bool tipIsCheckpoint() const;
  const crypto::Hash256 &tipHash() const;
  std::int64_t tipTimestamp() const;
  std::optional<crypto::Hash256> tipStateRoot() const;
  std::optional<std::uint64_t> firstAvailableBlockHeight() const;
  bool isBlockAvailable(std::uint64_t height) const;
  std::uint64_t tipHeight() const;
  std::uint64_t nextHeight() const;
  std::size_t cachedBlockCount() const;
  std::size_t maxCachedBlocks() const;
  std::size_t cachedHashCount() const;
  std::size_t maxCachedHashes() const;
  std::size_t uncommittedBlockCount() const;
  std::size_t inMemoryBlockCount() const;
  BlockCache::Stats blockCacheStats() const;

  // A checkpoint-only chain has a tip even though it has zero bodies.
  bool empty() const;
  std::size_t size() const;

  // These accessors throw if the requested body is unavailable.
  const Block &genesisBlock() const;
  const Block &latestBlock() const;
  // Zero-based sequence of retained bodies in the captured version.
  Blocks blocks() const;

  // Visit available bodies beginning at startHeight or the first retained
  // height, whichever is greater. Stop when the visitor returns false.
  bool forEachBlock(const std::function<bool(const Block &)> &visitor,
                    std::uint64_t startHeight = 0) const;

  // Only the identity query resolves the checkpoint at the base height.
  std::optional<crypto::Hash256> hashAtHeight(std::uint64_t height) const;
  std::optional<Block> blockByHash(const crypto::Hash256 &hash) const;
  std::optional<Block> blockBodyByHash(const crypto::Hash256 &hash) const;
  std::optional<Block> blockByHeight(std::uint64_t height) const;
  // Position-only queries never decode a body. Both are capped by the
  // captured tip, even while another chain version extends the store.
  std::optional<std::uint64_t> indexedBlockHeight(const crypto::Hash256 &hash) const;
  std::optional<RecordLocation> indexedRecordLocation(
      const crypto::Hash256 &id, bool includeSourceIds = true,
      std::uint64_t firstHeight = 0) const;
  // Return the first visible match in chain order. Pass false to restrict
  // the search to record and transaction IDs for inclusion proofs.
  std::optional<LocatedRecord> recordById(const crypto::Hash256 &id,
                                         bool includeSourceIds = true,
                                         std::uint64_t firstHeight = 0) const;

  // Resolve a position from this version only after checking the ID in the
  // selected body. An index hit alone is never proof of membership.
  LocatedRecord recordAt(const crypto::Hash256 &id, bool includeSourceIds,
                         RecordLocation location) const;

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
  friend class node::AuthenticatedAccountTip;
  // Process-local binding of the validated tip directory to this immutable
  // chain version. Never serialize it or derive it from an index on open.
  std::optional<crypto::Hash256> m_authenticatedAccountTip;
  using BlockPtr = std::shared_ptr<const Block>;
  using HashCache = utils::BoundedLruCache<crypto::Hash256, std::uint64_t>;

  // The full sequence for a standalone chain, or the contiguous suffix
  // awaiting persistence. Attaching a store needs no second copy of the chain.
  utils::PersistentVector<BlockPtr> m_blocks;
  utils::PersistentMap<crypto::Hash256, std::uint64_t> m_blockHeightsByHash;
  // One earliest ordinal per (ID, alias predicate, height). A retained
  // suffix can start between two occurrences of the very same ID.
  using PendingRecordKey = std::tuple<crypto::Hash256, bool, std::uint64_t>;
  utils::PersistentMap<PendingRecordKey, std::uint32_t> m_recordLocations;

  std::shared_ptr<const AuthenticatedCheckpointHeader> m_checkpoint;
  // Pin the first body, parent and tip even with a zero-size cache.
  BlockPtr m_firstBlock;
  BlockPtr m_previousBlock;
  BlockPtr m_latestBlock;
  std::uint64_t m_blockCount = 0;

  std::shared_ptr<BlockBackingStore> m_backingStore;
  std::shared_ptr<BlockCache> m_blockCache;
  std::shared_ptr<HashCache> m_hashCache;
  void appendChecked(const Block &block);
  bool isPending(std::uint64_t height) const;
  BlockPtr readBlock(std::uint64_t height, bool audit) const;

  bool isValidGenesisBlock(const Block &block) const;

  bool isFirstBodyValid(const Block &block) const;
  bool isValidNextBlock(const Block &previous, const Block &current,
                        bool requireProtocolCommitments) const;
  const Block &firstBlock() const;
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
  bool empty() const { return size() == 0; }
  const Block &front() const { return m_chain->firstBlock(); }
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
