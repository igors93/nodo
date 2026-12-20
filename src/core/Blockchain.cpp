#include "core/Blockchain.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::core {

Blockchain::Blockchain() = default;

void Blockchain::requireCurrentStore() const {
  if (m_storeCurrent && !m_storeCurrent->load()) {
    throw std::runtime_error("Blockchain history was replaced by a snapshot.");
  }
}

void Blockchain::appendChecked(const Block &block) {
  if (m_blockCount == std::numeric_limits<std::size_t>::max()) {
    throw std::overflow_error("Blockchain size exceeds the addressable range.");
  }
  // Prepare both indexes before publishing the new tip. An allocation
  // failure cannot leave a height without its matching hash entry.
  auto value = std::make_shared<const Block>(block);
  auto pending = m_blocks;
  pending.push_back(value);
  if (!m_blockIndicesByHash.emplace(block.hash(), m_blocks.size())) {
    throw std::invalid_argument("Duplicate block hash in chain.");
  }
  m_blocks = std::move(pending);
  if (empty()) {
    m_baseBlock = value;
    m_baseHeight = block.index();
  }
  m_previousBlock = std::move(m_latestBlock);
  m_latestBlock = std::move(value);
  ++m_blockCount;
}

void Blockchain::addGenesisBlock(const Block &block) {
  if (!empty()) {
    throw std::logic_error("Genesis block must be the first block.");
  }
  if (!isValidGenesisBlock(block)) {
    throw std::invalid_argument("Invalid genesis block.");
  }
  appendChecked(block);
}

void Blockchain::addBlock(const Block &block) {
  if (empty()) {
    throw std::logic_error("Cannot add block before genesis.");
  }
  if (!canAppendBlock(block)) {
    throw std::invalid_argument("Invalid block rejected by Blockchain.");
  }
  appendChecked(block);
}

void Blockchain::resetFromSnapshot(std::uint64_t height,
                                   const crypto::Hash256 &hash,
                                   const crypto::Hash256 &stateRoot,
                                   std::int64_t timestamp) {
  requireCurrentStore();
  Blockchain next;
  next.appendChecked(Block::createSnapshotBase(height, hash, stateRoot, timestamp));
  if (m_backingStore) {
    next.attachBackingStore(m_backingStore, maxCachedBlocks(), maxCachedHashes());
    next.m_storeCurrent = m_storeCurrent;
    next.m_snapshotResetPending = true;
  }
  *this = std::move(next);
}

void Blockchain::bindReplayBase(
    std::shared_ptr<const node::AuthenticatedReplayBase> base,
    const crypto::Hash256 &previousHash) {
  requireCurrentStore();
  if (!hasSnapshotBase() || !base || m_replayBase || previousHash.isZero()) {
    throw std::logic_error("Replay state requires an unbound snapshot base.");
  }
  m_replayBase = std::move(base);
  m_snapshotPreviousHash = previousHash;
}

std::optional<crypto::Hash256> Blockchain::snapshotPreviousHash() const {
  requireCurrentStore();
  return m_snapshotPreviousHash;
}

std::shared_ptr<const node::AuthenticatedReplayBase> Blockchain::replayBase() const {
  requireCurrentStore();
  return m_replayBase;
}

void Blockchain::attachBackingStore(
    std::shared_ptr<BlockBackingStore> backingStore,
    std::size_t maxCachedBlocks, std::size_t maxCachedHashes) {
  if (!backingStore) {
    throw std::invalid_argument("Missing blockchain backing store.");
  }
  requireCurrentStore();
  const bool switching = m_backingStore != backingStore;
  if (switching && m_blocks.size() != size()) {
    throw std::logic_error("Cannot replace the backing store of a persisted chain.");
  }
  if (!switching && maxCachedBlocks == this->maxCachedBlocks() &&
      maxCachedHashes == this->maxCachedHashes()) {
    return;
  }
  // Staged copies may share the old caches. Never resize them in place.
  auto blocks = std::make_shared<BlockCache>(maxCachedBlocks);
  auto hashes = std::make_shared<HashCache>(maxCachedHashes);
  if (switching) {
    m_storeCurrent = std::make_shared<std::atomic_bool>(true);
    m_snapshotResetPending = false;
  }
  m_backingStore = std::move(backingStore);
  m_blockCache = std::move(blocks);
  m_hashCache = std::move(hashes);
}

std::optional<Blockchain> Blockchain::openFromBackingStore(
    std::shared_ptr<BlockBackingStore> backingStore,
    std::uint64_t tipHeight, std::size_t maxCachedBlocks,
    std::size_t maxCachedHashes, std::uint64_t baseHeight) {
  if (!backingStore || tipHeight < baseHeight ||
      tipHeight - baseHeight >= std::numeric_limits<std::size_t>::max()) {
    return std::nullopt;
  }
  const std::optional<std::uint64_t> highest =
      backingStore->highestStoredBlockHeight();
  // A persisted state can lag the published history. Keep the complete
  // table intact and expose only the authenticated prefix to this version.
  const auto count = backingStore->storedBlockCount();
  const auto lowest = backingStore->lowestStoredBlockHeight();
  if ((lowest && *lowest != baseHeight) || !highest || *highest < tipHeight || !count ||
      count - 1 != *highest - baseHeight) {
    return std::nullopt;
  }

  auto base = backingStore->loadBlockByHeight(baseHeight);
  if (!base || base->index() != baseHeight || !base->isValid() ||
      (baseHeight == 0 ? !base->isGenesisBlock() : !base->isSnapshotBase())) {
    return std::nullopt;
  }

  Blockchain chain;
  chain.m_baseHeight = baseHeight;
  chain.m_blockCount = tipHeight - baseHeight + 1;
  chain.m_baseBlock = std::make_shared<const Block>(std::move(*base));
  if (tipHeight == baseHeight) {
    chain.m_latestBlock = chain.m_baseBlock;
  } else {
    const std::optional<Block> tip = backingStore->loadBlockByHeight(tipHeight);
    if (!tip.has_value() || tip->index() != tipHeight) {
      return std::nullopt;
    }
    if (tipHeight - 1 == baseHeight) {
      chain.m_previousBlock = chain.m_baseBlock;
    } else {
      auto prev = backingStore->loadBlockByHeight(tipHeight - 1);
      if (!prev || prev->index() != tipHeight - 1 || prev->isSnapshotBase()) {
        return std::nullopt;
      }
      chain.m_previousBlock = std::make_shared<const Block>(std::move(*prev));
      if (baseHeight) {
        // A valid parent/tip pair alone cannot establish that the retained
        // suffix starts on this checkpoint. Verify the other edge as well,
        // without consulting rows beyond the visible cursor.
        const auto first = baseHeight + 1;
        if (tipHeight - 1 == first) {
          if (!chain.isValidNextBlock(*chain.m_baseBlock, *chain.m_previousBlock, false)) {
            return std::nullopt;
          }
        } else {
          const auto successor = backingStore->loadBlockByHeight(first);
          if (!successor || !chain.isValidNextBlock(*chain.m_baseBlock, *successor, false)) {
            return std::nullopt;
          }
        }
      }
    }
    chain.m_latestBlock = std::make_shared<const Block>(*tip);
  }

  chain.m_storeCurrent = std::make_shared<std::atomic_bool>(true);
  chain.m_backingStore = std::move(backingStore);
  chain.m_blockCache = std::make_shared<BlockCache>(maxCachedBlocks);
  chain.m_hashCache = std::make_shared<HashCache>(maxCachedHashes);
  if (maxCachedBlocks > 0) {
    chain.m_blockCache->put(chain.m_latestBlock->index(), chain.m_latestBlock);
  }
  if (maxCachedHashes > 0) {
    chain.m_hashCache->put(chain.m_latestBlock->hash(),
                           chain.m_latestBlock->index());
  }
  if (!chain.isTipValid()) {
    return std::nullopt;
  }
  return chain;
}

void Blockchain::flushToBackingStore() {
  if (!m_backingStore || m_blocks.empty()) {
    return;
  }
  requireCurrentStore();
  if (m_snapshotResetPending) {
    auto next = std::make_shared<std::atomic_bool>(true);
    m_storeCurrent->store(false);
    m_storeCurrent = std::move(next);
    m_backingStore->clearBlocks();
    m_snapshotResetPending = false;
  }
  // Bound temporary copies even when an existing in-memory chain is
  // attached. Keep the complete overlay for idempotent retry on failure.
  constexpr std::size_t kBatchSize = 8;
  if (m_blocks.size() == 1) {
    m_backingStore->putBlock(*m_blocks.front());
  } else {
    std::vector<Block> batch;
    batch.reserve(std::min(m_blocks.size(), kBatchSize));
    for (const auto &block : m_blocks) {
      batch.push_back(*block);
      if (batch.size() == kBatchSize) {
        m_backingStore->putBlocks(batch);
        batch.clear();
      }
    }
    if (!batch.empty()) {
      m_backingStore->putBlocks(batch);
    }
  }
  for (const auto &block : m_blocks) {
    m_blockCache->put(block->index(), block);
    m_hashCache->put(block->hash(), block->index());
  }
  m_blocks.clear();
  m_blockIndicesByHash.clear();
}

bool Blockchain::isDiskBacked() const { return m_backingStore != nullptr; }

std::shared_ptr<BlockBackingStore> Blockchain::backingStore() const {
  return m_backingStore;
}

std::uint64_t Blockchain::baseHeight() const { return m_baseHeight; }

bool Blockchain::hasSnapshotBase() const {
  return !empty() && baseBlock().isSnapshotBase();
}

std::optional<std::uint64_t> Blockchain::firstAvailableBlockHeight() const {
  if (empty()) {
    return std::nullopt;
  }
  if (!hasSnapshotBase()) {
    return 0;
  }
  if (tipHeight() == baseHeight()) {
    return std::nullopt;
  }
  return baseHeight() + 1;
}

bool Blockchain::isBlockAvailable(std::uint64_t height) const {
  const auto first = firstAvailableBlockHeight();
  return first && height >= *first && height <= tipHeight();
}

std::uint64_t Blockchain::tipHeight() const { return latestBlock().index(); }

std::uint64_t Blockchain::nextHeight() const {
  const auto tip = tipHeight();
  if (tip == std::numeric_limits<std::uint64_t>::max()) {
    throw std::overflow_error("No successor for the maximum block height.");
  }
  return tip + 1;
}

std::size_t Blockchain::cachedBlockCount() const {
  return m_blockCache ? m_blockCache->size() : 0;
}

std::size_t Blockchain::maxCachedBlocks() const {
  return m_blockCache ? m_blockCache->capacity() : 0;
}

std::size_t Blockchain::cachedHashCount() const {
  return m_hashCache ? m_hashCache->size() : 0;
}

std::size_t Blockchain::maxCachedHashes() const {
  return m_hashCache ? m_hashCache->capacity() : 0;
}

std::size_t Blockchain::uncommittedBlockCount() const {
  return m_backingStore ? m_blocks.size() : 0;
}

std::size_t Blockchain::inMemoryBlockCount() const {
  if (!m_backingStore) {
    return m_blocks.size();
  }
  const auto pinned = [&](const BlockPtr &block) {
    return block && !isPending(block->index()) && !m_blockCache->contains(block->index());
  };
  return cachedBlockCount() + m_blocks.size() + pinned(m_baseBlock) +
         (m_blockCount > 1 && pinned(m_latestBlock)) +
         (m_blockCount > 2 && pinned(m_previousBlock));
}

Blockchain::BlockCache::Stats Blockchain::blockCacheStats() const {
  return m_blockCache ? m_blockCache->stats() : BlockCache::Stats{};
}

bool Blockchain::empty() const { return m_blockCount == 0; }

std::size_t Blockchain::size() const {
  return static_cast<std::size_t>(m_blockCount);
}

const Block &Blockchain::baseBlock() const {
  if (empty()) {
    throw std::logic_error("Blockchain has no base block.");
  }
  requireCurrentStore();
  return *m_baseBlock;
}

const Block &Blockchain::genesisBlock() const {
  if (!baseBlock().isGenesisBlock()) {
    throw std::logic_error("Genesis is unavailable in the retained history.");
  }
  return *m_baseBlock;
}

const Block &Blockchain::latestBlock() const {
  if (empty()) {
    throw std::logic_error("Blockchain has no blocks.");
  }
  requireCurrentStore();
  return *m_latestBlock;
}

Blockchain::Blocks Blockchain::blocks() const { return Blocks(*this); }

bool Blockchain::Blocks::sharesWith(const Blocks &other) const {
  return m_chain->m_latestBlock == other.m_chain->m_latestBlock &&
         m_chain->m_storeCurrent == other.m_chain->m_storeCurrent &&
         m_chain->m_blocks.sharesWith(other.m_chain->m_blocks);
}

Blockchain::Blocks::const_iterator::pointer
Blockchain::Blocks::const_iterator::operator->() const {
  if (!m_chain || m_index >= m_chain->size()) {
    throw std::out_of_range("Blockchain block index is out of range.");
  }
  return m_chain->readBlock(m_chain->baseHeight() + m_index, false);
}

bool Blockchain::Blocks::const_iterator::operator==(
    const const_iterator &other) const {
  return m_index == other.m_index &&
         (m_chain == other.m_chain ||
          (m_chain && other.m_chain &&
           m_chain->m_latestBlock == other.m_chain->m_latestBlock));
}

bool Blockchain::forEachBlock(const std::function<bool(const Block &)> &visitor,
                              std::uint64_t startHeight) const {
  if (empty()) {
    return true;
  }
  // A visitor can publish an append. Finish traversing the captured version.
  const Blockchain version = *this;
  const auto last = version.latestBlock().index();
  for (auto height = std::max(startHeight, version.baseHeight()); height <= last; ++height) {
    const auto block = version.readBlock(height, false);
    if (!visitor(*block)) {
      return false;
    }
    if (height == last) {
      break;
    }
  }
  return true;
}

bool Blockchain::isPending(std::uint64_t height) const {
  return !m_blocks.empty() && height >= m_blocks.front()->index() &&
         height - m_blocks.front()->index() < m_blocks.size();
}

std::optional<Block>
Blockchain::blockByHash(const crypto::Hash256 &hash) const {
  if (empty()) {
    return std::nullopt;
  }
  requireCurrentStore();
  if (const auto *index = m_blockIndicesByHash.get(hash)) {
    return *m_blocks[*index];
  }
  if (!m_backingStore || m_snapshotResetPending) {
    return std::nullopt;
  }
  for (const auto &anchor : {m_latestBlock, m_previousBlock, m_baseBlock}) {
    if (anchor && anchor->hash() == hash) {
      return *anchor;
    }
  }
  const auto visible = [&](std::uint64_t height) {
    return height >= m_baseHeight && height <= m_latestBlock->index() && !isPending(height);
  };
  if (const auto height = m_hashCache->get(hash); height && visible(*height)) {
    const auto block = readBlock(*height, false);
    if (block->hash() == hash) {
      return *block;
    }
    m_hashCache->erase(hash);
  }
  const auto height = m_backingStore->findBlockHeightByHash(hash);
  if (!height || !visible(*height)) {
    return std::nullopt;
  }
  const auto block = readBlock(*height, false);
  if (block->hash() != hash) {
    throw std::runtime_error("Block hash index disagrees with the height index.");
  }
  m_hashCache->put(hash, *height);
  return *block;
}

Blockchain::BlockPtr Blockchain::readBlock(std::uint64_t height, bool audit) const {
  requireCurrentStore();
  if (isPending(height)) {
    return m_blocks[static_cast<std::size_t>(height - m_blocks.front()->index())];
  }
  if (!m_backingStore || m_snapshotResetPending) {
    throw std::runtime_error("Missing block in transaction overlay.");
  }
  if (!audit) {
    for (const auto &anchor : {m_latestBlock, m_previousBlock, m_baseBlock}) {
      if (anchor && anchor->index() == height) {
        return anchor;
      }
    }
    if (auto cached = m_blockCache->get(height)) {
      return *cached;
    }
  }

  auto loaded = m_backingStore->loadBlockByHeight(height);
  if (!loaded || loaded->index() != height || !loaded->isValid(false) ||
      loaded->isSnapshotBase() != (height == m_baseHeight && m_baseBlock->isSnapshotBase())) {
    throw std::runtime_error("Missing or invalid block at height " + std::to_string(height));
  }
  auto block = std::make_shared<const Block>(std::move(*loaded));
  if (audit) {
    for (const auto &anchor : {m_latestBlock, m_previousBlock, m_baseBlock}) {
      if (anchor && anchor->index() == height &&
          (block->hash() != anchor->hash() || block->stateRoot() != anchor->stateRoot() ||
           block->timestamp() != anchor->timestamp())) {
        throw std::runtime_error("Persisted block disagrees with the verified chain.");
      }
    }
    if (m_backingStore->findBlockHeightByHash(block->hash()) != height) {
      throw std::runtime_error("Missing or invalid block hash index.");
    }
  } else {
    m_blockCache->put(height, block);
    m_hashCache->put(block->hash(), height);
  }
  return block;
}

std::optional<crypto::Hash256> Blockchain::hashAtHeight(std::uint64_t height) const {
  if (empty() || height < baseHeight() || height > tipHeight()) {
    return std::nullopt;
  }
  return readBlock(height, false)->hash();
}

std::optional<Block> Blockchain::blockBodyByHash(const crypto::Hash256 &hash) const {
  auto entry = blockByHash(hash);
  if (entry && entry->isSnapshotBase()) {
    return std::nullopt;
  }
  return entry;
}

std::optional<Block> Blockchain::blockByHeight(std::uint64_t height) const {
  if (!isBlockAvailable(height)) {
    return std::nullopt;
  }
  return *readBlock(height, false);
}

bool Blockchain::isValid() const { return isValid(true); }

bool Blockchain::isValid(bool requireProtocolCommitments) const {
  if (empty()) {
    return false;
  }
  try {
    // Audit the durable prefix independently of all warm cache entries.
    auto previous = readBlock(m_baseHeight, true);
    if (!previous->isSnapshotBase() && !isValidGenesisBlock(*previous)) {
      return false;
    }
    for (std::uint64_t i = 1; i < m_blockCount; ++i) {
      auto current = readBlock(m_baseHeight + i, true);
      if (!isValidNextBlock(*previous, *current, requireProtocolCommitments)) {
        return false;
      }
      previous = std::move(current);
    }
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

bool Blockchain::isTipValid() const {
  if (empty() || (m_storeCurrent && !m_storeCurrent->load())) {
    return false;
  }
  if (m_blockCount == 1) {
    const Block &first = baseBlock();
    return first.isSnapshotBase() || isValidGenesisBlock(first);
  }
  return m_previousBlock && isValidNextBlock(*m_previousBlock, latestBlock(), false);
}

bool Blockchain::canAppendBlock(const Block &block) const {
  if (empty()) {
    return isValidGenesisBlock(block);
  }

  // Protocol commitment enforcement is the validator's responsibility.
  // canAppendBlock checks structural linkage only for the candidate.
  return isValidNextBlock(latestBlock(), block, false);
}

std::string Blockchain::serialize() const {
  std::ostringstream oss;

  oss << "Blockchain{"
      << "blockCount=" << m_blockCount << ";blocks=[";

  bool first = true;
  forEachBlock([&](const Block &block) {
    if (!first) {
      oss << ",";
    }
    oss << block.hash().toHex();
    first = false;
    return true;
  });

  oss << "]}";

  return oss.str();
}

bool Blockchain::isValidGenesisBlock(const Block &block) const {
  if (!block.isValid()) {
    return false;
  }

  if (!block.isGenesisBlock()) {
    return false;
  }

  if (block.index() != 0) {
    return false;
  }

  if (!block.parent().isGenesis()) {
    return false;
  }

  return true;
}

bool Blockchain::isValidNextBlock(
    const Block &previousBlock, const Block &currentBlock,
    bool requireProtocolCommitmentsForCurrentBlock) const {
  if (!previousBlock.isValid(requireProtocolCommitmentsForCurrentBlock)) {
    return false;
  }

  if (!currentBlock.isValid(requireProtocolCommitmentsForCurrentBlock)) {
    return false;
  }

  if (currentBlock.isGenesisBlock() || currentBlock.isSnapshotBase()) {
    return false;
  }

  if (previousBlock.index() == std::numeric_limits<std::uint64_t>::max() ||
      currentBlock.index() != previousBlock.index() + 1) {
    return false;
  }

  if (!currentBlock.parent().references(previousBlock.hash())) {
    return false;
  }

  if (currentBlock.timestamp() <= previousBlock.timestamp()) {
    return false;
  }

  return true;
}

} // namespace nodo::core
