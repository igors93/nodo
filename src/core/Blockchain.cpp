#include "core/Blockchain.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::core {

const LedgerRecord &LocatedRecord::record() const {
  if (!block || block->index() != height) {
    throw std::logic_error("Record location does not identify its block.");
  }
  return block->records().at(index);
}

Blockchain::Blockchain() = default;

void Blockchain::appendChecked(const Block &block) {
  if (m_blockCount == std::numeric_limits<std::size_t>::max()) {
    throw std::overflow_error("Blockchain size exceeds the addressable range.");
  }
  // Stage the body and aliases before publishing any part of this append.
  // Persistent maps share unchanged paths with prior chain versions.
  auto value = std::make_shared<const Block>(block);
  auto pending = m_blocks;
  pending.push_back(value);
  auto records = m_recordLocations;
  static_assert(Block::MAX_RECORDS <= std::numeric_limits<std::uint32_t>::max());
  for (std::uint32_t index = 0; index < block.records().size(); ++index) {
    const auto &record = block.records()[index];
    forEachRecordId(record, [&](const auto &id) {
      records.emplace(PendingRecordKey{id, true, block.index()}, index);
      if (matchesRecordId(record, id, false))
        records.emplace(PendingRecordKey{id, false, block.index()}, index);
    });
  }
  if (!m_blockHeightsByHash.emplace(block.hash(), block.index())) {
    throw std::invalid_argument("Duplicate block hash in chain.");
  }
  m_recordLocations = std::move(records);
  m_blocks = std::move(pending);
  if (!m_firstBlock) {
    m_firstBlock = value;
  }
  m_previousBlock = std::move(m_latestBlock);
  m_latestBlock = std::move(value);
  m_authenticatedAccountTip.reset();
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
    throw std::logic_error("Cannot append a block without a chain base.");
  }
  if (!canAppendBlock(block)) {
    throw std::invalid_argument("Invalid block rejected by Blockchain.");
  }
  appendChecked(block);
}

Blockchain Blockchain::fromCheckpoint(const AuthenticatedCheckpointHeader &header) {
  if (!header.replayBase() || !header.height() ||
      header.height() == std::numeric_limits<std::uint64_t>::max()) {
    throw std::invalid_argument("Invalid authenticated checkpoint.");
  }
  Blockchain chain;
  chain.m_checkpoint = std::make_shared<const AuthenticatedCheckpointHeader>(header);
  return chain;
}

const AuthenticatedCheckpointHeader *Blockchain::checkpointHeader() const {
  return m_checkpoint.get();
}

std::shared_ptr<const node::AuthenticatedReplayBase> Blockchain::replayBase() const {
  return m_checkpoint ? m_checkpoint->replayBase() : nullptr;
}

void Blockchain::attachBackingStore(
    std::shared_ptr<BlockBackingStore> backingStore,
    std::size_t maxCachedBlocks, std::size_t maxCachedHashes) {
  if (!backingStore) {
    throw std::invalid_argument("Missing blockchain backing store.");
  }
  const bool switching = m_backingStore != backingStore;
  if (switching && m_blocks.size() != size()) {
    throw std::logic_error("Cannot replace the backing store of a persisted chain.");
  }
  if (switching && m_checkpoint) {
    const auto cursor = backingStore->storedBlockCount() ? baseHeight() + 1 : baseHeight();
    const auto stored = openFromBackingStore(backingStore, cursor, 0, 0, *m_checkpoint);
    if (!stored || (m_firstBlock && stored->m_firstBlock &&
                    m_firstBlock->hash() != stored->m_firstBlock->hash())) {
      throw std::invalid_argument("Stored history does not extend the checkpoint.");
    }
  }
  if (!switching && maxCachedBlocks == this->maxCachedBlocks() &&
      maxCachedHashes == this->maxCachedHashes()) {
    return;
  }
  // Staged copies may share the old caches. Never resize them in place.
  auto blocks = std::make_shared<BlockCache>(maxCachedBlocks);
  auto hashes = std::make_shared<HashCache>(maxCachedHashes);
  if (switching) m_authenticatedAccountTip.reset();
  m_backingStore = std::move(backingStore);
  m_blockCache = std::move(blocks);
  m_hashCache = std::move(hashes);
}

std::optional<Blockchain> Blockchain::openFromBackingStore(
    std::shared_ptr<BlockBackingStore> backingStore,
    std::uint64_t tipHeight, std::size_t maxCachedBlocks,
    std::size_t maxCachedHashes,
    std::optional<AuthenticatedCheckpointHeader> checkpoint) {
  if (!backingStore ||
      (checkpoint && (!checkpoint->replayBase() || !checkpoint->height() ||
                      checkpoint->height() > tipHeight ||
                      checkpoint->height() == std::numeric_limits<std::uint64_t>::max() ||
                      backingStore->findBlockHeightByHash(checkpoint->hash())))) {
    return std::nullopt;
  }

  Blockchain chain = checkpoint ? fromCheckpoint(*checkpoint) : Blockchain{};
  const std::uint64_t first = checkpoint ? chain.baseHeight() + 1 : 0;
  // The stored suffix can extend beyond a lagging tip state. Check the
  // table bounds independently of the number of bodies visible to replay.
  const auto count = backingStore->storedBlockCount();
  const auto lowest = backingStore->lowestStoredBlockHeight();
  const auto highest = backingStore->highestStoredBlockHeight();
  if (count == 0) {
    if (lowest || highest || !checkpoint || chain.baseHeight() != tipHeight) {
      return std::nullopt;
    }
  } else {
    if (lowest != first || !highest || *highest < first ||
        *highest < tipHeight || count - 1 != *highest - first) {
      return std::nullopt;
    }
    const auto load = [&](std::uint64_t height) -> BlockPtr {
      auto body = backingStore->loadBlockByHeight(height);
      if (!body || body->index() != height ||
          backingStore->findBlockHeightByHash(body->hash()) != height) {
        return nullptr;
      }
      return std::make_shared<const Block>(std::move(*body));
    };
    const auto firstBody = load(first);
    if (!firstBody || !chain.isFirstBodyValid(*firstBody)) {
      return std::nullopt;
    }
    if (tipHeight >= first) {
      if (tipHeight - first >= std::numeric_limits<std::size_t>::max()) {
        return std::nullopt;
      }
      chain.m_blockCount = tipHeight - first + 1;
      chain.m_firstBlock = firstBody;
      chain.m_latestBlock = tipHeight == first ? firstBody : load(tipHeight);
      if (tipHeight > first) {
        chain.m_previousBlock = tipHeight - 1 == first ? firstBody : load(tipHeight - 1);
      }
      if (!chain.isTipValid()) {
        return std::nullopt;
      }
    }
  }
  chain.m_backingStore = std::move(backingStore);
  chain.m_blockCache = std::make_shared<BlockCache>(maxCachedBlocks);
  chain.m_hashCache = std::make_shared<HashCache>(maxCachedHashes);
  if (chain.m_latestBlock) {
    chain.m_blockCache->put(tipHeight, chain.m_latestBlock);
    chain.m_hashCache->put(chain.tipHash(), tipHeight);
  }
  return chain;
}

void Blockchain::flushToBackingStore() {
  if (!m_backingStore || m_blocks.empty()) {
    return;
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
  m_blockHeightsByHash.clear();
  m_recordLocations.clear();
}

bool Blockchain::isDiskBacked() const { return m_backingStore != nullptr; }

std::shared_ptr<BlockBackingStore> Blockchain::backingStore() const {
  return m_backingStore;
}

std::uint64_t Blockchain::baseHeight() const {
  return m_checkpoint ? m_checkpoint->height() : 0;
}

const crypto::Hash256 &Blockchain::baseHash() const {
  return m_checkpoint ? m_checkpoint->hash() : genesisBlock().hash();
}

bool Blockchain::hasSnapshotBase() const { return m_checkpoint != nullptr; }

bool Blockchain::tipIsCheckpoint() const { return m_checkpoint && !m_blockCount; }

std::optional<std::uint64_t> Blockchain::firstAvailableBlockHeight() const {
  if (!m_firstBlock) {
    return std::nullopt;
  }
  return m_firstBlock->index();
}

bool Blockchain::isBlockAvailable(std::uint64_t height) const {
  const auto first = firstAvailableBlockHeight();
  return first && height >= *first && height <= tipHeight();
}

std::uint64_t Blockchain::tipHeight() const {
  return tipIsCheckpoint() ? m_checkpoint->height() : latestBlock().index();
}

const crypto::Hash256 &Blockchain::tipHash() const {
  return tipIsCheckpoint() ? m_checkpoint->hash() : latestBlock().hash();
}

std::int64_t Blockchain::tipTimestamp() const {
  return tipIsCheckpoint() ? m_checkpoint->timestamp() : latestBlock().timestamp();
}

std::optional<crypto::Hash256> Blockchain::tipStateRoot() const {
  if (tipIsCheckpoint()) {
    return m_checkpoint->stateRoot();
  }
  return latestBlock().stateRoot();
}

namespace {
constexpr std::optional<std::uint64_t> successor(std::uint64_t height) {
  if (height == std::numeric_limits<std::uint64_t>::max()) return std::nullopt;
  return height + 1;
}
// A valid V1 checkpoint cannot reach the u64 boundary. Check the
// independent height arithmetic even when no such fixture can exist.
static_assert(successor(UINT64_MAX - 1) == UINT64_MAX && !successor(UINT64_MAX));
} // namespace

std::uint64_t Blockchain::nextHeight() const {
  const auto next = successor(tipHeight());
  if (!next) throw std::overflow_error("No successor for the maximum block height.");
  return *next;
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
  return cachedBlockCount() + m_blocks.size() + pinned(m_firstBlock) +
         (m_blockCount > 1 && pinned(m_latestBlock)) +
         (m_blockCount > 2 && pinned(m_previousBlock));
}

Blockchain::BlockCache::Stats Blockchain::blockCacheStats() const {
  return m_blockCache ? m_blockCache->stats() : BlockCache::Stats{};
}

bool Blockchain::empty() const { return !m_checkpoint && m_blockCount == 0; }

std::size_t Blockchain::size() const {
  return static_cast<std::size_t>(m_blockCount);
}

const Block &Blockchain::firstBlock() const {
  if (!m_firstBlock) {
    throw std::logic_error("Blockchain has no available bodies.");
  }
  return *m_firstBlock;
}

const Block &Blockchain::genesisBlock() const {
  if (!m_firstBlock || !m_firstBlock->isGenesisBlock()) {
    throw std::logic_error("Genesis is unavailable in the retained history.");
  }
  return *m_firstBlock;
}

const Block &Blockchain::latestBlock() const {
  if (!m_latestBlock) {
    throw std::logic_error("The chain tip has no available body.");
  }
  return *m_latestBlock;
}

Blockchain::Blocks Blockchain::blocks() const { return Blocks(*this); }

bool Blockchain::Blocks::sharesWith(const Blocks &other) const {
  return m_chain->m_latestBlock == other.m_chain->m_latestBlock &&
         m_chain->m_checkpoint == other.m_chain->m_checkpoint &&
         m_chain->m_blocks.sharesWith(other.m_chain->m_blocks);
}

Blockchain::Blocks::const_iterator::pointer
Blockchain::Blocks::const_iterator::operator->() const {
  if (!m_chain || m_index >= m_chain->size()) {
    throw std::out_of_range("Blockchain block index is out of range.");
  }
  return m_chain->readBlock(m_chain->firstBlock().index() + m_index, false);
}

bool Blockchain::Blocks::const_iterator::operator==(
    const const_iterator &other) const {
  return m_index == other.m_index &&
         (m_chain == other.m_chain ||
          (m_chain && other.m_chain &&
           m_chain->m_checkpoint == other.m_chain->m_checkpoint &&
           m_chain->m_latestBlock == other.m_chain->m_latestBlock));
}

bool Blockchain::forEachBlock(const std::function<bool(const Block &)> &visitor,
                              std::uint64_t startHeight) const {
  if (!m_firstBlock) {
    return true;
  }
  // A visitor can publish an append. Finish traversing the captured version.
  const Blockchain version = *this;
  const auto last = version.latestBlock().index();
  for (auto height = std::max(startHeight, version.firstBlock().index()); height <= last; ++height) {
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

std::optional<std::uint64_t>
Blockchain::indexedBlockHeight(const crypto::Hash256 &hash) const {
  if (!m_firstBlock || (m_checkpoint && hash == m_checkpoint->hash())) return std::nullopt;
  if (const auto *height = m_blockHeightsByHash.get(hash)) return *height;
  if (!m_backingStore || m_blocks.size() == size()) return std::nullopt;
  const auto height = m_backingStore->findBlockHeightByHash(hash);
  if (!height || !isBlockAvailable(*height) || isPending(*height)) return std::nullopt;
  return height;
}

std::optional<Block>
Blockchain::blockByHash(const crypto::Hash256 &hash) const {
  if (!m_firstBlock || (m_checkpoint && hash == m_checkpoint->hash())) {
    return std::nullopt;
  }
  if (const auto *height = m_blockHeightsByHash.get(hash)) {
    return *readBlock(*height, false);
  }
  if (!m_backingStore) {
    return std::nullopt;
  }
  for (const auto &anchor : {m_latestBlock, m_previousBlock, m_firstBlock}) {
    if (anchor && anchor->hash() == hash) {
      return *anchor;
    }
  }
  const auto visible = [&](std::uint64_t height) {
    return isBlockAvailable(height) && !isPending(height);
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
  if (isPending(height)) {
    return m_blocks[static_cast<std::size_t>(height - m_blocks.front()->index())];
  }
  if (!m_backingStore) {
    throw std::runtime_error("Missing block in transaction overlay.");
  }
  if (!audit) {
    for (const auto &anchor : {m_latestBlock, m_previousBlock, m_firstBlock}) {
      if (anchor && anchor->index() == height) {
        return anchor;
      }
    }
    if (auto cached = m_blockCache->get(height)) {
      return *cached;
    }
  }

  auto loaded = m_backingStore->loadBlockByHeight(height);
  if (!loaded || loaded->index() != height || !loaded->isValid(hasSnapshotBase())) {
    throw std::runtime_error("Missing or invalid block at height " + std::to_string(height));
  }
  auto block = std::make_shared<const Block>(std::move(*loaded));
  if ((audit || m_checkpoint) &&
      m_backingStore->findBlockHeightByHash(block->hash()) != height) {
    throw std::runtime_error("Missing or invalid block hash index.");
  }
  if (audit) {
    for (const auto &anchor : {m_latestBlock, m_previousBlock, m_firstBlock}) {
      if (anchor && anchor->index() == height &&
          (block->hash() != anchor->hash() || block->stateRoot() != anchor->stateRoot() ||
           block->timestamp() != anchor->timestamp())) {
        throw std::runtime_error("Persisted block disagrees with the verified chain.");
      }
    }
  } else {
    m_blockCache->put(height, block);
    m_hashCache->put(block->hash(), height);
  }
  return block;
}

std::optional<crypto::Hash256> Blockchain::hashAtHeight(std::uint64_t height) const {
  if (m_checkpoint && height == baseHeight()) {
    return m_checkpoint->hash();
  }
  if (!isBlockAvailable(height)) {
    return std::nullopt;
  }
  return readBlock(height, false)->hash();
}

std::optional<Block> Blockchain::blockBodyByHash(const crypto::Hash256 &hash) const {
  return blockByHash(hash);
}

std::optional<Block> Blockchain::blockByHeight(std::uint64_t height) const {
  if (!isBlockAvailable(height)) {
    return std::nullopt;
  }
  return *readBlock(height, false);
}

std::optional<RecordLocation>
Blockchain::indexedRecordLocation(const crypto::Hash256 &id, bool includeSourceIds,
                                  std::uint64_t firstHeight) const {
  // The store may already contain a later committed tip or the prefix of
  // a failed flush. Only the persisted interval of this version is visible.
  if (!m_firstBlock || firstHeight > tipHeight()) return std::nullopt;
  if (m_backingStore && m_blocks.size() < size() && !isPending(firstHeight)) {
    const auto stored = m_backingStore->findRecordLocation(id, includeSourceIds, firstHeight);
    if (stored && isBlockAvailable(stored->height) && !isPending(stored->height)) {
      if (stored->height < firstHeight)
        throw std::runtime_error("Record index returned a location below the retention floor.");
      return stored;
    }
  }
  const auto it = m_recordLocations.lower_bound({id, includeSourceIds, firstHeight});
  if (it == m_recordLocations.end()) return std::nullopt;
  const auto &[key, aliases, height] = it->first;
  if (key != id || aliases != includeSourceIds) return std::nullopt;
  return RecordLocation{height, it->second};
}

std::optional<LocatedRecord>
Blockchain::recordById(const crypto::Hash256 &id, bool includeSourceIds,
                       std::uint64_t firstHeight) const {
  const auto location = indexedRecordLocation(id, includeSourceIds, firstHeight);
  if (!location) return std::nullopt;
  return recordAt(id, includeSourceIds, *location);
}

LocatedRecord Blockchain::recordAt(const crypto::Hash256 &id, bool includeSourceIds,
                                   RecordLocation location) const {
  if (!isBlockAvailable(location.height))
    throw std::runtime_error("Record location is outside the captured history.");
  const auto block = readBlock(location.height, false);
  if (location.index >= block->records().size() ||
      !matchesRecordId(block->records()[location.index], id, includeSourceIds)) {
    throw std::runtime_error("Record index disagrees with the stored block.");
  }
  return LocatedRecord{location.height, location.index, block};
}

bool Blockchain::isValid() const { return isValid(true); }

bool Blockchain::isValid(bool requireProtocolCommitments) const {
  try {
    if (m_checkpoint && m_backingStore &&
        m_backingStore->findBlockHeightByHash(baseHash())) {
      return false;
    }
    if (!m_blockCount) {
      return isTipValid();
    }
    // Audit the durable prefix independently of all warm cache entries.
    const auto first = firstBlock().index();
    auto previous = readBlock(first, true);
    if (!isFirstBodyValid(*previous)) {
      return false;
    }
    for (std::uint64_t i = 1; i < m_blockCount; ++i) {
      auto current = readBlock(first + i, true);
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
  if (!m_blockCount) {
    return m_checkpoint && m_checkpoint->replayBase() && !m_firstBlock &&
           !m_previousBlock && !m_latestBlock;
  }
  if (!m_latestBlock || !m_firstBlock) {
    return false;
  }
  if (m_blockCount == 1) {
    return m_latestBlock == m_firstBlock && isFirstBodyValid(*m_firstBlock);
  }
  return m_previousBlock && isValidNextBlock(*m_previousBlock, *m_latestBlock, false);
}

bool Blockchain::canAppendBlock(const Block &block) const {
  if (!m_blockCount) {
    return isFirstBodyValid(block);
  }
  return isValidNextBlock(latestBlock(), block, false);
}

std::string Blockchain::serialize() const {
  std::ostringstream oss;

  oss << "Blockchain{";
  if (m_checkpoint) {
    oss << "checkpointHeight=" << baseHeight()
        << ";checkpointId=" << m_checkpoint->checkpointId().toHex() << ";";
  }
  oss << "blockCount=" << m_blockCount << ";blocks=[";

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
  return block.isGenesisBlock() && block.isValid();
}

namespace {

bool extends(std::uint64_t parentHeight, const crypto::Hash256 &parentHash,
             std::int64_t parentTime, const Block &block, bool requireCommitments) {
  return successor(parentHeight) == block.index() &&
         block.parent().references(parentHash) &&
         block.timestamp() > parentTime && block.isValid(requireCommitments);
}

} // namespace

bool Blockchain::isFirstBodyValid(const Block &block) const {
  if (!m_checkpoint) {
    return isValidGenesisBlock(block);
  }
  return extends(baseHeight(), baseHash(), m_checkpoint->timestamp(), block, true);
}

bool Blockchain::isValidNextBlock(const Block &previous, const Block &current,
                                  bool requireProtocolCommitments) const {
  // Standalone genesis fixtures can stage draft blocks for structural
  // validation. The retained suffix above a checkpoint is always committed.
  const bool strict = hasSnapshotBase() || requireProtocolCommitments;
  return previous.isValid(strict) &&
         extends(previous.index(), previous.hash(), previous.timestamp(), current, strict);
}

} // namespace nodo::core
