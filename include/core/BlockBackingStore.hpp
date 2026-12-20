#ifndef NODO_CORE_BLOCK_BACKING_STORE_HPP
#define NODO_CORE_BLOCK_BACKING_STORE_HPP

#include "core/Block.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace nodo::core {

/*
 * Abstract durable backing store for Blockchain blocks and indices.
 *
 * Kept in core/ with no storage/ or node/ includes so core::Blockchain can
 * read and flush blocks through a bounded cache without breaking module
 * layering.
 */
class BlockBackingStore {
public:
  virtual ~BlockBackingStore() = default;

  // Raw entries use absolute heights. A nonzero first entry may be a typed
  // checkpoint. Use Blockchain::blockByHeight for a servable body.
  virtual std::optional<Block> loadBlockByHeight(std::uint64_t height) const = 0;
  virtual std::optional<std::uint64_t>
  findBlockHeightByHash(const crypto::Hash256 &hash) const = 0;
  virtual void putBlock(const Block &block) = 0;
  virtual void putBlocks(const std::vector<Block> &blocks) = 0;
  virtual void truncateBlocksAfterHeight(std::uint64_t height) = 0;
  virtual void clearBlocks() = 0;
  virtual std::uint64_t storedBlockCount() const = 0;
  virtual std::optional<std::uint64_t> lowestStoredBlockHeight() const {
    return std::nullopt;
  }
  virtual std::optional<std::uint64_t> highestStoredBlockHeight() const = 0;
};

} // namespace nodo::core

#endif
