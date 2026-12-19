#ifndef NODO_CORE_BLOCKCHAIN_HPP
#define NODO_CORE_BLOCKCHAIN_HPP

#include "core/Block.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace nodo::core {

/*
 * Blockchain owns the ordered list of blocks.
 *
 * Security principle:
 * Blocks are not trusted individually. The entire chain must be validated
 * from genesis to the latest block.
 *
 * Stored blocks are immutable and every one was checked against its parent
 * before it was appended. Copies share them, so a copy is an overlay whose
 * appends never reach the chain it started from.
 */
class Blockchain {
public:
  Blockchain();

  void addGenesisBlock(const Block &block);
  void addBlock(const Block &block);

  // Jump the chain directly to a fast-sync boundary without historical blocks.
  void resetFromSnapshot(std::uint64_t height, const crypto::Hash256 &hash,
                         const crypto::Hash256 &stateRoot);

  bool empty() const;
  std::size_t size() const;

  const Block &genesisBlock() const;
  const Block &latestBlock() const;
  const utils::PersistentVector<Block> &blocks() const;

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
  utils::PersistentVector<Block> m_blocks;
  utils::PersistentMap<crypto::Hash256, std::size_t> m_blockIndicesByHash;

  bool isValidGenesisBlock(const Block &block) const;

  // requireProtocolCommitmentsForCurrentBlock: when false, validates the
  // current block structurally only (no canonical-root check). Used by
  // canAppendBlock so that StructuralOnly candidates are not rejected.
  bool
  isValidNextBlock(const Block &previousBlock, const Block &currentBlock,
                   bool requireProtocolCommitmentsForCurrentBlock = true) const;
};

} // namespace nodo::core

#endif