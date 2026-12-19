#include "core/Blockchain.hpp"

#include <sstream>
#include <stdexcept>
#include <limits>

namespace nodo::core {

Blockchain::Blockchain() = default;

void Blockchain::addGenesisBlock(const Block &block) {
  if (!empty()) {
    throw std::logic_error("Genesis block must be the first block.");
  }
  if (!isValidGenesisBlock(block)) {
    throw std::invalid_argument("Invalid genesis block.");
  }
  m_blockIndicesByHash.insert_or_assign(block.hash(), m_blocks.size());
  m_blocks.push_back(block);
}

void Blockchain::addBlock(const Block &block) {
  if (empty()) {
    throw std::logic_error("Cannot add block before genesis.");
  }
  if (!canAppendBlock(block)) {
    throw std::invalid_argument("Invalid block rejected by Blockchain.");
  }
  m_blockIndicesByHash.insert_or_assign(block.hash(), m_blocks.size());
  m_blocks.push_back(block);
}

void Blockchain::resetFromSnapshot(std::uint64_t height,
                                   const crypto::Hash256 &hash,
                                   const crypto::Hash256 &stateRoot) {
  m_blocks.clear();
  m_blockIndicesByHash.clear();
  // Insert a typed snapshot-base placeholder for the fast-sync boundary. Its
  // BlockParent kind is SNAPSHOT_BASE, which no text parser can produce.
  Block base = Block::createSnapshotBase(height, hash, stateRoot);
  m_blocks.push_back(base);
  m_blockIndicesByHash.insert_or_assign(hash, 0);
}

bool Blockchain::empty() const { return m_blocks.empty(); }

std::size_t Blockchain::size() const { return m_blocks.size(); }

const Block &Blockchain::genesisBlock() const {
  if (m_blocks.empty()) {
    throw std::logic_error("Blockchain has no genesis block.");
  }

  return m_blocks.front();
}

const Block &Blockchain::latestBlock() const {
  if (m_blocks.empty()) {
    throw std::logic_error("Blockchain has no blocks.");
  }

  return m_blocks.back();
}

const utils::PersistentVector<Block> &Blockchain::blocks() const {
  return m_blocks;
}

std::optional<Block> Blockchain::blockByHash(const crypto::Hash256 &hash) const {
  auto it = m_blockIndicesByHash.find(hash);
  if (it != m_blockIndicesByHash.end()) {
    return m_blocks[it->second];
  }
  return std::nullopt;
}

std::optional<Block> Blockchain::blockByHeight(std::uint64_t height) const {
  if (height < m_blocks.size()) {
    return m_blocks[height];
  }
  return std::nullopt;
}

bool Blockchain::isValid() const { return isValid(true); }

bool Blockchain::isValid(bool requireProtocolCommitments) const {
  if (m_blocks.empty()) {
    return false;
  }

  if (!m_blocks.front().isSnapshotBase()) {
    if (!isValidGenesisBlock(m_blocks.front())) {
      return false;
    }
  }

  for (std::size_t i = 1; i < m_blocks.size(); ++i) {
    const Block &previousBlock = m_blocks[i - 1];
    const Block &currentBlock = m_blocks[i];

    if (!isValidNextBlock(previousBlock, currentBlock,
                          requireProtocolCommitments)) {
      return false;
    }
  }

  return true;
}

bool Blockchain::isTipValid() const {
  if (m_blocks.empty()) {
    return false;
  }
  if (m_blocks.size() == 1) {
    return m_blocks.front().isSnapshotBase() ||
           isValidGenesisBlock(m_blocks.front());
  }
  return isValidNextBlock(m_blocks[m_blocks.size() - 2], m_blocks.back(), false);
}

bool Blockchain::canAppendBlock(const Block &block) const {
  if (m_blocks.empty()) {
    return isValidGenesisBlock(block);
  }

  // Protocol commitment enforcement is the validator's responsibility.
  // canAppendBlock checks structural linkage only for the candidate.
  return isValidNextBlock(latestBlock(), block, false);
}

std::string Blockchain::serialize() const {
  std::ostringstream oss;

  oss << "Blockchain{"
      << "blockCount=" << m_blocks.size() << ";blocks=[";

  for (std::size_t i = 0; i < m_blocks.size(); ++i) {
    if (i > 0) {
      oss << ",";
    }

    oss << m_blocks[i].hash().toHex();
  }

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

  if (currentBlock.isGenesisBlock()) {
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
