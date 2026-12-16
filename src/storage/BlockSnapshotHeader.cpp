#include "storage/BlockSnapshotHeader.hpp"

#include "serialization/BlockSnapshotHeaderCodec.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::storage {

BlockSnapshotHeader
BlockSnapshotHeader::fromSerializedBlock(const std::string &serializedBlock) {
  return serialization::BlockSnapshotHeaderCodec::
      deserializeFromSerializedBlock(serializedBlock);
}

BlockSnapshotHeader BlockSnapshotHeader::fromFile(const std::string &filePath) {
  return fromSerializedBlock(readFile(filePath));
}

bool BlockSnapshotHeader::validateHeaderSequence(
    const std::vector<BlockSnapshotHeader> &headers) {
  if (headers.empty()) {
    return false;
  }

  for (std::size_t i = 0; i < headers.size(); ++i) {
    if (!headers[i].isValid()) {
      return false;
    }

    if (headers[i].blockIndex() != i) {
      return false;
    }

    if (i == 0) {
      if (!headers[i].isGenesisHeader()) {
        return false;
      }

      continue;
    }

    if (!headers[i].parent().references(headers[i - 1].blockHash())) {
      return false;
    }
  }

  return true;
}

BlockSnapshotHeader::BlockSnapshotHeader(
    std::uint64_t blockIndex, core::BlockParent parent,
    crypto::Hash256 blockHash, std::int64_t timestamp, std::size_t recordCount,
    std::string headerPayload, crypto::Hash256 calculatedHash)
    : m_blockIndex(blockIndex), m_parent(parent), m_blockHash(blockHash),
      m_timestamp(timestamp), m_recordCount(recordCount),
      m_headerPayload(std::move(headerPayload)),
      m_calculatedHash(calculatedHash) {}

std::uint64_t BlockSnapshotHeader::blockIndex() const { return m_blockIndex; }

const core::BlockParent &BlockSnapshotHeader::parent() const {
  return m_parent;
}

const crypto::Hash256 &BlockSnapshotHeader::previousHash() const {
  return m_parent.committedId();
}

const crypto::Hash256 &BlockSnapshotHeader::blockHash() const {
  return m_blockHash;
}

std::int64_t BlockSnapshotHeader::timestamp() const { return m_timestamp; }

std::size_t BlockSnapshotHeader::recordCount() const { return m_recordCount; }

const std::string &BlockSnapshotHeader::headerPayload() const {
  return m_headerPayload;
}

const crypto::Hash256 &BlockSnapshotHeader::calculatedHash() const {
  return m_calculatedHash;
}

bool BlockSnapshotHeader::isGenesisHeader() const {
  return m_blockIndex == 0 && m_parent.isGenesis();
}

bool BlockSnapshotHeader::isValid() const {
  // A stored block is never a local snapshot base.
  if (m_parent.isSnapshotBase()) {
    return false;
  }

  if (m_timestamp <= 0) {
    return false;
  }

  if (m_recordCount == 0) {
    return false;
  }

  if (m_headerPayload.empty()) {
    return false;
  }

  if (m_headerPayload.rfind("BlockHeader{", 0) != 0) {
    return false;
  }

  if (m_blockHash != m_calculatedHash) {
    return false;
  }

  if (m_blockIndex == 0 && !m_parent.isGenesis()) {
    return false;
  }

  if (m_blockIndex > 0 && m_parent.isGenesis()) {
    return false;
  }

  return serialization::BlockSnapshotHeaderCodec::headerPayloadMatchesMetadata(
      m_headerPayload, m_blockIndex, m_parent, m_timestamp, m_recordCount);
}

std::string BlockSnapshotHeader::serialize() const {
  std::ostringstream oss;

  oss << "BlockSnapshotHeader{"
      << "blockIndex=" << m_blockIndex
      << ";previousHash=" << m_parent.toText()
      << ";blockHash=" << m_blockHash.toHex() << ";timestamp=" << m_timestamp
      << ";recordCount=" << m_recordCount
      << ";calculatedHash=" << m_calculatedHash.toHex() << "}";

  return oss.str();
}

std::string BlockSnapshotHeader::readFile(const std::string &filePath) {
  if (filePath.empty()) {
    throw std::invalid_argument("Block snapshot file path cannot be empty.");
  }

  std::ifstream input(filePath, std::ios::in | std::ios::binary);

  if (!input.is_open()) {
    throw std::runtime_error(
        "Failed to open block snapshot file for header parsing.");
  }

  std::ostringstream buffer;
  buffer << input.rdbuf();

  if (!input.good() && !input.eof()) {
    throw std::runtime_error(
        "Failed while reading block snapshot for header parsing.");
  }

  return buffer.str();
}

} // namespace nodo::storage