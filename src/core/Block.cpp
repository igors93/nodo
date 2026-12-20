#include "core/Block.hpp"

#include "core/LedgerRecord.hpp"
#include "core/MerkleTree.hpp"
#include "serialization/ObjectCodec.hpp"

#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::core {

std::string optionalRootToText(const std::optional<crypto::Hash256> &root) {
  return root.has_value() ? root->toHex() : std::string();
}

std::optional<std::optional<crypto::Hash256>>
optionalRootFromText(const std::string &text) {
  if (text.empty()) {
    return std::optional<crypto::Hash256>();
  }
  const std::optional<crypto::Hash256> parsed = crypto::Hash256::fromHex(text);
  if (!parsed.has_value()) {
    return std::nullopt;
  }
  return std::optional<crypto::Hash256>(*parsed);
}

Block::Block(std::uint64_t index, BlockParent parent,
             std::vector<LedgerRecord> records, std::int64_t timestamp,
             std::optional<crypto::Hash256> stateRoot,
             std::optional<crypto::Hash256> receiptsRoot)
    : m_index(index), m_parent(parent), m_hash(), m_recordsRoot(),
      m_records(std::move(records)), m_timestamp(timestamp),
      m_stateRoot(stateRoot), m_receiptsRoot(receiptsRoot) {
  if (m_parent.isSnapshotBase()) {
    throw std::invalid_argument(
        "Snapshot-base blocks are created only by Block::createSnapshotBase.");
  }

  if (m_records.empty() || m_records.size() > MAX_RECORDS) {
    throw std::invalid_argument(
        "Block must contain at least one LedgerRecord.");
  }

  if (m_timestamp <= 0) {
    throw std::invalid_argument("Block timestamp must be positive.");
  }

  for (const auto &record : m_records) {
    if (record.payload().size() > MAX_RECORD_PAYLOAD_BYTES) {
      throw std::invalid_argument("Block rejected invalid LedgerRecord.");
    }
  }

  if ((m_index == 0) != m_parent.isGenesis()) {
    throw std::invalid_argument("Block parent does not match its height.");
  }

  std::vector<std::string> elements;
  elements.reserve(m_records.size());
  for (const LedgerRecord &record : m_records) {
    elements.push_back(record.encode());
  }
  m_recordsRoot = MerkleTree::buildRoot(MerkleKind::RECORD, elements);
  m_hash = header().blockId();

  if (!isWithinResourceLimits()) {
    throw std::invalid_argument(
        "Block exceeds canonical protocol resource limits.");
  }
}

Block::Block(SnapshotBaseTag, std::uint64_t height, const crypto::Hash256 &hash,
             const crypto::Hash256 &stateRoot, std::int64_t timestamp)
    : m_index(height), m_parent(BlockParent::snapshotBase()), m_hash(hash),
      m_recordsRoot(), m_records(), m_timestamp(timestamp), m_stateRoot(stateRoot),
      m_receiptsRoot(std::nullopt) {}

Block Block::createGenesisBlock(std::vector<LedgerRecord> records,
                                std::int64_t timestamp,
                                std::optional<crypto::Hash256> stateRoot) {
  return Block(0, BlockParent::genesis(), std::move(records), timestamp,
               stateRoot);
}

Block Block::createSnapshotBase(std::uint64_t height,
                                const crypto::Hash256 &hash,
                                const crypto::Hash256 &stateRoot,
                                std::int64_t timestamp) {
  if (height == 0 || hash.isZero() || stateRoot.isZero() || timestamp <= 0) {
    throw std::invalid_argument("Invalid snapshot anchor.");
  }
  return Block(SnapshotBaseTag{}, height, hash, stateRoot, timestamp);
}

std::uint64_t Block::index() const { return m_index; }

const BlockParent &Block::parent() const { return m_parent; }

const crypto::Hash256 &Block::previousHash() const {
  return m_parent.committedId();
}

const crypto::Hash256 &Block::hash() const { return m_hash; }

std::int64_t Block::timestamp() const { return m_timestamp; }

const std::vector<LedgerRecord> &Block::records() const { return m_records; }

const std::optional<crypto::Hash256> &Block::stateRoot() const {
  return m_stateRoot;
}

const std::optional<crypto::Hash256> &Block::receiptsRoot() const {
  return m_receiptsRoot;
}

const crypto::Hash256 &Block::recordsRoot() const { return m_recordsRoot; }

bool Block::isGenesisBlock() const {
  return m_index == 0 && m_parent.isGenesis();
}

bool Block::isSnapshotBase() const { return m_parent.isSnapshotBase(); }

bool Block::isCanonicalCommitmentRoot(const std::string &root) {
  return crypto::Hash256::isCanonicalHex(root);
}

bool Block::hasCanonicalStateRoot() const { return m_stateRoot.has_value(); }

bool Block::hasCanonicalReceiptsRoot() const {
  return m_receiptsRoot.has_value();
}

bool Block::isValid(bool requireProtocolCommitments) const {
  if (m_parent.isSnapshotBase()) {
    return m_timestamp > 0;
  }

  // Records, parent, limits and ID are checked on construction and immutable
  // afterwards. Only the commitments depend on the caller: genesis and draft
  // candidates have none.
  return m_hash == header().blockId() &&
         (!requireProtocolCommitments || m_index == 0 ||
          (m_stateRoot.has_value() && m_receiptsRoot.has_value()));
}

bool Block::isWithinResourceLimits() const {
  return encode().size() <= MAX_SERIALIZED_BYTES;
}

BlockHeader Block::header() const {
  if (m_parent.isSnapshotBase()) {
    throw std::logic_error("A snapshot-base placeholder has no header.");
  }
  return BlockHeader{m_index,
                     m_parent.committedId(),
                     m_timestamp,
                     static_cast<std::uint32_t>(m_records.size()),
                     m_recordsRoot,
                     m_stateRoot,
                     m_receiptsRoot};
}

std::string Block::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::BLOCK);
  writer.writeString(header().encode());
  for (const LedgerRecord &record : m_records) {
    writer.writeString(record.encode());
  }
  return writer.byteString();
}

Block Block::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::BLOCK, bytes, MAX_SERIALIZED_BYTES);
  const BlockHeader header = BlockHeader::decode(reader.readString());
  // The header bounds the count; each record needs at least its prefix.
  if (header.recordCount > reader.remaining() / 12) {
    throw std::invalid_argument("Encoded block holds too few records.");
  }
  std::vector<LedgerRecord> records;
  records.reserve(header.recordCount);
  for (std::uint32_t index = 0; index < header.recordCount; ++index) {
    records.push_back(LedgerRecord::decode(reader.readString()));
  }
  reader.requireFullyConsumed();

  Block block(header.height,
              header.height == 0 ? BlockParent::genesis()
                                 : BlockParent::block(header.parentId),
              std::move(records), header.timestamp, header.stateRoot,
              header.receiptsRoot);
  if (block.header() != header) {
    throw std::invalid_argument(
        "Encoded block header does not commit its records.");
  }
  return block;
}

} // namespace nodo::core
