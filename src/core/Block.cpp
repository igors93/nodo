#include "core/Block.hpp"

#include "core/LedgerRecord.hpp"
#include "core/MerkleTree.hpp"

#include <limits>
#include <optional>
#include <sstream>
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
    : m_index(index), m_parent(parent), m_hash(),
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
    if (!record.isValid() ||
        record.payload().size() > MAX_RECORD_PAYLOAD_BYTES) {
      throw std::invalid_argument("Block rejected invalid LedgerRecord.");
    }
  }

  m_hash = calculateHash();

  if (!isWithinResourceLimits()) {
    throw std::invalid_argument(
        "Block exceeds canonical protocol resource limits.");
  }
}

Block::Block(SnapshotBaseTag, std::uint64_t height, const crypto::Hash256 &hash,
             const crypto::Hash256 &stateRoot)
    : m_index(height), m_parent(BlockParent::snapshotBase()), m_hash(hash),
      m_records(), m_timestamp(1), m_stateRoot(stateRoot),
      m_receiptsRoot(std::nullopt) {}

Block Block::createGenesisBlock(std::vector<LedgerRecord> records,
                                std::int64_t timestamp,
                                std::optional<crypto::Hash256> stateRoot) {
  return Block(0, BlockParent::genesis(), std::move(records), timestamp,
               stateRoot);
}

Block Block::createSnapshotBase(std::uint64_t height,
                                const crypto::Hash256 &hash,
                                const crypto::Hash256 &stateRoot) {
  return Block(SnapshotBaseTag{}, height, hash, stateRoot);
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

crypto::Hash256 Block::recordsRoot() const {
  std::vector<std::string> payloads;
  payloads.reserve(m_records.size());
  for (const LedgerRecord &record : m_records) {
    payloads.push_back(record.serialize());
  }
  return MerkleTree::buildOrderedRoot(payloads);
}

bool Block::isGenesisBlock() const {
  return m_index == 0 && m_parent.isGenesis();
}

bool Block::isSnapshotBase() const { return m_parent.isSnapshotBase(); }

// static
bool Block::isCanonicalCommitmentRoot(const std::string &root) {
  return crypto::Hash256::isCanonicalHex(root);
}

bool Block::hasCanonicalStateRoot() const { return m_stateRoot.has_value(); }

bool Block::hasCanonicalReceiptsRoot() const {
  return m_receiptsRoot.has_value();
}

bool Block::isValid(bool requireProtocolCommitments) const {
  const bool snapshotBase = m_parent.isSnapshotBase();

  if ((m_records.empty() || !isWithinResourceLimits()) && !snapshotBase) {
    return false;
  }

  if (m_timestamp <= 0) {
    return false;
  }

  for (const auto &record : m_records) {
    if (!record.isValid()) {
      return false;
    }
  }

  if (!snapshotBase && m_hash != calculateHash()) {
    return false;
  }

  if (m_index == 0 && !m_parent.isGenesis()) {
    return false;
  }

  if (m_index > 0 && m_parent.isGenesis()) {
    return false;
  }

  if (requireProtocolCommitments && m_index > 0 && !snapshotBase) {
    // Both commitments must be present: absence is explicit (nullopt) and a
    // placeholder or non-hash value cannot be represented at all.
    if (!m_stateRoot.has_value() || !m_receiptsRoot.has_value()) {
      return false;
    }
  }

  return true;
}

bool Block::isWithinResourceLimits() const {
  if (m_records.empty() || m_records.size() > MAX_RECORDS) {
    return false;
  }
  std::size_t totalBytes = 0;
  for (const LedgerRecord &record : m_records) {
    if (record.payload().size() > MAX_RECORD_PAYLOAD_BYTES) {
      return false;
    }
    const std::size_t recordBytes = record.serialize().size();
    if (recordBytes > MAX_SERIALIZED_BYTES - totalBytes) {
      return false;
    }
    totalBytes += recordBytes;
  }
  return totalBytes <= MAX_SERIALIZED_BYTES &&
         serialize().size() <= MAX_SERIALIZED_BYTES;
}

std::string Block::headerPayload() const {
  std::ostringstream oss;
  oss << "BlockHeader{"
      << "index=" << m_index << ";previousHash=" << m_parent.toText()
      << ";timestamp=" << m_timestamp
      << ";recordCount=" << m_records.size()
      << ";recordsMerkleRoot=" << recordsRoot().toHex()
      << ";stateRoot=" << optionalRootToText(m_stateRoot)
      << ";receiptsRoot=" << optionalRootToText(m_receiptsRoot) << "}";

  return oss.str();
}

std::string Block::serialize() const {
  std::ostringstream oss;

  oss << "Block{"
      << "index=" << m_index << ";previousHash=" << m_parent.toText()
      << ";hash=" << m_hash.toHex() << ";timestamp=" << m_timestamp
      << ";stateRoot=" << optionalRootToText(m_stateRoot)
      << ";receiptsRoot=" << optionalRootToText(m_receiptsRoot)
      << ";recordCount=" << m_records.size() << ";payload=" << headerPayload()
      << ";records=[";
  for (std::size_t i = 0; i < m_records.size(); ++i) {
    if (i != 0) oss << ",";
    oss << m_records[i].serialize();
  }
  oss << "]}";

  return oss.str();
}

crypto::Hash256 Block::calculateHash() const {
  // The development header is a text object; its digest preimage is that
  // exact text, which carries every embedded hash in canonical hex.
  return crypto::sha256(headerPayload());
}

// static
std::optional<Block> Block::deserialize(const std::string &text) {
  if (text.size() > MAX_SERIALIZED_BYTES)
    return std::nullopt;
  if (text.rfind("Block{", 0) != 0)
    return std::nullopt;
  if (text.size() < 8 || text.back() != '}')
    return std::nullopt;

  // Extract top-level fields.
  auto extractField = [&](const std::string &key) -> std::string {
    const std::string needle = key + "=";
    const auto pos = text.find(needle);
    if (pos == std::string::npos)
      return "";
    const auto start = pos + needle.size();
    int depth = 0;
    std::size_t i = start;
    while (i < text.size()) {
      const char c = text[i];
      if (c == '{' || c == '[')
        ++depth;
      else if (c == '}' || c == ']') {
        if (depth == 0)
          break;
        --depth;
      } else if (c == ';' && depth == 0) {
        break;
      }
      ++i;
    }
    return text.substr(start, i - start);
  };

  const std::string indexStr = extractField("index");
  const std::string prevHash = extractField("previousHash");
  const std::string storedHash = extractField("hash");
  const std::string tsStr = extractField("timestamp");
  const std::string stateRoot = extractField("stateRoot");
  const std::string receiptsRoot = extractField("receiptsRoot");
  const std::string countStr = extractField("recordCount");
  const std::string payload = extractField("payload");

  if (indexStr.empty() || prevHash.empty() || storedHash.empty() ||
      tsStr.empty() || countStr.empty() || payload.empty()) {
    return std::nullopt;
  }

  std::uint64_t index = 0;
  std::int64_t timestamp = 0;
  std::uint64_t recordCount = 0;
  try {
    std::size_t parsed = 0;
    const unsigned long long parsedIndex = std::stoull(indexStr, &parsed);
    if (parsed != indexStr.size() ||
        parsedIndex > static_cast<unsigned long long>(
                          std::numeric_limits<std::uint64_t>::max())) {
      return std::nullopt;
    }
    index = static_cast<std::uint64_t>(parsedIndex);

    parsed = 0;
    timestamp = std::stoll(tsStr, &parsed);
    if (parsed != tsStr.size()) {
      return std::nullopt;
    }

    parsed = 0;
    const unsigned long long parsedRecordCount = std::stoull(countStr, &parsed);
    if (parsed != countStr.size() ||
        parsedRecordCount > static_cast<unsigned long long>(
                                std::numeric_limits<std::uint64_t>::max())) {
      return std::nullopt;
    }
    recordCount = static_cast<std::uint64_t>(parsedRecordCount);
  } catch (...) {
    return std::nullopt;
  }
  if (recordCount == 0 || recordCount > MAX_RECORDS)
    return std::nullopt;

  // The header must be complete and the body must be a separate trailing
  // section. The final canonical round-trip below rejects duplicate or
  // reordered metadata and any stale embedded-record header format.
  if (payload.rfind("BlockHeader{", 0) != 0 || payload.back() != '}') {
    return std::nullopt;
  }

  const std::string recordsKey = ";records=[";
  const auto recPos = text.find(recordsKey);
  if (recPos == std::string::npos)
    return std::nullopt;

  const auto arrayStart = recPos + recordsKey.size();
  if (text.size() < arrayStart + 2 ||
      text.compare(text.size() - 2, 2, "]}") != 0) {
    return std::nullopt;
  }
  const std::size_t arrayEnd = text.size() - 2;
  const std::string arrayContent =
      text.substr(arrayStart, arrayEnd - arrayStart);

  // Split arrayContent into individual LedgerRecord strings by tracking brace
  // depth.
  std::vector<LedgerRecord> records;
  std::size_t i = 0;
  while (i < arrayContent.size()) {
    // Skip commas and whitespace between records.
    while (i < arrayContent.size() &&
           (arrayContent[i] == ',' || arrayContent[i] == ' ')) {
      ++i;
    }
    if (i >= arrayContent.size())
      break;
    if (arrayContent.substr(i, 13) != "LedgerRecord{")
      return std::nullopt;

    const std::size_t start = i;
    int d = 0;
    bool completeRecord = false;
    while (i < arrayContent.size()) {
      const char c = arrayContent[i];
      if (c == '{')
        ++d;
      else if (c == '}') {
        --d;
        if (d == 0) {
          ++i;
          completeRecord = true;
          break;
        }
      }
      ++i;
    }
    if (!completeRecord)
      return std::nullopt;

    auto rec = LedgerRecord::deserialize(arrayContent.substr(start, i - start));
    if (!rec.has_value())
      return std::nullopt;
    records.push_back(std::move(rec.value()));
  }

  if (records.empty())
    return std::nullopt;
  if (recordCount >
      static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return std::nullopt;
  }
  if (records.size() != static_cast<std::size_t>(recordCount)) {
    return std::nullopt;
  }

  const std::optional<BlockParent> parent = BlockParent::fromText(prevHash, index);
  const std::optional<crypto::Hash256> parsedHash =
      crypto::Hash256::fromHex(storedHash);
  const std::optional<std::optional<crypto::Hash256>> parsedStateRoot =
      optionalRootFromText(stateRoot);
  const std::optional<std::optional<crypto::Hash256>> parsedReceiptsRoot =
      optionalRootFromText(receiptsRoot);
  if (!parent.has_value() || !parsedHash.has_value() ||
      !parsedStateRoot.has_value() || !parsedReceiptsRoot.has_value()) {
    return std::nullopt;
  }

  try {
    Block block(index, *parent, std::move(records), timestamp,
                *parsedStateRoot, *parsedReceiptsRoot);
    // Verify hash integrity.
    if (block.hash() != *parsedHash)
      return std::nullopt;
    if (block.headerPayload() != payload)
      return std::nullopt;
    if (block.serialize() != text)
      return std::nullopt;
    return block;
  } catch (...) {
    return std::nullopt;
  }
}

} // namespace nodo::core
