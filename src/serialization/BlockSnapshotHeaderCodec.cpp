#include "serialization/BlockSnapshotHeaderCodec.hpp"

#include "core/Block.hpp"
#include "crypto/Hash256.hpp"
#include "serialization/FieldCodec.hpp"

#include <limits>
#include <stdexcept>

namespace nodo::serialization {

storage::BlockSnapshotHeader
BlockSnapshotHeaderCodec::deserializeFromSerializedBlock(
    const std::string &serializedBlock) {
  if (serializedBlock.size() > core::Block::MAX_SERIALIZED_BYTES) {
    throw std::invalid_argument("Serialized Block exceeds protocol size limit.");
  }
  if (serializedBlock.rfind("Block{", 0) != 0) {
    throw std::invalid_argument("Serialized object is not a Block.");
  }

  const std::uint64_t blockIndex = parseUnsigned64(
      FieldCodec::extractField(serializedBlock, "index"), "index");

  // The parent must be the canonical text of a typed BlockParent for this
  // height: the all-zero ID only at height 0, a non-zero ID above it.
  const std::optional<core::BlockParent> parent = core::BlockParent::fromText(
      FieldCodec::extractField(serializedBlock, "previousHash"), blockIndex);
  if (!parent.has_value()) {
    throw std::invalid_argument(
        "Serialized Block previousHash is not a canonical parent for its "
        "height.");
  }

  const crypto::Hash256 blockHash = crypto::Hash256::parseHex(
      FieldCodec::extractField(serializedBlock, "hash"), "hash");

  const std::int64_t timestamp = parseSigned64(
      FieldCodec::extractField(serializedBlock, "timestamp"), "timestamp");

  const std::size_t recordCount = parseSize(
      FieldCodec::extractField(serializedBlock, "recordCount"), "recordCount");
  if (recordCount == 0 || recordCount > core::Block::MAX_RECORDS) {
    throw std::invalid_argument("Serialized Block record count exceeds limit.");
  }

  const std::string headerPayload = extractHeaderPayload(serializedBlock);

  const std::size_t parsedRecordCount =
      countLedgerRecordsInSerializedBlock(serializedBlock);

  if (recordCount != parsedRecordCount) {
    throw std::logic_error(
        "Block snapshot record count does not match payload.");
  }

  storage::BlockSnapshotHeader header(blockIndex, *parent, blockHash,
                                      timestamp, recordCount, headerPayload,
                                      crypto::sha256(headerPayload));

  if (!header.isValid()) {
    throw std::logic_error("Parsed BlockSnapshotHeader is invalid.");
  }

  return header;
}

std::string BlockSnapshotHeaderCodec::extractHeaderPayload(
    const std::string &serializedBlock) {
  const std::string marker = ";payload=";
  const std::size_t markerPosition = serializedBlock.find(marker);

  if (markerPosition == std::string::npos) {
    throw std::invalid_argument("Serialized Block is missing payload.");
  }

  const std::size_t payloadStart = markerPosition + marker.size();
  const std::size_t bodyStart = serializedBlock.find(";records=[", payloadStart);

  if (bodyStart == std::string::npos || bodyStart <= payloadStart) {
    throw std::invalid_argument("Serialized Block payload is empty.");
  }

  if (serializedBlock.back() != '}') {
    throw std::invalid_argument("Serialized Block is missing closing brace.");
  }

  const std::string payload =
      serializedBlock.substr(payloadStart, bodyStart - payloadStart);

  if (payload.rfind("BlockHeader{", 0) != 0 || payload.back() != '}') {
    throw std::invalid_argument(
        "Serialized Block payload is not a BlockHeader.");
  }

  return payload;
}

std::size_t BlockSnapshotHeaderCodec::countLedgerRecordsInSerializedBlock(
    const std::string &serializedBlock) {
  if (serializedBlock.rfind("Block{", 0) != 0 ||
      serializedBlock.size() < 3 || serializedBlock.back() != '}') {
    throw std::invalid_argument("Serialized payload is not a Block.");
  }

  const std::string recordsList =
      FieldCodec::extractTrailingSection(serializedBlock, ";records=[", "]}");

  return FieldCodec::splitTopLevelObjects(recordsList, "LedgerRecord{").size();
}

bool BlockSnapshotHeaderCodec::headerPayloadMatchesMetadata(
    const std::string &headerPayload, std::uint64_t blockIndex,
    const core::BlockParent &parent, std::int64_t timestamp,
    std::size_t recordCount) {
  try {
    const std::uint64_t payloadIndex = parseUnsigned64(
        FieldCodec::extractField(headerPayload, "index"), "payload.index");

    const std::string payloadPreviousHash =
        FieldCodec::extractField(headerPayload, "previousHash");

    const std::int64_t payloadTimestamp =
        parseSigned64(FieldCodec::extractField(headerPayload, "timestamp"),
                      "payload.timestamp");

    const std::size_t payloadRecordCount =
        parseSize(FieldCodec::extractField(headerPayload, "recordCount"),
                  "payload.recordCount");

    const std::string recordsRoot =
        FieldCodec::extractField(headerPayload, "recordsMerkleRoot");
    if (!core::Block::isCanonicalCommitmentRoot(recordsRoot)) {
      return false;
    }
    const std::string stateRoot =
        FieldCodec::extractField(headerPayload, "stateRoot");
    const std::string receiptsRoot =
        FieldCodec::extractField(headerPayload, "receiptsRoot");
    // Optional commitments are either absent ("") or canonical hashes.
    if (!core::optionalRootFromText(stateRoot).has_value() ||
        !core::optionalRootFromText(receiptsRoot).has_value()) {
      return false;
    }
    const std::string previousHash = parent.toText();
    if (previousHash.empty()) {
      return false;
    }
    const std::string expected =
        "BlockHeader{index=" + std::to_string(blockIndex) +
        ";previousHash=" + previousHash +
        ";timestamp=" + std::to_string(timestamp) +
        ";recordCount=" + std::to_string(recordCount) +
        ";recordsMerkleRoot=" + recordsRoot +
        ";stateRoot=" + stateRoot + ";receiptsRoot=" + receiptsRoot + "}";
    if (headerPayload != expected) {
      return false;
    }

    if (payloadIndex != blockIndex) {
      return false;
    }

    if (payloadPreviousHash != previousHash) {
      return false;
    }

    if (payloadTimestamp != timestamp) {
      return false;
    }

    if (payloadRecordCount != recordCount) {
      return false;
    }

    return true;
  } catch (...) {
    return false;
  }
}

std::uint64_t
BlockSnapshotHeaderCodec::parseUnsigned64(const std::string &value,
                                          const std::string &fieldName) {
  try {
    if (!value.empty() && value.front() == '-') {
      throw std::invalid_argument("Negative unsigned integer");
    }

    std::size_t parsedCharacters = 0;
    const unsigned long long parsed = std::stoull(value, &parsedCharacters);

    if (parsedCharacters != value.size()) {
      throw std::invalid_argument("Trailing characters");
    }

    if (parsed > static_cast<unsigned long long>(
                     std::numeric_limits<std::uint64_t>::max())) {
      throw std::out_of_range("Unsigned integer is too large");
    }

    return static_cast<std::uint64_t>(parsed);
  } catch (const std::exception &) {
    throw std::invalid_argument("Invalid unsigned integer field: " + fieldName);
  }
}

std::size_t BlockSnapshotHeaderCodec::parseSize(const std::string &value,
                                                const std::string &fieldName) {
  try {
    if (!value.empty() && value.front() == '-') {
      throw std::invalid_argument("Negative size value");
    }

    std::size_t parsedCharacters = 0;
    const unsigned long long parsed = std::stoull(value, &parsedCharacters);

    if (parsedCharacters != value.size()) {
      throw std::invalid_argument("Trailing characters");
    }

    if (parsed > static_cast<unsigned long long>(
                     std::numeric_limits<std::size_t>::max())) {
      throw std::out_of_range("Size value is too large");
    }

    return static_cast<std::size_t>(parsed);
  } catch (const std::exception &) {
    throw std::invalid_argument("Invalid size field: " + fieldName);
  }
}

std::int64_t
BlockSnapshotHeaderCodec::parseSigned64(const std::string &value,
                                        const std::string &fieldName) {
  try {
    std::size_t parsedCharacters = 0;
    const std::int64_t parsed = std::stoll(value, &parsedCharacters);

    if (parsedCharacters != value.size()) {
      throw std::invalid_argument("Trailing characters");
    }

    return parsed;
  } catch (const std::exception &) {
    throw std::invalid_argument("Invalid signed integer field: " + fieldName);
  }
}

} // namespace nodo::serialization
