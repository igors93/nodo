#include "serialization/ProtocolMessageCodec.hpp"

#include "serialization/ObjectCodec.hpp"

#include <optional>
#include <stdexcept>
#include <utility>

namespace nodo::serialization {

namespace {

constexpr std::uint32_t MAX_BLOCK_LIST_COUNT = 1024;

CanonicalReader openMessage(
    ObjectKind kind,
    const std::vector<unsigned char>& bytes
) {
    return openObject(
        kind,
        std::string_view(
            reinterpret_cast<const char*>(bytes.data()), bytes.size())
    );
}

} // namespace

std::vector<unsigned char> ProtocolMessageCodec::encodeNetworkEnvelope(
    const p2p::NetworkEnvelope& envelope
) {
    const std::string bytes = envelope.encode();
    return std::vector<unsigned char>(bytes.begin(), bytes.end());
}

p2p::NetworkEnvelope ProtocolMessageCodec::decodeNetworkEnvelope(
    const std::vector<unsigned char>& bytes
) {
    return p2p::NetworkEnvelope::decode(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

crypto::Hash256 ProtocolMessageCodec::hashNetworkEnvelope(
    const p2p::NetworkEnvelope& envelope
) {
    return crypto::taggedHash("NET-ENVELOPE", encodeNetworkEnvelope(envelope));
}

std::vector<unsigned char> ProtocolMessageCodec::encodeChainStatusMessage(
    const node::ChainStatusMessage& message
) {
    CanonicalWriter writer = beginObject(ObjectKind::CHAIN_STATUS);
    writer.writeString(message.networkId());
    writer.writeString(message.chainId());
    writer.writeString(message.protocolVersion());
    writer.writeUInt64(message.latestHeight());
    writer.writeHash(message.latestBlockHash());
    writer.writeUInt64(message.finalizedHeight());
    writer.writeHash(message.finalizedBlockHash());
    return writer.bytes();
}

node::ChainStatusMessage ProtocolMessageCodec::decodeChainStatusMessage(
    const std::vector<unsigned char>& bytes
) {
    CanonicalReader reader = openMessage(ObjectKind::CHAIN_STATUS, bytes);

    const std::string networkId = reader.readString();
    const std::string chainId = reader.readString();
    const std::string protocolVersion = reader.readString();
    const std::uint64_t latestHeight = reader.readUInt64();
    const crypto::Hash256 latestBlockHash = reader.readHash();
    const std::uint64_t finalizedHeight = reader.readUInt64();
    const crypto::Hash256 finalizedBlockHash = reader.readHash();

    node::ChainStatusMessage message(
        networkId,
        chainId,
        protocolVersion,
        latestHeight,
        latestBlockHash,
        finalizedHeight,
        finalizedBlockHash
    );

    reader.requireFullyConsumed();
    return message;
}

crypto::Hash256 ProtocolMessageCodec::hashChainStatusMessage(
    const node::ChainStatusMessage& message
) {
    return crypto::taggedHash("CHAIN-STATUS", encodeChainStatusMessage(message));
}

std::vector<unsigned char> ProtocolMessageCodec::encodeBlockLocator(
    const node::BlockLocator& locator
) {
    if (!locator.isValid()) {
        throw std::invalid_argument("Invalid block locator rejected by canonical codec.");
    }

    CanonicalWriter writer = beginObject(ObjectKind::BLOCK_LOCATOR);
    writer.writeUInt64(locator.fromHeight());
    writer.writeUInt64(locator.maxBlocks());
    writer.writeUInt32(static_cast<std::uint32_t>(locator.knownAncestorHashes().size()));

    for (const auto& hash : locator.knownAncestorHashes()) {
        writer.writeHash(hash);
    }

    return writer.bytes();
}

node::BlockLocator ProtocolMessageCodec::decodeBlockLocator(
    const std::vector<unsigned char>& bytes
) {
    CanonicalReader reader = openMessage(ObjectKind::BLOCK_LOCATOR, bytes);

    const std::uint64_t fromHeight = reader.readUInt64();
    const std::uint64_t maxBlocks = reader.readUInt64();
    const std::uint32_t hashCount = reader.readUInt32();

    if (hashCount == 0 ||
        hashCount > node::BlockLocator::MAX_KNOWN_ANCESTOR_HASHES) {
        throw std::length_error("Canonical block locator hash count is invalid.");
    }

    std::vector<crypto::Hash256> hashes;
    hashes.reserve(hashCount);

    for (std::uint32_t index = 0; index < hashCount; ++index) {
        hashes.push_back(reader.readHash());
    }

    reader.requireFullyConsumed();
    node::BlockLocator locator(fromHeight, maxBlocks, std::move(hashes));
    if (!locator.isValid()) {
        throw std::runtime_error("Decoded canonical block locator is invalid.");
    }
    return locator;
}

crypto::Hash256 ProtocolMessageCodec::hashBlockLocator(
    const node::BlockLocator& locator
) {
    return crypto::taggedHash("BLOCK-LOCATOR", encodeBlockLocator(locator));
}

std::vector<unsigned char> ProtocolMessageCodec::encodeNetworkBlockSyncRequest(
    const node::NetworkBlockSyncRequest& request
) {
    CanonicalWriter writer = beginObject(ObjectKind::BLOCK_SYNC_REQUEST);
    writer.writeString(request.requesterNodeId());
    writer.writeBytes(encodeBlockLocator(request.locator()));
    writer.writeInt64(request.createdAt());
    return writer.bytes();
}

node::NetworkBlockSyncRequest ProtocolMessageCodec::decodeNetworkBlockSyncRequest(
    const std::vector<unsigned char>& bytes
) {
    CanonicalReader reader = openMessage(ObjectKind::BLOCK_SYNC_REQUEST, bytes);

    const std::string requesterNodeId = reader.readString();
    const auto locator = decodeBlockLocator(reader.readBytes());
    const std::int64_t createdAt = reader.readInt64();

    node::NetworkBlockSyncRequest request(
        requesterNodeId,
        locator,
        createdAt
    );

    reader.requireFullyConsumed();
    return request;
}

crypto::Hash256 ProtocolMessageCodec::hashNetworkBlockSyncRequest(
    const node::NetworkBlockSyncRequest& request
) {
    return crypto::taggedHash("BLOCK-SYNC-REQUEST", encodeNetworkBlockSyncRequest(request));
}

std::vector<unsigned char> ProtocolMessageCodec::encodeBlockList(
    const std::vector<core::Block>& blocks
) {
    if (blocks.size() > MAX_BLOCK_LIST_COUNT) {
        throw std::length_error("Canonical block list exceeds protocol limit.");
    }

    CanonicalWriter writer = beginObject(ObjectKind::BLOCK_LIST);
    writer.writeUInt32(static_cast<std::uint32_t>(blocks.size()));

    for (const auto& block : blocks) {
        if (!block.isValid(false)) {
            throw std::invalid_argument("Invalid block rejected by canonical block list codec.");
        }
        writer.writeString(block.encode());
    }

    return writer.bytes();
}

std::vector<core::Block> ProtocolMessageCodec::decodeBlockList(
    const std::vector<unsigned char>& bytes
) {
    CanonicalReader reader = openMessage(ObjectKind::BLOCK_LIST, bytes);

    const std::uint32_t blockCount = reader.readUInt32();
    if (blockCount > MAX_BLOCK_LIST_COUNT) {
        throw std::length_error("Canonical block list exceeds protocol limit.");
    }

    std::vector<core::Block> blocks;
    blocks.reserve(blockCount);

    for (std::uint32_t index = 0; index < blockCount; ++index) {
        const std::string serializedBlock = reader.readString();
        core::Block decoded = core::Block::decode(serializedBlock);
        if (!decoded.isValid(false)) {
            throw std::runtime_error("Canonical block list contains invalid block.");
        }
        blocks.push_back(std::move(decoded));
    }

    reader.requireFullyConsumed();
    return blocks;
}

crypto::Hash256 ProtocolMessageCodec::hashBlockList(
    const std::vector<core::Block>& blocks
) {
    return crypto::taggedHash("BLOCK-LIST", encodeBlockList(blocks));
}

std::vector<unsigned char> ProtocolMessageCodec::encodeRoundAdvanceMessage(
    const node::RoundAdvanceMessage& message
) {
    if (!message.isValid()) {
        throw std::invalid_argument("Invalid round advance message rejected by canonical codec.");
    }

    CanonicalWriter writer = beginObject(ObjectKind::ROUND_ADVANCE);
    writer.writeUInt64(message.height());
    writer.writeUInt64(message.round());
    writer.writeString(message.proposerAddress());
    writer.writeInt64(message.createdAt());
    return writer.bytes();
}

node::RoundAdvanceMessage ProtocolMessageCodec::decodeRoundAdvanceMessage(
    const std::vector<unsigned char>& bytes
) {
    CanonicalReader reader = openMessage(ObjectKind::ROUND_ADVANCE, bytes);

    const std::uint64_t height = reader.readUInt64();
    const std::uint64_t round = reader.readUInt64();
    const std::string proposerAddress = reader.readString();
    const std::int64_t createdAt = reader.readInt64();

    node::RoundAdvanceMessage message(
        height,
        round,
        proposerAddress,
        createdAt
    );

    reader.requireFullyConsumed();
    if (!message.isValid()) {
        throw std::runtime_error("Canonical round advance message is invalid.");
    }

    return message;
}

crypto::Hash256 ProtocolMessageCodec::hashRoundAdvanceMessage(
    const node::RoundAdvanceMessage& message
) {
    return crypto::taggedHash("ROUND-ADVANCE", encodeRoundAdvanceMessage(message));
}

} // namespace nodo::serialization
