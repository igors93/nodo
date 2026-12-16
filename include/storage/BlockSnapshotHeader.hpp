#ifndef NODO_STORAGE_BLOCK_SNAPSHOT_HEADER_HPP
#define NODO_STORAGE_BLOCK_SNAPSHOT_HEADER_HPP

#include "core/BlockParent.hpp"
#include "crypto/Hash256.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::storage {

/*
 * BlockSnapshotHeader is a validated metadata view extracted from a serialized
 * block snapshot on disk.
 *
 * Security principle:
 * Before full block deserialization, a node should verify the stored block
 * header, block hash, record count, and previous-hash continuity.
 */
class BlockSnapshotHeader {
public:
    /*
     * Rebuilds a BlockSnapshotHeader from a serialized block snapshot.
     *
     * This method delegates parsing to serialization::BlockSnapshotHeaderCodec
     * so block snapshot metadata is parsed through a single audited boundary.
     */
    static BlockSnapshotHeader fromSerializedBlock(
        const std::string& serializedBlock
    );

    static BlockSnapshotHeader fromFile(
        const std::string& filePath
    );

    static bool validateHeaderSequence(
        const std::vector<BlockSnapshotHeader>& headers
    );

    BlockSnapshotHeader(
        std::uint64_t blockIndex,
        core::BlockParent parent,
        crypto::Hash256 blockHash,
        std::int64_t timestamp,
        std::size_t recordCount,
        std::string headerPayload,
        crypto::Hash256 calculatedHash
    );

    std::uint64_t blockIndex() const;
    const core::BlockParent& parent() const;
    // The committed parent ID (all-zero for genesis).
    const crypto::Hash256& previousHash() const;
    const crypto::Hash256& blockHash() const;
    std::int64_t timestamp() const;
    std::size_t recordCount() const;
    const std::string& headerPayload() const;
    const crypto::Hash256& calculatedHash() const;

    bool isGenesisHeader() const;
    bool isValid() const;

    std::string serialize() const;

private:
    static std::string readFile(
        const std::string& filePath
    );

    std::uint64_t m_blockIndex;
    core::BlockParent m_parent;
    crypto::Hash256 m_blockHash;
    std::int64_t m_timestamp;
    std::size_t m_recordCount;
    std::string m_headerPayload;
    crypto::Hash256 m_calculatedHash;
};

} // namespace nodo::storage

#endif