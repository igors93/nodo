#ifndef NODO_CORE_BLOCK_HPP
#define NODO_CORE_BLOCK_HPP

#include "core/BlockParent.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ProtocolLimits.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::core {

/*
 * Block groups accepted LedgerRecords into a hashable structure.
 *
 * Security principle:
 * A block must be deterministic. The same block data must always produce
 * the same block hash.
 *
 * Hashes are held as 32-byte crypto::Hash256 values. The parent is a typed
 * BlockParent (genesis, parent block, or local snapshot base); optional
 * commitments are std::optional and never use placeholder strings. Hex
 * appears only in the text header and serialization below.
 */
class Block {
public:
  static constexpr std::size_t MAX_RECORDS = ProtocolLimits::MAX_BLOCK_RECORDS;
  static constexpr std::size_t MAX_SERIALIZED_BYTES =
      ProtocolLimits::MAX_SERIALIZED_BLOCK_BYTES;
  static constexpr std::size_t MAX_RECORD_PAYLOAD_BYTES =
      ProtocolLimits::MAX_RECORD_PAYLOAD_BYTES;

  // Throws std::invalid_argument for a SNAPSHOT_BASE parent: only
  // createSnapshotBase builds that placeholder.
  Block(std::uint64_t index, BlockParent parent,
        std::vector<LedgerRecord> records, std::int64_t timestamp,
        std::optional<crypto::Hash256> stateRoot = std::nullopt,
        std::optional<crypto::Hash256> receiptsRoot = std::nullopt);

  static Block
  createGenesisBlock(std::vector<LedgerRecord> records, std::int64_t timestamp,
                     std::optional<crypto::Hash256> stateRoot = std::nullopt);

  // Local fast-sync base placeholder at `height` carrying the verified block
  // ID and state root of the snapshot boundary (roadmap 3.5).
  static Block createSnapshotBase(std::uint64_t height,
                                  const crypto::Hash256 &hash,
                                  const crypto::Hash256 &stateRoot);

  std::uint64_t index() const;
  const BlockParent &parent() const;
  // The committed parent ID: parent().committedId(). All-zero for genesis.
  const crypto::Hash256 &previousHash() const;
  const crypto::Hash256 &hash() const;
  std::int64_t timestamp() const;
  const std::vector<LedgerRecord> &records() const;
  const std::optional<crypto::Hash256> &stateRoot() const;
  const std::optional<crypto::Hash256> &receiptsRoot() const;
  crypto::Hash256 recordsRoot() const;

  bool isGenesisBlock() const;
  bool isSnapshotBase() const;
  bool isValid(bool requireProtocolCommitments = true) const;

  /*
   * Text-boundary validator: true if `root` is the canonical textual form of
   * a commitment hash, exactly 64 lowercase hex characters. Rejects empty
   * strings, placeholder labels and any other spelling.
   */
  static bool isCanonicalCommitmentRoot(const std::string &root);

  bool hasCanonicalStateRoot() const;
  bool hasCanonicalReceiptsRoot() const;

  /*
   * Compact deterministic representation of the block header. Records are
   * committed by their ordered Merkle root and live only in the body.
   *
   * This payload excludes the final hash field.
   * The hash is calculated from this payload.
   */
  std::string headerPayload() const;

  /*
   * Full deterministic serialization.
   *
   * This includes the final block hash.
   */
  std::string serialize() const;

  /*
   * Reconstruct a Block from its serialized form produced by serialize().
   * Returns nullopt if the payload is malformed, any hash field is not in
   * canonical form, the parent does not match the height, or hash
   * verification fails.
   */
  static std::optional<Block> deserialize(const std::string &text);

private:
  struct SnapshotBaseTag {};
  Block(SnapshotBaseTag, std::uint64_t height, const crypto::Hash256 &hash,
        const crypto::Hash256 &stateRoot);

  bool isWithinResourceLimits() const;
  std::uint64_t m_index;
  BlockParent m_parent;
  crypto::Hash256 m_hash;
  std::vector<LedgerRecord> m_records;
  std::int64_t m_timestamp;
  std::optional<crypto::Hash256> m_stateRoot;
  std::optional<crypto::Hash256> m_receiptsRoot;

  crypto::Hash256 calculateHash() const;
};

// Canonical text of an optional commitment root: hex, or "" when absent.
std::string optionalRootToText(const std::optional<crypto::Hash256> &root);

// Parses optionalRootToText's output; nullopt-of-optional on a malformed
// (non-empty, non-canonical) value.
std::optional<std::optional<crypto::Hash256>>
optionalRootFromText(const std::string &text);

} // namespace nodo::core

#endif
