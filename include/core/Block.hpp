#ifndef NODO_CORE_BLOCK_HPP
#define NODO_CORE_BLOCK_HPP

#include "core/BlockHeader.hpp"
#include "core/BlockParent.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ProtocolLimits.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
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
 * BlockParent identifying genesis or the prior block. Optional
 * commitments are std::optional and never use placeholder strings. A block
 * has no text form: it is hashed, sent and stored as its canonical bytes.
 */
class Block {
public:
  static constexpr std::size_t MAX_RECORDS = ProtocolLimits::MAX_BLOCK_RECORDS;
  static constexpr std::size_t MAX_SERIALIZED_BYTES =
      ProtocolLimits::MAX_SERIALIZED_BLOCK_BYTES;
  static constexpr std::size_t MAX_RECORD_PAYLOAD_BYTES =
      ProtocolLimits::MAX_RECORD_PAYLOAD_BYTES;

  Block(std::uint64_t index, BlockParent parent,
        std::vector<LedgerRecord> records, std::int64_t timestamp,
        std::optional<crypto::Hash256> stateRoot = std::nullopt,
        std::optional<crypto::Hash256> receiptsRoot = std::nullopt,
        BlockResources resources = {});

  static Block
  createGenesisBlock(std::vector<LedgerRecord> records, std::int64_t timestamp,
                     std::optional<crypto::Hash256> stateRoot = std::nullopt);

  std::uint64_t index() const;
  const BlockParent &parent() const;
  // The committed parent ID: parent().committedId(). All-zero for genesis.
  const crypto::Hash256 &previousHash() const;
  const crypto::Hash256 &hash() const;
  std::int64_t timestamp() const;
  const std::vector<LedgerRecord> &records() const;
  const std::optional<crypto::Hash256> &stateRoot() const;
  const std::optional<crypto::Hash256> &receiptsRoot() const;
  // Ordered Merkle root over the canonical bytes of the records.
  const crypto::Hash256 &recordsRoot() const;

  bool metered() const { return m_resources.baseFeePerUnit != 0; }
  std::uint64_t baseFeePerUnit() const { return m_resources.baseFeePerUnit; }
  std::uint64_t resourceUnits() const { return m_resources.resourceUnits; }
  const BlockResources &resources() const { return m_resources; }
  bool isGenesisBlock() const;
  bool isValid(bool requireProtocolCommitments = true) const;

  /*
   * Text-boundary validator: true if `root` is the canonical textual form of
   * a commitment hash, exactly 64 lowercase hex characters. Rejects empty
   * strings, placeholder labels and any other spelling.
   */
  static bool isCanonicalCommitmentRoot(const std::string &root);

  bool hasCanonicalStateRoot() const;
  bool hasCanonicalReceiptsRoot() const;

  // The block ID commits the canonical header and its ordered record root.
  BlockHeader header() const;

  // Canonical bytes: header || records. The block ID is never part of them.
  std::string encode() const;

  // Throws for anything but the canonical bytes of one valid block whose
  // header commits exactly the records that follow it.
  static Block decode(std::string_view bytes);

private:
  bool isWithinResourceLimits() const;
  std::uint64_t m_index;
  BlockParent m_parent;
  crypto::Hash256 m_hash;
  crypto::Hash256 m_recordsRoot;
  std::vector<LedgerRecord> m_records;
  std::int64_t m_timestamp;
  std::optional<crypto::Hash256> m_stateRoot;
  std::optional<crypto::Hash256> m_receiptsRoot;
  BlockResources m_resources;
};

// Canonical text of an optional commitment root: hex, or "" when absent.
std::string optionalRootToText(const std::optional<crypto::Hash256> &root);

// Parses optionalRootToText's output; nullopt-of-optional on a malformed
// (non-empty, non-canonical) value.
std::optional<std::optional<crypto::Hash256>>
optionalRootFromText(const std::string &text);

} // namespace nodo::core

#endif
