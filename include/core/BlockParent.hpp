#ifndef NODO_CORE_BLOCK_PARENT_HPP
#define NODO_CORE_BLOCK_PARENT_HPP

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::core {

/*
 * BlockParent is the typed parent reference of a block. It replaces the
 * former "GENESIS" and "SNAPSHOT" string sentinels that used to stand in for
 * a parent hash.
 *
 * - GENESIS: height 0 has no parent. Following protocol v1 (ADR 0005), the
 *   header commits the all-zero parent ID, and textual interfaces render it
 *   as 64 zero digits. A zero parent ID is accepted only at height 0, so no
 *   other block can claim to descend from "nothing".
 * - BLOCK: the parent is the block with the given (never all-zero) ID.
 * - SNAPSHOT_BASE: the local placeholder that Blockchain::resetFromSnapshot
 *   installs at a fast-sync boundary. Its parent history is not held. This
 *   kind exists only in memory: it renders as an empty field, which every
 *   text parser rejects, and only Block::createSnapshotBase can produce it
 *   (roadmap 3.5 replaces the placeholder with a QC-anchored trusted
 *   header).
 */
class BlockParent {
public:
  enum class Kind : std::uint8_t { GENESIS = 0, BLOCK = 1, SNAPSHOT_BASE = 2 };

  static BlockParent genesis() noexcept;
  static BlockParent snapshotBase() noexcept;
  // Throws std::invalid_argument for the all-zero ID, which is reserved for
  // the genesis parent.
  static BlockParent block(const crypto::Hash256 &parentId);

  // Implicit conversion: a block whose parent is the block `parentId`.
  // Throws std::invalid_argument for the all-zero ID.
  BlockParent(const crypto::Hash256 &parentId); // NOLINT(google-explicit-constructor)

  Kind kind() const noexcept;
  bool isGenesis() const noexcept;
  bool isBlock() const noexcept;
  bool isSnapshotBase() const noexcept;

  // True only for a BLOCK parent with exactly this ID.
  bool references(const crypto::Hash256 &blockId) const noexcept;

  // The parent ID committed by the header: the parent block ID, or the
  // all-zero ID for GENESIS and SNAPSHOT_BASE.
  const crypto::Hash256 &committedId() const noexcept;

  // The parent for a block at `index` with this committed ID: the all-zero ID
  // is GENESIS and is accepted only at index 0. Returns nullopt otherwise.
  static std::optional<BlockParent> fromCommittedId(const crypto::Hash256 &id,
                                                    std::uint64_t index) noexcept;

  // Textual form for files, JSON-RPC and logs: 64 lowercase hex digits.
  // SNAPSHOT_BASE has no parseable form and renders as "".
  std::string toText() const;

  // Parses the textual form for a block at `index`. The all-zero ID is
  // accepted only at index 0 (GENESIS); any other spelling must be a
  // canonical non-zero hash at index > 0. Returns nullopt otherwise.
  static std::optional<BlockParent> fromText(std::string_view text,
                                             std::uint64_t index) noexcept;

  friend bool operator==(const BlockParent &, const BlockParent &) = default;

private:
  BlockParent(Kind kind, const crypto::Hash256 &id) noexcept;

  Kind m_kind;
  crypto::Hash256 m_id;
};

std::string blockParentKindToString(BlockParent::Kind kind);

} // namespace nodo::core

#endif
