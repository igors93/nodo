#ifndef NODO_CORE_BLOCK_PARENT_HPP
#define NODO_CORE_BLOCK_PARENT_HPP

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::core {

/*
 * Genesis alone commits the all-zero parent ID at height zero. Every
 * successor references the nonzero ID of its parent, including the first
 * retained block above a locally authenticated checkpoint.
 */
class BlockParent {
public:
  enum class Kind : std::uint8_t { GENESIS = 0, BLOCK = 1 };

  static BlockParent genesis() noexcept;
  // Throws std::invalid_argument for the all-zero ID, which is reserved for
  // the genesis parent.
  static BlockParent block(const crypto::Hash256 &parentId);

  // Implicit conversion: a block whose parent is the block `parentId`.
  // Throws std::invalid_argument for the all-zero ID.
  BlockParent(const crypto::Hash256 &parentId); // NOLINT(google-explicit-constructor)

  Kind kind() const noexcept;
  bool isGenesis() const noexcept;
  bool isBlock() const noexcept;

  // True only for a BLOCK parent with exactly this ID.
  bool references(const crypto::Hash256 &blockId) const noexcept;

  // The parent ID committed by the header: the parent block ID, or the
  // all-zero ID for GENESIS.
  const crypto::Hash256 &committedId() const noexcept;

  // The parent for a block at `index` with this committed ID: the all-zero ID
  // is GENESIS and is accepted only at index 0. Returns nullopt otherwise.
  static std::optional<BlockParent> fromCommittedId(const crypto::Hash256 &id,
                                                    std::uint64_t index) noexcept;

  // Textual form for files, JSON-RPC and logs: 64 lowercase hex digits.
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
