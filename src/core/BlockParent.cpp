#include "core/BlockParent.hpp"

#include <stdexcept>

namespace nodo::core {

BlockParent::BlockParent(Kind kind, const crypto::Hash256 &id) noexcept
    : m_kind(kind), m_id(id) {}

BlockParent::BlockParent(const crypto::Hash256 &parentId)
    : m_kind(Kind::BLOCK), m_id(parentId) {
  if (parentId.isZero()) {
    throw std::invalid_argument(
        "The all-zero parent ID is reserved for the genesis block.");
  }
}

BlockParent BlockParent::genesis() noexcept {
  return BlockParent(Kind::GENESIS, crypto::Hash256::zero());
}

BlockParent BlockParent::snapshotBase() noexcept {
  return BlockParent(Kind::SNAPSHOT_BASE, crypto::Hash256::zero());
}

BlockParent BlockParent::block(const crypto::Hash256 &parentId) {
  return BlockParent(parentId);
}

BlockParent::Kind BlockParent::kind() const noexcept { return m_kind; }

bool BlockParent::isGenesis() const noexcept { return m_kind == Kind::GENESIS; }

bool BlockParent::isBlock() const noexcept { return m_kind == Kind::BLOCK; }

bool BlockParent::isSnapshotBase() const noexcept {
  return m_kind == Kind::SNAPSHOT_BASE;
}

bool BlockParent::references(const crypto::Hash256 &blockId) const noexcept {
  return m_kind == Kind::BLOCK && m_id == blockId;
}

const crypto::Hash256 &BlockParent::committedId() const noexcept {
  return m_id;
}

std::string BlockParent::toText() const {
  if (m_kind == Kind::SNAPSHOT_BASE) {
    return "";
  }
  return m_id.toHex();
}

std::optional<BlockParent> BlockParent::fromText(std::string_view text,
                                                 std::uint64_t index) noexcept {
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(text);
  return id.has_value() ? fromCommittedId(*id, index) : std::nullopt;
}

std::optional<BlockParent>
BlockParent::fromCommittedId(const crypto::Hash256 &id,
                             std::uint64_t index) noexcept {
  if (id.isZero() != (index == 0)) {
    return std::nullopt;
  }
  return id.isZero() ? genesis() : BlockParent(Kind::BLOCK, id);
}

std::string blockParentKindToString(BlockParent::Kind kind) {
  switch (kind) {
  case BlockParent::Kind::GENESIS:
    return "GENESIS";
  case BlockParent::Kind::BLOCK:
    return "BLOCK";
  case BlockParent::Kind::SNAPSHOT_BASE:
    return "SNAPSHOT_BASE";
  }
  return "UNKNOWN";
}

} // namespace nodo::core
