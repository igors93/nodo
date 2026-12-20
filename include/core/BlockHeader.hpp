#ifndef NODO_CORE_BLOCK_HEADER_HPP
#define NODO_CORE_BLOCK_HEADER_HPP

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::core {

// The authenticated resource suffix is absent only on genesis and the
// explicitly selected historical profile. The protocol version fixes
// maxBlockUnits and the unit price floor for this development network.
struct BlockResources {
  std::uint64_t baseFeePerUnit = 0;
  std::uint64_t resourceUnits = 0;
  std::uint64_t feeBase = 0;

  friend bool operator==(const BlockResources &, const BlockResources &) = default;
};

/*
 * The committed fields of a block. The block ID is H("BLOCK", encode()), so
 * a holder of these bytes can check a block ID without the block body.
 */
struct BlockHeader {
  std::uint64_t height = 0;
  // All-zero only at height 0.
  crypto::Hash256 parentId;
  std::int64_t timestamp = 0;
  std::uint32_t recordCount = 0;
  crypto::Hash256 recordsRoot;
  std::optional<crypto::Hash256> stateRoot;
  std::optional<crypto::Hash256> receiptsRoot;

  BlockResources resources{};

  bool isValid() const;
  std::string encode() const;
  // Throws for anything but the canonical bytes of one valid header.
  static BlockHeader decode(std::string_view bytes);
  crypto::Hash256 blockId() const;

  friend bool operator==(const BlockHeader &, const BlockHeader &) = default;
};

} // namespace nodo::core

#endif
