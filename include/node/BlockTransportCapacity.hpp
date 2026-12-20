#ifndef NODO_NODE_BLOCK_TRANSPORT_CAPACITY_HPP
#define NODO_NODE_BLOCK_TRANSPORT_CAPACITY_HPP

#include <cstddef>

namespace nodo::core {
class Block;
}
namespace nodo::consensus {
class FinalizedBlockRecord;
}

namespace nodo::node {

// Development wire format. The authenticated validator set for this height
// bounds the signer bitmap and timestamps even before the first vote.
class BlockTransportCapacity {
public:
  static constexpr std::size_t kMaxSyncResponseBytes = 2 * 1024 * 1024;

  static bool fitsCandidate(const core::Block &block,
                            std::size_t validatorCount) noexcept;
  static bool fitsFinalized(const core::Block &block, std::size_t validatorCount,
                            const consensus::FinalizedBlockRecord &record) noexcept;
};

} // namespace nodo::node

#endif
