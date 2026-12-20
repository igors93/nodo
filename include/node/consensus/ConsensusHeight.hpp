#ifndef NODO_NODE_CONSENSUS_HEIGHT_HPP
#define NODO_NODE_CONSENSUS_HEIGHT_HPP

#include "node/NodeRuntime.hpp"

#include <cstdint>
#include <limits>

namespace nodo::consensus {

// A matching height alone cannot bind the finality history to this chain.
inline bool isActiveConsensusHeight(const node::NodeRuntime &runtime,
                                    std::uint64_t height) {
  const auto &chain = runtime.blockchain();
  const auto &finality = runtime.finalizationRegistry();
  return runtime.isRunning() && !chain.empty() && finality.matchesBase(chain) &&
         finality.highestFinalizedHeight() == chain.tipHeight() &&
         (chain.tipHeight() == 0 || finality.isFinalizedBlock(chain.tipHeight(), chain.tipHash())) &&
         chain.tipHeight() != std::numeric_limits<std::uint64_t>::max() &&
         height == chain.nextHeight() &&
         height == runtime.consensusRoundManager().currentState().height();
}

} // namespace nodo::consensus

#endif
