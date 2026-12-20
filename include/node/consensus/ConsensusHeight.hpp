#ifndef NODO_NODE_CONSENSUS_HEIGHT_HPP
#define NODO_NODE_CONSENSUS_HEIGHT_HPP

#include "node/NodeRuntime.hpp"

#include <cstdint>
#include <limits>

namespace nodo::consensus {

// Legacy snapshot imports can receive blocks while their checkpoint is
// unverified. Validators may only sign over a finalized, authenticated tip.
inline bool isActiveConsensusHeight(const node::NodeRuntime &runtime,
                                    std::uint64_t height) {
  const auto &chain = runtime.blockchain();
  const auto &finality = runtime.finalizationRegistry();
  return !chain.empty() && (!chain.hasSnapshotBase() || chain.replayBase()) &&
         finality.baseHeight() == chain.baseHeight() &&
         finality.highestFinalizedHeight() == chain.tipHeight() &&
         chain.tipHeight() != std::numeric_limits<std::uint64_t>::max() &&
         height == chain.nextHeight() &&
         height == runtime.consensusRoundManager().currentState().height();
}

} // namespace nodo::consensus

#endif
