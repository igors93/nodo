#ifndef NODO_NODE_LIGHT_CLIENT_SERVICE_HPP
#define NODO_NODE_LIGHT_CLIENT_SERVICE_HPP

#include "node/LightClientProtocol.hpp"
#include "node/NodeRuntime.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::node {

// Capture these immutable histories together while the runtime is locked.
// Their persistent containers and thread-safe caches are shared by copies.
struct FinalizedHistoryView {
  explicit FinalizedHistoryView(const NodeRuntime &runtime);
  bool contains(std::uint64_t height) const;

  const core::Blockchain chain;
  const consensus::BlockFinalizationRegistry finality;
  const config::GenesisConfig genesis;
};

class LightClientService {
public:
  static std::optional<LightClientHeader> headerAt(const NodeRuntime &runtime,
                                                   std::uint64_t height);

  static std::vector<LightClientHeader> headerRange(const NodeRuntime &runtime,
                                                    std::uint64_t fromHeight,
                                                    std::uint64_t maxHeaders);

  static std::optional<LightClientHeader>
  latestFinalizedHeader(const NodeRuntime &runtime);

  static std::string checkpointJson(const NodeRuntime &runtime);
  static std::string headerRangeJson(const NodeRuntime &runtime,
                                     std::uint64_t fromHeight,
                                     std::uint64_t maxHeaders);
  static std::string accountProofJson(const NodeRuntime &runtime,
                                      const std::string &address);
  static std::string transactionProofJson(const NodeRuntime &runtime,
                                          const std::string &transactionId);
  static std::string transactionProofJson(const FinalizedHistoryView &history,
                                          const std::string &transactionId);

private:
  // The server resolves the ID once against the pinned retention window.
  // Reuse that exact body when constructing the proof.
  friend class NodeRpcServer;
  static std::string proofForRecord(const FinalizedHistoryView &history,
                                    const crypto::Hash256 &requestedId,
                                    const core::LocatedRecord &found);
};

} // namespace nodo::node

#endif
