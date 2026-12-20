#pragma once

#include "archive/ArchivalProof.hpp"
#include "node/history/CheckpointBootstrap.hpp"
#include "node/history/HistoryRetentionPolicy.hpp"

#include <functional>
#include <optional>

namespace nodo::node {

class HistoryStore;
class NodeRuntime;

// The V1 registry has no canonical provider, operator bond or proof
// transaction. The inclusion height here is an independent observation in
// the isolated experiment. It is deliberately unusable as a finalized fact.
struct RehearsalResponse {
  archive::ArchivalProof proof;
  std::uint64_t observedHeight = 0;
};

struct RehearsalInputs {
  std::vector<archive::ArchiveProviderRegistration> registrations;
  std::function<std::optional<serialization::V1MerkleTree::InclusionProof>(
      std::uint64_t segment)> membership;
  std::function<std::optional<RehearsalResponse>(
      const archive::ArchivalChallenge &challenge)> response;
  NodeStorageMode mode = NodeStorageMode::NORMAL;
  std::uint64_t retentionBlocks = 0;
  std::uint32_t retainedSnapshots = 0;
  // Zero uses the real interval. A shorter interval exercises many
  // retention boundaries in a small isolated store without changing BFT.
  std::uint64_t experimentalEpochBlocks = 0;
};

// These measurements cannot be passed to the pruning engine, to its
// journal or to a retention policy publication. No file is written.
struct RehearsalResult {
  std::uint64_t candidateBelowHeight = 0;
  std::uint64_t coveredBelowHeight = 0;
  std::uint64_t verifiedSegments = 0;
  std::uint64_t verifiedResponses = 0;
  std::string reason;
};

class PruningRehearsal {
public:
  static RehearsalResult evaluate(const HistoryStore &store, const NodeRuntime &runtime,
                                  const TrustedCheckpointAnchor &anchor, std::int64_t now,
                                  const RehearsalInputs &experiment);
};

} // namespace nodo::node
