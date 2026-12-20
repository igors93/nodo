#ifndef NODO_NODE_FAST_SYNC_SNAPSHOT_SERVICE_HPP
#define NODO_NODE_FAST_SYNC_SNAPSHOT_SERVICE_HPP

#include "node/FastSyncSnapshot.hpp"

#include <cstdint>

namespace nodo::node {

class NodeDataDirectoryConfig;

// Derived snapshots are a local cache. Exporting them cannot advance
// a sync cursor or authorize an authenticated checkpoint installation.
class FastSyncSnapshotService {
public:
  static FastSyncSnapshot buildSnapshot(const NodeRuntime &runtime,
                                        std::int64_t now);

  static bool persistSnapshot(const NodeDataDirectoryConfig &directoryConfig,
                              const FastSyncSnapshot &snapshot);
};

} // namespace nodo::node

#endif
