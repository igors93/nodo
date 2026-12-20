#include "node/FastSyncSnapshotService.hpp"

#include "node/FastSyncSnapshotStore.hpp"
#include "node/NodeDataDirectory.hpp"

namespace nodo::node {

FastSyncSnapshot FastSyncSnapshotService::buildSnapshot(
    const NodeRuntime& runtime,
    std::int64_t now
) {
    return FastSyncSnapshot::fromRuntime(runtime, now);
}

bool FastSyncSnapshotService::persistSnapshot(
    const NodeDataDirectoryConfig& directoryConfig,
    const FastSyncSnapshot& snapshot
) {
    if (!directoryConfig.isValid()) {
        return false;
    }
    const FastSyncSnapshotStore store(
        directoryConfig.fastSyncSnapshotsDirectoryPath()
    );
    return store.save(snapshot);
}

} // namespace nodo::node
