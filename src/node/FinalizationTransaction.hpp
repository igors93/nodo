#pragma once

#include "node/FinalizedBlockStore.hpp"

namespace nodo::node::finalization {

// Caller holds the history lock for the entire operation. Both live imports
// and locally built batches go through the same publication boundary.
FinalizedBlockStoreResult publish(
    const NodeDataDirectoryConfig &directory, NodeRuntime &staged,
    const NodeRuntimeManifest &parent, std::int64_t updatedAt,
    const std::vector<std::string> &artifacts);

bool isAppendJournal(const std::string &bytes);
void recover(const NodeDataDirectoryConfig &directory, const std::string &bytes);
void finishRecovery(const NodeDataDirectoryConfig &directory,
                    const NodeRuntime &runtime, const NodeRuntimeManifest &manifest);

} // namespace nodo::node::finalization
