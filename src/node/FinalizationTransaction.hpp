#pragma once

#include "node/FinalizedBlockStore.hpp"

namespace nodo::node {
class CertifiedBlockAlarm;
}

namespace nodo::node::finalization {

// Only the offline verifier may publish while an alarm holds the signing gate.
class AlarmResolution final {
  friend class nodo::node::CertifiedBlockAlarm;
  AlarmResolution() = default;
  AlarmResolution(const AlarmResolution &) = delete;
};

// Caller holds the history lock for the entire operation. Both live imports
// and locally built batches go through the same publication boundary.
FinalizedBlockStoreResult publish(
    const NodeDataDirectoryConfig &directory, NodeRuntime &staged,
    const NodeRuntimeManifest &parent, std::int64_t updatedAt,
    const std::vector<std::string> &artifacts, const AlarmResolution *resolution = nullptr);

bool isAppendJournal(const std::string &bytes);
void maintainUnderLock(const NodeDataDirectoryConfig &, const NodeRuntime &,
                       const NodeRuntimeManifest &, std::uint64_t previousHeight);
void recover(const NodeDataDirectoryConfig &directory, const std::string &bytes);
void finishRecovery(const NodeDataDirectoryConfig &directory,
                    const NodeRuntime &runtime, const NodeRuntimeManifest &manifest);

} // namespace nodo::node::finalization
