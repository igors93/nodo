#ifndef NODO_NODE_COMMITTED_EPOCH_REPORTS_HPP
#define NODO_NODE_COMMITTED_EPOCH_REPORTS_HPP

namespace nodo::node {

class NodeDataDirectoryConfig;
class NodeRuntime;
class NodeRuntimeManifest;

class CommittedEpochReports {
public:
  // Call under the history writer lock, after publishing the manifest.
  // A failed refresh is retryable maintenance. These projections never
  // authorize finality, supply changes or a vote.
  static void refresh(const NodeDataDirectoryConfig &directory,
                      const NodeRuntime &runtime,
                      const NodeRuntimeManifest &manifest);

private:
  friend class NodeDataDirectory;
  // Also used inside the unpublished bootstrap generation, after all
  // successor records and the tip have passed durable readback.
  static void project(const NodeDataDirectoryConfig &directory,
                      const NodeRuntime &runtime,
                      const NodeRuntimeManifest &manifest);
};

} // namespace nodo::node

#endif
