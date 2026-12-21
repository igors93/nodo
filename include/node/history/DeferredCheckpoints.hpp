#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

namespace nodo::node {

class NodeDataDirectoryConfig;
class NodeRuntime;
class NodeRuntimeManifest;

class CheckpointDelay final : public std::runtime_error {
public:
  CheckpointDelay(std::uint64_t at, const std::string &reason)
      : std::runtime_error(reason), height(at) {}
  const std::uint64_t height;
};

// One durable cursor covers the entire missing suffix. Every call repairs
// at most two scheduled heights, even when the node has been behind for days.
class DeferredCheckpoints {
public:
  static constexpr unsigned maxRepairs = 2;
  static bool pending(const NodeDataDirectoryConfig &directory);
  static std::optional<std::uint64_t> firstMissing(const NodeDataDirectoryConfig &directory,
                                                   const NodeRuntimeManifest &manifest);
  static void maintainUnderLock(const NodeDataDirectoryConfig &directory, const NodeRuntime &runtime,
                                 const NodeRuntimeManifest &manifest, std::uint64_t previousHeight);
  static void afterVerifiedBackfill(const NodeDataDirectoryConfig &directory,
                                    const NodeRuntimeManifest &manifest);
};

} // namespace nodo::node
