#pragma once

#include <filesystem>
#include <future>
#include <memory>
#include <mutex>

namespace nodo::node {
class NodeDataDirectoryConfig;
class NodeRuntime;
class NodeRuntimeManifest;

namespace finalization {

// One immutable range per daemon. A tick owns the producer side. The
// consumer starts after the outer tick releases its runtime and history
// locks. The next tick applies backpressure before taking either lock.
class Worker {
  struct Job;
  std::mutex mutex;
  std::shared_ptr<const Job> queued;
  std::future<bool> running;
  bool failed = false;
  bool completed = false;
  static thread_local Worker *active;
  bool waitLocked() noexcept;
  void launch() noexcept;

public:
  class Tick {
    Worker &worker;
    std::unique_lock<std::mutex> guard;
  public:
    explicit Tick(Worker &owner);
    ~Tick();
    bool ready() const { return !worker.failed; }
    bool completedMaintenance() const { return worker.completed; }
  };

  ~Worker();
  void stop() noexcept;
  static bool schedule(const NodeDataDirectoryConfig &, const NodeRuntime &,
                       const NodeRuntimeManifest &, const NodeRuntimeManifest &parent);
  static void beforePublish(const NodeDataDirectoryConfig &, const NodeRuntimeManifest &parent);
  static void recover(const NodeDataDirectoryConfig &, const NodeRuntime &,
                      const NodeRuntimeManifest &);
  static bool pending(const NodeDataDirectoryConfig &);
};
} // namespace finalization
} // namespace nodo::node
