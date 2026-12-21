#include "FinalizationWorker.hpp"

#include "FinalizationTransaction.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/NodeRuntime.hpp"
#include "node/SnapshotCapacity.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "utils/Logger.hpp"

#include <chrono>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace nodo::node::finalization {
namespace {
using storage::AtomicFile;
namespace fs = std::filesystem;

fs::path path(const NodeDataDirectoryConfig &dir) {
  return dir.rootPath() / "finalization.maintenance.pending";
}

storage::HistoryWriteLock acquireHistory(const NodeDataDirectoryConfig &dir) {
  // A concurrent reload may already be finishing this marker. Retry only
  // contention during lock acquisition, never an interrupted write.
  for (unsigned attempt = 0; ; ++attempt) {
    try {
      return storage::HistoryWriteLock(dir.rootPath());
    } catch (const std::system_error &error) {
      if (attempt >= 8 || error.code() != std::errc::resource_unavailable_try_again)
        throw;
      std::this_thread::sleep_for(std::chrono::milliseconds(2U << attempt));
    }
  }
}

// The start and target are immutable. Never infer the parent from the
// latest block count, especially on a multi-height sync or pinned base.
std::string encode(const NodeRuntimeManifest &manifest, std::uint64_t previous,
                   const crypto::Hash256 &parent) {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(previous);
  writer.writeHash(parent);
  writer.writeHash(crypto::sha256(manifest.toFileContents()));
  return writer.byteString() +
         crypto::taggedHash("LOCAL/MAINTENANCE/1", writer.byteString()).toBytes();
}

void requireCurrent(const NodeDataDirectoryConfig &dir, const NodeRuntimeManifest &manifest) {
  const auto disk = NodeDataDirectory::loadManifest(dir);
  if (!disk.loaded() || disk.manifest().toFileContents() != manifest.toFileContents())
    throw std::runtime_error("Maintenance target is no longer the published history.");
}
} // namespace

thread_local Worker *Worker::active = nullptr;

struct Worker::Job {
  NodeDataDirectoryConfig dir;
  NodeRuntime runtime;
  NodeRuntimeManifest target;
  std::uint64_t exportLimit;
};

bool Worker::pending(const NodeDataDirectoryConfig &dir) {
  const auto status = fs::symlink_status(path(dir));
  if (!fs::exists(status)) return false;
  if (!fs::is_regular_file(status)) throw std::runtime_error("Unsafe maintenance marker.");
  return true;
}

void Worker::recover(const NodeDataDirectoryConfig &dir, const NodeRuntime &runtime,
                     const NodeRuntimeManifest &manifest) {
  if (!pending(dir)) return;
  requireCurrent(dir, manifest);
  if (fs::file_size(path(dir)) != 104)
    throw std::runtime_error("Invalid maintenance marker length.");
  const auto bytes = AtomicFile::readTextFile(path(dir));
  serialization::CanonicalReader reader(bytes, 104);
  const auto previous = reader.readUInt64();
  const auto hash = reader.readHash();
  if (previous < manifest.checkpointHeight() || previous >= manifest.latestBlockHeight() ||
      runtime.blockchain().hashAtHeight(previous) != hash ||
      bytes != encode(manifest, previous, hash))
    throw std::runtime_error("Maintenance range does not match finalized history.");
  maintainUnderLock(dir, runtime, manifest, previous);
  AtomicFile::removeDurable(path(dir));
}

bool Worker::schedule(const NodeDataDirectoryConfig &dir, const NodeRuntime &runtime,
                      const NodeRuntimeManifest &manifest, const NodeRuntimeManifest &parent) {
  if (!active) return false;
  if (active->queued || pending(dir))
    throw std::runtime_error("Previous maintenance has not finished.");
  auto job = std::make_shared<const Job>(
      Job{dir, runtime, manifest, ScopedCheckpointExportLimit::budget(UINT64_MAX)});
  AtomicFile::writeTextFile(path(dir), encode(manifest, parent.latestBlockHeight(),
                                              parent.latestBlockHash()));
  active->queued = std::move(job);
  return true;
}

void Worker::beforePublish(const NodeDataDirectoryConfig &dir, const NodeRuntimeManifest &parent) {
  // A tick may accept several batches. Finish the older one under the
  // caller's lock before either A/B slot can be reused.
  if (active && active->queued) {
    const auto &job = *active->queued;
    if (!fs::equivalent(dir.rootPath(), job.dir.rootPath()) ||
        parent.toFileContents() != job.target.toFileContents())
      throw std::runtime_error("Out-of-order maintenance publication.");
    // An independent authenticated reload may have finished this range
    // between batches. In either case the same manifest must still be live.
    requireCurrent(dir, job.target);
    const ScopedCheckpointExportLimit budget(job.exportLimit);
    recover(dir, job.runtime, job.target);
    active->queued.reset();
  }
  if (pending(dir))
    throw std::runtime_error("Reload outstanding maintenance before extending history.");
}

bool Worker::waitLocked() noexcept {
  if (running.valid()) {
    try {
      failed = !running.get();
    } catch (...) {
      failed = true;
    }
  }
  return !failed;
}

Worker::Tick::Tick(Worker &owner) : worker(owner), guard(owner.mutex, std::defer_lock) {
  if (active == &owner) return; // Nested orchestrator tick inside the daemon.
  if (active) throw std::logic_error("Overlapping daemon maintenance contexts.");
  guard.lock();
  owner.completed = owner.running.valid();
  owner.waitLocked();
  active = &owner;
}

Worker::Tick::~Tick() {
  if (!guard.owns_lock()) return;
  active = nullptr;
  if (worker.queued) worker.launch();
}

void Worker::launch() noexcept {
  try {
    running = std::async(std::launch::async, [job = std::move(queued)] {
      try {
        const ScopedCheckpointExportLimit budget(job->exportLimit);
        const auto lock = acquireHistory(job->dir);
        CertifiedBlockAlarm::requireClear(job->dir);
        if (fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(job->dir))) ||
            fs::exists(fs::symlink_status(job->dir.pruningJournalPath())))
          throw std::runtime_error("Interrupted history transaction requires recovery.");
        requireCurrent(job->dir, job->target);
        recover(job->dir, job->runtime, job->target);
        return true;
      } catch (const std::exception &error) {
        utils::log(utils::LogLevel::ERR, "FinalizationWorker")
            << "Maintenance stopped at height " << job->target.latestBlockHeight()
            << ". " << error.what() << std::endl;
        return false;
      }
    });
  } catch (...) {
    // The marker was made durable before the tick acknowledged the commit.
    // No allocation or thread failure may drop it or permit a later range.
    failed = true;
  }
}

Worker::~Worker() { stop(); }

void Worker::stop() noexcept {
  std::lock_guard lock(mutex);
  waitLocked();
  failed = false; // start() authenticates the directory again before ticking.
}
} // namespace nodo::node::finalization
