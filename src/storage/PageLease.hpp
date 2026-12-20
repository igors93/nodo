#pragma once

#ifdef _WIN32
#include <algorithm>
#include <filesystem>
#include <memory>
#include <mutex>
#include <vector>

namespace nodo::storage::tip_pages {

// Win32 permits moving an open file with FILE_SHARE_DELETE, but an open
// descendant can still prevent a directory rename. Suspend only readers of
// the checkpoint being retired. They follow the generation to its new name
// before an installer can reuse the original path. POSIX needs no registry.
struct PageLease {
  std::mutex mutex;
  std::filesystem::path path;
  virtual ~PageLease() = default;
  virtual void detach() = 0;
  virtual void attach() = 0;

  static void pin(const std::shared_ptr<PageLease> &lease, const std::filesystem::path &source) {
    std::lock_guard lock(registryMutex);
    std::erase_if(readers, [](const auto &item) { return item.expired(); });
    lease->path = std::filesystem::absolute(source).lexically_normal();
    lease->attach();
    readers.push_back(lease);
  }

  static void retire(const std::filesystem::path &source, const std::filesystem::path &backup,
                     auto rename) {
    std::lock_guard lock(registryMutex);
    const auto from = std::filesystem::absolute(source).lexically_normal();
    const auto to = std::filesystem::absolute(backup).lexically_normal();
    struct Move {
      std::shared_ptr<PageLease> reader;
      std::unique_lock<std::mutex> lock;
      std::filesystem::path destination;
    };
    std::vector<Move> moves;
    for (const auto &weak : readers) {
      auto reader = weak.lock();
      if (!reader) continue;
      const auto relative = reader->path.lexically_relative(from);
      if (relative.empty() || *relative.begin() == "..") continue;
      moves.push_back({reader, std::unique_lock(reader->mutex), to / relative});
    }
    // Allocate every new path first. On failure the old path remains valid
    // and the next read retries the open. Never redirect on a failed move.
    for (auto &move : moves) move.reader->detach();
    rename();
    for (auto &move : moves) move.reader->path.swap(move.destination);
    for (auto &move : moves) move.reader->attach();
  }

private:
  inline static std::mutex registryMutex;
  inline static std::vector<std::weak_ptr<PageLease>> readers;
};

} // namespace nodo::storage::tip_pages
#endif
