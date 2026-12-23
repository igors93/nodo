#pragma once

#include "storage/ExclusiveFileLock.hpp"

#include <filesystem>

namespace nodo::storage {

// Hold across the manifest read, recovery or commit, and publication. A
// competing acquisition fails immediately, including in the same process.
// The lock file stays in place so every writer locks the same file.
class [[nodiscard]] HistoryWriteLock final {
public:
  explicit HistoryWriteLock(const std::filesystem::path &rootPath);
  ~HistoryWriteLock() noexcept;

  HistoryWriteLock(const HistoryWriteLock &) = delete;
  HistoryWriteLock &operator=(const HistoryWriteLock &) = delete;
  HistoryWriteLock(HistoryWriteLock &&) = delete;
  HistoryWriteLock &operator=(HistoryWriteLock &&) = delete;

private:
  ExclusiveFileLock m_lock;
};

} // namespace nodo::storage
