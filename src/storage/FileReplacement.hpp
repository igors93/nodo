#pragma once

#include "storage/AtomicFile.hpp"

#include <cerrno>
#include <filesystem>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <array>
#include <chrono>
#include <mutex>
#include <shared_mutex>
#else
#include <unistd.h>
#endif

namespace nodo::storage::detail {

#ifdef _WIN32
// A checkpoint generation contains a 64-digit ID. Appending the atomic
// write suffix can exceed MAX_PATH even when the final name fits.
// Keep the original paths for sibling checks, publication locks and hooks.
inline std::filesystem::path ioPath(const std::filesystem::path &path) {
  if (path.native().starts_with(LR"(\\?\)") || path.native().starts_with(LR"(\\.\)"))
    return path;
  const auto full = std::filesystem::absolute(path).lexically_normal().make_preferred().native();
  if (full.size() < MAX_PATH) return path;
  if (full.starts_with(LR"(\\)")) return LR"(\\?\UNC\)" + full.substr(2);
  return LR"(\\?\)" + full;
}

// MinGW's timed pthread write lock can abort during reader contention.
// Use native SRW operations and keep the writer's wait on a steady clock.
class PublicationGate {
  SRWLOCK admission = SRWLOCK_INIT;
  SRWLOCK gate = SRWLOCK_INIT;

public:
  PublicationGate() = default;
  PublicationGate(const PublicationGate &) = delete;
  PublicationGate &operator=(const PublicationGate &) = delete;
  bool try_lock_for(std::chrono::milliseconds wait) noexcept {
    if (::TryAcquireSRWLockExclusive(&gate)) return true;
    // Stop admitting new local readers while the existing ones drain.
    // Polling the data lock alone can starve a writer under continuous RPC.
    if (!::TryAcquireSRWLockExclusive(&admission)) return false;
    const auto deadline = std::chrono::steady_clock::now() + wait;
    bool locked = ::TryAcquireSRWLockExclusive(&gate) != FALSE;
    while (!locked && std::chrono::steady_clock::now() < deadline) {
      ::Sleep(1);
      // The scheduler can wake us after the deadline. Make the final
      // attempt before admitting another wave of local readers.
      locked = ::TryAcquireSRWLockExclusive(&gate) != FALSE;
    }
    ::ReleaseSRWLockExclusive(&admission);
    return locked;
  }
  void unlock() noexcept { ::ReleaseSRWLockExclusive(&gate); }
  void lock_shared() noexcept {
    ::AcquireSRWLockShared(&admission);
    ::AcquireSRWLockShared(&gate);
    ::ReleaseSRWLockShared(&admission);
  }
  void unlock_shared() noexcept { ::ReleaseSRWLockShared(&gate); }
};

// MoveFileExW can reject an open destination even with FILE_SHARE_DELETE.
// Give a pending rename a chance between local reads. This bounded table
// is only a scheduling aid. Other processes and aliases still rely on the
// native rename and sharing checks, as do readers that outlast the wait.
inline PublicationGate &publicationGate(const std::filesystem::path &path) {
  static std::array<PublicationGate, 64> gates;
  return gates[std::filesystem::hash_value(path.filename()) % gates.size()];
}

// On Windows replacing an open destination can report ACCESS_DENIED,
// just like a read-only target or insufficient rights. Probe without
// deleting anything. A reader can close between the rename and probe.
// When DELETE itself is denied, propagate the original error immediately.
inline bool canRetryReplacement(const std::filesystem::path &path) {
  const DWORD attributes = ::GetFileAttributesW(path.c_str());
  if (attributes == INVALID_FILE_ATTRIBUTES ||
      (attributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_DIRECTORY |
                     FILE_ATTRIBUTE_REPARSE_POINT))) {
    return false;
  }
  const HANDLE probe = ::CreateFileW(path.c_str(), DELETE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (probe == INVALID_HANDLE_VALUE) {
    const auto error = ::GetLastError();
    return error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION;
  }
  return ::CloseHandle(probe) != FALSE;
}

// One initial attempt plus six bounded waits (126 ms in total). Callers
// retry a single failed system call, never an entire append or transaction.
template <typename Operation>
bool retryWindowsIo(Operation operation, const std::filesystem::path &path = {},
                    bool checkDestination = false) {
  for (DWORD delay = 2;; delay *= 2) {
    if (operation()) return true;
    const DWORD error = ::GetLastError();
    if (delay > 64 ||
        (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION &&
         !(error == ERROR_ACCESS_DENIED && checkDestination && canRetryReplacement(path)))) {
      ::SetLastError(error);
      return false;
    }
    AtomicFile::notifyFaultHookForTesting("windows.retry", path);
    ::Sleep(delay);
  }
}

inline void flushFile(HANDLE handle, const std::filesystem::path &path) {
  if (!retryWindowsIo([&] { return ::FlushFileBuffers(handle); }, path)) {
    const std::error_code error(static_cast<int>(::GetLastError()), std::system_category());
    throw std::filesystem::filesystem_error("FlushFileBuffers failed", path, error);
  }
}
#else
inline void flushFile(int fd, const std::filesystem::path &path) {
  while (::fsync(fd) != 0) {
    if (errno == EINTR) continue;
    const std::error_code error(errno, std::generic_category());
    throw std::filesystem::filesystem_error("fsync failed", path, error);
  }
}
#endif

// Publish siblings in one rename. Never unlink a published destination or
// enable a cross-volume copy fallback. Retired names must be unused.
inline void replaceFile(const std::filesystem::path &temporary,
                        const std::filesystem::path &destination,
                        bool retire = false) {
  if (temporary.parent_path() != destination.parent_path()) {
    throw std::invalid_argument("Atomic replacement requires sibling paths");
  }
#ifdef _WIN32
  const auto from = ioPath(temporary);
  const auto to = ioPath(destination);
  const DWORD flags = MOVEFILE_WRITE_THROUGH | (retire ? 0 : MOVEFILE_REPLACE_EXISTING);
  const auto &published = retire ? temporary : destination;
  auto &gate = publicationGate(published);
  if (!retryWindowsIo([&] {
        DWORD error;
        {
          std::unique_lock lock(gate, std::chrono::milliseconds(2));
          if (::MoveFileExW(from.c_str(), to.c_str(), flags)) return true;
          error = ::GetLastError();
        }
        ::SetLastError(error);
        return false;
      }, published, true)) {
    const std::error_code error(static_cast<int>(::GetLastError()), std::system_category());
    throw std::filesystem::filesystem_error("Atomic file replacement failed",
                                            temporary, destination, error);
  }
#else
  (void)retire;
  std::filesystem::rename(temporary, destination);
#endif
}

} // namespace nodo::storage::detail
