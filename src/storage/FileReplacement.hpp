#pragma once

#include <filesystem>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace nodo::storage::detail {

// The temporary file and destination are siblings. Never unlink a published
// file to work around a sharing violation, even when the retry budget expires.
inline void replaceFile(const std::filesystem::path &temporary,
                        const std::filesystem::path &destination) {
#ifdef _WIN32
  // A reader without FILE_SHARE_DELETE can briefly prevent replacement.
  // The total wait is bounded to 126 ms per replacement.
  for (DWORD delay = 2;; delay *= 2) {
    if (::MoveFileExW(temporary.c_str(), destination.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
      return;
    }
    const auto error = ::GetLastError();
    if (delay > 64 || (error != ERROR_SHARING_VIOLATION &&
                       error != ERROR_LOCK_VIOLATION && error != ERROR_ACCESS_DENIED)) {
      throw std::filesystem::filesystem_error(
          "Atomic file replacement failed", temporary, destination,
          std::error_code(static_cast<int>(error), std::system_category()));
    }
    ::Sleep(delay);
  }
#else
  std::filesystem::rename(temporary, destination);
#endif
}

} // namespace nodo::storage::detail
