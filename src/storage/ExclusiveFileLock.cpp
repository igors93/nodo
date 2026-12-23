#include "storage/ExclusiveFileLock.hpp"

#include <cctype>

#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nodo::storage {
namespace {

std::string capitalized(std::string text) {
  if (!text.empty()) {
    text.front() = static_cast<char>(std::toupper(static_cast<unsigned char>(text.front())));
  }
  return text;
}

} // namespace

ExclusiveFileLock::ExclusiveFileLock(const std::filesystem::path &path,
                                     const std::string &label,
                                     const std::string &busyMessage) {
  const auto reportBusy = [&]() {
    throw std::system_error(
        std::make_error_code(std::errc::resource_unavailable_try_again), busyMessage);
  };
  if (path.empty()) {
    throw std::invalid_argument("Missing " + label + " lock file.");
  }
#ifdef _WIN32
  // Deny deletion while open. A replacement file would have its own lock.
  m_handle = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (m_handle == INVALID_HANDLE_VALUE) {
    const DWORD error = ::GetLastError();
    if (error == ERROR_SHARING_VIOLATION) {
      reportBusy();
    }
    throw std::system_error(static_cast<int>(error), std::system_category(),
                            "Unable to open " + label + " lock file");
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(m_handle, &info)) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(m_handle);
    throw std::system_error(static_cast<int>(error), std::system_category(),
                            "Unable to inspect " + label + " lock file");
  }
  if (info.dwFileAttributes &
      (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) {
    ::CloseHandle(m_handle);
    throw std::invalid_argument(capitalized(label) + " lock requires a regular file.");
  }
  OVERLAPPED offset{};
  constexpr DWORD flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;
  if (!::LockFileEx(m_handle, flags, 0, 1, 0, &offset)) {
    const DWORD error = ::GetLastError();
    ::CloseHandle(m_handle);
    if (error == ERROR_LOCK_VIOLATION) {
      reportBusy();
    }
    throw std::system_error(static_cast<int>(error), std::system_category(),
                            "Unable to lock " + label);
  }
#else
  m_descriptor = ::open(path.c_str(),
                        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                        0600);
  if (m_descriptor < 0) {
    throw std::system_error(errno, std::generic_category(),
                            "Unable to open " + label + " lock file");
  }
  struct stat info {};
  if (::fstat(m_descriptor, &info) != 0) {
    const int error = errno;
    ::close(m_descriptor);
    throw std::system_error(error, std::generic_category(),
                            "Unable to inspect " + label + " lock file");
  }
  if (!S_ISREG(info.st_mode)) {
    ::close(m_descriptor);
    throw std::invalid_argument(capitalized(label) + " lock requires a regular file.");
  }
  // flock associates the lock with this open file description. Closing a
  // second, unsuccessful acquisition cannot drop the first holder's lock.
  if (::flock(m_descriptor, LOCK_EX | LOCK_NB) != 0) {
    const int error = errno;
    ::close(m_descriptor);
    if (error == EWOULDBLOCK) {
      reportBusy();
    }
    throw std::system_error(error, std::generic_category(), "Unable to lock " + label);
  }
#endif
}

ExclusiveFileLock::~ExclusiveFileLock() noexcept {
#ifdef _WIN32
  OVERLAPPED offset{};
  ::UnlockFileEx(m_handle, 0, 1, 0, &offset);
  ::CloseHandle(m_handle);
#else
  ::close(m_descriptor);
#endif
}

} // namespace nodo::storage
