#include "storage/AtomicFile.hpp"
#include "FileReplacement.hpp"
#include "PageLease.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <system_error>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nodo::storage {

namespace {

thread_local AtomicFile::FaultHook faultHook = nullptr;
constexpr const char *TEMPORARY_WRITE_MARKER = ".tmp.";

std::string monotonicSuffix() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();

  static std::atomic<std::uint64_t> serial{0};
#ifdef _WIN32
  const auto pid = ::GetCurrentProcessId();
#else
  const auto pid = ::getpid();
#endif
  return std::to_string(pid) + "." +
         std::to_string(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) +
         "." + std::to_string(serial.fetch_add(1, std::memory_order_relaxed));
}

bool hasTemporaryWriteMarker(const std::filesystem::path &path) {
  const auto filename = path.filename();
  const auto &name = filename.native();
  static const auto marker = std::filesystem::path(TEMPORARY_WRITE_MARKER).native();
  const auto pos = name.rfind(marker);
  if (pos == std::filesystem::path::string_type::npos || pos == 0) return false;
  // Accept the original single number and the current pid.clock.serial
  // suffix. An unrelated file can legitimately contain ".tmp.".
  unsigned fields = 1;
  bool digits = false;
  for (auto i = pos + marker.size(); i < name.size(); ++i) {
    if (name[i] >= '0' && name[i] <= '9') {
      digits = true;
    } else if (name[i] == '.' && digits && fields < 3) {
      ++fields;
      digits = false;
    } else {
      return false;
    }
  }
  return digits && (fields == 1 || fields == 3);
}

// Keep the descriptor used for writing open until the durability barrier.
// Reopening by name leaves an interval where a replacement could be flushed.
class DurableFile {
public:
  enum class Mode { Create, Barrier, Read };
  explicit DurableFile(const std::filesystem::path &path, Mode mode)
      : m_path(path) {
    const bool create = mode == Mode::Create;
#ifdef _WIN32
    const auto native = detail::ioPath(path);
    const DWORD access = mode == Mode::Read ? GENERIC_READ : GENERIC_WRITE;
    const DWORD share = create ? 0 : FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const DWORD flags = create ? FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT
                               : mode == Mode::Barrier ? FILE_FLAG_OPEN_REPARSE_POINT
                                                       : FILE_ATTRIBUTE_NORMAL;
    if (!detail::retryWindowsIo([&] {
          m_handle = ::CreateFileW(native.c_str(), access, share, nullptr,
                                   create ? CREATE_NEW : OPEN_EXISTING, flags, nullptr);
          return m_handle != INVALID_HANDLE_VALUE;
        }, path)) {
      fail(mode == Mode::Read ? "Unable to open file for reading"
                              : "Cannot open file for durable publication");
    }
#else
    const int flags = create ? O_WRONLY | O_CREAT | O_EXCL
                             : mode == Mode::Barrier ? O_RDONLY | O_DIRECTORY : O_RDONLY;
    m_fd = ::open(path.c_str(), flags | O_CLOEXEC, 0600);
    if (m_fd < 0) {
      fail("Cannot open file for durable publication");
    }
#endif
  }
  DurableFile(const DurableFile &) = delete;
  DurableFile &operator=(const DurableFile &) = delete;
  ~DurableFile() { close(); }

  void write(std::string_view bytes) {
    while (!bytes.empty()) {
#ifdef _WIN32
      DWORD count = 0;
      const auto chunk = static_cast<DWORD>(std::min<std::size_t>(
          bytes.size(), std::numeric_limits<DWORD>::max()));
      if (!detail::retryWindowsIo([&] {
            return ::WriteFile(m_handle, bytes.data(), chunk, &count, nullptr);
          }, m_path)) {
        fail("Cannot write temporary file");
      }
#else
      const auto count = ::write(m_fd, bytes.data(), bytes.size());
      if (count < 0) {
        if (errno == EINTR) {
          continue;
        }
        fail("Cannot write temporary file");
      }
#endif
      if (count == 0) {
        throw std::runtime_error("Short write to temporary file");
      }
      bytes.remove_prefix(static_cast<std::size_t>(count));
    }
  }

  // Read the size and bytes from one opened version. In particular, no
  // intermediate std::string may contain a sensitive file's contents.
  template <typename Buffer> Buffer read() {
#ifdef _WIN32
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(m_handle, &size)) fail("Cannot determine file size");
    const auto length = size.QuadPart;
#else
    struct stat info{};
    if (::fstat(m_fd, &info) != 0) fail("Cannot determine file size");
    if (!S_ISREG(info.st_mode)) throw std::runtime_error("Expected a regular file");
    const auto length = info.st_size;
#endif
    if (length < 0 || static_cast<std::uintmax_t>(length) >
                          std::numeric_limits<std::size_t>::max()) {
      throw std::runtime_error("Invalid file size");
    }
    Buffer data;
    data.resize(static_cast<std::size_t>(length));
    for (std::size_t offset = 0; offset < data.size();) {
      const auto remaining = data.size() - offset;
#ifdef _WIN32
      const auto chunk = static_cast<DWORD>(std::min<std::size_t>(
          remaining, std::numeric_limits<DWORD>::max()));
      DWORD count = 0;
      if (!detail::retryWindowsIo([&] {
            return ::ReadFile(m_handle, data.data() + offset, chunk, &count, nullptr);
          }, m_path)) {
        fail("Cannot read file");
      }
#else
      const auto count = ::read(m_fd, data.data() + offset, remaining);
      if (count < 0) {
        if (errno == EINTR) continue;
        fail("Cannot read file");
      }
#endif
      if (count == 0) throw std::runtime_error("Unexpected end of file");
      offset += static_cast<std::size_t>(count);
    }
    return data;
  }

  void syncAndClose() {
#ifdef _WIN32
    detail::flushFile(m_handle, m_path);
#else
    detail::flushFile(m_fd, m_path);
#endif
    if (!close()) {
      fail("Cannot close file after sync");
    }
  }

private:
  [[noreturn]] void fail(const char *message) const {
#ifdef _WIN32
    const std::error_code error(static_cast<int>(::GetLastError()), std::system_category());
#else
    const std::error_code error(errno, std::generic_category());
#endif
    throw std::filesystem::filesystem_error(message, m_path, error);
  }
  bool close() noexcept {
#ifdef _WIN32
    const auto handle = m_handle;
    m_handle = INVALID_HANDLE_VALUE;
    return handle == INVALID_HANDLE_VALUE || ::CloseHandle(handle);
#else
    const int fd = m_fd;
    m_fd = -1;
    return fd < 0 || ::close(fd) == 0;
#endif
  }

  const std::filesystem::path &m_path;
#ifdef _WIN32
  HANDLE m_handle = INVALID_HANDLE_VALUE;
#else
  int m_fd = -1;
#endif
};

void syncRename(const std::filesystem::path &path) {
#ifndef _WIN32
  const auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
  DurableFile(parent, DurableFile::Mode::Barrier).syncAndClose();
#endif
  // Windows replacements use MoveFileExW with MOVEFILE_WRITE_THROUGH.
  AtomicFile::notifyFaultHookForTesting("atomic.sync-parent", path);
}

void createParent(const std::filesystem::path &path) {
  if (path.empty() || std::filesystem::exists(path)) {
    return;
  }
  if (path == path.parent_path()) {
    throw std::runtime_error("Unavailable storage root: " + path.string());
  }
  createParent(path.parent_path());
  if (std::filesystem::create_directory(path)) {
    syncRename(path);
  }
}

} // namespace

void AtomicFile::setFaultHookForTesting(FaultHook hook) noexcept {
  faultHook = hook;
}

void AtomicFile::notifyFaultHookForTesting(std::string_view step,
                                            const std::filesystem::path &path) {
  if (faultHook) {
    faultHook(step, path);
  }
}

void AtomicFile::retireDirectory(const std::filesystem::path &path,
                                 const std::filesystem::path &backup) {
  if (!std::filesystem::is_directory(std::filesystem::symlink_status(path)) ||
      std::filesystem::exists(std::filesystem::symlink_status(backup)))
    throw std::invalid_argument("Invalid unpublished directory retirement.");
#ifdef _WIN32
  tip_pages::PageLease::retire(path, backup, [&] { detail::replaceFile(path, backup, true); });
#else
  detail::replaceFile(path, backup, true);
#endif
  syncRename(backup);
}

void AtomicFile::syncParent(const std::filesystem::path &path) {
#ifdef _WIN32
  // Win32 has no portable directory fsync. After a write-through rename,
  // retrying the barrier also flushes the file currently owning the name.
  // Created directories follow the same barrier as createParent().
  const auto status = std::filesystem::symlink_status(path);
  if (std::filesystem::exists(status) && !std::filesystem::is_directory(status)) {
    DurableFile(path, DurableFile::Mode::Barrier).syncAndClose();
  }
#endif
  syncRename(path);
}

bool AtomicFile::removeDurable(const std::filesystem::path &path) {
  const auto status = std::filesystem::symlink_status(path);
  if (!std::filesystem::exists(status)) {
    return false;
  }
  if (!std::filesystem::is_regular_file(status)) {
    throw std::runtime_error("Refusing to remove a non-regular file: " + path.string());
  }
#ifdef _WIN32
  // A read-only file can sometimes be renamed even though DeleteFileW
  // would fail afterwards. Refuse it before changing the published name.
  const DWORD attributes = ::GetFileAttributesW(path.c_str());
  if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_READONLY)) {
    const auto code = attributes == INVALID_FILE_ATTRIBUTES ? ::GetLastError()
                                                            : ERROR_ACCESS_DENIED;
    throw std::filesystem::filesystem_error(
        "Cannot retire file", path, {static_cast<int>(code), std::system_category()});
  }
  // A write-through rename retires the published name before deletion.
  // Interruption here can leave only a disposable temporary file.
  const auto retired = makeTemporaryPath(path);
  detail::replaceFile(path, retired, true);
  notifyFaultHookForTesting("atomic.retire", path);
  const auto native = detail::ioPath(retired);
  if (!detail::retryWindowsIo([&] { return ::DeleteFileW(native.c_str()); },
                              retired, true)) {
    const std::error_code error(static_cast<int>(::GetLastError()), std::system_category());
    if (error.value() != ERROR_FILE_NOT_FOUND) {
      throw std::filesystem::filesystem_error("Cannot remove retired file", retired, error);
    }
  }
#else
  std::filesystem::remove(path);
#endif
  notifyFaultHookForTesting("atomic.remove", path);
  syncRename(path);
  return true;
}

void AtomicFile::writeTextFile(const std::filesystem::path &path,
                               std::string_view contents) {
  if (path.empty()) {
    throw std::invalid_argument("Atomic write path cannot be empty.");
  }
  createParent(path.parent_path());
  const auto temporaryPath = makeTemporaryPath(path);
  bool created = false;
  try {
    DurableFile output(temporaryPath, DurableFile::Mode::Create);
    created = true;
    output.write(contents);
    notifyFaultHookForTesting("atomic.write", path);
    output.syncAndClose();
    notifyFaultHookForTesting("atomic.sync", path);
    detail::replaceFile(temporaryPath, path);
    created = false;
    notifyFaultHookForTesting("atomic.rename", path);
    syncRename(path);
  } catch (...) {
    if (created) {
      std::error_code ignored;
#ifdef _WIN32
      std::filesystem::remove(detail::ioPath(temporaryPath), ignored);
#else
      std::filesystem::remove(temporaryPath, ignored);
#endif
    }
    throw;
  }
}

std::string AtomicFile::readTextFile(const std::filesystem::path &path) {
#ifdef _WIN32
  std::shared_lock lock(detail::publicationGate(path));
#endif
  return DurableFile(path, DurableFile::Mode::Read).read<std::string>();
}

crypto::SecureBuffer
AtomicFile::readSensitiveFile(const std::filesystem::path &path) {
#ifdef _WIN32
  std::shared_lock lock(detail::publicationGate(path));
#endif
  return DurableFile(path, DurableFile::Mode::Read).read<crypto::SecureBuffer>();
}

bool AtomicFile::isTemporaryWriteFile(const std::filesystem::path &path) {
  return hasTemporaryWriteMarker(path);
}

std::vector<std::filesystem::path>
AtomicFile::listTemporaryWriteFiles(const std::filesystem::path &directory) {
  std::vector<std::filesystem::path> temporaryFiles;

  if (directory.empty() || !std::filesystem::exists(directory)) {
    return temporaryFiles;
  }

  for (const auto &entry : std::filesystem::directory_iterator(directory)) {
    if (!std::filesystem::is_regular_file(entry.symlink_status())) {
      continue;
    }

    if (isTemporaryWriteFile(entry.path())) {
      temporaryFiles.push_back(entry.path());
    }
  }

  return temporaryFiles;
}

std::size_t
AtomicFile::removeTemporaryWriteFiles(const std::filesystem::path &directory) {
  std::size_t removed = 0;

  for (const std::filesystem::path &path : listTemporaryWriteFiles(directory)) {
    std::error_code removeError;
    if (std::filesystem::remove(path, removeError) && !removeError) {
      ++removed;
    }
  }

  return removed;
}

std::filesystem::path
AtomicFile::makeTemporaryPath(const std::filesystem::path &path) {
  auto temporary = path;
  temporary += TEMPORARY_WRITE_MARKER;
  temporary += monotonicSuffix();
  return temporary;
}

} // namespace nodo::storage
