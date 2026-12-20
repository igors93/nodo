#include "storage/AtomicFile.hpp"
#include "FileReplacement.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <system_error>

#ifndef _WIN32
#include <fcntl.h>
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
  const std::string filename = path.filename().string();

  return filename.find(TEMPORARY_WRITE_MARKER) != std::string::npos;
}

// Keep the descriptor used for writing open until the durability barrier.
// Reopening by name leaves an interval where a replacement could be flushed.
class DurableFile {
public:
  explicit DurableFile(const std::filesystem::path &path, bool create)
      : m_path(path) {
#ifdef _WIN32
    m_handle = ::CreateFileW(path.c_str(), GENERIC_WRITE,
                             create ? 0 : FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, create ? CREATE_NEW : OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                             nullptr);
    if (m_handle == INVALID_HANDLE_VALUE) {
      fail("Cannot open file for durable publication");
    }
#else
    m_fd = ::open(path.c_str(), create ? O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC
                                      : O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0600);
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
      if (!::WriteFile(m_handle, bytes.data(), chunk, &count, nullptr)) {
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

  void syncAndClose() {
#ifdef _WIN32
    if (!::FlushFileBuffers(m_handle)) {
#else
    if (::fsync(m_fd) != 0) {
#endif
      fail("Cannot sync file");
    }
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
  DurableFile(parent, false).syncAndClose();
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

void AtomicFile::syncParent(const std::filesystem::path &path) {
#ifdef _WIN32
  // Win32 has no portable directory fsync. After a write-through rename,
  // retrying the barrier also flushes the file currently owning the name.
  if (std::filesystem::exists(path)) {
    DurableFile(path, false).syncAndClose();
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
  // A write-through rename retires the published name before deletion.
  // Interruption here can leave only a disposable temporary file.
  const auto retired = makeTemporaryPath(path);
  detail::replaceFile(path, retired);
  notifyFaultHookForTesting("atomic.retire", path);
  std::filesystem::remove(retired);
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
    DurableFile output(temporaryPath, true);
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
      std::filesystem::remove(temporaryPath, ignored);
    }
    throw;
  }
}

std::string AtomicFile::readTextFile(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::in | std::ios::binary);

  if (!input) {
    throw std::runtime_error("Unable to open file for reading: " +
                             path.string());
  }

  input.seekg(0, std::ios::end);
  const std::streampos end = input.tellg();

  if (end < 0) {
    throw std::runtime_error("Unable to determine file size: " + path.string());
  }

  std::string contents;
  contents.resize(static_cast<std::size_t>(end));

  input.seekg(0, std::ios::beg);

  if (!contents.empty()) {
    input.read(contents.data(), static_cast<std::streamsize>(contents.size()));

    if (input.gcount() != static_cast<std::streamsize>(contents.size())) {
      throw std::runtime_error("Unable to read complete file: " +
                               path.string());
    }
  }

  return contents;
}

crypto::SecureBuffer
AtomicFile::readSensitiveFile(const std::filesystem::path &path) {
  std::ifstream input;
  // Unbuffered: the bytes go straight from the OS into secure memory.
  input.rdbuf()->pubsetbuf(nullptr, 0);
  input.open(path, std::ios::in | std::ios::binary);

  if (!input) {
    throw std::runtime_error("Unable to open file for reading: " +
                             path.string());
  }

  input.seekg(0, std::ios::end);
  const std::streampos end = input.tellg();

  if (end < 0) {
    throw std::runtime_error("Unable to determine file size: " + path.string());
  }

  crypto::SecureBuffer contents(static_cast<std::size_t>(end));

  input.seekg(0, std::ios::beg);

  if (!contents.empty()) {
    input.read(reinterpret_cast<char *>(contents.data()),
               static_cast<std::streamsize>(contents.size()));

    if (input.gcount() != static_cast<std::streamsize>(contents.size())) {
      throw std::runtime_error("Unable to read complete file: " +
                               path.string());
    }
  }

  return contents;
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
    if (!entry.is_regular_file()) {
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
