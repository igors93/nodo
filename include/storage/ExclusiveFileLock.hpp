#pragma once

#include <filesystem>
#include <string>

namespace nodo::storage {

// An exclusive OS lock on one persistent file. A competing acquisition fails
// immediately, including from another handle in the same process. The file
// is never replaced, so every holder locks the same file. Releasing the lock
// leaves the file in place.
class [[nodiscard]] ExclusiveFileLock final {
public:
  // `label` names the lock in errors. `busyMessage` is the text of the
  // std::system_error thrown when another holder owns the lock.
  ExclusiveFileLock(const std::filesystem::path &lockFile, const std::string &label,
                    const std::string &busyMessage);
  ~ExclusiveFileLock() noexcept;

  ExclusiveFileLock(const ExclusiveFileLock &) = delete;
  ExclusiveFileLock &operator=(const ExclusiveFileLock &) = delete;
  ExclusiveFileLock(ExclusiveFileLock &&) = delete;
  ExclusiveFileLock &operator=(ExclusiveFileLock &&) = delete;

private:
#ifdef _WIN32
  void *m_handle;
#else
  int m_descriptor;
#endif
};

} // namespace nodo::storage
