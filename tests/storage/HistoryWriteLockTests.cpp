#include "storage/HistoryWriteLock.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;
using nodo::storage::HistoryWriteLock;

static_assert(!std::is_copy_constructible_v<HistoryWriteLock>);
static_assert(!std::is_move_constructible_v<HistoryWriteLock>);
static_assert(std::is_nothrow_destructible_v<HistoryWriteLock>);

void require(bool ok, const char *message) {
  if (!ok) {
    throw std::runtime_error(message);
  }
}

constexpr int acquired = 0;
constexpr int busy = 2;
constexpr int failed = 3;
#ifdef _WIN32
// argv[1] selects this test in the grouped runner. Give just the child a
// distinct argv[0] so the same probe also works in the standalone binary.
constexpr wchar_t childCommand[] =
    L"NodoHistoryWriteLockProbe storage_HistoryWriteLockTests";
#endif

int probe(const fs::path &root, bool abandon = false) {
  try {
    const HistoryWriteLock lock(root);
    if (abandon) {
      // Simulate process termination without running the lock destructor.
      std::_Exit(acquired);
    }
    return acquired;
  } catch (const std::system_error &error) {
    return error.code() == std::errc::resource_unavailable_try_again
               ? busy
               : failed;
  } catch (const std::invalid_argument &) {
    return failed;
  }
}

int probeInChild(const fs::path &root) {
#ifdef _WIN32
  std::wstring executable(32768, L'\0');
  const DWORD size = ::GetModuleFileNameW(
      nullptr, executable.data(), static_cast<DWORD>(executable.size()));
  require(size > 0 && size < executable.size(), "Cannot locate test program.");
  executable.resize(size);
  std::wstring command(childCommand);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr,
                           FALSE, CREATE_NO_WINDOW, nullptr, root.c_str(),
                           &startup, &process),
          "Cannot start lock probe.");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done =
      ::WaitForSingleObject(process.hProcess, 10000) == WAIT_OBJECT_0 &&
      ::GetExitCodeProcess(process.hProcess, &code);
  ::CloseHandle(process.hProcess);
  require(done, "Lock probe blocked or failed.");
  return static_cast<int>(code);
#else
  const pid_t pid = ::fork();
  require(pid >= 0, "Cannot fork lock probe.");
  if (pid == 0) {
    ::alarm(10);
    std::_Exit(probe(root, true));
  }
  int status = 0;
  pid_t result;
  do {
    result = ::waitpid(pid, &status, 0);
  } while (result < 0 && errno == EINTR);
  require(result == pid && WIFEXITED(status), "Lock probe blocked or failed.");
  return WEXITSTATUS(status);
#endif
}

void testHistoryWriteLock() {
  const auto suffix = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto root = fs::temp_directory_path() /
                    ("nodo history lock " + std::to_string(suffix));
  const auto other = root / "other";
  const auto file = root / "history.write.lock";
  require(probe({}) == failed, "Empty paths must not lock the working tree.");
  require(probe(root) == failed && !fs::exists(root),
          "Lock acquisition must not initialize a missing data directory.");
  require(fs::create_directory(root), "Cannot create test directory.");
  try {
    fs::create_directory(other);
    {
      const HistoryWriteLock first(root);
      require(probe(root / ".") == busy, "The lock must not be reentrant.");
      require(probe(other) == acquired, "Separate roots must be independent.");
      require(probeInChild(root) == busy, "A second writer entered the lock.");
      require(probe(root) == busy, "A failed acquisition released the owner.");
    }
    require(fs::is_regular_file(file), "Unlock must preserve the lock file.");
    std::ofstream(file) << "marker";
    require(probeInChild(root) == acquired, "Child could not acquire the lock.");
    require(probe(root) == acquired, "An exited writer left a stale lock.");
    require(fs::file_size(file) == 6, "Lock acquisition truncated the file.");
    fs::remove(file);
    fs::create_directory(file);
    require(probe(root) == failed, "The lock file cannot be a directory.");
  } catch (...) {
    std::error_code ignored;
    fs::remove_all(root, ignored);
    throw;
  }
  fs::remove_all(root);
}

} // namespace

int main() {
#ifdef _WIN32
  if (std::wstring_view(::GetCommandLineW()) == childCommand) {
    return probe(".", true);
  }
#endif
  testHistoryWriteLock();
  std::cout << "HistoryWriteLockTests passed.\n";
  return 0;
}
