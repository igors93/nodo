#include "storage/AtomicFile.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <future>
#include <latch>
#include <stdexcept>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

std::filesystem::path tempRoot() {
  const auto nonce =
      std::chrono::steady_clock::now().time_since_epoch().count();
  return std::filesystem::temp_directory_path() /
         ("nodo_atomic_security_" + std::to_string(nonce));
}

void testNewFileCreated() {
  const auto root = tempRoot();
  std::filesystem::create_directories(root);

  const auto file = root / "target.nodo";
  nodo::storage::AtomicFile::writeTextFile(file, "hello");

  assert(std::filesystem::exists(file));
  assert(nodo::storage::AtomicFile::readTextFile(file) == "hello");

  std::filesystem::remove_all(root);
}

void testOverwriteReplacesContent() {
  const auto root = tempRoot();
  std::filesystem::create_directories(root);

  const auto file = root / "target.nodo";
  nodo::storage::AtomicFile::writeTextFile(file, "first");
  nodo::storage::AtomicFile::writeTextFile(file, "second");

  assert(nodo::storage::AtomicFile::readTextFile(file) == "second");

  std::filesystem::remove_all(root);
}

#ifdef _WIN32
void testReplacementWithAnOpenReader() {
  using nodo::storage::AtomicFile;
  const auto root = tempRoot();
  const auto file = root / "target.nodo";
  AtomicFile::writeTextFile(file, "published");
  const auto openReader = [&]() {
    const auto handle = ::CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
    assert(handle != INVALID_HANDLE_VALUE);
    return handle;
  };
  const auto persistent = openReader();
  bool refused = false;
  try {
    AtomicFile::writeTextFile(file, "unpublished");
  } catch (const std::filesystem::filesystem_error &) {
    refused = true;
  }
  ::CloseHandle(persistent);
  assert(refused && AtomicFile::readTextFile(file) == "published");
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());

  AtomicFile::writeTextFile(file, "next");
  assert(AtomicFile::readTextFile(file) == "next");
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  std::filesystem::remove_all(root);
}

void testWindowsSharingAndRangeLocks() {
  using nodo::storage::AtomicFile;
  const auto root = tempRoot();
  const auto file = root / L"round-\u03b2.nodo";
  const std::string payload("abc\0def", 7);
  AtomicFile::writeTextFile(file, payload);
  static HANDLE blocker;
  static unsigned retries;
  const auto release = [](std::string_view step, const std::filesystem::path &) {
    if (step != "windows.retry") return;
    ++retries;
    if (blocker != INVALID_HANDLE_VALUE) {
      const auto closed = ::CloseHandle(blocker);
      assert(closed);
      blocker = INVALID_HANDLE_VALUE;
    }
  };
  for (int scenario = 0; scenario != 4; ++scenario) {
    retries = 0;
    const bool range = scenario == 1;
    blocker = ::CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE,
                            range ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : 0,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    assert(blocker != INVALID_HANDLE_VALUE);
    OVERLAPPED overlap{};
    if (range) {
      const auto locked = ::LockFileEx(blocker, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                                       0, 1, 0, &overlap);
      assert(locked);
    }
    AtomicFile::setFaultHookForTesting(release);
    if (scenario == 0) {
      const auto data = AtomicFile::readTextFile(file);
      assert(data == payload);
    } else if (range) {
      const auto data = AtomicFile::readSensitiveFile(file);
      assert(data.view() == payload);
    } else if (scenario == 2) {
      AtomicFile::syncParent(file);
    } else {
      const bool removed = AtomicFile::removeDurable(file);
      assert(removed && !std::filesystem::exists(file));
    }
    AtomicFile::setFaultHookForTesting(nullptr);
    assert(retries == 1 && blocker == INVALID_HANDLE_VALUE);
  }
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  std::filesystem::remove_all(root);
}

void testPermanentErrorsAreReported() {
  using nodo::storage::AtomicFile;
  const auto root = tempRoot();
  const auto file = root / "metadata";
  AtomicFile::writeTextFile(file, "published");
  const auto attributes = ::GetFileAttributesW(file.c_str());
  const auto set = ::SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY);
  assert(set);
  static unsigned retries;
  AtomicFile::setFaultHookForTesting([](std::string_view step, const auto &) {
    if (step == "windows.retry") ++retries;
  });
  bool refused = false;
  try {
    AtomicFile::writeTextFile(file, "not authorized");
  } catch (const std::filesystem::filesystem_error &error) {
    refused = error.code() == std::error_code(ERROR_ACCESS_DENIED, std::system_category()) &&
              error.path2() == file;
  }
  bool kept = false;
  try {
    AtomicFile::removeDurable(file);
  } catch (const std::filesystem::filesystem_error &error) {
    kept = error.code().value() == ERROR_ACCESS_DENIED && error.path1() == file;
  }
  AtomicFile::setFaultHookForTesting(nullptr);
  const auto restored = ::SetFileAttributesW(file.c_str(), attributes);
  assert(refused && kept && restored && retries == 0);
  assert(AtomicFile::readTextFile(file) == "published");
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  std::filesystem::remove_all(root);
}
#endif

void testConcurrentReplacement() {
  using nodo::storage::AtomicFile;
  const auto root = tempRoot();
  const auto file = root / "published";
  const std::string first(128 * 1024, 'a');
  const std::string second(96 * 1024, 'b');
  AtomicFile::writeTextFile(file, first);

  std::atomic<bool> failed{false};
  std::atomic<bool> stop{false};
  std::latch started{2};
  const auto read = [&] {
    started.count_down();
    while (!stop.load()) {
      try {
        const auto bytes = AtomicFile::readTextFile(file);
        if (bytes != first && bytes != second) failed = true;
      } catch (...) {
        failed = true;
        return;
      }
      std::this_thread::sleep_for(std::chrono::microseconds(110));
    }
  };
  auto one = std::async(std::launch::async, read);
  std::future<void> two;
  try {
    two = std::async(std::launch::async, read);
    started.wait();
    for (unsigned i = 0; i < 200; ++i) {
      AtomicFile::writeTextFile(file, i % 2 ? first : second);
    }
  } catch (...) {
    // The futures wait for their readers during unwinding.
    stop = true;
    throw;
  }
  stop = true;
  one.get();
  two.get();
  assert(!failed && AtomicFile::readTextFile(file) == first);
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  std::filesystem::remove_all(root);
}

void testPublicationFailureBoundaries() {
  using nodo::storage::AtomicFile;
  const auto root = tempRoot();
  const auto file = root / "test.journal";
  static std::string_view failure;
  const auto inject = [](std::string_view step, const std::filesystem::path &path) {
    if (step == failure && path.filename() == "test.journal") {
      throw std::runtime_error("injected interruption");
    }
  };
  for (const auto step : {"atomic.write", "atomic.sync", "atomic.rename",
                           "atomic.sync-parent", "atomic.remove"}) {
    AtomicFile::writeTextFile(file, "old");
    failure = step;
    AtomicFile::setFaultHookForTesting(inject);
    bool interrupted = false;
    try {
      if (failure == "atomic.remove") {
        AtomicFile::removeDurable(file);
      } else {
        AtomicFile::writeTextFile(file, "new");
      }
    } catch (const std::runtime_error &) {
      interrupted = true;
    }
    AtomicFile::setFaultHookForTesting(nullptr);
    assert(interrupted);
    if (failure == "atomic.remove") {
      assert(!std::filesystem::exists(file));
    } else {
      AtomicFile::syncParent(file);
      const bool published = failure == "atomic.rename" || failure == "atomic.sync-parent";
      assert(AtomicFile::readTextFile(file) == (published ? "new" : "old"));
      assert(AtomicFile::removeDurable(file));
    }
    assert(!AtomicFile::removeDurable(file));
    assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  }
  std::filesystem::remove_all(root);
}

void testNoTemporaryFilesLeftAfterSuccess() {
  const auto root = tempRoot();
  std::filesystem::create_directories(root);

  const auto file = root / "target.nodo";
  nodo::storage::AtomicFile::writeTextFile(file, "data");

  const auto leftovers =
      nodo::storage::AtomicFile::listTemporaryWriteFiles(root);

  assert(leftovers.empty() &&
         "No temp files must remain after successful write");

  std::filesystem::remove_all(root);
}

void testTemporaryFileIdentificationByMarker() {
  const auto root = tempRoot();
  std::filesystem::create_directories(root);

  const auto syntheticTmp = root / "manifest.nodo.tmp.12345";
  nodo::storage::AtomicFile::writeTextFile(syntheticTmp, "orphan");

  assert(nodo::storage::AtomicFile::isTemporaryWriteFile(syntheticTmp));

  const auto realFile = root / "manifest.nodo";
  nodo::storage::AtomicFile::writeTextFile(realFile, "real");

  assert(!nodo::storage::AtomicFile::isTemporaryWriteFile(realFile));

  std::filesystem::remove_all(root);
}

void testRemoveTemporaryWriteFiles() {
  const auto root = tempRoot();
  std::filesystem::create_directories(root);

  const auto tmp1 = root / "a.nodo.tmp.111";
  const auto tmp2 = root / "b.nodo.tmp.222.333.444";
  const auto real = root / "c.nodo";

  nodo::storage::AtomicFile::writeTextFile(tmp1, "t1");
  nodo::storage::AtomicFile::writeTextFile(tmp2, "t2");
  nodo::storage::AtomicFile::writeTextFile(real, "real");
  const auto preserved = {"c.tmp.operator.nodo", "c.nodo.tmp.1.2", "c.nodo.tmp.1..3",
                          ".tmp.1.2.3", "c.nodo.tmp.1.2.3.copy", "c.nodo.tmp.1.2.3.4"};
  for (const auto *name : preserved)
    nodo::storage::AtomicFile::writeTextFile(root / name, "keep");

  const std::size_t removed =
      nodo::storage::AtomicFile::removeTemporaryWriteFiles(root);

  assert(removed == 2);
  assert(!std::filesystem::exists(tmp1));
  assert(!std::filesystem::exists(tmp2));
  assert(std::filesystem::exists(real));
  for (const auto *name : preserved) {
    if (nodo::storage::AtomicFile::readTextFile(root / name) != "keep")
      throw std::runtime_error("Temporary cleanup changed unrelated data");
  }

  std::filesystem::remove_all(root);
}

} // namespace

int main() {
#ifdef _WIN32
  testReplacementWithAnOpenReader();
  testWindowsSharingAndRangeLocks();
  testPermanentErrorsAreReported();
#endif
  testConcurrentReplacement();
  testPublicationFailureBoundaries();
  testNewFileCreated();
  testOverwriteReplacesContent();
  testNoTemporaryFilesLeftAfterSuccess();
  testTemporaryFileIdentificationByMarker();
  testRemoveTemporaryWriteFiles();
  return 0;
}
