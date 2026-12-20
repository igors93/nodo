#include "storage/AtomicFile.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#include <thread>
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

  std::jthread reader([handle = openReader()] {
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    ::CloseHandle(handle);
  });
  AtomicFile::writeTextFile(file, "next");
  reader.join();
  assert(AtomicFile::readTextFile(file) == "next");
  assert(AtomicFile::listTemporaryWriteFiles(root).empty());
  std::filesystem::remove_all(root);
}
#endif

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
  const auto tmp2 = root / "b.nodo.tmp.222";
  const auto real = root / "c.nodo";

  nodo::storage::AtomicFile::writeTextFile(tmp1, "t1");
  nodo::storage::AtomicFile::writeTextFile(tmp2, "t2");
  nodo::storage::AtomicFile::writeTextFile(real, "real");

  const std::size_t removed =
      nodo::storage::AtomicFile::removeTemporaryWriteFiles(root);

  assert(removed == 2);
  assert(!std::filesystem::exists(tmp1));
  assert(!std::filesystem::exists(tmp2));
  assert(std::filesystem::exists(real));

  std::filesystem::remove_all(root);
}

} // namespace

int main() {
#ifdef _WIN32
  testReplacementWithAnOpenReader();
#endif
  testPublicationFailureBoundaries();
  testNewFileCreated();
  testOverwriteReplacesContent();
  testNoTemporaryFilesLeftAfterSuccess();
  testTemporaryFileIdentificationByMarker();
  testRemoveTemporaryWriteFiles();
  return 0;
}
