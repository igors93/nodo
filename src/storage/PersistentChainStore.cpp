#include "storage/PersistentChainStore.hpp"
#include "FileReplacement.hpp"
#include "IndexEncoding.hpp"
#include "TipPages.hpp"
#include "crypto/Hex.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <exception>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nodo::storage {

namespace {

constexpr std::uint64_t kNoBaseHeight = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint32_t kFormatVersion = 1;
constexpr std::uint32_t kFlagPresent = 1;

// A synchronized cache of index metadata. Header and boundary records are
// still checked on open, and record checksums are always checked on access.
constexpr std::array<const char *, 11> kTableFiles = {
    "blocks.dat", "blocks.hidx", "blocks.hashidx", "finality.dat",
    "finality.hidx", "valsets.dat", "valsets.idx", "stateroots.hidx",
    "supply.dat", "supply.hidx", "records.hashidx"};
constexpr auto kCleanMarker = "indices.clean";
constexpr std::size_t kStampStart = 24; // magic, version, reserved, GCD
constexpr auto kMarkerBody = kStampStart + 16 * kTableFiles.size();
using Marker = std::array<std::uint8_t, kMarkerBody + crypto::Hash256::SIZE>;

constexpr std::size_t kDataHeaderSize = 16;
constexpr std::size_t kBaseIndexHeaderSize = 24;
constexpr std::size_t kHashIndexHeaderSize = 32;

constexpr std::size_t kBlockIndexSlotSize = 56;
constexpr std::size_t kHashIndexSlotSize = 48;
constexpr std::size_t kSimpleIndexSlotSize = 24;
constexpr std::size_t kValSetIndexSlotSize = 32;
constexpr std::size_t kStateRootIndexSlotSize = 48;

constexpr std::uint64_t kInitialHashBuckets = 4096;
constexpr std::size_t kMaxPayloadBytes = 64U * 1024U * 1024U;

constexpr std::uint32_t kBlockFrameMagic = 0x4B4C424EU;    // "NBLK"
constexpr std::uint32_t kFinalityFrameMagic = 0x4E49464EU; // "NFIN"
constexpr std::uint32_t kValSetFrameMagic = 0x4C41564EU;   // "NVAL"
constexpr std::uint32_t kSupplyFrameMagic = 0x5055534EU;   // "NSUP"
constexpr char kTipStateMagic[8] = {'N', 'T', 'I', 'P', 'S', 'T', '0', '1'};
constexpr std::size_t kTipStateHeaderSize = 64; // magic(8)+ver(4)+res(4)+height(8)+size(4)+res2(4)+sha256(32)

constexpr std::uint32_t kBlockKindCanonical = 1;

constexpr std::size_t kBlockFrameHeaderSize = 56;  // magic(4)+kind(4)+height(8)+size(4)+reserved(4)+sha256(32)
constexpr std::size_t kCommonFrameHeaderSize = 48; // magic(4)+height(8)+size(4)+sha256(32)

using detail::fnv1a64;
using detail::getU32LE;
using detail::getU64LE;
using detail::putU32LE;
using detail::putU64LE;
using detail::readHashBytes;

void writeMagicHeader(std::uint8_t *buf, const char magic[8],
                      std::uint32_t version = kFormatVersion) noexcept {
  std::memcpy(buf, magic, 8);
  putU32LE(buf + 8, version);
  putU32LE(buf + 12, 0);
}

void verifyMagicHeader(const std::uint8_t *buf, const char magic[8],
                       const char *fileLabel) {
  if (std::memcmp(buf, magic, 8) != 0) {
    throw std::runtime_error(std::string("Corrupt chain store header magic in ") +
                             fileLabel);
  }
  if (getU32LE(buf + 8) != kFormatVersion) {
    throw std::runtime_error(std::string("Unsupported chain store version in ") +
                             fileLabel);
  }
}

Marker indexMarker(const std::filesystem::path &directory, std::uint64_t gcd) {
  Marker bytes{};
  // Earlier markers did not cover record locations or checksummed empty buckets.
  writeMagicHeader(bytes.data(), "NODCLN03");
  putU64LE(bytes.data() + 16, gcd);
  auto *stamp = bytes.data() + kStampStart;
  for (const auto *name : kTableFiles) {
    const auto path = directory / name;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path))) {
      throw std::runtime_error("Missing chain store file: " + path.string());
    }
    putU64LE(stamp, std::filesystem::file_size(path));
    const auto modified = std::filesystem::last_write_time(path);
    putU64LE(stamp + 8, static_cast<std::uint64_t>(modified.time_since_epoch().count()));
    stamp += 16;
  }
  const auto hash = crypto::sha256(std::string_view(
      reinterpret_cast<const char *>(bytes.data()), kMarkerBody));
  std::memcpy(bytes.data() + kMarkerBody, hash.data(), crypto::Hash256::SIZE);
  return bytes;
}

#ifdef _WIN32
[[noreturn]] void failTableIo(const char *message, const std::filesystem::path &path) {
  const auto code = static_cast<int>(::GetLastError());
  throw std::filesystem::filesystem_error(message, path, {code, std::system_category()});
}

HANDLE openTable(const std::filesystem::path &path, DWORD disposition, bool readOnly = false) {
  HANDLE result = INVALID_HANDLE_VALUE;
  // CRT streams deny delete sharing, so an ordinary reader can block an
  // otherwise atomic index, marker or state-slot replacement. Pin the opened
  // file for this operation even if a writer replaces its directory entry.
  const DWORD access = readOnly ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE;
  const DWORD share = disposition == CREATE_NEW ? 0 :
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
  if (!detail::retryWindowsIo([&] {
        result = ::CreateFileW(path.c_str(), access, share, nullptr, disposition,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                               nullptr);
        return result != INVALID_HANDLE_VALUE;
      }, path)) {
    failTableIo("Cannot open chain store file", path);
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(result, &info)) {
    const auto error = ::GetLastError();
    ::CloseHandle(result);
    ::SetLastError(error);
    failTableIo("Cannot inspect chain store file", path);
  }
  if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) {
    ::CloseHandle(result);
    throw std::runtime_error("Expected an ordinary chain store file: " + path.string());
  }
  return result;
}
#endif

} // namespace

// ---------------------------------------------------------------------------
// BinaryFile RAII helper
// ---------------------------------------------------------------------------

PersistentChainStore::BinaryFile::~BinaryFile() { release(); }

void PersistentChainStore::BinaryFile::setPath(
    const std::filesystem::path &filePath) {
  close();
  path = filePath;
}

void PersistentChainStore::BinaryFile::openOrCreate(
    const std::filesystem::path &filePath) {
  close();
  path = filePath;
#ifdef _WIN32
  handle = openTable(path, OPEN_ALWAYS);
#else
  if (!std::filesystem::exists(std::filesystem::symlink_status(path))) {
    handle = std::fopen(path.c_str(), "w+bx");
  }
  ensureOpen();
#endif
}

void PersistentChainStore::BinaryFile::createTemporary(
    const std::filesystem::path &filePath) {
  // Under the writer lock only an interrupted writer can own a stale name.
  // Never truncate a pre-existing file, including an alias of a live table.
  setPath(filePath);
  AtomicFile::removeDurable(path);
#ifdef _WIN32
  handle = openTable(path, CREATE_NEW);
#else
  handle = std::fopen(path.c_str(), "w+bx");
  if (!handle) {
    throw std::filesystem::filesystem_error("Cannot create temporary table", path,
                                             {errno, std::generic_category()});
  }
#endif
}

void PersistentChainStore::BinaryFile::ensureOpen(bool readOnly) {
  if (handle != nullptr) {
    return;
  }
  if (path.empty()) {
    throw std::runtime_error("Chain store file path is empty.");
  }
#ifdef _WIN32
  handle = openTable(path, OPEN_EXISTING, readOnly);
#else
  if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path))) {
    throw std::runtime_error("Missing or invalid chain store file: " + path.string());
  }
  handle = std::fopen(path.c_str(), readOnly ? "rb" : "r+b");
  if (handle == nullptr) {
    throw std::filesystem::filesystem_error("Cannot open chain store file", path,
                                             {errno, std::generic_category()});
  }
#endif
}

PersistentChainStore::ScopedClose::~ScopedClose() noexcept(false) {
  // Keep dirty bulk handles until sync() can flush those same files.
  // Propagate a close failure only if there is no earlier exception.
  store->closeAllHandlesLocked(false);
}

void PersistentChainStore::closeAllHandlesLocked(bool includeDirty) const {
  for (auto *file : {&m_blocksData, &m_blocksHeightIdx, &m_blocksHashIdx, &m_recordIdx,
                     &m_finalityData, &m_finalityIdx, &m_valsetsData,
                     &m_valsetsIdx, &m_stateRootsIdx, &m_supplyData, &m_supplyIdx}) {
    if (includeDirty || !file->dirty) {
      if (std::uncaught_exceptions()) file->release();
      else file->close();
    }
  }
}

bool PersistentChainStore::BinaryFile::release() noexcept {
  const auto file = std::exchange(handle, nullptr);
  if (!file) return true;
#ifdef _WIN32
  return ::CloseHandle(file) != FALSE;
#else
  return std::fclose(file) == 0;
#endif
}

void PersistentChainStore::BinaryFile::close() {
  if (!release()) {
#ifdef _WIN32
    failTableIo("Cannot close chain store file", path);
#else
    throw std::filesystem::filesystem_error("Cannot close chain store file", path,
                                             {errno, std::generic_category()});
#endif
  }
}

bool PersistentChainStore::BinaryFile::isOpen() const {
  return handle != nullptr;
}

std::uint64_t PersistentChainStore::BinaryFile::size() const {
  if (handle == nullptr) {
    return 0;
  }
#ifdef _WIN32
  LARGE_INTEGER length{};
  if (!::GetFileSizeEx(handle, &length)) {
    failTableIo("Cannot determine chain store file size", path);
  }
  const auto pos = length.QuadPart;
#else
  if (fseeko(handle, 0, SEEK_END) != 0) {
    throw std::runtime_error("Unable to seek end of chain store file: " +
                             path.string());
  }
  const off_t pos = ftello(handle);
#endif
  if (pos < 0) {
    throw std::runtime_error("Unable to determine size of chain store file: " +
                             path.string());
  }
  return static_cast<std::uint64_t>(pos);
}

void PersistentChainStore::BinaryFile::seek(std::uint64_t offset) const {
  if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::runtime_error("Chain store file offset is out of range.");
  }
  if (handle == nullptr) {
    throw std::runtime_error("Chain store file is closed: " + path.string());
  }
#ifdef _WIN32
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(offset);
  if (!::SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) {
    failTableIo("Cannot seek chain store file", path);
  }
#else
  if (fseeko(handle, static_cast<off_t>(offset), SEEK_SET) != 0) {
    throw std::runtime_error("Unable to seek chain store file: " +
                             path.string());
  }
#endif
}

void PersistentChainStore::BinaryFile::readExact(void *dest,
                                                 std::size_t bytes) const {
  if (bytes == 0) {
    return;
  }
  if (handle == nullptr) {
    throw std::runtime_error("Chain store file is closed: " + path.string());
  }
  if (owner && owner->m_opening) {
    ++owner->m_openingReadCount;
  }
#ifdef _WIN32
  DWORD count = 0;
  if (bytes > std::numeric_limits<DWORD>::max()) {
    throw std::length_error("Chain store read exceeds the native transfer limit.");
  }
  if (!detail::retryWindowsIo([&] {
        return ::ReadFile(handle, dest, static_cast<DWORD>(bytes), &count, nullptr) != FALSE;
      }, path)) {
    failTableIo("Cannot read chain store file", path);
  }
  if (count != bytes) {
#else
  if (std::fread(dest, 1, bytes, handle) != bytes) {
    if (std::ferror(handle)) {
      throw std::filesystem::filesystem_error("Cannot read chain store file", path,
                                               {errno, std::generic_category()});
    }
#endif
    throw std::runtime_error("Short read in chain store file: " +
                             path.string());
  }
}

void PersistentChainStore::BinaryFile::writeExact(const void *src,
                                                  std::size_t bytes) {
  if (bytes == 0) {
    return;
  }
  if (handle == nullptr) {
    throw std::runtime_error("Chain store file is closed: " + path.string());
  }
  if (owner) {
    owner->invalidateCleanMarkerLocked();
  }
#ifdef _WIN32
  DWORD count = 0;
  if (bytes > std::numeric_limits<DWORD>::max()) {
    throw std::length_error("Chain store write exceeds the native transfer limit.");
  }
  if (!detail::retryWindowsIo([&] {
        return ::WriteFile(handle, src, static_cast<DWORD>(bytes), &count, nullptr) != FALSE;
      }, path)) {
    failTableIo("Cannot write chain store file", path);
  }
  if (count != bytes) {
#else
  if (std::fwrite(src, 1, bytes, handle) != bytes) {
#endif
    throw std::runtime_error("Short write in chain store file: " +
                             path.string());
  }
  dirty = true;
  AtomicFile::notifyFaultHookForTesting("store.write", path);
}

void PersistentChainStore::BinaryFile::truncate(std::uint64_t newSize) {
  if (handle == nullptr) {
    throw std::runtime_error("Chain store file is closed: " + path.string());
  }
  if (owner) {
    owner->invalidateCleanMarkerLocked();
  }
  flush(false);
#ifdef _WIN32
  seek(newSize);
  if (!detail::retryWindowsIo([&] { return ::SetEndOfFile(handle) != FALSE; }, path)) {
    failTableIo("Cannot truncate chain store file", path);
  }
#else
  if (ftruncate(fileno(handle), static_cast<off_t>(newSize)) != 0) {
    throw std::runtime_error("Unable to truncate chain store file: " +
                             path.string());
  }
#endif
  dirty = true;
  AtomicFile::notifyFaultHookForTesting("store.truncate", path);
}

void PersistentChainStore::BinaryFile::flush(bool durableSync) {
  if (handle == nullptr) {
    return;
  }
#ifndef _WIN32
  if (std::fflush(handle) != 0) {
    throw std::runtime_error("Unable to flush chain store file: " +
                             path.string());
  }
#endif
  if (dirty) {
    AtomicFile::notifyFaultHookForTesting("store.flush", path);
  }
  if (durableSync && dirty) {
#ifdef _WIN32
    detail::flushFile(handle, path);
#else
    detail::flushFile(fileno(handle), path);
#endif
    dirty = false;
    AtomicFile::notifyFaultHookForTesting("store.sync", path);
  }
}

// ---------------------------------------------------------------------------
// PersistentChainStore lifecycle
// ---------------------------------------------------------------------------

PersistentChainStore::PersistentChainStore(std::filesystem::path storeDirectory,
                                           bool durableSync, OpenMode mode)
    : m_directory(std::move(storeDirectory)), m_durableSync(durableSync) {
  if (m_directory.empty()) {
    throw std::invalid_argument("PersistentChainStore directory cannot be empty.");
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  openAllLocked(mode);
  m_opening = false;
}

// BinaryFile destructors release handles on unwind. Only an explicit
// sync() or close() reports a successful durability barrier.
PersistentChainStore::~PersistentChainStore() = default;

const std::filesystem::path &PersistentChainStore::directory() const {
  return m_directory;
}

void PersistentChainStore::sync() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  syncLocked();
}

void PersistentChainStore::setDurableSync(bool enabled) {
  std::lock_guard<std::mutex> lock(m_mutex);
  m_durableSync = enabled;
}

namespace {
void syncStoreDirectory(const std::filesystem::path &directory) {
#ifndef _WIN32
  const int fd = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) {
    throw std::runtime_error("Cannot open the chain store directory for sync.");
  }
  const int result = ::fsync(fd);
  if (::close(fd) != 0 || result != 0) {
    throw std::runtime_error("Cannot sync the chain store directory.");
  }
#endif
  AtomicFile::notifyFaultHookForTesting("store.sync-parent", directory);
}
} // namespace

void PersistentChainStore::syncLocked() {
  if (m_lookupAppendPending) {
    throw std::runtime_error("Incomplete lookup index update requires recovery.");
  }
  // Explicit sync is a durability barrier even during a bulk load.
  const auto syncFile = [](BinaryFile &file) {
    if (file.dirty) {
      file.ensureOpen();
      file.flush(true);
    }
  };
  syncFile(m_blocksData);
  syncFile(m_blocksHeightIdx);
  syncFile(m_blocksHashIdx);
  syncFile(m_recordIdx);
  syncFile(m_finalityData);
  syncFile(m_finalityIdx);
  syncFile(m_valsetsData);
  syncFile(m_valsetsIdx);
  syncFile(m_stateRootsIdx);
  syncFile(m_supplyData);
  syncFile(m_supplyIdx);
  // Windows publishes the final modification time when the last write
  // handle closes. Capture stamps only after those handles are gone.
  closeAllHandlesLocked();
  if (!m_hasCleanMarker) {
    writeCleanMarkerLocked();
  }
  syncStoreDirectory(m_directory);
}

void PersistentChainStore::close() {
  std::lock_guard<std::mutex> lock(m_mutex);
  m_verifiedArchive.reset();
  ScopedClose closer{this};
  syncLocked();
}

void PersistentChainStore::invalidateCleanMarkerLocked() {
  if (!m_hasCleanMarker) {
    return;
  }
  // Invalidate before the first change of a batch, including writes that
  // keep a file's size and may not change a coarse modification timestamp.
  AtomicFile::removeDurable(m_directory / kCleanMarker);
  m_hasCleanMarker = false;
}

bool PersistentChainStore::readCleanMarkerLocked() {
  BinaryFile file;
  file.owner = this;
  file.setPath(m_directory / kCleanMarker);
  file.ensureOpen();
  Marker bytes{};
  if (file.size() != bytes.size()) {
    return false;
  }
  file.seek(0);
  file.readExact(bytes.data(), bytes.size());
  const auto gcd = getU64LE(bytes.data() + 16);
  if (bytes != indexMarker(m_directory, gcd)) {
    return false;
  }
  m_valsetsOffsetGcd = gcd;
  return true;
}

void PersistentChainStore::writeCleanMarkerLocked() {
  // Dense ranges can recover their counts from the index lengths. Sparse
  // imports must always take the scan path, even after successful sync.
  const auto dense = [](const BinaryFile &index, std::size_t width,
                        std::uint64_t count) {
    return std::filesystem::file_size(index.path) ==
           kBaseIndexHeaderSize + count * width;
  };
  if (!dense(m_blocksHeightIdx, kBlockIndexSlotSize, m_blocksCount) ||
      !dense(m_finalityIdx, kSimpleIndexSlotSize, m_finalityCount) ||
      !dense(m_supplyIdx, kSimpleIndexSlotSize, m_supplyCount) ||
      !dense(m_stateRootsIdx, kStateRootIndexSlotSize, m_stateRootsCount) ||
      !dense(m_valsetsIdx, kValSetIndexSlotSize, m_valsetsCount)) {
    return;
  }
  const auto marker = indexMarker(m_directory, m_valsetsOffsetGcd);
  const auto temporary = m_directory / "indices.clean.tmp";
  BinaryFile file;
  file.createTemporary(temporary);
  file.seek(0);
  file.writeExact(marker.data(), marker.size());
  file.flush(true);
  file.close();
  detail::replaceFile(temporary, m_directory / kCleanMarker);
  AtomicFile::notifyFaultHookForTesting("store.rename", m_directory / kCleanMarker);
  m_hasCleanMarker = true;
}

void PersistentChainStore::openAllLocked(OpenMode mode) {
  m_lookupAppendPending = false;
  if (std::filesystem::create_directories(m_directory)) {
#ifndef _WIN32
    AtomicFile::syncParent(m_directory);
#endif
  }
  for (auto *file : {&m_blocksData, &m_blocksHeightIdx, &m_blocksHashIdx, &m_recordIdx,
                     &m_finalityData, &m_finalityIdx, &m_valsetsData,
                     &m_valsetsIdx, &m_stateRootsIdx, &m_supplyData, &m_supplyIdx}) {
    // Reopening after rollback uses tables restored and synced independently.
    file->dirty = false;
    file->owner = this;
  }
  const auto status = std::filesystem::symlink_status(m_directory / kCleanMarker);
  if (std::filesystem::exists(status)) {
    if (!std::filesystem::is_regular_file(status)) {
      throw std::runtime_error("Invalid chain store clean marker path.");
    }
    m_hasCleanMarker = true;
    if (mode == OpenMode::FAST_IF_CLEAN) {
      try {
        if (readCleanMarkerLocked()) {
          m_usedCleanOpen = true;
          openTablesLocked();
          return;
        }
      } catch (const std::system_error &) {
        // A sharing or permission error is no evidence of table corruption.
        throw;
      } catch (const std::runtime_error &) {
        // Inconsistent metadata or a bad edge. Only the full scan can
        // distinguish a recoverable tail from a corrupt committed index.
        closeAllHandlesLocked();
      }
    }
    invalidateCleanMarkerLocked();
  }
  m_usedCleanOpen = false;
  openTablesLocked();
  if (mode == OpenMode::FULL_SCAN && !verifyLookupIndexesLocked()) {
    rebuildLookupTablesLocked();
    m_rebuiltOnOpen = true;
    if (!verifyLookupIndexesLocked()) {
      throw std::runtime_error("Lookup indexes disagree with retained block bodies.");
    }
  }
}

void PersistentChainStore::openTablesLocked() {
  ensureBlockFilesLocked();
  ensureRecordIndexLocked();
  ensureFinalityFilesLocked();
  ensureValidatorSetFilesLocked();
  ensureStateRootFilesLocked();
  ensureSupplyFilesLocked();
}

namespace {

struct ValSetIndexEntry {
  std::uint64_t changeHeight = 0;
  std::uint64_t dataOffset = 0;
  std::uint32_t payloadSize = 0;
  std::uint32_t flags = 0;
};

ValSetIndexEntry decodeValSetSlot(const std::uint8_t *slot) {
  if (getU64LE(slot + 24) != fnv1a64(slot, 24)) {
    throw std::runtime_error("Corrupt valsets.idx slot checksum.");
  }
  ValSetIndexEntry entry;
  entry.changeHeight = getU64LE(slot);
  entry.dataOffset = getU64LE(slot + 8);
  entry.payloadSize = getU32LE(slot + 16);
  entry.flags = getU32LE(slot + 20);
  if (!entry.changeHeight || entry.flags != kFlagPresent) {
    throw std::runtime_error("Invalid validator set index entry.");
  }
  return entry;
}

void encodeValSetSlot(std::uint8_t *slot, const ValSetIndexEntry &entry) {
  putU64LE(slot, entry.changeHeight);
  putU64LE(slot + 8, entry.dataOffset);
  putU32LE(slot + 16, entry.payloadSize);
  putU32LE(slot + 20, entry.flags);
  putU64LE(slot + 24, fnv1a64(slot, 24));
}

std::uint32_t hashSlotChecksum(const std::uint8_t *slot, std::uint64_t index) {
  return static_cast<std::uint32_t>(fnv1a64(slot + 8, kHashIndexSlotSize - 8, index)) | 1U;
}

bool hashSlotPresent(const std::uint8_t *slot, std::uint64_t index) {
  if (!getU32LE(slot) && getU32LE(slot + 4) == hashSlotChecksum(slot, index) &&
      std::all_of(slot + 8, slot + kHashIndexSlotSize, [](auto b) { return b == 0; })) {
    return false;
  }
  if (getU32LE(slot) != kFlagPresent ||
      getU32LE(slot + 4) != hashSlotChecksum(slot, index)) {
    throw std::runtime_error("Corrupt block hash index entry.");
  }
  return true;
}

constexpr std::uint64_t kMaxOffset = std::numeric_limits<std::int64_t>::max();

std::uint64_t slotOffsetFor(std::uint64_t index, std::size_t width) {
  if (index >= (kMaxOffset - kBaseIndexHeaderSize) / width) {
    throw std::out_of_range("Height exceeds the chain store index range.");
  }
  return kBaseIndexHeaderSize + index * width;
}

bool validFrame(std::uint64_t fileSize, std::uint64_t offset, std::size_t header,
                std::uint32_t bytes) {
  return offset >= kDataHeaderSize && bytes != 0 && bytes <= kMaxPayloadBytes &&
         offset <= fileSize && header + bytes <= fileSize - offset;
}

template <std::size_t Width>
bool present(const std::array<std::uint8_t, Width> &slot) {
  // Only an all-zero slot represents a gap. A damaged flag cannot turn an
  // existing record into an absent record that a retry could overwrite.
  if (getU32LE(slot.data()) == 0 &&
      std::all_of(slot.begin(), slot.end(), [](auto byte) { return byte == 0; })) {
    return false;
  }
  if (getU32LE(slot.data()) != kFlagPresent ||
      getU64LE(slot.data() + Width - 8) != fnv1a64(slot.data(), Width - 8)) {
    throw std::runtime_error("Invalid chain store height index entry.");
  }
  return true;
}

void setIndexBase(auto &index, std::uint64_t value) {
  // Use the reserved header word to detect a torn base-height/count write.
  // Existing version-one files with an unused (zero) word remain readable.
  std::array<std::uint8_t, 12> bytes{};
  putU64LE(bytes.data() + 4, value);
  putU32LE(bytes.data(), static_cast<std::uint32_t>(fnv1a64(bytes.data() + 4, 8)) | 1U);
  index.seek(12);
  index.writeExact(bytes.data(), bytes.size());
}

void startHeightIndex(auto &index, std::uint64_t height, std::uint64_t &base, bool &active) {
  if (active) {
    if (height < base) {
      throw std::out_of_range("Cannot write below the chain store base height.");
    }
    return;
  }
  if (height == kNoBaseHeight) {
    throw std::out_of_range("Reserved chain store base height.");
  }
  setIndexBase(index, height);
  base = height;
  active = true;
}

void openData(auto &file, const std::filesystem::path &path,
              const char *magic, bool durable) {
  file.openOrCreate(path);
  std::array<std::uint8_t, kDataHeaderSize> header{};
  const auto size = file.size();
  file.seek(0);
  if (!size) {
    writeMagicHeader(header.data(), magic);
    file.writeExact(header.data(), header.size());
    file.flush(durable);
  } else {
    file.readExact(header.data(), header.size());
    verifyMagicHeader(header.data(), magic, path.filename().string().c_str());
  }
}

struct IndexInfo {
  std::uint64_t base;
  std::uint64_t slots;
};

IndexInfo openIndex(auto &file, const std::filesystem::path &path,
                    const char *magic, std::size_t width, bool durable,
                    std::uint64_t empty = kNoBaseHeight) {
  file.openOrCreate(path);
  std::array<std::uint8_t, kBaseIndexHeaderSize> header{};
  const auto size = file.size();
  file.seek(0);
  if (!size) {
    writeMagicHeader(header.data(), magic);
    putU64LE(header.data() + 16, empty);
    file.writeExact(header.data(), header.size());
    file.flush(durable);
    return {empty, 0};
  }
  file.readExact(header.data(), header.size());
  verifyMagicHeader(header.data(), magic, path.filename().string().c_str());
  const auto checksum = getU32LE(header.data() + 12);
  if (checksum && checksum !=
      (static_cast<std::uint32_t>(fnv1a64(header.data() + 16, 8)) | 1U)) {
    throw std::runtime_error("Corrupt chain store index header: " + path.string());
  }
  const auto base = getU64LE(header.data() + 16);
  const auto slots = (size - header.size()) / width;
  if (empty == kNoBaseHeight && slots && (base == kNoBaseHeight ||
                                          slots - 1 > kNoBaseHeight - base)) {
    throw std::runtime_error("Invalid chain store height range.");
  }
  return {base, slots};
}

// Trim only unindexed trailing data. Fail if any indexed frame is incomplete.
void trimTail(auto &file, std::uint64_t end, bool durable) {
  const auto size = file.size();
  if (size < end) {
    throw std::runtime_error("Incomplete indexed data in " + file.path.string());
  }
  if (size > end) {
    file.truncate(end);
    file.flush(durable);
  }
}

struct HeightRange {
  std::uint64_t count = 0;
  std::uint64_t highest = 0;
  std::uint64_t end = kDataHeaderSize;
};

crypto::Hash256 readBlockFrameHeader(auto &data, std::uint64_t dataSize,
                                     std::uint64_t offset, std::uint64_t height,
                                     std::uint32_t payloadSize) {
  if (!validFrame(dataSize, offset, kBlockFrameHeaderSize, payloadSize) ||
      payloadSize > core::Block::MAX_SERIALIZED_BYTES) {
    throw std::runtime_error("Block data offset or size out of range at height " +
                             std::to_string(height));
  }
  std::array<std::uint8_t, kBlockFrameHeaderSize> header{};
  data.seek(offset);
  data.readExact(header.data(), header.size());
  if (getU32LE(header.data()) != kBlockFrameMagic ||
      getU32LE(header.data() + 4) != kBlockKindCanonical ||
      getU64LE(header.data() + 8) != height ||
      getU32LE(header.data() + 16) != payloadSize ||
      getU32LE(header.data() + 20) != 0) {
    throw std::runtime_error("Invalid or non-canonical block frame at height " +
                             std::to_string(height));
  }
  return readHashBytes(header.data() + 24);
}

template <std::size_t Width, typename File>
HeightRange scanHeights(File &index, IndexInfo info, bool clean = false,
                        File *data = nullptr) {
  if constexpr (Width != kStateRootIndexSlotSize) {
    if (!data) {
      throw std::logic_error("Missing data file for height scan.");
    }
  }
  const auto dataSize = data ? data->size() : 0;
  HeightRange result;
  std::array<std::uint8_t, Width> slot{};
  if (clean && (index.size() != kBaseIndexHeaderSize + info.slots * Width ||
                (!info.slots && info.base != kNoBaseHeight))) {
    throw std::runtime_error("Incomplete height index during clean open.");
  }
  index.seek(kBaseIndexHeaderSize);
  for (std::uint64_t i = 0; i < info.slots; ++i) {
    if (clean && i == 1 && info.slots > 2) {
      // A clean marker certifies a dense index. Read its first and last
      // records; inner records still pass their usual checks on access.
      i = info.slots - 1;
      index.seek(slotOffsetFor(i, Width));
    }
    index.readExact(slot.data(), slot.size());
    if (!present(slot)) {
      if (clean || i == 0) {
        throw std::runtime_error("Missing first slot in " + index.path.string());
      }
      continue;
    }
    if constexpr (Width != kStateRootIndexSlotSize) {
      const auto offset = getU64LE(slot.data() + 8);
      const auto bytes = getU32LE(slot.data() + 4);
      constexpr auto header = Width == kBlockIndexSlotSize
                                  ? kBlockFrameHeaderSize : kCommonFrameHeaderSize;
      if constexpr (Width == kBlockIndexSlotSize) {
        (void)readBlockFrameHeader(*data, dataSize, offset, info.base + i, bytes);
      } else if (!validFrame(dataSize, offset, header, bytes)) {
        throw std::runtime_error("Corrupt frame range in " + index.path.string());
      }
      // Entries may have been filled out of height order.
      result.end = std::max(result.end, offset + header + bytes);
    }
    result.count = clean ? info.slots : result.count + 1;
    result.highest = info.base + i;
  }
  return result;
}

void trimIndex(auto &index, IndexInfo info, std::size_t width, bool durable) {
  trimTail(index, kBaseIndexHeaderSize + info.slots * width, durable);
  if (info.slots == 0 && info.base != kNoBaseHeight) {
    setIndexBase(index, kNoBaseHeight);
    index.flush(durable);
  }
}

template <std::size_t Width>
HeightRange restoreTable(auto &index, auto &data, IndexInfo info, bool durable,
                         bool clean) {
  const auto range = scanHeights<Width>(index, info, clean, &data);
  if (clean) {
    if (range.end != data.size()) {
      throw std::runtime_error("Chain store data tail needs a full scan.");
    }
    return range;
  }
  if (!info.slots && info.base == kNoBaseHeight &&
      data.size() > kDataHeaderSize) {
    throw std::runtime_error("Missing height index for " + data.path.string());
  }
  trimIndex(index, info, Width, durable);
  trimTail(data, range.end, durable);
  return range;
}

std::pair<std::uint64_t, std::uint64_t>
readHashLayout(auto &file, std::uint64_t minRows) {
  std::array<std::uint8_t, kHashIndexHeaderSize> header{};
  file.seek(0);
  file.readExact(header.data(), header.size());
  verifyMagicHeader(header.data(), "NODHHIDX", "blocks.hashidx");
  const auto buckets = getU64LE(header.data() + 16);
  const auto rows = getU64LE(header.data() + 24);
  if (getU32LE(header.data() + 12) != 1 || buckets < 64 || (buckets & (buckets - 1)) ||
      buckets > (kMaxOffset - kHashIndexHeaderSize) / kHashIndexSlotSize ||
      rows < minRows || rows >= buckets ||
      file.size() != kHashIndexHeaderSize + buckets * kHashIndexSlotSize) {
    throw std::runtime_error("Invalid block hash index layout.");
  }
  return {buckets, rows};
}

bool scanHashSlots(auto &file, std::uint64_t buckets, std::uint64_t expected) {
  file.seek(kHashIndexHeaderSize);
  std::uint64_t found = 0;
  std::array<std::uint8_t, kHashIndexSlotSize * 128> chunk{};
  for (std::uint64_t i = 0; i < buckets;) {
    const auto n = std::min<std::uint64_t>(128, buckets - i);
    file.readExact(chunk.data(), n * kHashIndexSlotSize);
    for (std::uint64_t j = 0; j < n; ++j) {
      if (hashSlotPresent(chunk.data() + j * kHashIndexSlotSize, i + j)) ++found;
    }
    i += n;
  }
  return found == expected;
}

} // namespace

std::uint64_t PersistentChainStore::verifiedHashBucketCountLocked() const {
  const auto [buckets, rows] = readHashLayout(m_blocksHashIdx, m_blocksCount);
  if (rows != m_blocksCount || !scanHashSlots(m_blocksHashIdx, buckets, rows)) return 0;
  return buckets;
}

void PersistentChainStore::ensureBlockFilesLocked() {
  openData(m_blocksData, m_directory / "blocks.dat", "NODOBLK1", m_durableSync);
  const auto info = openIndex(m_blocksHeightIdx, m_directory / "blocks.hidx",
                              "NODOHIDX", kBlockIndexSlotSize, m_durableSync);
  const auto range = restoreTable<kBlockIndexSlotSize>(
      m_blocksHeightIdx, m_blocksData, info, m_durableSync, m_usedCleanOpen);
  m_blocksCount = range.count;
  m_blocksHasBase = range.count > 0;
  m_blocksBaseHeight = m_blocksHasBase ? info.base : 0;
  m_blocksHighestHeight = range.highest;

  m_blocksHashIdx.openOrCreate(m_directory / "blocks.hashidx");
  // The hash index is derived. Rebuild a torn or legacy table only from
  // checked height slots. Count checks alone miss damaged occupied buckets.
  bool usable = false;
  try {
    const auto [buckets, rows] = readHashLayout(m_blocksHashIdx, m_blocksCount);
    m_hashBucketCount = buckets;
    m_hashEntryCount = rows;
    usable = rows == m_blocksCount;
    if (usable && m_usedCleanOpen) {
      std::array<std::uint8_t, kBlockIndexSlotSize> edge{};
      if (m_blocksCount != 0) {
        for (const auto h : {m_blocksBaseHeight, m_blocksHighestHeight}) {
          m_blocksHeightIdx.seek(slotOffsetFor(h - m_blocksBaseHeight, edge.size()));
          m_blocksHeightIdx.readExact(edge.data(), edge.size());
          if (!present(edge) ||
              findBlockHeightByHashLocked(readHashBytes(edge.data() + 16)) != h) {
            throw std::runtime_error("Missing block hash at clean index boundary.");
          }
        }
      }
      return;
    }
    usable = usable && scanHashSlots(m_blocksHashIdx, buckets, rows);
  } catch (const std::system_error &) {
    throw;
  } catch (const std::runtime_error &) {
    usable = false;
  }
  if (!usable) {
    if (m_usedCleanOpen) {
      throw std::runtime_error("Invalid block hash header during clean open.");
    }
    rebuildHashIndexLocked(m_blocksCount * 4);
    m_rebuiltOnOpen = m_blocksCount != 0;
  }
}

void PersistentChainStore::ensureFinalityFilesLocked() {
  openData(m_finalityData, m_directory / "finality.dat", "NODOFIN1", m_durableSync);
  const auto info = openIndex(m_finalityIdx, m_directory / "finality.hidx",
                              "NODOFIDX", kSimpleIndexSlotSize, m_durableSync);
  const auto range = restoreTable<kSimpleIndexSlotSize>(
      m_finalityIdx, m_finalityData, info, m_durableSync, m_usedCleanOpen);
  m_finalityCount = range.count;
  m_finalityHasBase = range.count > 0;
  m_finalityBaseHeight = m_finalityHasBase ? info.base : 0;
  m_finalityHighestHeight = range.highest;
}

void PersistentChainStore::ensureValidatorSetFilesLocked() {
  openData(m_valsetsData, m_directory / "valsets.dat", "NODOVAL1", m_durableSync);
  const auto path = m_directory / "valsets.idx";
  if (m_valsetsData.size() > kDataHeaderSize &&
      (!std::filesystem::exists(path) || !std::filesystem::file_size(path))) {
    throw std::runtime_error("Missing validator set index.");
  }
  const auto info = openIndex(m_valsetsIdx, path,
                              "NODOVIDX", kValSetIndexSlotSize, m_durableSync, 0);
  if (info.base > info.slots) {
    throw std::runtime_error("Truncated validator set index.");
  }
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  const auto size = m_valsetsData.size();
  std::uint64_t last = 0, end = kDataHeaderSize;
  if (!m_usedCleanOpen) {
    m_valsetsOffsetGcd = 0;
  } else if (m_valsetsIdx.size() !=
                 kBaseIndexHeaderSize + info.base * kValSetIndexSlotSize ||
             (info.base < 2 && m_valsetsOffsetGcd != 0)) {
    throw std::runtime_error("Inconsistent validator set summary.");
  }
  m_valsetsIdx.seek(kBaseIndexHeaderSize);
  for (std::uint64_t i = 0; i < info.base; ++i) {
    if (m_usedCleanOpen && i == 1 && info.base > 2) {
      i = info.base - 1;
      m_valsetsIdx.seek(slotOffsetFor(i, kValSetIndexSlotSize));
    }
    m_valsetsIdx.readExact(slot.data(), slot.size());
    const auto entry = decodeValSetSlot(slot.data());
    if (entry.changeHeight <= last || !validFrame(size, entry.dataOffset,
             kCommonFrameHeaderSize, entry.payloadSize)) {
      throw std::runtime_error("Invalid validator set change index.");
    }
    end = std::max(end, entry.dataOffset + kCommonFrameHeaderSize + entry.payloadSize);
    if (i != 0) {
      if (m_usedCleanOpen && (!m_valsetsOffsetGcd ||
                              (entry.changeHeight - 1) % m_valsetsOffsetGcd)) {
        throw std::runtime_error("Invalid validator set offset summary.");
      }
      m_valsetsOffsetGcd = std::gcd(m_valsetsOffsetGcd, entry.changeHeight - 1);
    }
    last = entry.changeHeight;
  }
  m_valsetsCount = info.base;
  if (m_usedCleanOpen) {
    return; // Backfilled sets can have an interior entry at the end of the file.
  }
  trimTail(m_valsetsIdx, kBaseIndexHeaderSize + m_valsetsCount * kValSetIndexSlotSize,
           m_durableSync);
  trimTail(m_valsetsData, end, m_durableSync);
}

void PersistentChainStore::ensureStateRootFilesLocked() {
  const auto info = openIndex(m_stateRootsIdx, m_directory / "stateroots.hidx",
                              "NODOSIDX", kStateRootIndexSlotSize, m_durableSync);
  const auto range = scanHeights<kStateRootIndexSlotSize>(
      m_stateRootsIdx, info, m_usedCleanOpen);
  trimIndex(m_stateRootsIdx, info, kStateRootIndexSlotSize, m_durableSync);
  m_stateRootsCount = range.count;
  m_stateRootsHighestHeight = range.highest;
  m_stateRootsHasBase = range.count > 0;
  m_stateRootsBaseHeight = m_stateRootsHasBase ? info.base : 0;
}

void PersistentChainStore::ensureSupplyFilesLocked() {
  openData(m_supplyData, m_directory / "supply.dat", "NODOSUP1", m_durableSync);
  const auto info = openIndex(m_supplyIdx, m_directory / "supply.hidx",
                              "NODOPIDX", kSimpleIndexSlotSize, m_durableSync);
  const auto range = restoreTable<kSimpleIndexSlotSize>(
      m_supplyIdx, m_supplyData, info, m_durableSync, m_usedCleanOpen);
  m_supplyCount = range.count;
  m_supplyHasBase = range.count > 0;
  m_supplyBaseHeight = m_supplyHasBase ? info.base : 0;
  m_supplyHighestHeight = range.highest;
}

void PersistentChainStore::recoverToCommittedHeight(
    std::uint64_t committedBlockHeight, bool deferSync) {
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_verifiedArchive.reset();
  }
  truncateBlocksAfterHeight(committedBlockHeight);
  truncateFinalizationRecordsAfterHeight(committedBlockHeight);
  truncateStateRootsAfterHeight(committedBlockHeight);
  truncateSupplyDeltasAfterHeight(committedBlockHeight);
  const std::uint64_t maxValSetHeight =
      committedBlockHeight == std::numeric_limits<std::uint64_t>::max()
          ? committedBlockHeight
          : committedBlockHeight + 1;
  truncateValidatorSetChangesAfterHeight(maxValSetHeight);
  truncateTipStatesAfterHeight(committedBlockHeight);
  if (!deferSync) sync();
}

void PersistentChainStore::clearAll() {
  clearBlocks();
  clearFinalizationRecords();
  clearValidatorSetChanges();
  clearStateRoots();
  clearSupplyDeltas();
  clearTipState();
}

// ---------------------------------------------------------------------------
// Blocks (height-indexed + on-disk open-addressed hash index)
// ---------------------------------------------------------------------------

namespace {

// Rebuild under a private name. Readers keep the previous table until the
// fully written and synchronized replacement is ready.
void writeHashTable(auto &tmp, const std::filesystem::path &tempPath,
                    auto &heights, std::uint64_t baseHeight,
                    std::uint64_t blockCount, std::uint64_t buckets) {
  tmp.createTemporary(tempPath);
  std::array<std::uint8_t, kHashIndexHeaderSize> hdr{};
  writeMagicHeader(hdr.data(), "NODHHIDX");
  putU32LE(hdr.data() + 12, 1); // Empty buckets carry positional checksums too.
  putU64LE(hdr.data() + 16, buckets);
  putU64LE(hdr.data() + 24, 0);
  tmp.seek(0);
  tmp.writeExact(hdr.data(), hdr.size());

  // An erased occupied bucket must fail validation, not turn a hit into
  // a miss for either the original key or a later colliding key.
  std::array<std::array<std::uint8_t, kHashIndexSlotSize>, 1024> empty{};
  for (std::uint64_t i = 0; i < buckets; i += empty.size()) {
    const auto count = std::min<std::uint64_t>(buckets - i, empty.size());
    for (std::size_t j = 0; j < count; ++j) {
      putU32LE(empty[j].data() + 4, hashSlotChecksum(empty[j].data(), i + j));
    }
    tmp.writeExact(empty.data(), count * kHashIndexSlotSize);
  }

  std::uint64_t inserted = 0;
  if (blockCount && heights.size() > kBaseIndexHeaderSize) {
    const std::uint64_t slotCount =
        (heights.size() - kBaseIndexHeaderSize) / kBlockIndexSlotSize;
    std::array<std::uint8_t, kBlockIndexSlotSize> bslot{};
    std::array<std::uint8_t, kHashIndexSlotSize> hslot{};
    for (std::uint64_t i = 0; i < slotCount; ++i) {
      heights.seek(kBaseIndexHeaderSize + i * kBlockIndexSlotSize);
      heights.readExact(bslot.data(), bslot.size());
      if (!present(bslot)) {
        continue;
      }
      const std::uint64_t height = baseHeight + i;
      const crypto::Hash256 hash = readHashBytes(bslot.data() + 16);
      std::uint64_t idx = getU64LE(hash.data()) & (buckets - 1);
      for (std::uint64_t probe = 0; probe < buckets; ++probe) {
        const std::uint64_t pos =
            kHashIndexHeaderSize + idx * kHashIndexSlotSize;
        tmp.seek(pos);
        tmp.readExact(hslot.data(), hslot.size());
        if (getU32LE(hslot.data()) == 0) {
          putU32LE(hslot.data(), kFlagPresent);
          putU32LE(hslot.data() + 4, 0);
          putU64LE(hslot.data() + 8, height);
          std::memcpy(hslot.data() + 16, hash.data(), crypto::Hash256::SIZE);
          putU32LE(hslot.data() + 4, hashSlotChecksum(hslot.data(), idx));
          tmp.seek(pos);
          tmp.writeExact(hslot.data(), hslot.size());
          ++inserted;
          break;
        }
        if (readHashBytes(hslot.data() + 16) == hash) {
          throw std::runtime_error("Block hash appears at multiple heights.");
        }
        idx = (idx + 1) & (buckets - 1);
      }
    }
  }

  if (inserted != blockCount) {
    throw std::runtime_error("Incomplete block hash index rebuild.");
  }
  putU64LE(hdr.data() + 24, inserted);
  tmp.seek(0);
  tmp.writeExact(hdr.data(), hdr.size());
  tmp.flush(true);
  tmp.close();
}

} // namespace

void PersistentChainStore::rebuildHashIndexLocked(
    std::uint64_t targetBucketCount) {
  std::uint64_t buckets = kInitialHashBuckets;
  while (buckets < targetBucketCount) {
    if (buckets > (kMaxOffset - kHashIndexHeaderSize) / (2 * kHashIndexSlotSize)) {
      throw std::length_error("Block hash index exceeds storage limits.");
    }
    buckets <<= 1;
  }

  const std::filesystem::path targetPath = m_directory / "blocks.hashidx";
  const std::filesystem::path tempPath = m_directory / "blocks.hashidx.tmp";

  BinaryFile tmp;
  writeHashTable(tmp, tempPath, m_blocksHeightIdx, m_blocksBaseHeight,
                 m_blocksCount, buckets);

  m_blocksHashIdx.close();
  try {
    detail::replaceFile(tempPath, targetPath);
    AtomicFile::notifyFaultHookForTesting("store.rename", targetPath);
  } catch (...) {
    m_blocksHashIdx.openOrCreate(targetPath);
    throw;
  }
  m_hashBucketCount = buckets;
  m_hashEntryCount = m_blocksCount;
  m_blocksHashIdx.openOrCreate(targetPath);
  m_blocksHashIdx.dirty = false;
}

void PersistentChainStore::insertHashIndexLocked(const crypto::Hash256 &hash,
                                                 std::uint64_t height) {
  if ((m_hashEntryCount + 1) * 2 >= m_hashBucketCount) {
    rebuildHashIndexLocked(m_hashBucketCount * 2);
  }
  std::uint64_t idx = getU64LE(hash.data()) & (m_hashBucketCount - 1);
  std::array<std::uint8_t, kHashIndexSlotSize> slot{};
  for (std::uint64_t probe = 0; probe < m_hashBucketCount; ++probe) {
    const std::uint64_t pos = kHashIndexHeaderSize + idx * kHashIndexSlotSize;
    m_blocksHashIdx.seek(pos);
    m_blocksHashIdx.readExact(slot.data(), slot.size());
    if (!hashSlotPresent(slot.data(), idx)) {
      putU32LE(slot.data(), kFlagPresent);
      putU32LE(slot.data() + 4, 0);
      putU64LE(slot.data() + 8, height);
      std::memcpy(slot.data() + 16, hash.data(), crypto::Hash256::SIZE);
      putU32LE(slot.data() + 4, hashSlotChecksum(slot.data(), idx));
      m_blocksHashIdx.seek(pos);
      m_blocksHashIdx.writeExact(slot.data(), slot.size());
      ++m_hashEntryCount;
      std::array<std::uint8_t, 8> cntBuf{};
      putU64LE(cntBuf.data(), m_hashEntryCount);
      m_blocksHashIdx.seek(24);
      m_blocksHashIdx.writeExact(cntBuf.data(), cntBuf.size());
      return;
    }
    if (readHashBytes(slot.data() + 16) == hash) {
      if (getU64LE(slot.data() + 8) != height) {
        throw std::runtime_error("Conflicting block hash index entry.");
      }
      return;
    }
    idx = (idx + 1) & (m_hashBucketCount - 1);
  }
  throw std::runtime_error("blocks.hashidx table is unexpectedly full.");
}

std::optional<std::uint64_t>
PersistentChainStore::findBlockHeightByHashLocked(
    const crypto::Hash256 &hash, std::uint64_t buckets) const {
  if (!buckets) buckets = m_hashBucketCount;
  if (!m_blocksHasBase || m_blocksCount == 0 || buckets == 0) {
    return std::nullopt;
  }
  constexpr std::uint64_t kProbeChunk = 8;
  std::array<std::uint8_t, kHashIndexSlotSize * kProbeChunk> chunk{};
  std::uint64_t idx = getU64LE(hash.data()) & (buckets - 1);
  std::uint64_t probed = 0;
  while (probed < buckets) {
    if (m_opening && m_usedCleanOpen && probed >= 64) {
      throw std::runtime_error("Long hash probe requires full scan.");
    }
    const std::uint64_t contiguous =
        std::min<std::uint64_t>({kProbeChunk, buckets - idx,
                                 buckets - probed});
    m_blocksHashIdx.seek(kHashIndexHeaderSize + idx * kHashIndexSlotSize);
    m_blocksHashIdx.readExact(chunk.data(),
                              static_cast<std::size_t>(contiguous) *
                                  kHashIndexSlotSize);
    for (std::uint64_t i = 0; i < contiguous; ++i) {
      const std::uint8_t *slot = chunk.data() + i * kHashIndexSlotSize;
      ++m_lookupStats.hashProbes;
      if (!hashSlotPresent(slot, idx + i)) {
        return std::nullopt;
      }
      if (readHashBytes(slot + 16) == hash) {
        const auto height = getU64LE(slot + 8);
        if (height > m_blocksHighestHeight) return std::nullopt;
        if (height < m_blocksBaseHeight) {
          throw std::runtime_error("Block hash index points below the stored range.");
        }
        std::array<std::uint8_t, kBlockIndexSlotSize> byHeight{};
        m_blocksHeightIdx.ensureOpen();
        m_blocksHeightIdx.seek(slotOffsetFor(height - m_blocksBaseHeight, kBlockIndexSlotSize));
        m_blocksHeightIdx.readExact(byHeight.data(), byHeight.size());
        if (!present(byHeight) || readHashBytes(byHeight.data() + 16) != hash) {
          throw std::runtime_error("Block hash and height indexes disagree.");
        }
        m_blocksData.ensureOpen();
        (void)readBlockFrameHeader(m_blocksData, m_blocksData.size(),
                                   getU64LE(byHeight.data() + 8), height,
                                   getU32LE(byHeight.data() + 4));
        return height;
      }
    }
    probed += contiguous;
    idx = (idx + contiguous) & (buckets - 1);
  }
  return std::nullopt;
}

// These frames own every byte needed for validation. RPC readers release
// the shared file cursors before hashing and decoding their private copy.
struct PersistentChainStore::BlockFrame {
  std::string payload;
  crypto::Hash256 frameSha256;
  crypto::Hash256 expectedBlockHash;
  core::Block decode(std::uint64_t height) const;
};

std::optional<PersistentChainStore::BlockFrame>
PersistentChainStore::readBlockFrameLocked(std::uint64_t height) const {
  if (!m_blocksHasBase || height < m_blocksBaseHeight) {
    return std::nullopt;
  }
  if (height > m_blocksHighestHeight || !m_blocksCount) {
    return std::nullopt;
  }
  const auto slotOffset = slotOffsetFor(height - m_blocksBaseHeight, kBlockIndexSlotSize);
  std::array<std::uint8_t, kBlockIndexSlotSize> slot{};
  m_blocksHeightIdx.seek(slotOffset);
  m_blocksHeightIdx.readExact(slot.data(), slot.size());
  if (!present(slot)) {
    return std::nullopt;
  }
  const std::uint32_t payloadSize = getU32LE(slot.data() + 4);
  const std::uint64_t dataOffset = getU64LE(slot.data() + 8);
  const crypto::Hash256 expectedBlockHash = readHashBytes(slot.data() + 16);

  ++m_lookupStats.blockReads;
  const auto frameSha256 = readBlockFrameHeader(
      m_blocksData, m_blocksData.size(), dataOffset, height, payloadSize);
  std::string payload(payloadSize, '\0');
  m_blocksData.readExact(payload.data(), payloadSize);
  return BlockFrame{std::move(payload), frameSha256, expectedBlockHash};
}

core::Block PersistentChainStore::BlockFrame::decode(std::uint64_t height) const {
  if (crypto::sha256(payload) != frameSha256) {
    throw std::runtime_error("Block payload SHA-256 mismatch at height " +
                             std::to_string(height));
  }

  core::Block block = core::Block::decode(payload);
  if (!block.isValid() || block.index() != height || block.hash() != expectedBlockHash) {
    throw std::runtime_error("Decoded block identity mismatch at height " +
                             std::to_string(height));
  }
  return block;
}

std::optional<core::Block>
PersistentChainStore::loadBlockByHeightLocked(std::uint64_t height) const {
  const auto frame = readBlockFrameLocked(height);
  if (!frame) return std::nullopt;
  return frame->decode(height);
}

void PersistentChainStore::putBlockLocked(const core::Block &block) {
  const std::uint64_t height = block.index();
  if (block.hash().isZero() || !block.isValid()) {
    throw std::invalid_argument("Invalid block for chain store.");
  }
  const std::string payload = block.encode();
  if (payload.size() > core::Block::MAX_SERIALIZED_BYTES) {
    throw std::invalid_argument("Block exceeds maximum store size.");
  }
  startHeightIndex(m_blocksHeightIdx, height, m_blocksBaseHeight, m_blocksHasBase);
  const auto slotOffset = slotOffsetFor(height - m_blocksBaseHeight, kBlockIndexSlotSize);
  if (const auto prior = loadBlockByHeightLocked(height)) {
    if (prior->hash() == block.hash() && prior->encode() == payload &&
        findBlockHeightByHashLocked(block.hash()) == height) {
      return;
    }
    throw std::runtime_error("Conflicting Block at height " + std::to_string(height));
  }
  if (findBlockHeightByHashLocked(block.hash())) {
    throw std::runtime_error("Block hash already persisted at another height.");
  }
  const crypto::Hash256 payloadDigest = crypto::sha256(payload);

  const std::uint64_t dataOffset = m_blocksData.size();
  std::array<std::uint8_t, kBlockFrameHeaderSize> frameHdr{};
  putU32LE(frameHdr.data(), kBlockFrameMagic);
  putU32LE(frameHdr.data() + 4, kBlockKindCanonical);
  putU64LE(frameHdr.data() + 8, height);
  putU32LE(frameHdr.data() + 16, static_cast<std::uint32_t>(payload.size()));
  putU32LE(frameHdr.data() + 20, 0);
  std::memcpy(frameHdr.data() + 24, payloadDigest.data(), crypto::Hash256::SIZE);

  m_blocksData.seek(dataOffset);
  m_blocksData.writeExact(frameHdr.data(), frameHdr.size());
  m_blocksData.writeExact(payload.data(), payload.size());
  m_blocksData.flush(false);

  std::array<std::uint8_t, kBlockIndexSlotSize> slot{};
  putU32LE(slot.data(), kFlagPresent);
  putU32LE(slot.data() + 4, static_cast<std::uint32_t>(payload.size()));
  putU64LE(slot.data() + 8, dataOffset);
  std::memcpy(slot.data() + 16, block.hash().data(), crypto::Hash256::SIZE);
  putU64LE(slot.data() + 48, fnv1a64(slot.data(), 48));

  m_blocksHeightIdx.seek(slotOffset);
  m_blocksHeightIdx.writeExact(slot.data(), slot.size());
  m_blocksHeightIdx.flush(false);

  ++m_blocksCount;
  if (m_blocksCount == 1 || height > m_blocksHighestHeight) {
    m_blocksHighestHeight = height;
  }

  m_lookupAppendPending = true;
  insertHashIndexLocked(block.hash(), height);
  m_blocksHashIdx.flush(false);
  // Check only this append before the enclosing transaction can publish.
  const auto [buckets, rows] = readHashLayout(m_blocksHashIdx, m_blocksCount);
  if (rows != m_blocksCount || buckets != m_hashBucketCount ||
      findBlockHeightByHashLocked(block.hash()) != height) {
    throw std::runtime_error("Incomplete block hash index append.");
  }
  indexBlockRecordsLocked(block);
  m_lookupAppendPending = false;
}

std::optional<core::Block>
PersistentChainStore::loadBlockByHeight(std::uint64_t height) const {
  std::optional<BlockFrame> frame;
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    ScopedClose closer{this};
    m_blocksHeightIdx.ensureOpen();
    m_blocksData.ensureOpen();
    frame = readBlockFrameLocked(height);
  }
  if (!frame) return std::nullopt;
  return frame->decode(height);
}

std::unique_lock<std::mutex> PersistentChainStore::lockForLookup() const {
  std::unique_lock lock(m_mutex);
  if (m_lookupHook) {
    // Tests can suspend a reader before its probe while a writer commits.
    const auto hook = m_lookupHook;
    lock.unlock();
    hook();
    lock.lock();
  }
  return lock;
}

std::optional<std::uint64_t>
PersistentChainStore::findBlockHeightByHash(const crypto::Hash256 &hash) const {
  auto lock = lockForLookup();
  ScopedClose closer{this};
  m_blocksHashIdx.ensureOpen(true);
  // Consult the layout on the opened handle. A second reader may have
  // pinned an older chain while publication grew this derived table.
  return findBlockHeightByHashLocked(hash, readHashLayout(m_blocksHashIdx, m_blocksCount).first);
}

void PersistentChainStore::prepareBlockAppendLocked() {
  m_blocksData.ensureOpen();
  m_blocksHeightIdx.ensureOpen();
  if (m_lookupAppendPending) {
    // A direct bulk retry can find the height row already in place after
    // an interrupted resize. Repair it before accepting an idempotent put.
    rebuildLookupTablesLocked();
  }
  m_blocksHashIdx.ensureOpen();
  // A separate audit may have rebuilt the same prefix with a new capacity.
  // Refresh its probe mask before writing, but never append to a newer tip.
  const auto [buckets, rows] = readHashLayout(m_blocksHashIdx, m_blocksCount);
  if (rows != m_blocksCount) {
    throw std::runtime_error("Block index changed since the writer opened the store.");
  }
  m_hashBucketCount = buckets;
  m_hashEntryCount = rows;
}

void PersistentChainStore::putBlock(const core::Block &block) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  prepareBlockAppendLocked();
  putBlockLocked(block);
  m_blocksData.flush(m_durableSync);
  m_blocksHeightIdx.flush(m_durableSync);
  m_blocksHashIdx.flush(m_durableSync);
  m_recordIdx.flush(m_durableSync);
}

void PersistentChainStore::putBlocks(const std::vector<core::Block> &blocks) {
  if (blocks.empty()) {
    return;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  prepareBlockAppendLocked();
  for (const auto &block : blocks) {
    putBlockLocked(block);
  }
  m_blocksData.flush(m_durableSync);
  m_blocksHeightIdx.flush(m_durableSync);
  m_blocksHashIdx.flush(m_durableSync);
  m_recordIdx.flush(m_durableSync);
}

void PersistentChainStore::truncateBlocksAfterHeight(
    std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_blocksHasBase || !m_blocksCount || height >= m_blocksHighestHeight) {
    return;
  }
  m_blocksHeightIdx.ensureOpen();
  m_blocksData.ensureOpen();
  if (height < m_blocksBaseHeight) {
    m_blocksHeightIdx.truncate(kBaseIndexHeaderSize);
    m_blocksData.truncate(kDataHeaderSize);
    m_blocksData.flush(m_durableSync);
    setIndexBase(m_blocksHeightIdx, kNoBaseHeight);
    m_blocksHeightIdx.flush(m_durableSync);
    m_blocksHasBase = false;
    m_blocksBaseHeight = 0;
    m_blocksCount = 0;
    m_blocksHighestHeight = 0;
    rebuildLookupTablesLocked();
    return;
  }
  const IndexInfo retained{m_blocksBaseHeight, height - m_blocksBaseHeight + 1};
  const auto range = scanHeights<kBlockIndexSlotSize>(m_blocksHeightIdx, retained, false, &m_blocksData);
  trimIndex(m_blocksHeightIdx, retained, kBlockIndexSlotSize, m_durableSync);
  trimTail(m_blocksData, range.end, m_durableSync);
  m_blocksHighestHeight = range.highest;
  m_blocksCount = range.count;
  m_blocksHasBase = range.count > 0;
  rebuildLookupTablesLocked();
}

void PersistentChainStore::clearBlocks() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_blocksHeightIdx.ensureOpen();
  m_blocksData.ensureOpen();
  m_blocksHeightIdx.truncate(kBaseIndexHeaderSize);
  m_blocksData.truncate(kDataHeaderSize);
  m_blocksData.flush(m_durableSync);
  setIndexBase(m_blocksHeightIdx, kNoBaseHeight);
  m_blocksHeightIdx.flush(m_durableSync);
  m_blocksHasBase = false;
  m_blocksBaseHeight = 0;
  m_blocksCount = 0;
  m_blocksHighestHeight = 0;
  rebuildLookupTablesLocked();
}

std::uint64_t PersistentChainStore::storedBlockCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_blocksCount;
}

std::optional<std::uint64_t>
PersistentChainStore::lowestStoredBlockHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_blocksCount ? std::optional{m_blocksBaseHeight} : std::nullopt;
}

std::optional<std::uint64_t>
PersistentChainStore::highestStoredBlockHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (!m_blocksHasBase || m_blocksCount == 0) {
    return std::nullopt;
  }
  return m_blocksHighestHeight;
}

std::uint64_t PersistentChainStore::blockHashIndexBucketCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_hashBucketCount;
}

// ---------------------------------------------------------------------------
// Finalization records
// ---------------------------------------------------------------------------

struct PersistentChainStore::FinalityFrame {
  std::string payload;
  crypto::Hash256 expectedSha;
  consensus::FinalizedBlockRecord decode(std::uint64_t height) const;
};

std::optional<PersistentChainStore::FinalityFrame>
PersistentChainStore::readFinalityFrameLocked(std::uint64_t height) const {
  if (!m_finalityHasBase || height < m_finalityBaseHeight) {
    return std::nullopt;
  }
  if (height > m_finalityHighestHeight || !m_finalityCount) {
    return std::nullopt;
  }
  const auto slotOffset = slotOffsetFor(height - m_finalityBaseHeight, kSimpleIndexSlotSize);
  std::array<std::uint8_t, kSimpleIndexSlotSize> slot{};
  m_finalityIdx.seek(slotOffset);
  m_finalityIdx.readExact(slot.data(), slot.size());
  if (!present(slot)) {
    return std::nullopt;
  }
  const std::uint32_t payloadSize = getU32LE(slot.data() + 4);
  const std::uint64_t dataOffset = getU64LE(slot.data() + 8);
  if (!validFrame(m_finalityData.size(), dataOffset, kCommonFrameHeaderSize, payloadSize)) {
    throw std::runtime_error("Finalization record offset out of range.");
  }
  std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
  m_finalityData.seek(dataOffset);
  m_finalityData.readExact(frameHdr.data(), frameHdr.size());
  if (getU32LE(frameHdr.data()) != kFinalityFrameMagic ||
      getU64LE(frameHdr.data() + 4) != height ||
      getU32LE(frameHdr.data() + 12) != payloadSize) {
    throw std::runtime_error("Corrupt finality.dat frame at height " +
                             std::to_string(height));
  }
  const crypto::Hash256 expectedSha = readHashBytes(frameHdr.data() + 16);
  std::string payload(payloadSize, '\0');
  m_finalityData.readExact(payload.data(), payloadSize);
  return FinalityFrame{std::move(payload), expectedSha};
}

consensus::FinalizedBlockRecord
PersistentChainStore::FinalityFrame::decode(std::uint64_t height) const {
  if (crypto::sha256(payload) != expectedSha) {
    throw std::runtime_error("Finalization payload SHA-256 mismatch at height " +
                             std::to_string(height));
  }
  auto result = consensus::FinalizedBlockRecord::decode(payload);
  if (result.blockIndex() != height) {
    throw std::runtime_error("Finalization payload height does not match its index.");
  }
  return result;
}

std::optional<consensus::FinalizedBlockRecord>
PersistentChainStore::loadFinalizationRecordLocked(std::uint64_t height) const {
  const auto frame = readFinalityFrameLocked(height);
  if (!frame) return std::nullopt;
  return frame->decode(height);
}

void PersistentChainStore::putFinalizationRecordLocked(
    const consensus::FinalizedBlockRecord &record) {
  const std::uint64_t height = record.blockIndex();
  if (!record.isStructurallyValid()) {
    throw std::invalid_argument("Invalid Finalization record.");
  }
  const std::string payload = record.encode();
  if (payload.size() > kMaxPayloadBytes) {
    throw std::invalid_argument("Finalization exceeds maximum store size.");
  }
  startHeightIndex(m_finalityIdx, height, m_finalityBaseHeight, m_finalityHasBase);
  const auto slotOffset = slotOffsetFor(height - m_finalityBaseHeight, kSimpleIndexSlotSize);
  if (const auto prior = loadFinalizationRecordLocked(height)) {
    if (prior->encode() == payload) {
      return;
    }
    throw std::runtime_error("Conflicting Finalization at height " + std::to_string(height));
  }
  const crypto::Hash256 payloadSha = crypto::sha256(payload);
  const std::uint64_t dataOffset = m_finalityData.size();
  std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
  putU32LE(frameHdr.data(), kFinalityFrameMagic);
  putU64LE(frameHdr.data() + 4, height);
  putU32LE(frameHdr.data() + 12, static_cast<std::uint32_t>(payload.size()));
  std::memcpy(frameHdr.data() + 16, payloadSha.data(), crypto::Hash256::SIZE);
  m_finalityData.seek(dataOffset);
  m_finalityData.writeExact(frameHdr.data(), frameHdr.size());
  m_finalityData.writeExact(payload.data(), payload.size());
  m_finalityData.flush(false);

  std::array<std::uint8_t, kSimpleIndexSlotSize> slot{};
  putU32LE(slot.data(), kFlagPresent);
  putU32LE(slot.data() + 4, static_cast<std::uint32_t>(payload.size()));
  putU64LE(slot.data() + 8, dataOffset);
  putU64LE(slot.data() + 16, fnv1a64(slot.data(), 16));
  m_finalityIdx.seek(slotOffset);
  m_finalityIdx.writeExact(slot.data(), slot.size());
  m_finalityIdx.flush(false);

  ++m_finalityCount;
  if (m_finalityCount == 1 || height > m_finalityHighestHeight) {
    m_finalityHighestHeight = height;
  }
}

std::optional<consensus::FinalizedBlockRecord>
PersistentChainStore::loadFinalizationRecord(std::uint64_t height) const {
  std::optional<FinalityFrame> frame;
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    ScopedClose closer{this};
    m_finalityIdx.ensureOpen();
    m_finalityData.ensureOpen();
    frame = readFinalityFrameLocked(height);
  }
  if (!frame) return std::nullopt;
  return frame->decode(height);
}

bool PersistentChainStore::hasFinalizationRecord(std::uint64_t height) const {
  return loadFinalizationRecord(height).has_value();
}

void PersistentChainStore::putFinalizationRecord(
    const consensus::FinalizedBlockRecord &record) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_finalityData.ensureOpen();
  m_finalityIdx.ensureOpen();
  putFinalizationRecordLocked(record);
  m_finalityData.flush(m_durableSync);
  m_finalityIdx.flush(m_durableSync);
}

void PersistentChainStore::putFinalizationRecords(
    const std::vector<consensus::FinalizedBlockRecord> &records) {
  if (records.empty()) {
    return;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_finalityData.ensureOpen();
  m_finalityIdx.ensureOpen();
  for (const auto &record : records) {
    putFinalizationRecordLocked(record);
  }
  m_finalityData.flush(m_durableSync);
  m_finalityIdx.flush(m_durableSync);
}

void PersistentChainStore::truncateFinalizationRecordsAfterHeight(
    std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_finalityHasBase || !m_finalityCount || height >= m_finalityHighestHeight) {
    return;
  }
  m_finalityIdx.ensureOpen();
  m_finalityData.ensureOpen();
  if (height < m_finalityBaseHeight) {
    m_finalityIdx.truncate(kBaseIndexHeaderSize);
    m_finalityData.truncate(kDataHeaderSize);
    m_finalityData.flush(m_durableSync);
    setIndexBase(m_finalityIdx, kNoBaseHeight);
    m_finalityIdx.flush(m_durableSync);
    m_finalityHasBase = false;
    m_finalityBaseHeight = 0;
    m_finalityCount = 0;
    m_finalityHighestHeight = 0;
    return;
  }
  const IndexInfo retained{m_finalityBaseHeight, height - m_finalityBaseHeight + 1};
  const auto range = scanHeights<kSimpleIndexSlotSize>(m_finalityIdx, retained, false, &m_finalityData);
  trimIndex(m_finalityIdx, retained, kSimpleIndexSlotSize, m_durableSync);
  trimTail(m_finalityData, range.end, m_durableSync);
  m_finalityHighestHeight = range.highest;
  m_finalityCount = range.count;
  m_finalityHasBase = range.count > 0;
}

void PersistentChainStore::clearFinalizationRecords() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_finalityIdx.ensureOpen();
  m_finalityData.ensureOpen();
  m_finalityIdx.truncate(kBaseIndexHeaderSize);
  m_finalityData.truncate(kDataHeaderSize);
  m_finalityData.flush(m_durableSync);
  setIndexBase(m_finalityIdx, kNoBaseHeight);
  m_finalityIdx.flush(m_durableSync);
  m_finalityHasBase = false;
  m_finalityBaseHeight = 0;
  m_finalityCount = 0;
  m_finalityHighestHeight = 0;
}

std::uint64_t PersistentChainStore::storedFinalizationRecordCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_finalityCount;
}

std::optional<std::uint64_t>
PersistentChainStore::lowestStoredFinalizationHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_finalityCount ? std::optional{m_finalityBaseHeight} : std::nullopt;
}

std::uint64_t PersistentChainStore::highestStoredFinalizationHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_finalityHighestHeight;
}

// ---------------------------------------------------------------------------
// Validator set changes (sorted on-disk index with O(log K) binary search)
// ---------------------------------------------------------------------------

std::optional<core::ValidatorRegistry>
PersistentChainStore::loadValidatorSetChangeLocked(
    std::uint64_t changeHeight) const {
  if (m_valsetsCount == 0) {
    return std::nullopt;
  }
  std::uint64_t lo = 0;
  std::uint64_t hi = m_valsetsCount;
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  while (lo < hi) {
    const std::uint64_t mid = lo + (hi - lo) / 2;
    m_valsetsIdx.seek(kBaseIndexHeaderSize + mid * kValSetIndexSlotSize);
    m_valsetsIdx.readExact(slot.data(), slot.size());
    const ValSetIndexEntry entry = decodeValSetSlot(slot.data());
    if (entry.changeHeight < changeHeight) {
      lo = mid + 1;
    } else if (entry.changeHeight > changeHeight) {
      hi = mid;
    } else {
      if (!validFrame(m_valsetsData.size(), entry.dataOffset,
                      kCommonFrameHeaderSize, entry.payloadSize)) {
        throw std::runtime_error("Corrupt validator set data offset.");
      }
      std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
      m_valsetsData.seek(entry.dataOffset);
      m_valsetsData.readExact(frameHdr.data(), frameHdr.size());
      if (getU32LE(frameHdr.data()) != kValSetFrameMagic ||
          getU64LE(frameHdr.data() + 4) != changeHeight ||
          getU32LE(frameHdr.data() + 12) != entry.payloadSize) {
        throw std::runtime_error("Corrupt valsets.dat frame.");
      }
      const crypto::Hash256 expectedSha = readHashBytes(frameHdr.data() + 16);
      std::string payload(entry.payloadSize, '\0');
      m_valsetsData.readExact(payload.data(), entry.payloadSize);
      if (crypto::sha256(payload) != expectedSha) {
        throw std::runtime_error("Validator set payload SHA-256 mismatch.");
      }
      return core::ValidatorRegistry::decode(payload);
    }
  }
  return std::nullopt;
}

void PersistentChainStore::putValidatorSetChangeLocked(
    std::uint64_t changeHeight, const core::ValidatorRegistry &registry) {
  if (!changeHeight || !registry.isValid()) {
    throw std::invalid_argument("Invalid validator set change.");
  }
  const std::string payload = registry.encode();
  if (payload.size() > kMaxPayloadBytes) {
    throw std::invalid_argument("Validator set exceeds maximum store size.");
  }

  // Binary search insertion position in sorted valsets.idx.
  std::uint64_t lo = 0;
  std::uint64_t hi = m_valsetsCount;
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  while (lo < hi) {
    const std::uint64_t mid = lo + (hi - lo) / 2;
    m_valsetsIdx.seek(kBaseIndexHeaderSize + mid * kValSetIndexSlotSize);
    m_valsetsIdx.readExact(slot.data(), slot.size());
    const ValSetIndexEntry entry = decodeValSetSlot(slot.data());
    if (entry.changeHeight < changeHeight) {
      lo = mid + 1;
    } else if (entry.changeHeight > changeHeight) {
      hi = mid;
    } else {
      const auto existing = loadValidatorSetChangeLocked(changeHeight);
      if (existing.has_value() && existing->encode() == payload) {
        return; // Idempotent
      }
      throw std::runtime_error(
          "Conflicting validator set change already persisted at height " +
          std::to_string(changeHeight));
    }
  }

  const crypto::Hash256 payloadSha = crypto::sha256(payload);
  const std::uint64_t dataOffset = m_valsetsData.size();
  std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
  putU32LE(frameHdr.data(), kValSetFrameMagic);
  putU64LE(frameHdr.data() + 4, changeHeight);
  putU32LE(frameHdr.data() + 12, static_cast<std::uint32_t>(payload.size()));
  std::memcpy(frameHdr.data() + 16, payloadSha.data(), crypto::Hash256::SIZE);
  m_valsetsData.seek(dataOffset);
  m_valsetsData.writeExact(frameHdr.data(), frameHdr.size());
  m_valsetsData.writeExact(payload.data(), payload.size());
  m_valsetsData.flush(false);

  ValSetIndexEntry newEntry{changeHeight, dataOffset,
                            static_cast<std::uint32_t>(payload.size()),
                            kFlagPresent};
  encodeValSetSlot(slot.data(), newEntry);
  if (lo < m_valsetsCount) {
    // Backfilling an earlier set changes the positions of later entries.
    // Stream a replacement index so a crash cannot lose the old suffix.
    BinaryFile replacement;
    replacement.createTemporary(m_directory / "valsets.idx.tmp");
    std::array<std::uint8_t, kBaseIndexHeaderSize> header{};
    writeMagicHeader(header.data(), "NODOVIDX");
    replacement.seek(0);
    replacement.writeExact(header.data(), header.size());
    setIndexBase(replacement, m_valsetsCount + 1);
    m_valsetsIdx.seek(kBaseIndexHeaderSize);
    std::array<std::uint8_t, kValSetIndexSlotSize> previous{};
    auto newGcd = m_valsetsOffsetGcd;
    if (lo > 0) {
      newGcd = std::gcd(newGcd, changeHeight - 1);
    }
    for (std::uint64_t pos = 0; pos < m_valsetsCount; ++pos) {
      if (pos == lo) {
        replacement.writeExact(slot.data(), slot.size());
      }
      m_valsetsIdx.readExact(previous.data(), previous.size());
      const auto prior = decodeValSetSlot(previous.data());
      if (lo == 0 && pos == 0) {
        // Backfilling a new baseline promotes the previous first set to a change.
        newGcd = std::gcd(newGcd, prior.changeHeight - 1);
      }
      replacement.writeExact(previous.data(), previous.size());
    }
    m_valsetsData.flush(m_durableSync);
    replacement.flush(true);
    replacement.close();
    m_valsetsIdx.close();
    detail::replaceFile(replacement.path, m_valsetsIdx.path);
    AtomicFile::notifyFaultHookForTesting("store.rename", m_valsetsIdx.path);
    m_valsetsIdx.dirty = false;
    m_valsetsOffsetGcd = newGcd;
    ++m_valsetsCount;
    return;
  }

  m_valsetsIdx.seek(kBaseIndexHeaderSize + lo * kValSetIndexSlotSize);
  m_valsetsIdx.writeExact(slot.data(), slot.size());

  setIndexBase(m_valsetsIdx, m_valsetsCount + 1);
  m_valsetsIdx.flush(false);
  if (m_valsetsCount) {
    m_valsetsOffsetGcd = std::gcd(m_valsetsOffsetGcd, changeHeight - 1);
  }
  ++m_valsetsCount;
}

std::optional<core::ValidatorRegistry>
PersistentChainStore::loadValidatorSetChange(std::uint64_t changeHeight) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (m_valsetsCount == 0) {
    return std::nullopt;
  }
  m_valsetsIdx.ensureOpen();
  m_valsetsData.ensureOpen();
  return loadValidatorSetChangeLocked(changeHeight);
}

std::uint64_t PersistentChainStore::validatorSetCountThroughLocked(
    std::uint64_t height) const {
  if (m_valsetsCount == 0) {
    return 0;
  }
  m_valsetsIdx.ensureOpen();
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  m_valsetsIdx.seek(slotOffsetFor(m_valsetsCount - 1, slot.size()));
  m_valsetsIdx.readExact(slot.data(), slot.size());
  if (decodeValSetSlot(slot.data()).changeHeight <= height) {
    return m_valsetsCount;
  }
  std::uint64_t lo = 0;
  std::uint64_t hi = m_valsetsCount - 1;
  while (lo < hi) {
    const std::uint64_t mid = lo + (hi - lo) / 2;
    m_valsetsIdx.seek(kBaseIndexHeaderSize + mid * kValSetIndexSlotSize);
    m_valsetsIdx.readExact(slot.data(), slot.size());
    const ValSetIndexEntry entry = decodeValSetSlot(slot.data());
    if (entry.changeHeight <= height) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

std::optional<std::uint64_t>
PersistentChainStore::findFloorValidatorSetChangeHeight(
    std::uint64_t height) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  const auto lo = validatorSetCountThroughLocked(height);
  if (lo == 0) {
    return std::nullopt;
  }
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  m_valsetsIdx.seek(kBaseIndexHeaderSize + (lo - 1) * kValSetIndexSlotSize);
  m_valsetsIdx.readExact(slot.data(), slot.size());
  return decodeValSetSlot(slot.data()).changeHeight;
}

std::optional<std::uint64_t>
PersistentChainStore::findNextValidatorSetChangeHeight(
    std::uint64_t afterHeight) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  const auto lo = validatorSetCountThroughLocked(afterHeight);
  if (lo >= m_valsetsCount) {
    return std::nullopt;
  }
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  m_valsetsIdx.seek(kBaseIndexHeaderSize + lo * kValSetIndexSlotSize);
  m_valsetsIdx.readExact(slot.data(), slot.size());
  return decodeValSetSlot(slot.data()).changeHeight;
}

void PersistentChainStore::putValidatorSetChange(
    std::uint64_t changeHeight, const core::ValidatorRegistry &registry) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_valsetsData.ensureOpen();
  m_valsetsIdx.ensureOpen();
  putValidatorSetChangeLocked(changeHeight, registry);
  m_valsetsData.flush(m_durableSync);
  m_valsetsIdx.flush(m_durableSync);
}

void PersistentChainStore::truncateValidatorSetChangesAfterHeight(
    std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  const auto lo = validatorSetCountThroughLocked(height);
  if (lo == m_valsetsCount) {
    return;
  }
  m_valsetsData.ensureOpen();
  std::array<std::uint8_t, kValSetIndexSlotSize> slot{};
  std::uint64_t end = kDataHeaderSize;
  std::uint64_t gcd = 0;
  const auto size = m_valsetsData.size();
  m_valsetsIdx.seek(kBaseIndexHeaderSize);
  for (std::uint64_t i = 0; i < lo; ++i) {
    m_valsetsIdx.readExact(slot.data(), slot.size());
    const auto entry = decodeValSetSlot(slot.data());
    if (!validFrame(size, entry.dataOffset, kCommonFrameHeaderSize, entry.payloadSize)) {
      throw std::runtime_error("Invalid retained validator-set change.");
    }
    if (i) {
      gcd = std::gcd(gcd, entry.changeHeight - 1);
    }
    end = std::max(end, entry.dataOffset + kCommonFrameHeaderSize + entry.payloadSize);
  }
  setIndexBase(m_valsetsIdx, lo);
  m_valsetsIdx.flush(m_durableSync);
  trimTail(m_valsetsIdx, kBaseIndexHeaderSize + lo * kValSetIndexSlotSize, m_durableSync);
  trimTail(m_valsetsData, end, m_durableSync);
  m_valsetsCount = lo;
  m_valsetsOffsetGcd = gcd;
}

void PersistentChainStore::clearValidatorSetChanges() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_valsetsData.ensureOpen();
  m_valsetsIdx.ensureOpen();
  setIndexBase(m_valsetsIdx, 0);
  m_valsetsIdx.flush(m_durableSync);
  m_valsetsIdx.truncate(kBaseIndexHeaderSize);
  m_valsetsData.truncate(kDataHeaderSize);
  m_valsetsCount = 0;
  m_valsetsOffsetGcd = 0;
  m_valsetsData.flush(m_durableSync);
  m_valsetsIdx.flush(m_durableSync);
}

std::uint64_t PersistentChainStore::storedValidatorSetChangeCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_valsetsCount;
}

std::uint64_t PersistentChainStore::storedValidatorSetChangeCountThrough(
    std::uint64_t height) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  return validatorSetCountThroughLocked(height);
}

std::optional<std::uint64_t>
PersistentChainStore::storedValidatorSetChangeOffsetGcd() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_valsetsOffsetGcd;
}

// ---------------------------------------------------------------------------
// State roots
// ---------------------------------------------------------------------------

std::optional<crypto::Hash256>
PersistentChainStore::loadStateRoot(std::uint64_t height) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_stateRootsHasBase || height < m_stateRootsBaseHeight) {
    return std::nullopt;
  }
  m_stateRootsIdx.ensureOpen();
  const auto relative = height - m_stateRootsBaseHeight;
  const auto size = m_stateRootsIdx.size();
  if (size < kBaseIndexHeaderSize) {
    throw std::runtime_error("Incomplete state root index.");
  }
  if (relative >= (size - kBaseIndexHeaderSize) / kStateRootIndexSlotSize) {
    return std::nullopt;
  }
  std::array<std::uint8_t, kStateRootIndexSlotSize> slot{};
  m_stateRootsIdx.seek(slotOffsetFor(relative, slot.size()));
  m_stateRootsIdx.readExact(slot.data(), slot.size());
  if (!present(slot)) {
    return std::nullopt;
  }
  return readHashBytes(slot.data() + 8);
}

void PersistentChainStore::putStateRoot(std::uint64_t height,
                                        const crypto::Hash256 &stateRoot) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_stateRootsIdx.ensureOpen();
  startHeightIndex(m_stateRootsIdx, height, m_stateRootsBaseHeight, m_stateRootsHasBase);
  const auto slotOffset = slotOffsetFor(height - m_stateRootsBaseHeight, kStateRootIndexSlotSize);
  std::array<std::uint8_t, kStateRootIndexSlotSize> slot{};
  if (slotOffset + slot.size() <= m_stateRootsIdx.size()) {
    m_stateRootsIdx.seek(slotOffset);
    m_stateRootsIdx.readExact(slot.data(), slot.size());
    if (present(slot)) {
      if (readHashBytes(slot.data() + 8) != stateRoot) {
        throw std::runtime_error("Conflicting state root at height " + std::to_string(height));
      }
      return;
    }
  }
  putU32LE(slot.data(), kFlagPresent);
  putU32LE(slot.data() + 4, 0);
  std::memcpy(slot.data() + 8, stateRoot.data(), crypto::Hash256::SIZE);
  putU64LE(slot.data() + 40, fnv1a64(slot.data(), 40));
  m_stateRootsIdx.seek(slotOffset);
  m_stateRootsIdx.writeExact(slot.data(), slot.size());
  m_stateRootsIdx.flush(m_durableSync);
  ++m_stateRootsCount;
  m_stateRootsHighestHeight = std::max(m_stateRootsHighestHeight, height);
}

void PersistentChainStore::truncateStateRootsAfterHeight(
    std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_stateRootsHasBase || !m_stateRootsCount) {
    return;
  }
  m_stateRootsIdx.ensureOpen();
  if (height < m_stateRootsBaseHeight) {
    m_stateRootsIdx.truncate(kBaseIndexHeaderSize);
    setIndexBase(m_stateRootsIdx, kNoBaseHeight);
    m_stateRootsIdx.flush(m_durableSync);
    m_stateRootsHasBase = false;
    m_stateRootsBaseHeight = 0;
    m_stateRootsCount = 0;
    m_stateRootsHighestHeight = 0;
    return;
  }
  const auto size = m_stateRootsIdx.size();
  if (size < kBaseIndexHeaderSize) {
    throw std::runtime_error("Truncated state root index.");
  }
  const auto slots = (size - kBaseIndexHeaderSize) / kStateRootIndexSlotSize;
  if (!slots || height - m_stateRootsBaseHeight >= slots - 1) {
    return;
  }
  const IndexInfo retained{m_stateRootsBaseHeight, height - m_stateRootsBaseHeight + 1};
  const auto range = scanHeights<kStateRootIndexSlotSize>(m_stateRootsIdx, retained);
  trimIndex(m_stateRootsIdx, retained, kStateRootIndexSlotSize, m_durableSync);
  m_stateRootsCount = range.count;
  m_stateRootsHighestHeight = range.highest;
  m_stateRootsHasBase = range.count > 0;
}

void PersistentChainStore::clearStateRoots() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_stateRootsIdx.ensureOpen();
  m_stateRootsIdx.truncate(kBaseIndexHeaderSize);
  setIndexBase(m_stateRootsIdx, kNoBaseHeight);
  m_stateRootsIdx.flush(m_durableSync);
  m_stateRootsHasBase = false;
  m_stateRootsBaseHeight = 0;
  m_stateRootsCount = 0;
  m_stateRootsHighestHeight = 0;
}

std::uint64_t PersistentChainStore::storedStateRootCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_stateRootsCount;
}

std::optional<std::uint64_t>
PersistentChainStore::lowestStoredStateRootHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_stateRootsCount ? std::optional{m_stateRootsBaseHeight} : std::nullopt;
}

std::optional<std::uint64_t> PersistentChainStore::highestStoredStateRootHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (!m_stateRootsCount) {
    return std::nullopt;
  }
  return m_stateRootsHighestHeight;
}

// ---------------------------------------------------------------------------
// Supply deltas
// ---------------------------------------------------------------------------

std::optional<economics::SupplyDelta>
PersistentChainStore::loadSupplyDeltaLocked(std::uint64_t blockHeight) const {
  if (!m_supplyHasBase || blockHeight < m_supplyBaseHeight) {
    return std::nullopt;
  }
  if (blockHeight > m_supplyHighestHeight || !m_supplyCount) {
    return std::nullopt;
  }
  const auto slotOffset = slotOffsetFor(blockHeight - m_supplyBaseHeight, kSimpleIndexSlotSize);
  std::array<std::uint8_t, kSimpleIndexSlotSize> slot{};
  m_supplyIdx.seek(slotOffset);
  m_supplyIdx.readExact(slot.data(), slot.size());
  if (!present(slot)) {
    return std::nullopt;
  }
  const std::uint32_t payloadSize = getU32LE(slot.data() + 4);
  const std::uint64_t dataOffset = getU64LE(slot.data() + 8);
  if (!validFrame(m_supplyData.size(), dataOffset, kCommonFrameHeaderSize, payloadSize)) {
    throw std::runtime_error("SupplyDelta offset out of range.");
  }
  std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
  m_supplyData.seek(dataOffset);
  m_supplyData.readExact(frameHdr.data(), frameHdr.size());
  if (getU32LE(frameHdr.data()) != kSupplyFrameMagic ||
      getU64LE(frameHdr.data() + 4) != blockHeight ||
      getU32LE(frameHdr.data() + 12) != payloadSize) {
    throw std::runtime_error("Corrupt supply.dat frame at height " +
                             std::to_string(blockHeight));
  }
  const crypto::Hash256 expectedSha = readHashBytes(frameHdr.data() + 16);
  std::string payload(payloadSize, '\0');
  m_supplyData.readExact(payload.data(), payloadSize);
  if (crypto::sha256(payload) != expectedSha) {
    throw std::runtime_error("SupplyDelta payload SHA-256 mismatch.");
  }
  auto result = economics::SupplyDelta::decode(payload);
  if (result.blockHeight() != blockHeight) {
    throw std::runtime_error("SupplyDelta payload height does not match its index.");
  }
  return result;
}

void PersistentChainStore::putSupplyDeltaLocked(
    const economics::SupplyDelta &delta) {
  const std::uint64_t height = delta.blockHeight();
  if (!delta.isValid()) {
    throw std::invalid_argument("Invalid SupplyDelta record.");
  }
  const std::string payload = delta.encode();
  if (payload.size() > kMaxPayloadBytes) {
    throw std::invalid_argument("SupplyDelta exceeds maximum store size.");
  }
  startHeightIndex(m_supplyIdx, height, m_supplyBaseHeight, m_supplyHasBase);
  const auto slotOffset = slotOffsetFor(height - m_supplyBaseHeight, kSimpleIndexSlotSize);
  if (const auto prior = loadSupplyDeltaLocked(height)) {
    if (prior->encode() == payload) {
      return;
    }
    throw std::runtime_error("Conflicting SupplyDelta at height " + std::to_string(height));
  }
  const crypto::Hash256 payloadSha = crypto::sha256(payload);
  const std::uint64_t dataOffset = m_supplyData.size();
  std::array<std::uint8_t, kCommonFrameHeaderSize> frameHdr{};
  putU32LE(frameHdr.data(), kSupplyFrameMagic);
  putU64LE(frameHdr.data() + 4, height);
  putU32LE(frameHdr.data() + 12, static_cast<std::uint32_t>(payload.size()));
  std::memcpy(frameHdr.data() + 16, payloadSha.data(), crypto::Hash256::SIZE);
  m_supplyData.seek(dataOffset);
  m_supplyData.writeExact(frameHdr.data(), frameHdr.size());
  m_supplyData.writeExact(payload.data(), payload.size());
  m_supplyData.flush(false);

  std::array<std::uint8_t, kSimpleIndexSlotSize> slot{};
  putU32LE(slot.data(), kFlagPresent);
  putU32LE(slot.data() + 4, static_cast<std::uint32_t>(payload.size()));
  putU64LE(slot.data() + 8, dataOffset);
  putU64LE(slot.data() + 16, fnv1a64(slot.data(), 16));
  m_supplyIdx.seek(slotOffset);
  m_supplyIdx.writeExact(slot.data(), slot.size());
  m_supplyIdx.flush(false);

  ++m_supplyCount;
  if (m_supplyCount == 1 || height > m_supplyHighestHeight) {
    m_supplyHighestHeight = height;
  }
}

std::optional<economics::SupplyDelta>
PersistentChainStore::loadSupplyDelta(std::uint64_t blockHeight) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_supplyHasBase || blockHeight < m_supplyBaseHeight) {
    return std::nullopt;
  }
  m_supplyIdx.ensureOpen();
  m_supplyData.ensureOpen();
  return loadSupplyDeltaLocked(blockHeight);
}

void PersistentChainStore::putSupplyDelta(const economics::SupplyDelta &delta) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_supplyData.ensureOpen();
  m_supplyIdx.ensureOpen();
  putSupplyDeltaLocked(delta);
  m_supplyData.flush(m_durableSync);
  m_supplyIdx.flush(m_durableSync);
}

void PersistentChainStore::putSupplyDeltas(
    const std::vector<economics::SupplyDelta> &deltas) {
  if (deltas.empty()) {
    return;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_supplyData.ensureOpen();
  m_supplyIdx.ensureOpen();
  for (const auto &delta : deltas) {
    putSupplyDeltaLocked(delta);
  }
  m_supplyData.flush(m_durableSync);
  m_supplyIdx.flush(m_durableSync);
}

void PersistentChainStore::truncateSupplyDeltasAfterHeight(
    std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  if (!m_supplyHasBase || !m_supplyCount || height >= m_supplyHighestHeight) {
    return;
  }
  m_supplyIdx.ensureOpen();
  m_supplyData.ensureOpen();
  if (height < m_supplyBaseHeight) {
    m_supplyIdx.truncate(kBaseIndexHeaderSize);
    m_supplyData.truncate(kDataHeaderSize);
    m_supplyData.flush(m_durableSync);
    setIndexBase(m_supplyIdx, kNoBaseHeight);
    m_supplyIdx.flush(m_durableSync);
    m_supplyHasBase = false;
    m_supplyBaseHeight = 0;
    m_supplyCount = 0;
    m_supplyHighestHeight = 0;
    return;
  }
  const IndexInfo retained{m_supplyBaseHeight, height - m_supplyBaseHeight + 1};
  const auto range = scanHeights<kSimpleIndexSlotSize>(m_supplyIdx, retained, false, &m_supplyData);
  trimIndex(m_supplyIdx, retained, kSimpleIndexSlotSize, m_durableSync);
  trimTail(m_supplyData, range.end, m_durableSync);
  m_supplyHighestHeight = range.highest;
  m_supplyCount = range.count;
  m_supplyHasBase = range.count > 0;
}

void PersistentChainStore::clearSupplyDeltas() {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  m_supplyIdx.ensureOpen();
  m_supplyData.ensureOpen();
  m_supplyIdx.truncate(kBaseIndexHeaderSize);
  m_supplyData.truncate(kDataHeaderSize);
  m_supplyData.flush(m_durableSync);
  setIndexBase(m_supplyIdx, kNoBaseHeight);
  m_supplyIdx.flush(m_durableSync);
  m_supplyHasBase = false;
  m_supplyBaseHeight = 0;
  m_supplyCount = 0;
  m_supplyHighestHeight = 0;
}

std::uint64_t PersistentChainStore::storedSupplyDeltaCount() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_supplyCount;
}

std::optional<std::uint64_t>
PersistentChainStore::lowestStoredSupplyHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_supplyCount ? std::optional{m_supplyBaseHeight} : std::nullopt;
}

std::optional<std::uint64_t> PersistentChainStore::highestStoredSupplyHeight() const {
  std::lock_guard<std::mutex> lock(m_mutex);
  if (!m_supplyCount) {
    return std::nullopt;
  }
  return m_supplyHighestHeight;
}

bool PersistentChainStore::forEachSupplyDelta(
    const std::function<bool(const economics::SupplyDelta &)> &visitor) const {
  // Do not invoke a caller-supplied callback under the store mutex. The
  // captured range also prevents appends from extending a scan indefinitely.
  std::unique_lock lock(m_mutex);
  ScopedClose closer{this};
  if (!m_supplyHasBase || !m_supplyCount) {
    return true;
  }
  const auto last = m_supplyHighestHeight;
  for (auto height = m_supplyBaseHeight;; ++height) {
    // Reentrant reads may have closed the handles. Uncontended scans can
    // keep both files open throughout the traversal.
    m_supplyIdx.ensureOpen();
    m_supplyData.ensureOpen();
    if (const auto delta = loadSupplyDeltaLocked(height)) {
      bool keepGoing;
      lock.unlock();
      try {
        keepGoing = visitor(*delta);
      } catch (...) {
        lock.lock();
        throw;
      }
      lock.lock();
      if (!keepGoing) {
        return false;
      }
    }
    if (height == last) {
      return true;
    }
  }
}

// ---------------------------------------------------------------------------
// Authenticated persisted tip state (crash-safe A/B slots)
// ---------------------------------------------------------------------------

namespace {

using TipStateSlotRead = tip_pages::Slot;

std::array<std::filesystem::path, 2>
tipStateSlotPaths(const std::filesystem::path &directory) {
  return {directory / "tipstate.a", directory / "tipstate.b"};
}

template <class File>
TipStateSlotRead readTipStateSlot(const std::filesystem::path &path) {
#ifdef _WIN32
  std::shared_lock lock(detail::publicationGate(path));
#endif
  const auto status = std::filesystem::symlink_status(path);
  if (!std::filesystem::exists(status)) {
    return {};
  }
  if (!std::filesystem::is_regular_file(status)) {
    throw std::runtime_error("Persisted tip state path is not a regular file: " +
                             path.string());
  }

  // Header, length and payload must refer to the same opened slot even
  // if a concurrent publication replaces the path.
  File file;
  file.setPath(path);
  file.ensureOpen(true);
  const auto fileSize = file.size();
  file.seek(0);
  if (fileSize < kTipStateHeaderSize) {
    throw std::runtime_error("Corrupt persisted tip state file (truncated header): " +
                             path.string());
  }

  std::array<std::uint8_t, kTipStateHeaderSize> header{};
  file.readExact(header.data(), header.size());
  if (std::memcmp(header.data(), kTipStateMagic, 8) != 0) {
    throw std::runtime_error("Corrupt persisted tip state magic in " +
                             path.string());
  }
  const auto version = getU32LE(header.data() + 8);
  if ((version != kFormatVersion && version != tip_pages::slotVersion) ||
      getU32LE(header.data() + 12) != 0 ||
      getU32LE(header.data() + 28) != 0) {
    throw std::runtime_error("Unsupported or corrupt persisted tip state header in " +
                             path.string());
  }
  const std::uint64_t headerHeight = getU64LE(header.data() + 16);
  const std::uint32_t payloadSize = getU32LE(header.data() + 24);
  if (payloadSize == 0 || payloadSize > PersistedTipState::kMaxEncodedBytes ||
      fileSize != kTipStateHeaderSize + payloadSize) {
    throw std::runtime_error("Corrupt persisted tip state payload length in " +
                             path.string());
  }
  const crypto::Hash256 expectedSha = readHashBytes(header.data() + 32);

  std::string payload(payloadSize, '\0');
  file.readExact(payload.data(), payloadSize);
  file.close();
  if (crypto::sha256(payload) != expectedSha) {
    throw std::runtime_error("Persisted tip state SHA-256 checksum mismatch in " +
                             path.string());
  }

  TipStateSlotRead result;
  try {
    if (version == tip_pages::slotVersion) {
      tip_pages::readDescriptor(result, payload);
    } else {
      result.state = PersistedTipState::decode(payload);
      if (!result.state.trees.empty())
        throw std::runtime_error("Portable trees are not valid in a legacy slot.");
    }
  } catch (const std::logic_error &error) {
    throw std::runtime_error(std::string("Invalid persisted tip state: ") + error.what());
  }
  if (result.state.height != headerHeight) {
    throw std::runtime_error("Persisted tip state height mismatch in " +
                             path.string());
  }

  result.exists = true;
  return result;
}

// The finalization transaction only appends to the history files. Height
// indices change their base once and valsets.idx updates its row count.
// Both mutable words, including their checksums, fit in the index header.
// The open-addressed hash table can be rebuilt from checked height slots.
struct AppendTable {
  const char *name;
  const char *magic;
  std::size_t width;
};
constexpr std::array<AppendTable, 9> kAppendTables{{
    {"blocks.dat", "NODOBLK1", 0},
    {"blocks.hidx", "NODOHIDX", kBlockIndexSlotSize},
    {"finality.dat", "NODOFIN1", 0},
    {"finality.hidx", "NODOFIDX", kSimpleIndexSlotSize},
    {"valsets.dat", "NODOVAL1", 0},
    {"valsets.idx", "NODOVIDX", kValSetIndexSlotSize},
    {"stateroots.hidx", "NODOSIDX", kStateRootIndexSlotSize},
    {"supply.dat", "NODOSUP1", 0},
    {"supply.hidx", "NODOPIDX", kSimpleIndexSlotSize}}};

struct AppendFrontier {
  std::uint64_t size = 0;
  std::array<std::uint8_t, kBaseIndexHeaderSize> header{};
};

std::uint64_t checkedSlotCount(const AppendTable &table,
                               const AppendFrontier &prior, std::uint64_t height) {
  const auto headerSize = table.width ? kBaseIndexHeaderSize : kDataHeaderSize;
  if (prior.size < headerSize || prior.size > kMaxOffset) {
    throw std::runtime_error("Invalid history append frontier.");
  }
  verifyMagicHeader(prior.header.data(), table.magic, table.name);
  if (!table.width) {
    return 0;
  }
  const auto count = (prior.size - headerSize) / table.width;
  const auto *p = prior.header.data();
  const auto check = getU32LE(p + 12);
  const auto base = getU64LE(p + 16);
  if ((prior.size - headerSize) % table.width ||
      (check && check != (static_cast<std::uint32_t>(fnv1a64(p + 16, 8)) | 1U)) ||
      (table.width == kValSetIndexSlotSize ? base != count
       : count ? (base > height || count - 1 > height - base)
               : base != kNoBaseHeight)) {
    throw std::runtime_error("History index does not match the append frontier.");
  }
  return count;
}

bool validHashLayout(std::uint64_t buckets, std::uint64_t rows) {
  return buckets >= 64 && !(buckets & (buckets - 1)) &&
         buckets <= (kMaxOffset - kHashIndexHeaderSize) / kHashIndexSlotSize &&
         rows < buckets && buckets <= std::max(kInitialHashBuckets, rows * 8);
}

crypto::Hash256 lastSlotHash(auto &file, const AppendTable &table,
                             std::uint64_t size, std::uint64_t height) {
  std::array<std::uint8_t, kBlockIndexSlotSize> slot{};
  file.seek(size - table.width);
  file.readExact(slot.data(), table.width);
  if (table.width == kValSetIndexSlotSize) {
    const auto change = decodeValSetSlot(slot.data()).changeHeight;
    if (change > height && change - height > 1) {
      throw std::runtime_error("Validator history exceeds the published height.");
    }
  }
  return crypto::sha256(std::span<const std::uint8_t>{slot.data(), table.width});
}

} // namespace

std::string PersistentChainStore::captureAppendUndo(
    const std::filesystem::path &directory, std::uint64_t height) {
  if (directory.empty()) {
    throw std::invalid_argument("Missing append transaction directory.");
  }
  serialization::CanonicalWriter writer;
  writer.writeUInt32(2);
  writer.writeUInt64(height);
  writer.writeUInt64(tip_pages::fileSize(directory / tip_pages::filename));
  for (const auto &table : kAppendTables) {
    const auto path = directory / table.name;
    if (!std::filesystem::exists(std::filesystem::symlink_status(path))) {
      writer.writeUInt64(0);
      continue;
    }
    BinaryFile file;
    file.setPath(path);
    file.ensureOpen();
    AppendFrontier prior;
    prior.size = file.size();
    const auto headerSize = table.width ? kBaseIndexHeaderSize : kDataHeaderSize;
    file.seek(0);
    file.readExact(prior.header.data(), headerSize);
    writer.writeUInt64(prior.size);
    writer.writeRaw({reinterpret_cast<const char *>(prior.header.data()), headerSize});
    if (checkedSlotCount(table, prior, height)) {
      writer.writeHash(lastSlotHash(file, table, prior.size, height));
    }
  }
  // Preserve the block table layout recorded in the original journal
  // format. Record locations are derived from the restored height rows.
  const auto hashPath = directory / "blocks.hashidx";
  if (std::filesystem::exists(std::filesystem::symlink_status(hashPath))) {
    BinaryFile hash;
    hash.setPath(hashPath);
    hash.ensureOpen();
    std::array<std::uint8_t, kHashIndexHeaderSize> header{};
    hash.readExact(header.data(), header.size());
    verifyMagicHeader(header.data(), "NODHHIDX", "blocks.hashidx");
    const auto buckets = getU64LE(header.data() + 16);
    const auto rows = getU64LE(header.data() + 24);
    if (!validHashLayout(buckets, rows) ||
        hash.size() != kHashIndexHeaderSize + buckets * kHashIndexSlotSize) {
      throw std::runtime_error("Invalid hash index at append frontier.");
    }
    writer.writeUInt64(buckets);
    writer.writeUInt64(rows);
  } else {
    writer.writeUInt64(0);
    writer.writeUInt64(0);
  }
  writer.writeHash(crypto::sha256(writer.bytes()));
  return writer.hex();
}

void PersistentChainStore::restoreAppendUndo(const std::filesystem::path &directory,
                                              std::uint64_t height,
                                              std::string_view undo) {
  if (directory.empty() || undo.empty() || undo.size() > 1024) {
    throw std::invalid_argument("Invalid append transaction descriptor.");
  }
  const auto bytes = crypto::hexDecode(std::string(undo));
  if (bytes.size() < crypto::Hash256::SIZE || crypto::hexEncode(bytes) != undo ||
      crypto::sha256(std::span<const std::uint8_t>(bytes).first(
          bytes.size() - crypto::Hash256::SIZE)) !=
          readHashBytes(bytes.data() + bytes.size() - crypto::Hash256::SIZE)) {
    throw std::runtime_error("Invalid append transaction checksum.");
  }
  serialization::CanonicalReader reader(bytes);
  const auto version = reader.readUInt32();
  if ((version != 1 && version != 2) || reader.readUInt64() != height) {
    throw std::runtime_error("Append transaction does not match the published height.");
  }

  const auto pages = directory / tip_pages::filename;
  const auto end = version == 2 ? reader.readUInt64() : 0;
  const auto size = tip_pages::fileSize(pages);
  if (end > size || (version == 1 && size))
    throw std::runtime_error("Missing or incompatible domain page frontier.");
  for (const auto &path : tipStateSlotPaths(directory)) {
    const auto slot = readTipStateSlot<BinaryFile>(path);
    if (slot.exists && slot.state.height <= height && slot.end > end)
      throw std::runtime_error("Append journal would remove committed domain pages.");
  }
  // Check every boundary before making the first change. A damaged journal
  // or missing committed bytes must never cause a file to be extended.
  std::array<AppendFrontier, kAppendTables.size()> frontiers{};
  for (std::size_t i = 0; i < kAppendTables.size(); ++i) {
    const auto &table = kAppendTables[i];
    auto &prior = frontiers[i];
    prior.size = reader.readUInt64();
    if (!prior.size) {
      continue;
    }
    const auto header = reader.readRaw(table.width ? kBaseIndexHeaderSize : kDataHeaderSize);
    std::memcpy(prior.header.data(), header.data(), header.size());
    BinaryFile file;
    file.setPath(directory / table.name);
    file.ensureOpen();
    if (file.size() < prior.size) {
      throw std::runtime_error("Missing committed bytes in " + file.path.string());
    }
    if (checkedSlotCount(table, prior, height) &&
        reader.readHash() != lastSlotHash(file, table, prior.size, height)) {
      throw std::runtime_error("Committed row differs from append journal.");
    }
  }
  const auto buckets = reader.readUInt64();
  const auto rows = reader.readUInt64();
  const auto &blocks = frontiers[1]; // blocks.hidx
  if (((buckets || rows) && !validHashLayout(buckets, rows)) ||
      (rows && (blocks.size < kBaseIndexHeaderSize ||
                rows > (blocks.size - kBaseIndexHeaderSize) / kBlockIndexSlotSize))) {
    throw std::runtime_error("Invalid hash layout in append journal.");
  }
  (void)reader.readHash();
  reader.requireFullyConsumed();

  AtomicFile::removeDurable(directory / kCleanMarker);
  for (std::size_t i = 0; i < kAppendTables.size(); ++i) {
    const auto &table = kAppendTables[i];
    const auto &prior = frontiers[i];
    const auto path = directory / table.name;
    if (!prior.size) {
      AtomicFile::removeDurable(path);
      continue;
    }
    BinaryFile file;
    file.setPath(path);
    file.ensureOpen();
    if (file.size() > prior.size) {
      file.truncate(prior.size);
    }
    if (table.width) {
      // Restore the count/base even when a torn header prevents opening
      // this table with the normal decoder. Committed rows stay untouched.
      file.seek(12);
      file.writeExact(prior.header.data() + 12, kBaseIndexHeaderSize - 12);
    }
    // A second recovery can see the size changed by the first recovery
    // immediately before its fsync. Always repeat the barrier.
    file.dirty = true;
    file.flush(true);
  }
  if (buckets) {
    BinaryFile heights;
    if (rows) {
      heights.setPath(directory / "blocks.hidx");
      heights.ensureOpen();
    }
    BinaryFile tmp;
    const auto temp = directory / "blocks.hashidx.tmp";
    const auto target = directory / "blocks.hashidx";
    writeHashTable(tmp, temp, heights, getU64LE(blocks.header.data() + 16), rows, buckets);
    detail::replaceFile(temp, target);
    AtomicFile::notifyFaultHookForTesting("store.rename", target);
  } else {
    AtomicFile::removeDurable(directory / "blocks.hashidx");
  }
  // One tip write per transaction always preserves the prior slot. Atomic
  // replacement means only the uncommitted slot can have a later height.
  for (const auto &path : tipStateSlotPaths(directory)) {
    auto temporary = path;
    temporary += ".tmp";
    AtomicFile::removeDurable(temporary);
    const auto slot = readTipStateSlot<BinaryFile>(path);
    if (slot.exists && slot.state.height > height) {
      AtomicFile::removeDurable(path);
    }
  }
  // Retire the unpublished descriptor before its pages. Repeating the
  // barrier also covers a crash between truncate and sync during recovery.
  if (!end) {
    AtomicFile::removeDurable(pages);
  } else {
    BinaryFile file;
    file.setPath(pages);
    file.ensureOpen();
    if (size > end) file.truncate(end);
    file.dirty = true;
    file.flush(true);
  }
  // FULL_SCAN reconciles both lookup tables with the restored prefix,
  // including a torn record insert or a resize that survived the rollback.
  PersistentChainStore restored(directory, true, OpenMode::FULL_SCAN);
  restored.sync();
}

void PersistentChainStore::rollbackAppend(std::uint64_t height,
                                           std::string_view undo) {
  std::lock_guard<std::mutex> lock(m_mutex);
  ScopedClose closer{this};
  closeAllHandlesLocked();
  m_durableSync = true;
  m_pageToken.reset();
  m_verifiedArchive.reset();
  restoreAppendUndo(m_directory, height, undo);
  m_hasCleanMarker = false;
  openAllLocked(OpenMode::FAST_IF_CLEAN);
}

std::shared_ptr<const void>
PersistentChainStore::pageTokenLocked(const BinaryFile &file) const {
  // Size and mtime alone can be identical after restoring another file.
  // Associate hints with the identity of the actual open generation.
  if (!file.isOpen()) return std::make_shared<const PageFileId>();
#ifdef _WIN32
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(file.handle, &info))
    failTableIo("Cannot identify domain page file", file.path);
  const PageFileId id{info.dwVolumeSerialNumber,
      (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow};
#else
  struct stat info{};
  if (::fstat(::fileno(file.handle), &info))
    throw std::filesystem::filesystem_error("Cannot identify domain page file", file.path,
                                            {errno, std::generic_category()});
  const PageFileId id{static_cast<std::uint64_t>(info.st_dev),
                      static_cast<std::uint64_t>(info.st_ino)};
#endif
  const auto size = file.size();
  const auto stamp = std::filesystem::last_write_time(file.path);
  if (!m_pageToken || *m_pageToken != id || size != m_pageBytes || stamp != m_pageStamp) {
    m_pageToken = std::make_shared<const PageFileId>(id);
    m_pageStamp = stamp;
    m_pageBytes = size;
  }
  return m_pageToken;
}

void PersistentChainStore::putTipState(const PersistedTipState &state) {
  std::lock_guard<std::mutex> lock(m_mutex);
  putTipStateLocked(state, false);
}

void PersistentChainStore::repairTipStateAfterReplay(const PersistedTipState &state) {
  std::lock_guard<std::mutex> lock(m_mutex);
  putTipStateLocked(state, true);
}

void PersistentChainStore::putTipStateLocked(const PersistedTipState &state,
                                              bool afterReplay) {
  const auto pages = m_directory / tip_pages::filename;
  auto frontier = tip_pages::fileSize(pages);

  const auto slots = tipStateSlotPaths(m_directory);
  std::array<std::optional<std::uint64_t>, 2> heights;
  std::array<bool, 2> damaged{};
  for (std::size_t i = 0; i < 2; ++i) {
    try {
      const auto slot = readTipStateSlot<BinaryFile>(slots[i]);
      if (slot.end > frontier)
        throw std::runtime_error("Existing tip references missing domain pages.");
      if (slot.exists) {
        heights[i] = slot.state.height;
      }
    } catch (const std::system_error &) {
      throw;
    } catch (const std::runtime_error &) {
      if (!afterReplay ||
          !std::filesystem::is_regular_file(std::filesystem::symlink_status(slots[i]))) {
        throw;
      }
      damaged[i] = true;
    }
  }

  // Choose target slot without overwriting the most recent prior committed slot:
  // 1. Reuse a slot already holding this exact height (idempotent retry).
  // 2. Otherwise use an empty slot.
  // 3. Otherwise replace any slot with height > state.height, else the older slot.
  std::size_t targetIndex = 0;
  if (heights[0].has_value() && *heights[0] == state.height) {
    targetIndex = 0;
  } else if (heights[1].has_value() && *heights[1] == state.height) {
    targetIndex = 1;
  } else if (!heights[0].has_value()) {
    targetIndex = 0;
  } else if (!heights[1].has_value()) {
    targetIndex = 1;
  } else if (*heights[0] > state.height) {
    targetIndex = 0;
  } else if (*heights[1] > state.height) {
    targetIndex = 1;
  } else {
    targetIndex = (*heights[0] <= *heights[1]) ? 0 : 1;
  }

  std::string payload;
  if (state.trees.empty()) {
    payload = state.encode();
  } else {
    // Reject malformed metadata before changing the generation. No page
    // reference has been published or invalidated at this point.
    const auto header = tip_pages::metadata(state);
    if (afterReplay) m_pageToken.reset();
    try {
      payload = tip_pages::append<BinaryFile>(state, header, pages, frontier,
          [this](const BinaryFile &file) { return pageTokenLocked(file); });
      m_pageBytes = frontier;
      if (frontier) m_pageStamp = std::filesystem::last_write_time(pages);
    } catch (...) {
      // A page reference may have been attached before its buffered write.
      // It must never be reused on a retry after a failed durability barrier.
      m_pageToken.reset();
      throw;
    }
  }
  const auto payloadSha = crypto::sha256(payload);
  const std::filesystem::path &targetPath = slots[targetIndex];
  auto tempPath = targetPath;
  tempPath += ".tmp";

  std::array<std::uint8_t, kTipStateHeaderSize> header{};
  std::memcpy(header.data(), kTipStateMagic, 8);
  putU32LE(header.data() + 8, state.trees.empty() ? kFormatVersion : tip_pages::slotVersion);
  putU32LE(header.data() + 12, 0);
  putU64LE(header.data() + 16, state.height);
  putU32LE(header.data() + 24, static_cast<std::uint32_t>(payload.size()));
  putU32LE(header.data() + 28, 0);
  std::memcpy(header.data() + 32, payloadSha.data(), crypto::Hash256::SIZE);

  {
    BinaryFile tmp;
    tmp.createTemporary(tempPath);
    tmp.seek(0);
    tmp.writeExact(header.data(), header.size());
    tmp.writeExact(payload.data(), payload.size());
    tmp.flush(true);
    tmp.close();
  }

  detail::replaceFile(tempPath, targetPath);
  AtomicFile::notifyFaultHookForTesting("store.rename", targetPath);
  // An older damaged slot also blocks strict reads. Only a verified replay
  // may discard it, and only after the replacement is durable.
  if (damaged[1 - targetIndex]) {
    syncStoreDirectory(m_directory);
    AtomicFile::removeDurable(slots[1 - targetIndex]);
  }
  if (m_durableSync) {
    syncLocked();
  }
}

std::optional<PersistedTipState>
PersistentChainStore::loadTipState(std::uint64_t height) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  const auto slots = tipStateSlotPaths(m_directory);
  TipStateSlotRead matched;
  for (const auto &path : slots) {
    TipStateSlotRead slot = readTipStateSlot<BinaryFile>(path);
    if (slot.exists && slot.state.height == height) {
      matched = std::move(slot);
    }
  }
  if (!matched.exists) return std::nullopt;
  if (matched.roots.empty()) return std::move(matched.state);
  const auto pages = m_directory / tip_pages::filename;
  return tip_pages::materialize<BinaryFile>(std::move(matched), pages,
      [this](const BinaryFile &file) { return pageTokenLocked(file); });
}

std::optional<PersistedTipState>
PersistentChainStore::loadLatestTipState(std::uint64_t maxHeight) const {
  std::lock_guard<std::mutex> lock(m_mutex);
  const auto slots = tipStateSlotPaths(m_directory);
  TipStateSlotRead best;
  for (const auto &path : slots) {
    TipStateSlotRead slot = readTipStateSlot<BinaryFile>(path);
    if (!slot.exists || slot.state.height > maxHeight) {
      continue;
    }
    if (!best.exists || slot.state.height > best.state.height) {
      best = std::move(slot);
    }
  }
  if (!best.exists) return std::nullopt;
  if (best.roots.empty()) return std::move(best.state);
  const auto pages = m_directory / tip_pages::filename;
  return tip_pages::materialize<BinaryFile>(std::move(best), pages,
      [this](const BinaryFile &file) { return pageTokenLocked(file); });
}

void PersistentChainStore::truncateTipStatesAfterHeight(std::uint64_t height) {
  std::lock_guard<std::mutex> lock(m_mutex);
  const auto slots = tipStateSlotPaths(m_directory);
  bool safeToTruncate = true;
  std::uint64_t retainedEnd = 0;
  for (const auto &path : slots) {
    auto temporary = path;
    temporary += ".tmp";
    AtomicFile::removeDurable(temporary);
    TipStateSlotRead slot;
    try {
      slot = readTipStateSlot<BinaryFile>(path);
    } catch (const std::system_error &) {
      throw;
    } catch (const std::runtime_error &) {
      // A corrupt slot has no trustworthy height. Keep it for explicit repair.
      safeToTruncate = false;
      continue;
    }
    if (slot.exists && slot.state.height > height) {
      AtomicFile::removeDurable(path);
    } else {
      retainedEnd = std::max(retainedEnd, slot.end);
    }
  }
  const auto pages = m_directory / tip_pages::filename;
  if (safeToTruncate && tip_pages::fileSize(pages) > retainedEnd) {
    m_pageToken.reset();
    BinaryFile file;
    file.setPath(pages);
    file.ensureOpen();
    file.truncate(retainedEnd);
    file.flush(true);
  }
}

void PersistentChainStore::clearTipState() {
  std::lock_guard<std::mutex> lock(m_mutex);
  const auto slots = tipStateSlotPaths(m_directory);
  for (const auto &path : slots) {
    auto temporary = path;
    temporary += ".tmp";
    AtomicFile::removeDurable(temporary);
    AtomicFile::removeDurable(path);
  }
  m_pageToken.reset();
  AtomicFile::removeDurable(m_directory / tip_pages::filename);
}

} // namespace nodo::storage
