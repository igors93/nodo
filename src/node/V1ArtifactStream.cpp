#include "node/V1ArtifactStream.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/V1ValidationContext.hpp"
#include "node/history/StorageMigration.hpp"
#include "storage/AtomicFile.hpp"
#include "../storage/FileReplacement.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace nodo::node {

namespace {
using Chain = V1ValidationContext;
using Bytes = Chain::Bytes;
using Encoding = serialization::V1EncodingPrimitives;

// Chain exact verified frames in order. The outer size is canonical and
// the preceding digest has fixed width. No projected bytes enter this log.
Chain::Digest extendHistory(const Chain::Digest &previous, const Bytes &frame) {
  return crypto::taggedHash("STORAGE-V1-HISTORY", {
      std::string_view(reinterpret_cast<const char *>(previous.data()), previous.size()),
      std::string_view(reinterpret_cast<const char *>(frame.data()), frame.size())}).bytes();
}

void appendFrame(std::string &log, const Bytes &frame) {
  for (int shift : {24, 16, 8, 0}) {
    log.push_back(static_cast<char>((frame.size() >> shift) & 255));
  }
  log.append(reinterpret_cast<const char *>(frame.data()), frame.size());
}

template <typename Consume>
void readFrames(std::istream &input, std::size_t limit, Consume consume,
                std::optional<std::uintmax_t> remaining = std::nullopt) {
  if (!input) {
    throw std::runtime_error("Cannot open V1 stream");
  }
  while (remaining ? *remaining != 0 : input.peek() != std::char_traits<char>::eof()) {
    unsigned char length[4]{};
    if (!limit || (remaining && *remaining < sizeof(length)) ||
        !input.read(reinterpret_cast<char *>(length), sizeof(length))) {
      throw std::invalid_argument("Invalid V1 stream framing");
    }
    --limit;
    std::uint32_t size = 0;
    for (auto byte : length) {
      size = (size << 8) | byte;
    }
    // Captured network frames also carry the four-byte transport length.
    if (size < 8 || size > Encoding::maxObjectBytes(Encoding::Kind::NETWORK_ENVELOPE) + 4U) {
      throw std::invalid_argument("Invalid V1 frame size");
    }
    if (remaining) {
      if (size > *remaining - sizeof(length)) {
        throw std::invalid_argument("V1 append offset splits a frame");
      }
      *remaining -= sizeof(length) + size;
    }
    Bytes frame(size);
    if (!input.read(reinterpret_cast<char *>(frame.data()), size)) {
      throw std::invalid_argument("Truncated V1 frame");
    }
    consume(std::move(frame));
  }
  if ((!remaining && !input.eof()) || input.bad()) {
    throw std::runtime_error("Failed to read V1 stream");
  }
}

// The redo file contains two big-endian u64s (prior file size and batch
// byte count) followed by exactly one validated batch in history.v1 format.
constexpr std::size_t kJournalHeaderBytes = 16;

void putSize(std::string &data, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    data.push_back(static_cast<char>((value >> shift) & 255));
  }
}

std::uint64_t readSize(std::istream &input) {
  std::uint64_t size = 0;
  for (int i = 0; i < 8; ++i) {
    const int byte = input.get();
    if (byte == std::char_traits<char>::eof()) {
      throw std::invalid_argument("Truncated V1 append journal");
    }
    size = (size << 8) | static_cast<unsigned char>(byte);
  }
  return size;
}

std::optional<std::uintmax_t> localSize(const std::filesystem::path &path) {
  const auto status = std::filesystem::symlink_status(path);
  if (!std::filesystem::exists(status)) {
    return std::nullopt;
  }
  if (!std::filesystem::is_regular_file(status) || std::filesystem::hard_link_count(path) != 1) {
    throw std::invalid_argument("V1 history and journal must be local regular files");
  }
  return std::filesystem::file_size(path);
}

// Keep the same file open across prefix comparison, append and the flush.
// The writer lock excludes another V1 process. Never truncate a conflicting
// tail or replay a partially successful write from its original offset.
class HistoryAppend {
public:
  explicit HistoryAppend(const std::filesystem::path &path) : m_path(path) {
#ifdef _WIN32
    if (!storage::detail::retryWindowsIo([&] {
          m_file = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
          return m_file != INVALID_HANDLE_VALUE;
        }, path)) {
      fail("Cannot open V1 history");
    }
#else
    m_file = ::open(path.c_str(), O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (m_file < 0) fail("Cannot open V1 history");
#endif
  }
  HistoryAppend(const HistoryAppend &) = delete;
  HistoryAppend &operator=(const HistoryAppend &) = delete;
  ~HistoryAppend() { close(); }

  void seek(std::uintmax_t offset) {
    if (offset > static_cast<std::uintmax_t>(std::numeric_limits<std::int64_t>::max())) {
      throw std::invalid_argument("V1 history offset exceeds the file API");
    }
#ifdef _WIN32
    LARGE_INTEGER distance{};
    distance.QuadPart = static_cast<LONGLONG>(offset);
    if (!::SetFilePointerEx(m_file, distance, nullptr, FILE_BEGIN)) {
      fail("Cannot seek V1 history");
    }
#else
    if (::lseek(m_file, static_cast<off_t>(offset), SEEK_SET) < 0) fail("Cannot seek V1 history");
#endif
  }

  void transfer(char *data, std::size_t length, bool append) {
    while (length) {
#ifdef _WIN32
      DWORD count = 0;
      if (!storage::detail::retryWindowsIo([&] {
            return append ? ::WriteFile(m_file, data, static_cast<DWORD>(length), &count, nullptr)
                          : ::ReadFile(m_file, data, static_cast<DWORD>(length), &count, nullptr);
          }, m_path)) {
        fail("Cannot transfer V1 history bytes");
      }
#else
      const auto count = append ? ::write(m_file, data, length) : ::read(m_file, data, length);
      if (count < 0) {
        if (errno == EINTR) continue;
        fail("Cannot transfer V1 history bytes");
      }
#endif
      if (count == 0) throw std::runtime_error("Short V1 history transfer");
      data += count;
      length -= static_cast<std::size_t>(count);
      if (append) storage::AtomicFile::notifyFaultHookForTesting("v1.write", m_path);
    }
  }

  void finish() {
    storage::detail::flushFile(m_file, m_path);
    storage::AtomicFile::notifyFaultHookForTesting("v1.sync", m_path);
    if (!close()) fail("Cannot close V1 history");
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
    return m_file == INVALID_HANDLE_VALUE ||
           ::CloseHandle(std::exchange(m_file, INVALID_HANDLE_VALUE));
#else
    return m_file < 0 || ::close(std::exchange(m_file, -1)) == 0;
#endif
  }

  const std::filesystem::path &m_path;
#ifdef _WIN32
  HANDLE m_file = INVALID_HANDLE_VALUE;
#else
  int m_file = -1;
#endif
};

// Called under the exclusive directory lock only after verifying the entire
// batch. A partial append must match byte for byte. Never truncate history.
void finishAppend(const std::filesystem::path &path, std::istream &batch,
                  std::uintmax_t offset, std::uintmax_t length) {
  const auto prior = localSize(path);
  const auto size = prior.value_or(0);
  if (size < offset || size - offset > length || length == 0 ||
      length > std::numeric_limits<std::uintmax_t>::max() - offset) {
    throw std::invalid_argument("Inconsistent V1 append journal");
  }
  std::array<char, 32768> buffer;
  const auto chunk = [&](std::uintmax_t bytes) {
    return static_cast<std::streamsize>(std::min<std::uintmax_t>(bytes, buffer.size()));
  };
  // Publish even a first creation by a durable sibling rename. Until the
  // journal is retired, a zero-length file is an interrupted first append.
  if (!prior) storage::AtomicFile::writeTextFile(path, {});
  HistoryAppend history(path);
  if (localSize(path) != size) throw std::runtime_error("V1 history changed during recovery");
  history.seek(offset);
  auto written = size - offset;
  if (written) {
    std::array<char, 32768> existing;
    for (auto left = written; left;) {
      const auto n = chunk(left);
      history.transfer(existing.data(), static_cast<std::size_t>(n), false);
      if (!batch.read(buffer.data(), n) ||
          !std::equal(buffer.begin(), buffer.begin() + n, existing.begin())) {
        throw std::invalid_argument("V1 history disagrees with pending batch");
      }
      left -= n;
    }
  }
  while (written < length) {
    const auto n = chunk(length - written);
    if (!batch.read(buffer.data(), n)) throw std::runtime_error("Incomplete V1 redo entry");
    history.transfer(buffer.data(), static_cast<std::size_t>(n), true);
    written += n;
  }
  // Recovery may find all bytes present after a crash before the flush.
  history.finish();
  if (localSize(path) != offset + length) {
    throw std::runtime_error("Incomplete V1 history append");
  }
#ifndef _WIN32
  if (!offset) storage::AtomicFile::syncParent(path);
#endif
}

void clearJournal(const std::filesystem::path &pending) {
  if (!storage::AtomicFile::removeDurable(pending)) {
    throw std::runtime_error("Cannot clear V1 append journal");
  }
}
} // namespace

std::vector<Bytes> readV1Frames(const std::filesystem::path &path, std::size_t maxFrames) {
  std::ifstream input(path, std::ios::binary);
  return readV1Frames(input, maxFrames);
}

std::vector<Bytes> readV1Frames(std::istream &input, std::size_t maxFrames) {
  std::vector<Bytes> frames;
  readFrames(input, maxFrames, [&](Bytes frame) { frames.push_back(std::move(frame)); });
  return frames;
}

struct V1ValidationContext::WriterLock {
  int descriptor = -1;

  WriterLock(const std::filesystem::path &path, bool create) {
#ifdef _WIN32
    if (_wsopen_s(&descriptor, path.c_str(), _O_RDWR | (create ? _O_CREAT : 0) | _O_NOINHERIT,
                  _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) {
      throw std::runtime_error("Cannot lock V1 data directory");
    }
#else
    descriptor = ::open(path.c_str(), O_RDWR | (create ? O_CREAT : 0) | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (descriptor < 0 || ::flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
      if (descriptor >= 0) {
        ::close(descriptor);
      }
      throw std::runtime_error("Cannot lock V1 data directory");
    }
#endif
  }
  ~WriterLock() {
#ifdef _WIN32
    _close(descriptor);
#else
    ::close(descriptor);
#endif
  }
};

StorageMigration::Digest StorageMigration::v1StreamHash(const std::filesystem::path &path) {
  Digest digest{};
  std::ifstream input(path, std::ios::binary);
  readFrames(input, std::numeric_limits<std::size_t>::max(),
             [&](const Bytes &frame) { digest = extendHistory(digest, frame); });
  return digest;
}

void FinalizedBlockStore::reload(Chain &chain, const std::filesystem::path &directory,
                                 V1ReloadMode mode) {
  namespace fs = std::filesystem;
  const bool audit = mode == V1ReloadMode::VerifyMigration;
  if (chain.nextHeight() != 1 || chain.m_lock || directory.empty()) {
    throw std::invalid_argument("V1 reload requires a fresh context");
  }
  // Reject mixed stores before creating even a writer lock. In particular
  // a generation directory is never a data root.
  const auto present = [](const fs::path &path) { return fs::exists(fs::symlink_status(path)); };
  const auto root = fs::weakly_canonical(directory);
  const NodeDataDirectoryConfig development(directory);
  if ((present(directory) && !fs::is_directory(fs::symlink_status(directory))) ||
      present(development.manifestPath()) || present(development.storageSchemaVersionPath()) ||
      present(development.genesisConfigPath()) || present(development.blocksDirectoryPath()) ||
      present(directory / "history.write.lock") || present(directory / "current.nodo") ||
      present(directory / "pending.nodo") ||
      ((root.filename() == "blocks" || root.filename() == "migrations") &&
       (present(root.parent_path() / "manifest.nodo") ||
        present(root.parent_path() / "history.v1")))) {
    throw std::invalid_argument("V1 verification requires a separate data directory");
  }
  const auto lockPath = directory / "writer.v1.lock";
  const auto priorLock = localSize(lockPath);
  if (audit && (!priorLock || !present(directory / "migrations"))) {
    throw std::invalid_argument("No installed V1 migration");
  }
  if (!audit) fs::create_directories(directory);
  auto lock = std::make_shared<Chain::WriterLock>(lockPath, !audit);
  const auto path = directory / "history.v1";
  const auto pending = directory / "history.v1.pending";
  const auto historySize = localSize(path);
  const auto journalSize = localSize(pending);
  const auto migration = std::filesystem::symlink_status(directory / "migrations");
  if (std::filesystem::exists(migration) &&
      (!std::filesystem::is_directory(migration) || !historySize || journalSize)) {
    throw std::invalid_argument("Migration requires a separate committed V1 history");
  }
  if (historySize || journalSize) {
    auto offset = historySize.value_or(0);
    std::uintmax_t length = 0;
    std::ifstream journal;
    if (journalSize) {
      journal.open(pending, std::ios::binary);
      offset = readSize(journal);
      length = readSize(journal);
      if (length == 0 || length != *journalSize - kJournalHeaderBytes ||
          offset > historySize.value_or(0) || historySize.value_or(0) - offset > length) {
        throw std::invalid_argument("Invalid V1 append journal lengths");
      }
    }
    // Validate in isolation. A malformed tail must never install a prefix.
    Chain replay(chain.chainId(), chain.genesisHash(), chain.m_genesis.ruleSetHash,
                 Chain::Codec::encodeGenesis(chain.m_genesis));
    const auto verify = [&](const Bytes &bytes) {
      replay.apply(replay.checkArtifact(bytes));
      replay.m_verifiedStream = extendHistory(replay.m_verifiedStream, bytes);
    };
    constexpr auto unlimited = std::numeric_limits<std::size_t>::max();
    if (offset) {
      std::ifstream input(path, std::ios::binary);
      readFrames(input, unlimited, verify, offset);
    }
    if (journalSize) {
      readFrames(journal, unlimited, verify, length);
      journal.seekg(kJournalHeaderBytes);
      finishAppend(path, journal, offset, length);
      journal.close();
      clearJournal(pending);
    }
    if (!replay.finalizedHeight()) {
      throw std::invalid_argument("Empty V1 history");
    }
    if (std::filesystem::exists(migration)) {
      // Validate or finish the installation before exposing any live state.
      replay.m_directory = std::filesystem::absolute(directory);
      replay.m_historyBytes = offset + length;
      replay.m_lock = lock;
      if (audit) {
        const auto result = StorageMigration::verify(replay);
        if (!result.success) throw std::invalid_argument(result.reason);
      } else {
        StorageMigration::recoverV1(replay);
      }
    }
    chain.m_verifiedStream = replay.m_verifiedStream;
    chain.m_state = std::move(replay.m_state);
    chain.m_lineage = std::move(replay.m_lineage);
    chain.m_root = replay.m_root;
    chain.m_headers = std::move(replay.m_headers);
    chain.m_firstHeaderHeight = replay.m_firstHeaderHeight;
    chain.m_finalizedHeight = replay.m_finalizedHeight;
    chain.m_sets = std::move(replay.m_sets);
    chain.m_setCache.clear();
    chain.m_recentHeaders = std::move(replay.m_recentHeaders);
    chain.m_historyBytes = offset + length;
  }
  chain.m_directory = std::filesystem::absolute(directory);
  chain.m_lock = std::move(lock);
  chain.refreshPool();
}

bool V1ValidationContext::commit(const std::vector<Bytes> &batch) {
  if (m_storageFailed) {
    m_error = "Storage failure requires fresh V1 replay";
    return false;
  }
  if (batch.empty()) {
    m_error = "Empty artifact batch";
    return false;
  }
  auto initial = m_state;
  const auto root = m_root;
  const auto originalCount = m_headers.size();
  const auto originalFirst = m_firstHeaderHeight;
  const auto originalTip = m_finalizedHeight;
  const auto originalSets = m_sets.size();
  m_error.clear();
  try {
    for (const auto &bytes : batch) {
      apply(checkArtifact(bytes));
    }
    if (m_lock) {
      const auto path = m_directory / "history.v1";
      const auto pending = m_directory / "history.v1.pending";
      if (std::filesystem::exists(std::filesystem::symlink_status(m_directory / "migrations"))) {
        throw std::runtime_error("Cannot append V1 artifacts across the migration boundary");
      }
      auto verifiedStream = m_verifiedStream;
      std::uint64_t length = 0;
      for (const auto &bytes : batch) {
        length += 4 + bytes.size();
      }
      std::string journal;
      journal.reserve(kJournalHeaderBytes + length);
      putSize(journal, m_historyBytes);
      putSize(journal, length);
      for (const auto &bytes : batch) {
        appendFrame(journal, bytes);
        verifiedStream = extendHistory(verifiedStream, bytes);
      }
      // An I/O failure can leave a complete journal or a partial append.
      // Only a fresh, locked replay can decide the durable tip afterwards.
      m_storageFailed = true;
      if (localSize(path).value_or(0) != m_historyBytes || localSize(pending)) {
        throw std::runtime_error("V1 history changed since replay");
      }
      storage::AtomicFile::writeTextFile(pending, journal);
      std::istringstream frames(std::move(journal));
      frames.seekg(kJournalHeaderBytes);
      finishAppend(path, frames, m_historyBytes, length);
      clearJournal(pending);
      m_historyBytes += length;
      m_verifiedStream = verifiedStream;
      m_storageFailed = false;
    }
    refreshPool();
    return true;
  } catch (const std::exception &error) {
    m_headers.truncate(originalCount);
    m_firstHeaderHeight = originalFirst;
    m_finalizedHeight = originalTip;
    // Older entries evicted during this batch are still readable from the
    // verified prefix. Never leave an aborted height in a reusable slot.
    for (auto &entry : m_recentHeaders) {
      if (entry && entry->header.height > originalTip) {
        entry.reset();
      }
    }
    // apply() adds a set when a boundary block executes. A later failure
    // in this batch must leave the same epoch available for a retry.
    if (m_sets.size() != originalSets) {
      m_sets.truncate(originalSets);
      m_setCache.clear();
    }
    m_state = std::move(initial);
    m_root = root;
    m_error = error.what();
    return false;
  }
}

bool FinalizedBlockStore::persist(Chain &chain, const Bytes &artifact) {
  if (!chain.m_lock) {
    chain.m_error = "V1 persistence requires an attached directory";
    return false;
  }
  return chain.commit({artifact});
}

bool PersistentBlockStateSyncApplier::importFinalizedBatch(
    Chain &chain, const std::vector<Bytes> &artifacts) {
  return chain.commit(artifacts);
}

bool PersistentBlockStateSyncApplier::verifySnapshot(Chain &chain, const Bytes &page) {
  try {
    return chain.verifySnapshot(Chain::Codec::decodeStateSnapshot(page));
  } catch (const std::exception &) {
    return false;
  }
}

bool V1ValidationContext::sync(const std::vector<Bytes> &artifacts) {
  return PersistentBlockStateSyncApplier::importFinalizedBatch(*this, artifacts);
}

} // namespace nodo::node
