#include "node/V1ArtifactStream.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/V1ValidationContext.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>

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
  if (!std::filesystem::is_regular_file(status)) {
    throw std::invalid_argument("V1 history and journal must be local regular files");
  }
  return std::filesystem::file_size(path);
}

void syncPath(const std::filesystem::path &path) {
#ifdef _WIN32
  const int fd = _wopen(path.c_str(), _O_BINARY | _O_RDWR | _O_NOINHERIT);
  if (fd >= 0) {
    const int result = _commit(fd);
    if (_close(fd) == 0 && result == 0) {
      return;
    }
  }
#else
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd >= 0) {
    const int result = ::fsync(fd);
    if (::close(fd) == 0 && result == 0) {
      return;
    }
  }
#endif
  throw std::runtime_error("Cannot sync V1 storage");
}

// Called under the exclusive directory lock only after verifying the entire
// batch. A partial append must match byte for byte. Never truncate history.
void finishAppend(const std::filesystem::path &path, std::istream &batch,
                  std::uintmax_t offset, std::uintmax_t length) {
  const auto size = localSize(path).value_or(0);
  if (size < offset || size - offset > length || length == 0 ||
      length > std::numeric_limits<std::uintmax_t>::max() - offset) {
    throw std::invalid_argument("Inconsistent V1 append journal");
  }
  std::array<char, 32768> buffer;
  const auto chunk = [&](std::uintmax_t bytes) {
    return static_cast<std::streamsize>(std::min<std::uintmax_t>(bytes, buffer.size()));
  };
  auto written = size - offset;
  if (written) {
    std::ifstream history(path, std::ios::binary);
    history.seekg(static_cast<std::streamoff>(offset));
    std::array<char, 32768> existing;
    for (auto left = written; left;) {
      const auto n = chunk(left);
      if (!history.read(existing.data(), n) || !batch.read(buffer.data(), n) ||
          !std::equal(buffer.begin(), buffer.begin() + n, existing.begin())) {
        throw std::invalid_argument("V1 history disagrees with pending batch");
      }
      left -= n;
    }
  }
  if (written < length) {
    std::ofstream history(path, std::ios::binary | std::ios::app);
    while (written < length) {
      const auto n = chunk(length - written);
      if (!batch.read(buffer.data(), n) || !history.write(buffer.data(), n)) {
        throw std::runtime_error("Failed to append V1 history");
      }
      written += n;
    }
    history.close();
    if (!history || localSize(path) != offset + length) {
      throw std::runtime_error("Incomplete V1 history append");
    }
  }
  syncPath(path);
#ifndef _WIN32
  // A first append can create the history file.
  if (!offset) {
    syncPath(path.parent_path());
  }
#endif
}

void clearJournal(const std::filesystem::path &pending) {
  if (!std::filesystem::remove(pending)) {
    throw std::runtime_error("Cannot clear V1 append journal");
  }
#ifndef _WIN32
  syncPath(pending.parent_path());
#endif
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

  explicit WriterLock(const std::filesystem::path &path) {
#ifdef _WIN32
    if (_wsopen_s(&descriptor, path.c_str(), _O_RDWR | _O_CREAT | _O_NOINHERIT,
                  _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) {
      throw std::runtime_error("Cannot lock V1 data directory");
    }
#else
    descriptor = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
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

void FinalizedBlockStore::reload(Chain &chain, const std::filesystem::path &directory) {
  if (chain.nextHeight() != 1 || chain.m_lock || directory.empty()) {
    throw std::invalid_argument("V1 reload requires a fresh context");
  }
  const NodeDataDirectoryConfig development(directory);
  if (std::filesystem::exists(development.manifestPath()) ||
      std::filesystem::exists(development.storageSchemaVersionPath())) {
    throw std::invalid_argument("V1 verification requires a separate data directory");
  }
  std::filesystem::create_directories(directory);
  auto lock = std::make_shared<Chain::WriterLock>(directory / "writer.v1.lock");
  const auto path = directory / "history.v1";
  const auto pending = directory / "history.v1.pending";
  const auto historySize = localSize(path);
  const auto journalSize = localSize(pending);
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
    chain.m_state = std::move(replay.m_state);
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
      }
      // An I/O failure can leave a complete journal or a partial append.
      // Only a fresh, locked replay can decide the durable tip afterwards.
      m_storageFailed = true;
      if (localSize(path).value_or(0) != m_historyBytes || localSize(pending)) {
        throw std::runtime_error("V1 history changed since replay");
      }
      storage::AtomicFile::writeTextFile(pending, journal);
#ifdef _WIN32
      syncPath(pending);
#endif
      std::istringstream frames(std::move(journal));
      frames.seekg(kJournalHeaderBytes);
      finishAppend(path, frames, m_historyBytes, length);
      clearJournal(pending);
      m_historyBytes += length;
      m_storageFailed = false;
    }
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
