#if !defined(_WIN32) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif

#include "storage/VerifiedHistory.hpp"

#include "crypto/Hash256.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstdio>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#ifdef _WIN32
#include <atomic>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace nodo::storage {
namespace {
struct FileCloser {
  void operator()(std::FILE *file) const noexcept { std::fclose(file); }
};
using File = std::unique_ptr<std::FILE, FileCloser>;
using Bytes = std::vector<unsigned char>;
constexpr std::uint64_t kMaxRecordBytes = 64ULL * 1024 * 1024;
constexpr std::uint64_t kMaxOffset = std::numeric_limits<std::int64_t>::max();
// Each fixed-width row stores offset, length, payload digest and row digest.
constexpr std::uint64_t kRowSize = 2 * sizeof(std::uint64_t) + 2 * crypto::Hash256::SIZE;

File privateFile() {
#ifdef _WIN32
  static std::atomic<std::uint64_t> serial{0};
  const auto dir = std::filesystem::temp_directory_path();
  for (unsigned attempt = 0; attempt < 32; ++attempt) {
    const auto path = dir / ("nodo-verified-" + std::to_string(_getpid()) + "-" +
                             std::to_string(serial.fetch_add(1, std::memory_order_relaxed)));
    int fd = -1;
    const auto error = _wsopen_s(&fd, path.c_str(),
        _O_BINARY | _O_RDWR | _O_CREAT | _O_EXCL | _O_NOINHERIT | _O_TEMPORARY,
        _SH_DENYRW, _S_IREAD | _S_IWRITE);
    if (error == EEXIST) {
      continue;
    }
    if (error != 0) {
      break;
    }
    if (auto *file = _wfdopen(fd, L"w+b")) {
      return File(file);
    }
    _close(fd);
    break;
  }
#else
  File file(std::tmpfile());
  if (file && ::fcntl(::fileno(file.get()), F_SETFD, FD_CLOEXEC) == 0) {
    return file;
  }
#endif
  throw std::runtime_error("Cannot create private verified history file.");
}

std::uint64_t rowOffset(std::uint64_t index) {
  if (index > (kMaxOffset - kRowSize) / kRowSize) {
    throw std::length_error("Verified history index is too large.");
  }
  return index * kRowSize;
}

void seek(std::FILE *file, std::uint64_t offset) {
  std::clearerr(file);
#ifdef _WIN32
  const int failed = _fseeki64(file, static_cast<std::int64_t>(offset), SEEK_SET);
#else
  static_assert(sizeof(off_t) >= sizeof(std::int64_t));
  const int failed = ::fseeko(file, static_cast<off_t>(offset), SEEK_SET);
#endif
  if (failed != 0) {
    throw std::runtime_error("Cannot seek in verified history.");
  }
}

void writeAt(std::FILE *file, std::uint64_t offset, const Bytes &data) {
  seek(file, offset);
  if ((!data.empty() && std::fwrite(data.data(), 1, data.size(), file) != data.size()) ||
      std::fflush(file) != 0) {
    throw std::runtime_error("Cannot write verified history.");
  }
}

Bytes readAt(std::FILE *file, std::uint64_t offset, std::size_t size) {
  seek(file, offset);
  Bytes result(size);
  if (size && std::fread(result.data(), 1, size, file) != size) {
    throw std::runtime_error("Incomplete verified history record.");
  }
  return result;
}

std::string_view view(const Bytes &bytes) {
  return bytes.empty() ? std::string_view{} :
      std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

crypto::Hash256 digest(std::string_view kind, std::uint64_t index, std::string_view bytes) {
  serialization::CanonicalWriter prefix;
  prefix.writeUInt64(index);
  return crypto::taggedHash(kind, {prefix.byteString(), bytes});
}

struct Row {
  std::uint64_t offset;
  std::uint64_t length;
  crypto::Hash256 payload;
};

Row readRow(std::FILE *file, std::uint64_t index) {
  const auto bytes = readAt(file, rowOffset(index), kRowSize);
  serialization::CanonicalReader reader(bytes);
  Row row{reader.readUInt64(), reader.readUInt64(), reader.readHash()};
  const auto checksum = reader.readHash();
  reader.requireFullyConsumed();
  // Verify the offset independently of the payload. After a rollback the
  // last retained row determines where the next write can safely begin.
  if (checksum != digest("VERIFIED-HISTORY-ROW", index,
                         view(bytes).substr(0, kRowSize - crypto::Hash256::SIZE)) ||
      row.length > kMaxRecordBytes || row.offset > kMaxOffset - row.length) {
    throw std::runtime_error("Invalid verified history index.");
  }
  return row;
}
} // namespace

struct VerifiedHistory::Impl {
  std::mutex mutex;
  File index;
  File data;
  std::uint64_t count = 0;
  std::optional<std::uint64_t> end = 0;
};

VerifiedHistory::VerifiedHistory() : m_impl(std::make_unique<Impl>()) {}
VerifiedHistory::~VerifiedHistory() = default;
VerifiedHistory::VerifiedHistory(VerifiedHistory &&) noexcept = default;
VerifiedHistory &VerifiedHistory::operator=(VerifiedHistory &&) noexcept = default;

std::uint64_t VerifiedHistory::size() const {
  if (!m_impl) {
    return 0;
  }
  const std::lock_guard lock(m_impl->mutex);
  return m_impl->count;
}

void VerifiedHistory::append(const Bytes &bytes) {
  if (bytes.size() > kMaxRecordBytes) {
    throw std::length_error("Verified history record exceeds 64 MiB.");
  }
  if (!m_impl) {
    m_impl = std::make_unique<Impl>();
  }
  auto &state = *m_impl;
  const std::lock_guard lock(state.mutex);
  if (!state.index) {
    auto index = privateFile();
    state.data = privateFile();
    state.index = std::move(index);
  }
  const auto slot = rowOffset(state.count);
  if (!state.end) {
    const auto last = readRow(state.index.get(), state.count - 1);
    state.end = last.offset + last.length;
  }
  if (bytes.size() > kMaxOffset - *state.end) {
    throw std::length_error("Verified history file is too large.");
  }
  serialization::CanonicalWriter row;
  row.writeUInt64(*state.end);
  row.writeUInt64(bytes.size());
  row.writeHash(digest("VERIFIED-HISTORY-DATA", state.count, view(bytes)));
  row.writeHash(digest("VERIFIED-HISTORY-ROW", state.count, view(row.bytes())));
  // A failed append leaves both cursors unchanged. A retry overwrites only
  // uncommitted space. Durability belongs to the canonical artifact stream.
  writeAt(state.data.get(), *state.end, bytes);
  writeAt(state.index.get(), slot, row.bytes());
  *state.end += bytes.size();
  ++state.count;
}

std::vector<unsigned char> VerifiedHistory::at(std::uint64_t index) const {
  if (!m_impl) {
    throw std::out_of_range("Verified history index is out of range.");
  }
  const auto &state = *m_impl;
  const std::lock_guard lock(m_impl->mutex);
  if (index >= state.count) {
    throw std::out_of_range("Verified history index is out of range.");
  }
  const auto row = readRow(state.index.get(), index);
  auto bytes = readAt(state.data.get(), row.offset, static_cast<std::size_t>(row.length));
  if (digest("VERIFIED-HISTORY-DATA", index, view(bytes)) != row.payload) {
    throw std::runtime_error("Invalid verified history payload.");
  }
  return bytes;
}

void VerifiedHistory::truncate(std::uint64_t count) {
  if (!m_impl && count == 0) {
    return;
  }
  if (!m_impl) {
    throw std::out_of_range("Cannot extend verified history by truncation.");
  }
  auto &state = *m_impl;
  const std::lock_guard lock(state.mutex);
  if (count > state.count) {
    throw std::out_of_range("Cannot extend verified history by truncation.");
  }
  if (count < state.count) {
    state.count = count;
    state.end = count == 0 ? std::optional<std::uint64_t>(0) : std::nullopt;
  }
}
} // namespace nodo::storage
