#pragma once

#include "PageLease.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistedTipState.hpp"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace nodo::storage::tip_pages {

using Tree = core::DomainTree;
using Page = Tree::Page;
inline constexpr auto filename = "tipstate.pages";
inline constexpr std::uint32_t slotVersion = 2;
inline constexpr auto maxOffset = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

inline std::uint64_t fileSize(const std::filesystem::path &path) {
  const auto status = std::filesystem::symlink_status(path);
  if (!std::filesystem::exists(status)) return 0;
  if (!std::filesystem::is_regular_file(status))
    throw std::runtime_error("Invalid domain page file.");
  const auto bytes = std::filesystem::file_size(path);
  if (bytes > maxOffset) throw std::length_error("Domain page file is too large.");
  return bytes;
}

inline void validate(const Page &page, std::uint64_t end) {
  if (page.size == 0) {
    if (page.offset || !page.digest.isZero())
      throw std::runtime_error("Invalid empty tree reference.");
  } else if (page.size > Tree::kMaxPageBytes || page.offset > end ||
             page.size > end - page.offset || page.digest.isZero()) {
    throw std::runtime_error("Invalid domain page reference.");
  }
}

// Selecting a slot or capturing a journal must never walk either tree.
// Only the chosen slot is bound to the reader after the manifest check.
struct Slot {
  bool exists = false;
  PersistedTipState state;
  std::uint64_t end = 0;
  std::map<std::string, Page> roots;
};

inline void readDescriptor(Slot &slot, const std::string &payload) {
  serialization::CanonicalReader reader(payload, PersistedTipState::kMaxEncodedBytes);
  slot.state = PersistedTipState::decode(reader.readString());
  if (!slot.state.trees.empty() || !slot.state.accounts.empty())
    throw std::runtime_error("A paged slot cannot embed a second state image.");
  slot.end = reader.readUInt64();
  const auto count = reader.readCount(49); // String prefix, name, physical reference.
  if (slot.end > maxOffset || !count || count > Tree::kMaxKeyBytes)
    throw std::runtime_error("Invalid domain tree directory.");
  for (std::uint32_t i = 0; i < count; ++i) {
    auto name = reader.readString();
    if (name.empty() || name.size() > Tree::kMaxKeyBytes ||
        (!slot.roots.empty() && slot.roots.rbegin()->first >= name))
      throw std::runtime_error("Invalid domain tree name or order.");
    const Page page{reader.readUInt64(), reader.readUInt32(), reader.readHash()};
    validate(page, slot.end);
    slot.roots.emplace(std::move(name), page);
  }
  reader.requireFullyConsumed();
}

// Preflight the entire slot before appending a page. Its byte budget is
// independent of the number of rows in the referenced trees.
inline std::string metadata(const PersistedTipState &state) {
  state.validateTrees();
  auto header = state;
  header.trees.clear();
  auto bytes = header.encode();
  std::uint64_t length = 4 + bytes.size() + 8 + 4;
  for (const auto &entry : state.trees) length += 48 + entry.first.size();
  if (length > PersistedTipState::kMaxEncodedBytes)
    throw std::length_error("Tip page directory exceeds its read limit.");
  return bytes;
}

// New leaves and their paths are emitted in postorder. Adjacent small
// nodes share physical writes, but every reference has its own checksum.
template <class File>
std::string append(const PersistedTipState &state, const std::string &header,
                   const std::filesystem::path &path,
                   std::uint64_t &end, const auto &tokenFor) {
  // Publish the name durably before any append, even in deferred batches.
  // The existing empty file case retries a crash between rename and the
  // namespace barrier. Subsequent appends need only sync the open file.
  if (!end) {
    if (!std::filesystem::exists(std::filesystem::symlink_status(path)))
      AtomicFile::writeTextFile(path, {});
    else
      AtomicFile::syncParent(path);
  }
  File file;
  file.setPath(path);
  file.ensureOpen();
  if (file.size() != end) throw std::runtime_error("Domain page frontier changed.");
  const auto token = tokenFor(file);
  file.seek(end);
  std::string buffer;
  const auto flush = [&] {
    if (buffer.empty()) return;
    file.writeExact(buffer.data(), buffer.size());
    buffer.clear();
  };
  constexpr std::size_t chunkSize = 256 * 1024;
  const Tree::Appender write = [&](std::string_view bytes) {
    if (bytes.empty() || bytes.size() > Tree::kMaxPageBytes || bytes.size() > maxOffset - end)
      throw std::length_error("Domain page exceeds its read limit.");
    const Page page{end, static_cast<std::uint32_t>(bytes.size()), crypto::sha256(bytes)};
    if (bytes.size() + buffer.size() > chunkSize) flush();
    if (bytes.size() > chunkSize) file.writeExact(bytes.data(), bytes.size());
    else buffer.append(bytes);
    end += bytes.size();
    return page;
  };
  std::map<std::string, Page> roots;
  for (const auto &[name, tree] : state.trees) {
    const auto page = tree.persist(token, write);
    validate(page, end);
    roots.emplace(name, page);
  }
  flush();
  file.flush(true);
  file.close();

  serialization::CanonicalWriter writer;
  writer.writeString(header);
  writer.writeUInt64(end);
  writer.writeUInt32(static_cast<std::uint32_t>(roots.size()));
  for (const auto &[name, page] : roots) {
    writer.writeString(name);
    writer.writeUInt64(page.offset);
    writer.writeUInt32(page.size);
    writer.writeHash(page.digest);
  }
  return writer.byteString();
}

// Readers retain a handle to their own generation, never a mutable pointer
// to the current store. This also permits a snapshot to outlive the store.
template <class File> struct Reader
#ifdef _WIN32
    : PageLease
#endif
{
  File file;
  const std::uint64_t end;

  explicit Reader(std::uint64_t limit) : end(limit) {}

#ifdef _WIN32
  void detach() override { file.close(); }
  void attach() override {
    file.setPath(path);
    file.ensureOpen(true);
    if (file.size() < end) throw std::runtime_error("Truncated domain page file.");
  }
#else
  std::mutex mutex;
#endif

  static auto open(const std::filesystem::path &source, std::uint64_t limit) {
    auto reader = std::make_shared<Reader>(limit);
    if (!limit) return reader;
#ifdef _WIN32
    PageLease::pin(reader, source);
#else
    reader->file.setPath(source);
    reader->file.ensureOpen(true);
    if (reader->file.size() < limit) throw std::runtime_error("Truncated domain page file.");
#endif
    return reader;
  }

  std::string read(const Page &page) {
    validate(page, end);
    if (!page.size) throw std::runtime_error("Missing domain page.");
    std::string bytes(page.size, '\0');
    std::lock_guard lock(mutex);
#ifdef _WIN32
    if (!file.isOpen()) attach();
#endif
    file.seek(page.offset);
    file.readExact(bytes.data(), bytes.size());
    // DomainTree validates the checksum and the expected subtree summary.
    return bytes;
  }
};

template <class File>
PersistedTipState materialize(Slot slot, const std::filesystem::path &path,
                              const auto &tokenFor) {
  auto reader = Reader<File>::open(path, slot.end);
  std::shared_ptr<const void> token;
  {
    std::lock_guard lock(reader->mutex);
    token = tokenFor(reader->file);
  }
  const Tree::Loader load = [reader](const Page &page) { return reader->read(page); };
  try {
    for (const auto &[name, page] : slot.roots)
      slot.state.trees.emplace(name, Tree::restore(token, page, load));
    slot.state.validateTrees();
  } catch (const std::logic_error &error) {
    throw std::runtime_error(std::string("Invalid domain page: ") + error.what());
  }
  return std::move(slot.state);
}

} // namespace nodo::storage::tip_pages
