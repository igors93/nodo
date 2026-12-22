#include "node/history/HistoryStore.hpp"

#include "serialization/ObjectCodec.hpp"
#include "serialization/V1MerkleTree.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "../../storage/FileReplacement.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string_view>

namespace nodo::node {
namespace {
namespace fs = std::filesystem;
using Atomic = storage::AtomicFile;
using Hash = crypto::Hash256;
using Limits = config::HistoryParameters;
using Bytes = std::span<const unsigned char>;

constexpr std::string_view magic = "NDOPAGE1";
constexpr std::string_view pageTag = "LOCAL/SNAPSHOT/PAGE/1";
constexpr std::string_view manifestTag = "LOCAL/SNAPSHOT/MANIFEST/1";
constexpr std::size_t minPage = 8192;
constexpr std::size_t maxPage = 65536;
constexpr std::size_t inlineLimit = 256;
// Each field can have one short final page. Bound this independently of
// untrusted counts so a tiny logical snapshot cannot induce a large index.
constexpr std::size_t maxFields = 12;
constexpr std::size_t headerBytes = 8 + 8 + 8 + 4;
constexpr std::size_t hashBytes = Hash::SIZE;

void check(bool ok, const char *reason) {
  if (!ok) throw std::runtime_error(reason);
}

Bytes asBytes(std::string_view s) {
  return {reinterpret_cast<const unsigned char *>(s.data()), s.size()};
}

std::string_view asText(Bytes b) {
  return {reinterpret_cast<const char *>(b.data()), b.size()};
}

fs::path ioPath(const fs::path &path) {
#ifdef _WIN32
  return storage::detail::ioPath(path);
#else
  return path;
#endif
}

bool existsAs(const fs::path &name, bool directory) {
  const auto path = ioPath(name);
  const auto status = fs::symlink_status(path);
  if (!fs::exists(status)) return false;
  check(directory ? fs::is_directory(status) : fs::is_regular_file(status),
        "Unsafe local snapshot path");
#ifdef _WIN32
  const auto attrs = ::GetFileAttributesW(path.c_str());
  check(attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT),
        "Unsafe local snapshot reparse point");
#endif
  return true;
}

void ensureDirectory(const fs::path &path) {
  if (path.empty() || existsAs(path, true)) return;
  ensureDirectory(path.parent_path());
  if (fs::create_directory(path)) Atomic::syncParent(path);
  check(existsAs(path, true), "Snapshot directory is missing");
}

Bytes take(Bytes &from, std::size_t count) {
  check(count <= from.size(), "Truncated local snapshot");
  const auto part = from.first(count);
  from = from.subspan(count);
  return part;
}

std::uint64_t integer(Bytes &from, std::size_t width) {
  std::uint64_t n = 0;
  for (const auto byte : take(from, width)) n = (n << 8U) | byte;
  return n;
}

Bytes field(Bytes &from) {
  const auto count = integer(from, 4);
  return take(from, static_cast<std::size_t>(count));
}

// Content-defined boundaries let an insertion shift later pages without
// rewriting the entire suffix. The rolling value selects cuts only. Every
// page identity and manifest checksum uses a domain-separated SHA-256 hash.
constexpr auto gear = [] {
  std::array<std::uint32_t, 256> values{};
  std::uint32_t x = 0x6d659f25U;
  for (auto &v : values) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    v = x;
  }
  return values;
}();

void split(Bytes part, auto &emit) {
  while (!part.empty()) {
    auto count = std::min(part.size(), minPage);
    std::uint32_t rolling = 0;
    while (count < part.size() && count < maxPage) {
      rolling = (rolling << 1U) + gear[part[count++]];
      if ((rolling & 0x3fffU) == 0) break;
    }
    emit(take(part, count));
  }
}

// Split at stable field boundaries too. A new height, root or list length
// must not dirty small unchanged state and validator-set pages. This only
// finds byte ranges. Full snapshot and certificate validation stay with the
// checkpoint verifier and are never delegated to local metadata.
void partition(Bytes encoded, std::uint64_t height, auto emit) {
  using Kind = serialization::ObjectKind;
  check(serialization::isObject(Kind::CONTINUATION_SNAPSHOT, asText(encoded)),
        "Not a portable continuation snapshot");
  auto remaining = encoded;
  take(remaining, 8);
  auto state = field(remaining);
  check(serialization::isObject(Kind::STATE_SNAPSHOT, asText(state)),
        "Not a portable state snapshot");
  take(state, 8 + hashBytes);
  field(state); // chain ID
  field(state); // network
  check(integer(state, 8) == height, "Portable snapshot has a different height");
  take(state, 4 * hashBytes + 8);
  split(encoded.first(static_cast<std::size_t>(state.data() - encoded.data())), emit);
  split(state, emit);
  const auto windowField = remaining;
  const auto window = field(remaining);
  check(window.size() >= 20, "Truncated validator-set window");
  split(windowField.first(4 + 20), emit);
  split(window.subspan(20), emit);
  const auto epochField = remaining;
  const auto epoch = field(remaining);
  check(epoch.size() >= 13, "Truncated epoch participation");
  split(epochField.first(4 + 13), emit);
  split(epoch.subspan(13), emit);
  const auto archiveField = remaining;
  field(remaining);
  check(remaining.empty(), "Trailing snapshot fields");
  split(archiveField, emit);
}

fs::path pagePath(const fs::path &pages, const Hash &id) {
  return ioPath(pages / (id.toHex() + ".page"));
}

std::string readPage(const fs::path &path, const Hash &id, std::size_t size) {
  check(existsAs(path, false), "Missing snapshot page");
  std::ifstream input(path, std::ios::binary);
  std::string bytes(size, '\0');
  input.read(bytes.data(), static_cast<std::streamsize>(size));
  check(input.good() && input.peek() == std::char_traits<char>::eof() && !input.bad() &&
            crypto::taggedHash(pageTag, bytes) == id,
        "Stored snapshot page integrity failure");
  return bytes;
}

// A descriptor carries size and either inline bytes or a fixed-size page ID.
// Verify the complete descriptor list before invoking a caller's sink.
struct Image {
  std::uint64_t size = 0;
  std::string manifest;
  std::ifstream legacy;

  void descriptors(auto visit) const {
    auto list = asBytes(manifest).first(manifest.size() - hashBytes).subspan(headerBytes - 4);
    const auto count = integer(list, 4);
    check(count && count <= size / minPage + maxFields, "Invalid snapshot page count");
    std::uint64_t left = size;
    std::size_t shortPages = 0;
    for (std::uint64_t i = 0; i < count; ++i) {
      const auto length = static_cast<std::size_t>(integer(list, 4));
      check(length && length <= left && length <= maxPage, "Invalid snapshot page length");
      if (length < minPage) check(++shortPages <= maxFields, "Too many short snapshot pages");
      visit(length, take(list, length < inlineLimit ? length : hashBytes));
      left -= length;
    }
    check(!left && list.empty(), "Inconsistent local snapshot length");
  }

  void stream(const fs::path &pages, const HistoryStore::SnapshotSink &sink) {
    if (manifest.empty()) {
      std::array<unsigned char, maxPage> buffer;
      for (auto left = size; left;) {
        const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(left, maxPage));
        legacy.read(reinterpret_cast<char *>(buffer.data()), static_cast<std::streamsize>(count));
        check(legacy.good(), "Truncated portable snapshot");
        sink(Bytes(buffer).first(count));
        left -= count;
      }
      check(legacy.peek() == std::char_traits<char>::eof() && !legacy.bad(),
            "Portable snapshot changed during export");
      return;
    }
    check(existsAs(pages, true), "Missing snapshot page directory");
    descriptors([&](auto length, Bytes value) {
      if (length < inlineLimit) return sink(value);
      const auto id = Hash::fromBytes(value).value();
      const auto bytes = readPage(pagePath(pages, id), id, length);
      sink(asBytes(bytes));
    });
  }
};

std::optional<Image> openImage(const HistoryStore &store, std::uint64_t height,
                               std::uint64_t limit) {
  const auto path = ioPath(store.snapshotPath(height));
  if (!existsAs(path.parent_path().parent_path(), true) ||
      !existsAs(path.parent_path(), true) || !existsAs(path, false)) return std::nullopt;
  limit = std::min(limit, Limits::kMaxSnapshotBytes);
  const auto length = fs::file_size(path);
  check(height && length >= magic.size(), "Invalid local snapshot");
  std::ifstream input(path, std::ios::binary);
  std::array<char, magic.size()> prefix{};
  input.read(prefix.data(), static_cast<std::streamsize>(prefix.size()));
  check(input.good(), "Cannot read snapshot header");
  const std::string_view tag(prefix.data(), prefix.size());
  Image image;
  if (serialization::isObject(serialization::ObjectKind::CONTINUATION_SNAPSHOT, tag)) {
    check(length <= limit, "Portable snapshot exceeds size limit");
    image.size = length;
    input.seekg(0);
    image.legacy = std::move(input);
    return image;
  }
  const auto bound = headerBytes + hashBytes + (limit / minPage + maxFields) *
                     (4 + hashBytes) + maxFields * inlineLimit;
  check(tag == magic && length >= headerBytes + hashBytes && length <= bound,
        "Invalid local snapshot header or size");
  auto &raw = image.manifest;
  raw.resize(static_cast<std::size_t>(length));
  input.seekg(0);
  input.read(raw.data(), static_cast<std::streamsize>(length));
  check(input.good() && input.peek() == std::char_traits<char>::eof() && !input.bad(),
        "Incomplete local snapshot manifest");
  auto bytes = asBytes(raw);
  const auto body = take(bytes, raw.size() - hashBytes);
  check(crypto::taggedHash(manifestTag, body) == Hash::fromBytes(bytes).value(),
        "stored snapshot differs from the local manifest checksum");
  auto header = body;
  check(asText(take(header, magic.size())) == magic && integer(header, 8) == height,
        "Snapshot height differs from its manifest");
  image.size = integer(header, 8);
  check(image.size && image.size <= limit, "Snapshot exceeds portable size limit");
  image.descriptors([](auto, auto) {});
  return image;
}

bool pageName(const fs::path &name) {
  return name.extension() == ".page" && Hash::isCanonicalHex(name.stem().string());
}

// Recognize only the exact suffix generated by AtomicFile, including a
// second retirement if cleanup itself was interrupted on Windows.
bool temporary(std::string_view suffix) {
  if (suffix.empty()) return false;
  while (!suffix.empty()) {
    if (!suffix.starts_with(".tmp.")) return false;
    suffix.remove_prefix(5);
    for (int field = 0; field < 3; ++field) {
      const auto n = suffix.find_first_not_of("0123456789");
      if (!n || suffix.empty()) return false;
      suffix.remove_prefix(std::min(n, suffix.size()));
      if (field < 2) {
        if (!suffix.starts_with('.')) return false;
        suffix.remove_prefix(1);
      }
    }
  }
  return true;
}

// A page is collectible only after the last manifest referencing it has
// disappeared durably. No reference counters can get ahead of the rename.
// The existing pruning journal retries this pass before publishing release.
void sweep(const HistoryStore &store, bool afterRelease) {
  const auto pages = store.snapshotPagesDirectory();
  const auto pending = pages / "publishing";
  const bool interrupted = existsAs(pending, false);
  if (!interrupted && !afterRelease) return;
  std::string target;
  if (interrupted) {
    check(fs::file_size(pending) <= 32, "Invalid snapshot publication marker");
    target = Atomic::readTextFile(pending);
    const auto h = HistoryStore::parseNumberedFileName(target, ".snapshot");
    check(h && *h && target == std::to_string(*h) + ".snapshot",
          "Invalid snapshot publication target");
    const auto path = ioPath(store.snapshotPath(*h));
    (void)existsAs(path, false);
    Atomic::syncParent(path);
  }
  std::set<Hash> live;
  for (const auto &entry : fs::directory_iterator(pages.parent_path())) {
    const auto &path = entry.path();
    const auto height = HistoryStore::parseNumberedFileName(path, ".snapshot");
    if (!height) continue;
    const auto image = openImage(store, *height, Limits::kMaxSnapshotBytes);
    check(image.has_value(), "Snapshot disappeared during page retention");
    if (!image->manifest.empty()) {
      image->descriptors([&](auto length, Bytes value) {
        if (length >= inlineLimit) live.insert(Hash::fromBytes(value).value());
      });
    }
  }
  for (const auto &id : live)
    check(existsAs(pagePath(pages, id), false), "Required snapshot page is missing");
  for (const auto &entry : fs::directory_iterator(pages)) {
    const auto &path = entry.path();
    const auto name = path.filename().string();
    const auto suffix = name.find(".tmp.");
    if (suffix != std::string::npos) {
      const auto original = name.substr(0, suffix);
      if ((!pageName(original) && original != "publishing") ||
          !temporary(std::string_view(name).substr(suffix))) continue;
    } else if (!pageName(path) || live.contains(Hash::parseHex(path.stem().string()))) {
      continue;
    }
    if (existsAs(path, false)) Atomic::removeDurable(ioPath(path));
  }
  // A retry can find the last page already unlinked, even if its writer
  // stopped before syncing the directory. Close that gap before retiring
  // the publication marker or allowing the pruning journal to commit.
  Atomic::syncParent(pending);
  if (interrupted) {
    for (const auto &path : Atomic::listTemporaryWriteFiles(pages.parent_path())) {
      const auto name = path.filename().string();
      if (name.starts_with(target) && temporary(std::string_view(name).substr(target.size())) &&
          existsAs(path, false)) Atomic::removeDurable(ioPath(path));
    }
    Atomic::removeDurable(pending);
  }
}

} // namespace

std::filesystem::path HistoryStore::snapshotPagesDirectory() const {
  return m_directory.checkpointSnapshotsDirectoryPath() / "pages";
}

void HistoryStore::recoverSnapshotPages(bool afterRelease, bool cleanMarkerTemps) const {
  const auto pages = snapshotPagesDirectory();
  if (!existsAs(m_directory.historyDirectoryPath(), true) ||
      !existsAs(pages.parent_path(), true) || !existsAs(pages, true)) return;
  if (!afterRelease && !cleanMarkerTemps && !existsAs(pages / "publishing", false)) return;
  // Bootstrap and backfill may publish outside the runtime's history lock.
  // Serialize their page transactions with any retention pass as well.
  const storage::HistoryWriteLock lock(pages);
  if (cleanMarkerTemps && !afterRelease && !existsAs(pages / "publishing", false)) {
    // A crash while writing or retiring the marker leaves no active
    // transaction. Clean only that marker's private temporaries, without
    // reading any snapshot manifests or interpreting unrelated filenames.
    constexpr std::string_view marker = "publishing";
    for (const auto &entry : fs::directory_iterator(pages)) {
      const auto name = entry.path().filename().string();
      if (name.starts_with(marker) && temporary(std::string_view(name).substr(marker.size())) &&
          existsAs(entry.path(), false))
        Atomic::removeDurable(ioPath(entry.path()));
    }
    return;
  }
  sweep(*this, afterRelease);
}

HistoryWriteResult HistoryStore::saveSnapshot(
    std::uint64_t height, const std::vector<unsigned char> &encoded,
    std::uint64_t maxBytes) const {
  try {
    check(height && !encoded.empty() &&
              encoded.size() <= std::min(maxBytes, Limits::kMaxSnapshotBytes),
          "Invalid snapshot size or height");
    const auto pages = snapshotPagesDirectory();
    const auto target = snapshotPath(height);
    ensureDirectory(m_directory.historyDirectoryPath());
    ensureDirectory(pages.parent_path());
    ensureDirectory(pages);
    const storage::HistoryWriteLock lock(pages);
    sweep(*this, false);
    if (auto existing = openImage(*this, height, Limits::kMaxSnapshotBytes)) {
      bool same = existing->size == encoded.size();
      std::size_t offset = 0;
      existing->stream(pages, [&](Bytes part) {
        if (same && asText(part) != asText(Bytes(encoded).subspan(offset, part.size()))) same = false;
        offset += part.size();
      });
      if (!same) return {HistoryWriteStatus::CONFLICT, "another snapshot exists at this height"};
      return {HistoryWriteStatus::ALREADY_PRESENT, {}};
    }

    std::vector<Bytes> pieces;
    partition(encoded, height, [&](Bytes part) { pieces.push_back(part); });
    const auto pending = pages / "publishing";
    Atomic::writeTextFile(pending, target.filename().string());
    serialization::CanonicalWriter manifest;
    manifest.writeRaw(magic);
    manifest.writeUInt64(height);
    manifest.writeUInt64(encoded.size());
    manifest.writeUInt32(static_cast<std::uint32_t>(pieces.size()));
    for (const auto part : pieces) {
      manifest.writeUInt32(static_cast<std::uint32_t>(part.size()));
      if (part.size() < inlineLimit) {
        manifest.writeRaw(asText(part));
        continue;
      }
      const auto id = crypto::taggedHash(pageTag, part);
      const auto path = pagePath(pages, id);
      if (existsAs(path, false)) {
        check(readPage(path, id, part.size()) == asText(part), "Snapshot page collision");
      } else {
        Atomic::writeTextFile(path, asText(part));
      }
      manifest.writeHash(id);
    }
    manifest.writeHash(crypto::taggedHash(manifestTag, manifest.bytes()));
    // Publish only after all referenced names and their contents are durable.
    Atomic::writeTextFile(target, asText(manifest.bytes()));
    Atomic::removeDurable(pending);
    return {HistoryWriteStatus::WRITTEN, {}};
  } catch (const std::exception &error) {
    return {HistoryWriteStatus::IO_ERROR, error.what()};
  }
}

std::optional<std::uint64_t> HistoryStore::snapshotByteSize(
    std::uint64_t height, std::uint64_t maxBytes) const {
  const auto image = openImage(*this, height, maxBytes);
  if (!image) return std::nullopt;
  return image->size;
}

bool HistoryStore::streamSnapshot(std::uint64_t height, std::uint64_t maxBytes,
                                  const SnapshotSink &sink) const {
  auto image = openImage(*this, height, maxBytes);
  if (!image) return false;
  image->stream(snapshotPagesDirectory(), sink);
  return true;
}

std::optional<std::vector<unsigned char>> HistoryStore::loadSnapshotBytes(
    std::uint64_t height, std::uint64_t maxBytes) const {
  auto image = openImage(*this, height, maxBytes);
  if (!image) return std::nullopt;
  std::vector<unsigned char> result;
  result.reserve(static_cast<std::size_t>(image->size));
  image->stream(snapshotPagesDirectory(), [&](Bytes part) {
    result.insert(result.end(), part.begin(), part.end());
  });
  return result;
}

std::optional<crypto::Hash256> HistoryStore::snapshotDigest(
    std::uint64_t height, std::uint64_t maxBytes, std::uint32_t chunkBytes) const {
  using Tree = serialization::V1MerkleTree;
  check(chunkBytes >= Limits::kMinSnapshotChunkBytes && chunkBytes <= Limits::kMaxSnapshotChunkBytes,
        "Invalid snapshot chunk size");
  auto image = openImage(*this, height, maxBytes);
  if (!image) return std::nullopt;
  const auto count = 1 + (image->size - 1) / chunkBytes;
  check(count <= Tree::kMaxLeaves, "Too many portable snapshot chunks");
  std::vector<Tree::Digest> leaves;
  leaves.reserve(static_cast<std::size_t>(count));
  std::vector<unsigned char> chunk;
  chunk.reserve(chunkBytes);
  const auto flush = [&] {
    leaves.push_back(Tree::leafHash("snapshot-chunk", leaves.size(), chunk));
    chunk.clear();
  };
  image->stream(snapshotPagesDirectory(), [&](Bytes part) {
    while (!part.empty()) {
      const auto next = take(part, std::min(chunkBytes - chunk.size(), part.size()));
      chunk.insert(chunk.end(), next.begin(), next.end());
      if (chunk.size() == chunkBytes) flush();
    }
  });
  if (!chunk.empty()) flush();
  return Hash(Tree::rootFromLeafHashes("snapshot-chunk", leaves));
}

} // namespace nodo::node
