#include "PagedLedger.hpp"

#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace nodo::ledger {
namespace {

using storage::AtomicFile;
using Tree = core::DomainTree;
using Page = Tree::Page;

constexpr std::uint16_t kManifestVersion = 1;
constexpr std::uint16_t kCheckpointFormat = 1;
constexpr std::uint64_t kRefreshEvery = 64;
constexpr std::size_t kMaxManifestBytes = 1U << 20;

void appendUint(std::string &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<char>(static_cast<std::uint8_t>(value >> (8 * index))));
  }
}

void appendHash(std::string &out, const Bytes32 &value) {
  out.append(reinterpret_cast<const char *>(value.data()), 32);
}

void appendText(std::string &out, std::string_view value) {
  appendUint(out, value.size(), 4);
  out.append(value);
}

class Cursor {
public:
  Cursor(std::string_view data, std::string_view label) : m_data(data), m_label(label) {}
  std::string_view take(std::size_t size) {
    if (size > m_data.size() - m_at) {
      throw StoreBlocked(std::string(m_label) + " store file is truncated");
    }
    const auto part = m_data.substr(m_at, size);
    m_at += size;
    return part;
  }
  std::uint64_t uint(std::size_t width) {
    std::uint64_t value = 0;
    for (const char c : take(width)) {
      value = (value << 8) | static_cast<std::uint8_t>(c);
    }
    return value;
  }
  Bytes32 hash() {
    const auto part = take(32);
    return *Bytes32::fromBytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(part.data()), part.size()));
  }
  std::string text() { return std::string(take(static_cast<std::size_t>(uint(4)))); }
  bool done() const { return m_at == m_data.size(); }

private:
  std::string_view m_data;
  std::string_view m_label;
  std::size_t m_at = 0;
};

std::uint64_t fileSize(const std::filesystem::path &path) {
  std::error_code error;
  const auto size = std::filesystem::file_size(path, error);
  return error ? 0 : static_cast<std::uint64_t>(size);
}

} // namespace

struct PagedLedger::TableRef {
  Page page;
  std::uint64_t rows = 0;
};

struct PagedLedger::Manifest {
  Bytes32 context;
  std::uint64_t sequence = 0;
  std::optional<std::uint64_t> height;
  Bytes32 transcript;
  Bytes32 root;
  std::uint64_t generation = 0;
  std::uint64_t pageEnd = 0;
  std::map<std::string, TableRef> tables;
};

// One read handle per page generation, shared by the lazily loaded trees.
struct PagedLedger::PageReader {
  std::filesystem::path path;
  std::string label;
  std::ifstream input;

  std::string read(std::uint64_t offset, std::uint32_t size) {
    for (int attempt = 0; attempt < 2; ++attempt) {
      if (!input.is_open()) {
        input.open(path, std::ios::binary);
      }
      input.clear();
      input.seekg(static_cast<std::streamoff>(offset));
      std::string bytes(size, '\0');
      input.read(bytes.data(), size);
      if (input && static_cast<std::uint32_t>(input.gcount()) == size) {
        return bytes;
      }
      input.close();
    }
    throw std::runtime_error(label + " page is unreadable or truncated in " + path.string());
  }
};

PagedLedger::PagedLedger(std::filesystem::path directory, const StoreFormat &format,
                         Bytes32 context, LedgerState &state)
    : m_directory(std::move(directory)), m_format(format), m_context(context), m_state(state) {}

PagedLedger::~PagedLedger() = default;

StoreBlocked PagedLedger::fail(const std::string &what) const {
  return StoreBlocked(std::string(m_format.label) + " " + what);
}

std::filesystem::path PagedLedger::manifestPath(int slot) const {
  return m_directory / (slot == 0 ? "manifest-a" : "manifest-b");
}

std::filesystem::path PagedLedger::pagesPath(std::uint64_t generation) const {
  return m_directory / ("pages-" + std::to_string(generation) + ".bin");
}

std::string PagedLedger::encodeManifest(const Manifest &m) const {
  std::string out(m_format.manifestMagic);
  appendUint(out, kManifestVersion, 2);
  appendHash(out, m.context);
  appendUint(out, m.sequence, 8);
  out.push_back(m.height ? 1 : 0);
  appendUint(out, m.height.value_or(0), 8);
  appendHash(out, m.transcript);
  appendHash(out, m.root);
  appendUint(out, m.generation, 8);
  appendUint(out, m.pageEnd, 8);
  appendUint(out, m.tables.size(), 4);
  for (const auto &[name, table] : m.tables) {
    appendText(out, name);
    appendUint(out, table.page.offset, 8);
    appendUint(out, table.page.size, 4);
    appendHash(out, table.page.digest);
    appendUint(out, table.rows, 8);
  }
  appendHash(out, crypto::taggedHash(m_format.manifestDomain, out));
  return out;
}

std::optional<PagedLedger::Manifest> PagedLedger::decodeManifest(std::string_view bytes) const {
  const auto &magic = m_format.manifestMagic;
  try {
    if (bytes.size() < 32 + magic.size() || bytes.size() > kMaxManifestBytes) {
      return std::nullopt;
    }
    const auto body = bytes.substr(0, bytes.size() - 32);
    Cursor tail(bytes.substr(bytes.size() - 32), m_format.label);
    if (crypto::taggedHash(m_format.manifestDomain, body) != tail.hash()) {
      return std::nullopt;
    }
    Cursor c(body, m_format.label);
    if (c.take(magic.size()) != magic || c.uint(2) != kManifestVersion) {
      return std::nullopt;
    }
    Manifest m;
    m.context = c.hash();
    m.sequence = c.uint(8);
    const auto hasHeight = c.uint(1);
    const auto height = c.uint(8);
    if (hasHeight > 1 || (hasHeight == 0 && height != 0)) {
      return std::nullopt;
    }
    if (hasHeight) {
      m.height = height;
    }
    m.transcript = c.hash();
    m.root = c.hash();
    m.generation = c.uint(8);
    m.pageEnd = c.uint(8);
    const auto count = c.uint(4);
    for (std::uint64_t index = 0; index < count; ++index) {
      std::string name = c.text();
      TableRef table;
      table.page.offset = c.uint(8);
      table.page.size = static_cast<std::uint32_t>(c.uint(4));
      table.page.digest = c.hash();
      table.rows = c.uint(8);
      if ((table.page.size == 0) != table.page.digest.isZero() ||
          (table.page.size == 0 && table.page.offset != 0) ||
          table.page.offset > m.pageEnd || table.page.size > m.pageEnd - table.page.offset ||
          (!m.tables.empty() && m.tables.rbegin()->first >= name)) {
        return std::nullopt;
      }
      m.tables.emplace(std::move(name), table);
    }
    if (!c.done() || m.generation == 0) {
      return std::nullopt;
    }
    return m;
  } catch (const StoreBlocked &) {
    return std::nullopt;
  }
}

// Appends at the expected frontier, then flushes the bytes to the device.
void PagedLedger::appendDurable(const std::filesystem::path &path, std::uint64_t at,
                                const std::string &bytes) const {
  const std::string label(m_format.label);
  const bool created = !std::filesystem::exists(path);
  const std::unique_ptr<std::FILE, int (*)(std::FILE *)> handle(
      std::fopen(path.string().c_str(), created ? "w+b" : "r+b"), &std::fclose);
  if (!handle) {
    throw std::runtime_error("cannot open " + label + " pages " + path.string());
  }
  std::FILE *file = handle.get();
  if (std::fseek(file, 0, SEEK_END) != 0 || static_cast<std::uint64_t>(std::ftell(file)) != at) {
    throw std::runtime_error(label + " page frontier changed");
  }
  if (!bytes.empty() && std::fwrite(bytes.data(), 1, bytes.size(), file) != bytes.size()) {
    throw std::runtime_error("cannot append " + label + " pages");
  }
  AtomicFile::notifyFaultHookForTesting(label + ".append", path);
  if (std::fflush(file) != 0) {
    throw std::runtime_error("cannot flush " + label + " pages");
  }
#ifdef _WIN32
  if (_commit(_fileno(file)) != 0) {
#else
  if (::fsync(fileno(file)) != 0) {
#endif
    throw std::runtime_error("cannot sync " + label + " pages");
  }
  AtomicFile::notifyFaultHookForTesting(label + ".flush", path);
  if (created) {
    AtomicFile::syncParent(path);
  }
}

Tree::Loader PagedLedger::loader(std::uint64_t generation) const {
  auto reader = std::make_shared<PageReader>();
  reader->path = pagesPath(generation);
  reader->label = std::string(m_format.label);
  return [reader](const Page &page) { return reader->read(page.offset, page.size); };
}

std::uint64_t PagedLedger::written() {
  std::uint64_t total = 0;
  for (RowsBase *table : m_state.tables()) {
    total += table->written();
  }
  return total;
}

// Replaces every table by its lazily loaded persisted copy.
void PagedLedger::refresh(const std::map<std::string, TableRef> &refs) {
  const auto load = loader(m_generation);
  for (RowsBase *table : m_state.tables()) {
    const auto found = refs.find(table->name());
    if (found == refs.end()) {
      throw fail("store manifest lacks table " + table->name());
    }
    table->replace(found->second.page.size == 0
                       ? Tree{}
                       : Tree::restore(m_token, found->second.page, load));
  }
  m_sinceRefresh = 0;
}

std::map<std::string, PagedLedger::TableRef>
PagedLedger::persistAll(const std::shared_ptr<const void> &store, std::uint64_t start,
                        std::string &buffer) {
  std::map<std::string, TableRef> refs;
  const Tree::Appender append = [&](std::string_view bytes) {
    const Page page{start + buffer.size(), static_cast<std::uint32_t>(bytes.size()),
                    crypto::sha256(bytes)};
    buffer.append(bytes);
    return page;
  };
  for (RowsBase *table : m_state.tables()) {
    if (!refs.emplace(table->name(), TableRef{table->tree().persist(store, append),
                                              table->tree().size()})
             .second) {
      throw std::logic_error(std::string(m_format.label) + " store names a table twice");
    }
  }
  return refs;
}

void PagedLedger::writeManifest(const std::map<std::string, TableRef> &refs,
                                std::uint64_t generation, std::uint64_t end) {
  Manifest m;
  m.context = m_context;
  m.sequence = m_sequence + 1;
  m.height = m_state.height();
  m.transcript = m_state.transcript();
  m.root = m_state.root();
  m.generation = generation;
  m.pageEnd = end;
  m.tables = refs;
  const int slot = m_active == 0 ? 1 : 0;
  AtomicFile::writeTextFile(manifestPath(slot), encodeManifest(m));
  m_sequence = m.sequence;
  m_active = slot;
}

void PagedLedger::publish() {
  try {
    m_state.commit();
    m_state.verify();
    const std::uint64_t total = written();
    const std::uint64_t dirty = total - m_publishedWrites;
    m_publishedWrites = total;
    std::string buffer;
    const auto refs = persistAll(m_token, m_pageEnd, buffer);
    appendDurable(pagesPath(m_generation), m_pageEnd, buffer);
    writeManifest(refs, m_generation, m_pageEnd + buffer.size());
    m_pageEnd += buffer.size();
    m_stats.publications += 1;
    m_stats.lastAppendedBytes = buffer.size();
    m_stats.maxAppendedBytes = std::max(m_stats.maxAppendedBytes, m_stats.lastAppendedBytes);
    m_stats.lastDirtyRows = dirty;
    if (dirty > m_stats.maxDirtyRows) {
      m_stats.maxDirtyRows = dirty;
      m_stats.maxDirtyHeight = m_state.height().value_or(0);
    }
    m_stats.generation = m_generation;
    m_stats.pageBytes = m_pageEnd;
    if (++m_sinceRefresh >= kRefreshEvery) {
      refresh(refs);
    }
  } catch (...) {
    m_blocked = true;
    throw;
  }
}

void PagedLedger::recover() {
  std::filesystem::create_directories(m_directory);
  AtomicFile::removeTemporaryWriteFiles(m_directory);
  std::optional<Manifest> best;
  bool present = false;
  for (int slot = 0; slot < 2; ++slot) {
    const auto path = manifestPath(slot);
    if (!std::filesystem::exists(path)) {
      continue;
    }
    present = true;
    const auto decoded = decodeManifest(AtomicFile::readTextFile(path));
    if (decoded && (!best || decoded->sequence > best->sequence)) {
      best = decoded;
      m_active = slot;
    }
  }
  std::vector<std::filesystem::path> stray;
  for (const auto &entry : std::filesystem::directory_iterator(m_directory)) {
    const auto name = entry.path().filename().string();
    if (name.rfind("pages-", 0) == 0) {
      stray.push_back(entry.path());
    }
  }
  if (!best) {
    if (present) {
      throw fail("store has no complete manifest");
    }
    // Nothing was ever published: pages from an interrupted first
    // publication are unreachable.
    for (const auto &path : stray) {
      AtomicFile::removeDurable(path);
    }
    return;
  }
  if (best->context != m_context) {
    throw fail("store belongs to another context");
  }
  const auto pages = pagesPath(best->generation);
  const std::uint64_t size = fileSize(pages);
  if (best->pageEnd > 0 && (!std::filesystem::exists(pages) || size < best->pageEnd)) {
    throw fail("store pages are shorter than the manifest");
  }
  if (size > best->pageEnd) {
    std::filesystem::resize_file(pages, best->pageEnd);
    AtomicFile::notifyFaultHookForTesting(std::string(m_format.label) + ".truncate", pages);
  }
  for (const auto &path : stray) {
    if (path.filename() != pages.filename()) {
      AtomicFile::removeDurable(path);
    }
  }
  m_generation = best->generation;
  m_pageEnd = best->pageEnd;
  m_sequence = best->sequence;
  refresh(best->tables);
  m_state.reload();
  for (RowsBase *table : m_state.tables()) {
    if (table->tree().size() != best->tables.at(table->name()).rows) {
      throw fail("store row count differs from the manifest");
    }
  }
  if (best->tables.size() != m_state.tables().size()) {
    throw fail("store manifest names an unknown table");
  }
  if (m_state.root() != best->root || m_state.transcript() != best->transcript ||
      m_state.height() != best->height) {
    throw fail("store root differs from the manifest");
  }
  m_state.verify();
  m_stats.generation = m_generation;
  m_stats.pageBytes = m_pageEnd;
}

void PagedLedger::restore(std::span<const std::uint8_t> checkpoint,
                          const std::optional<Bytes32> &trusted) {
  if (std::filesystem::exists(m_directory) && !std::filesystem::is_empty(m_directory)) {
    throw std::invalid_argument("a checkpoint is restored into a new directory");
  }
  std::filesystem::create_directories(m_directory);
  const std::string_view bytes(reinterpret_cast<const char *>(checkpoint.data()),
                               checkpoint.size());
  if (bytes.size() < 8 + 32) {
    throw fail("checkpoint is truncated");
  }
  const auto body = bytes.substr(0, bytes.size() - 32);
  Cursor tail(bytes.substr(bytes.size() - 32), m_format.label);
  if (crypto::taggedHash(m_format.checkpointDomain, body) != tail.hash()) {
    throw fail("checkpoint checksum");
  }
  Cursor c(body, m_format.label);
  if (c.take(4) != "NODO" || c.uint(2) != m_format.checkpointVersion ||
      c.uint(2) != kCheckpointFormat) {
    throw fail("checkpoint prefix");
  }
  if (c.hash() != m_context) {
    throw fail("checkpoint belongs to another context");
  }
  const auto hasHeight = c.uint(1);
  const auto height = c.uint(8);
  const Bytes32 transcript = c.hash();
  const Bytes32 root = c.hash();
  if (trusted && *trusted != root) {
    throw fail("checkpoint root differs from the trusted root");
  }
  const auto count = c.uint(4);
  auto all = m_state.tables();
  if (count != all.size()) {
    throw fail("checkpoint table count");
  }
  std::map<std::string, RowsBase *> byName;
  for (RowsBase *table : all) {
    byName[table->name()] = table;
  }
  std::string previousName;
  for (std::uint64_t index = 0; index < count; ++index) {
    const std::string name = c.text();
    if (index > 0 && name <= previousName) {
      throw fail("checkpoint table order");
    }
    previousName = name;
    const auto found = byName.find(name);
    if (found == byName.end()) {
      throw fail("checkpoint names an unknown table");
    }
    const auto rows = c.uint(8);
    Tree tree;
    std::string previousKey;
    for (std::uint64_t row = 0; row < rows; ++row) {
      std::string key = c.text();
      std::string value = c.text();
      if (row > 0 && key <= previousKey) {
        throw fail("checkpoint row order");
      }
      previousKey = key;
      tree.set(std::move(key), std::move(value));
    }
    found->second->replace(std::move(tree));
  }
  if (!c.done() || hasHeight > 1) {
    throw fail("checkpoint has trailing bytes");
  }
  m_state.reload();
  if (m_state.root() != root || m_state.transcript() != transcript ||
      m_state.height() != (hasHeight ? std::optional<std::uint64_t>(height) : std::nullopt)) {
    throw fail("checkpoint root differs");
  }
  m_state.verify();
  publish();
}

void PagedLedger::require() const {
  if (m_blocked) {
    throw fail("store is blocked until it reopens");
  }
}

void PagedLedger::compact() {
  require();
  try {
    m_state.commit();
    const std::uint64_t next = m_generation + 1;
    auto token = std::make_shared<int>(0);
    std::string buffer;
    const auto refs = persistAll(token, 0, buffer);
    appendDurable(pagesPath(next), 0, buffer);
    writeManifest(refs, next, buffer.size());
    const auto previous = pagesPath(m_generation);
    m_generation = next;
    m_token = token;
    m_pageEnd = buffer.size();
    refresh(refs);
    AtomicFile::removeDurable(previous);
    m_stats.generation = m_generation;
    m_stats.pageBytes = m_pageEnd;
  } catch (...) {
    m_blocked = true;
    throw;
  }
}

Bytes PagedLedger::exportCheckpoint() {
  require();
  m_state.commit();
  std::string out = "NODO";
  appendUint(out, m_format.checkpointVersion, 2);
  appendUint(out, kCheckpointFormat, 2);
  appendHash(out, m_context);
  const auto height = m_state.height();
  out.push_back(height ? 1 : 0);
  appendUint(out, height.value_or(0), 8);
  appendHash(out, m_state.transcript());
  appendHash(out, m_state.root());
  auto all = m_state.tables();
  std::sort(all.begin(), all.end(),
            [](const auto *a, const auto *b) { return a->name() < b->name(); });
  appendUint(out, all.size(), 4);
  for (RowsBase *table : all) {
    std::vector<std::pair<std::string, std::string>> rows;
    table->tree().forEach(
        [&](const std::string &key, const std::string &value) { rows.emplace_back(key, value); });
    std::sort(rows.begin(), rows.end());
    appendText(out, table->name());
    appendUint(out, rows.size(), 8);
    for (const auto &[key, value] : rows) {
      appendText(out, key);
      appendText(out, value);
    }
  }
  appendHash(out, crypto::taggedHash(m_format.checkpointDomain, out));
  return Bytes(out.begin(), out.end());
}

std::map<std::string, std::uint64_t> PagedLedger::rowCounts() {
  m_state.commit();
  std::map<std::string, std::uint64_t> counts;
  for (RowsBase *table : m_state.tables()) {
    counts[table->name()] = table->tree().size();
  }
  return counts;
}

} // namespace nodo::ledger
