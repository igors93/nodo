#include "protection/ProtectionStore.hpp"

#include "ProtectionLedgerTables.hpp"

#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <memory>
#include <string_view>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace nodo::protection {
namespace {

using storage::AtomicFile;
using Tree = core::DomainTree;
using Page = Tree::Page;

constexpr std::string_view kManifestMagic = "NODOPMAN";
constexpr std::uint16_t kManifestVersion = 1;
constexpr std::uint16_t kCheckpointVersion = 0x50FE;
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

Bytes32 digest(std::string_view domain, std::string_view data) {
  return crypto::taggedHash(domain, data);
}

class Cursor {
public:
  explicit Cursor(std::string_view data) : m_data(data) {}
  std::string_view take(std::size_t size) {
    if (size > m_data.size() - m_at) {
      throw StoreBlocked("protection store file is truncated");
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
  std::size_t at() const { return m_at; }
  bool done() const { return m_at == m_data.size(); }

private:
  std::string_view m_data;
  std::size_t m_at = 0;
};

struct TableRef {
  Page page;
  std::uint64_t rows = 0;
};

struct Manifest {
  Bytes32 context;
  std::uint64_t sequence = 0;
  std::optional<std::uint64_t> height;
  Bytes32 transcript;
  Bytes32 root;
  std::uint64_t generation = 0;
  std::uint64_t pageEnd = 0;
  std::map<std::string, TableRef> tables;
};

std::string encodeManifest(const Manifest &m) {
  std::string out(kManifestMagic);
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
  appendHash(out, digest("PROT/STORE-MANIFEST", out));
  return out;
}

std::optional<Manifest> decodeManifest(std::string_view bytes) {
  try {
    if (bytes.size() < 32 + kManifestMagic.size() || bytes.size() > kMaxManifestBytes) {
      return std::nullopt;
    }
    const auto body = bytes.substr(0, bytes.size() - 32);
    Cursor tail(bytes.substr(bytes.size() - 32));
    if (digest("PROT/STORE-MANIFEST", body) != tail.hash()) {
      return std::nullopt;
    }
    Cursor c(body);
    if (c.take(kManifestMagic.size()) != kManifestMagic || c.uint(2) != kManifestVersion) {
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

std::filesystem::path pagesPath(const std::filesystem::path &directory, std::uint64_t generation) {
  return directory / ("pages-" + std::to_string(generation) + ".bin");
}

std::uint64_t fileSize(const std::filesystem::path &path) {
  std::error_code error;
  const auto size = std::filesystem::file_size(path, error);
  return error ? 0 : static_cast<std::uint64_t>(size);
}

// Appends at the expected frontier, then flushes the bytes to the device.
void appendDurable(const std::filesystem::path &path, std::uint64_t at, const std::string &bytes) {
  const bool created = !std::filesystem::exists(path);
  const std::unique_ptr<std::FILE, int (*)(std::FILE *)> handle(
      std::fopen(path.string().c_str(), created ? "w+b" : "r+b"), &std::fclose);
  if (!handle) {
    throw std::runtime_error("cannot open protection pages " + path.string());
  }
  std::FILE *file = handle.get();
  if (std::fseek(file, 0, SEEK_END) != 0 || static_cast<std::uint64_t>(std::ftell(file)) != at) {
    throw std::runtime_error("protection page frontier changed");
  }
  if (!bytes.empty() && std::fwrite(bytes.data(), 1, bytes.size(), file) != bytes.size()) {
    throw std::runtime_error("cannot append protection pages");
  }
  AtomicFile::notifyFaultHookForTesting("protection.append", path);
  if (std::fflush(file) != 0) {
    throw std::runtime_error("cannot flush protection pages");
  }
#ifdef _WIN32
  if (_commit(_fileno(file)) != 0) {
#else
  if (::fsync(fileno(file)) != 0) {
#endif
    throw std::runtime_error("cannot sync protection pages");
  }
  AtomicFile::notifyFaultHookForTesting("protection.flush", path);
  if (created) {
    AtomicFile::syncParent(path);
  }
}

// One read handle per page generation, shared by the lazily loaded trees.
struct PageReader {
  std::filesystem::path path;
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
    throw std::runtime_error("protection page is unreadable or truncated in " + path.string());
  }
};

} // namespace

struct ProtectionStore::Impl {
  std::filesystem::path directory;
  GateContext context;
  const FinalizedChainView *chain;
  ProtectionEvidenceGate gate;
  Bytes32 contextDigest;
  std::uint64_t generation = 1;
  std::shared_ptr<const void> token = std::make_shared<int>(0);
  std::uint64_t pageEnd = 0;
  std::uint64_t sequence = 0;
  int active = -1; // manifest slot holding the current version
  std::uint64_t sinceRefresh = 0;
  bool isBlocked = false;
  StoreStats stats;

  Impl(std::filesystem::path dir, GateContext ctx, const FinalizedChainView &view)
      : directory(std::move(dir)), context(ctx), chain(&view), gate(std::move(ctx), view),
        contextDigest(ProtectionEvidenceGate::contextDigest(context)) {
    gate.keepJournal(false);
  }

  std::filesystem::path manifestPath(int slot) const {
    return directory / (slot == 0 ? "manifest-a" : "manifest-b");
  }

  ledger::GateTables &tables() { return gate.tables(); }

  Tree::Loader loader(std::uint64_t gen) const {
    auto reader = std::make_shared<PageReader>();
    reader->path = pagesPath(directory, gen);
    return [reader](const Page &page) { return reader->read(page.offset, page.size); };
  }

  std::uint64_t written() {
    std::uint64_t total = 0;
    for (ledger::RowsBase *table : tables().all()) {
      total += table->written();
    }
    return total;
  }
  std::uint64_t publishedWrites = 0;

  // Replaces every table by its lazily loaded persisted copy.
  void refresh(const std::map<std::string, TableRef> &refs) {
    const auto load = loader(generation);
    for (ledger::RowsBase *table : tables().all()) {
      const auto found = refs.find(table->name());
      if (found == refs.end()) {
        throw StoreBlocked("protection store manifest lacks table " + table->name());
      }
      table->replace(found->second.page.size == 0 ? Tree{}
                                                  : Tree::restore(token, found->second.page, load));
    }
    sinceRefresh = 0;
  }

  std::map<std::string, TableRef> persistAll(const std::shared_ptr<const void> &store,
                                             std::uint64_t start, std::string &buffer) {
    std::map<std::string, TableRef> refs;
    const Tree::Appender append = [&](std::string_view bytes) {
      const Page page{start + buffer.size(), static_cast<std::uint32_t>(bytes.size()),
                      crypto::sha256(bytes)};
      buffer.append(bytes);
      return page;
    };
    for (ledger::RowsBase *table : tables().all()) {
      refs[table->name()] = TableRef{table->tree().persist(store, append),
                                     table->tree().size()};
    }
    return refs;
  }

  void writeManifest(const std::map<std::string, TableRef> &refs, std::uint64_t gen,
                     std::uint64_t end) {
    Manifest m;
    m.context = contextDigest;
    m.sequence = sequence + 1;
    m.height = gate.lastHeight();
    m.transcript = gate.transcript();
    m.root = tables().root();
    m.generation = gen;
    m.pageEnd = end;
    m.tables = refs;
    const int slot = active == 0 ? 1 : 0;
    AtomicFile::writeTextFile(manifestPath(slot), encodeManifest(m));
    sequence = m.sequence;
    active = slot;
  }

  void publish() {
    try {
      gate.commit();
      const std::uint64_t total = written();
      const std::uint64_t dirty = total - publishedWrites;
      publishedWrites = total;
      std::string buffer;
      const auto refs = persistAll(token, pageEnd, buffer);
      appendDurable(pagesPath(directory, generation), pageEnd, buffer);
      writeManifest(refs, generation, pageEnd + buffer.size());
      pageEnd += buffer.size();
      stats.publications += 1;
      stats.lastAppendedBytes = buffer.size();
      stats.maxAppendedBytes = std::max(stats.maxAppendedBytes, stats.lastAppendedBytes);
      stats.lastDirtyRows = dirty;
      if (dirty > stats.maxDirtyRows) {
        stats.maxDirtyRows = dirty;
        stats.maxDirtyHeight = gate.lastHeight().value_or(0);
      }
      stats.generation = generation;
      stats.pageBytes = pageEnd;
      if (++sinceRefresh >= kRefreshEvery) {
        refresh(refs);
      }
    } catch (...) {
      isBlocked = true;
      throw;
    }
  }

  void recover() {
    std::filesystem::create_directories(directory);
    AtomicFile::removeTemporaryWriteFiles(directory);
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
        active = slot;
      }
    }
    std::vector<std::filesystem::path> stray;
    for (const auto &entry : std::filesystem::directory_iterator(directory)) {
      const auto name = entry.path().filename().string();
      if (name.rfind("pages-", 0) == 0) {
        stray.push_back(entry.path());
      }
    }
    if (!best) {
      if (present) {
        throw StoreBlocked("protection store has no complete manifest");
      }
      // Nothing was ever published: pages from an interrupted first
      // publication are unreachable.
      for (const auto &path : stray) {
        AtomicFile::removeDurable(path);
      }
      return;
    }
    if (best->context != contextDigest) {
      throw StoreBlocked("protection store belongs to another context");
    }
    const auto pages = pagesPath(directory, best->generation);
    const std::uint64_t size = fileSize(pages);
    if (best->pageEnd > 0 && (!std::filesystem::exists(pages) || size < best->pageEnd)) {
      throw StoreBlocked("protection store pages are shorter than the manifest");
    }
    if (size > best->pageEnd) {
      std::filesystem::resize_file(pages, best->pageEnd);
      AtomicFile::notifyFaultHookForTesting("protection.truncate", pages);
    }
    for (const auto &path : stray) {
      if (path.filename() != pages.filename()) {
        AtomicFile::removeDurable(path);
      }
    }
    generation = best->generation;
    pageEnd = best->pageEnd;
    sequence = best->sequence;
    refresh(best->tables);
    gate.reload();
    for (ledger::RowsBase *table : tables().all()) {
      if (table->tree().size() != best->tables.at(table->name()).rows) {
        throw StoreBlocked("protection store row count differs from the manifest");
      }
    }
    if (tables().root() != best->root || gate.transcript() != best->transcript ||
        gate.lastHeight() != best->height) {
      throw StoreBlocked("protection store root differs from the manifest");
    }
    stats.generation = generation;
    stats.pageBytes = pageEnd;
  }

  void require() const {
    if (isBlocked) {
      throw StoreBlocked("protection store is blocked until it reopens");
    }
  }
};

ProtectionStore::ProtectionStore(std::unique_ptr<Impl> impl) : m(std::move(impl)) {}
ProtectionStore::ProtectionStore(ProtectionStore &&) noexcept = default;
ProtectionStore &ProtectionStore::operator=(ProtectionStore &&) noexcept = default;
ProtectionStore::~ProtectionStore() = default;

ProtectionStore ProtectionStore::open(std::filesystem::path directory, GateContext context,
                                      const FinalizedChainView &chain) {
  auto impl = std::make_unique<Impl>(std::move(directory), std::move(context), chain);
  impl->recover();
  return ProtectionStore(std::move(impl));
}

ProtectionStore ProtectionStore::restoreCheckpoint(std::filesystem::path directory,
                                                   GateContext context,
                                                   const FinalizedChainView &chain,
                                                   std::span<const std::uint8_t> checkpoint) {
  if (std::filesystem::exists(directory) && !std::filesystem::is_empty(directory)) {
    throw std::invalid_argument("a checkpoint is restored into a new directory");
  }
  auto impl = std::make_unique<Impl>(std::move(directory), std::move(context), chain);
  std::filesystem::create_directories(impl->directory);
  const std::string_view bytes(reinterpret_cast<const char *>(checkpoint.data()),
                               checkpoint.size());
  if (bytes.size() < 8 + 32) {
    throw StoreBlocked("protection checkpoint is truncated");
  }
  const auto body = bytes.substr(0, bytes.size() - 32);
  Cursor tail(bytes.substr(bytes.size() - 32));
  if (digest("PROT/STORE-CHECKPOINT", body) != tail.hash()) {
    throw StoreBlocked("protection checkpoint checksum");
  }
  Cursor c(body);
  if (c.take(4) != "NODO" || c.uint(2) != kCheckpointVersion || c.uint(2) != kCheckpointFormat) {
    throw StoreBlocked("protection checkpoint prefix");
  }
  if (c.hash() != impl->contextDigest) {
    throw StoreBlocked("protection checkpoint belongs to another context");
  }
  const auto hasHeight = c.uint(1);
  const auto height = c.uint(8);
  const Bytes32 transcript = c.hash();
  const Bytes32 root = c.hash();
  const auto count = c.uint(4);
  auto all = impl->tables().all();
  if (count != all.size()) {
    throw StoreBlocked("protection checkpoint table count");
  }
  std::map<std::string, ledger::RowsBase *> byName;
  for (ledger::RowsBase *table : all) {
    byName[table->name()] = table;
  }
  std::string previousName;
  for (std::uint64_t index = 0; index < count; ++index) {
    const std::string name = c.text();
    if (index > 0 && name <= previousName) {
      throw StoreBlocked("protection checkpoint table order");
    }
    previousName = name;
    const auto found = byName.find(name);
    if (found == byName.end()) {
      throw StoreBlocked("protection checkpoint names an unknown table");
    }
    const auto rows = c.uint(8);
    Tree tree;
    std::string previousKey;
    for (std::uint64_t row = 0; row < rows; ++row) {
      std::string key = c.text();
      std::string value = c.text();
      if (row > 0 && key <= previousKey) {
        throw StoreBlocked("protection checkpoint row order");
      }
      previousKey = key;
      tree.set(std::move(key), std::move(value));
    }
    found->second->replace(std::move(tree));
  }
  if (!c.done()) {
    throw StoreBlocked("protection checkpoint has trailing bytes");
  }
  impl->gate.reload();
  if (impl->tables().root() != root || impl->gate.transcript() != transcript ||
      impl->gate.lastHeight() !=
          (hasHeight ? std::optional<std::uint64_t>(height) : std::nullopt)) {
    throw StoreBlocked("protection checkpoint root differs");
  }
  impl->publish();
  return ProtectionStore(std::move(impl));
}

std::vector<Decision> ProtectionStore::applyHeight(std::uint64_t height,
                                                   const std::vector<Bytes> &records) {
  return applyBatch({{height, records}}).front();
}

std::vector<std::vector<Decision>> ProtectionStore::applyBatch(
    const std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> &heights) {
  m->require();
  auto expected = m->gate.lastHeight();
  for (const auto &entry : heights) {
    if (expected && entry.first != *expected + 1) {
      throw std::invalid_argument("protection store heights are consecutive");
    }
    expected = entry.first;
  }
  std::vector<std::vector<Decision>> decisions;
  try {
    for (const auto &[height, records] : heights) {
      std::vector<Decision> codes;
      if (records.empty()) {
        m->gate.advance(height);
      }
      for (const Bytes &record : records) {
        codes.push_back(m->gate.apply(height, record));
      }
      decisions.push_back(std::move(codes));
    }
  } catch (...) {
    m->isBlocked = true;
    throw;
  }
  m->publish();
  return decisions;
}

void ProtectionStore::compact() {
  m->require();
  try {
    m->gate.commit();
    const std::uint64_t next = m->generation + 1;
    auto token = std::make_shared<int>(0);
    std::string buffer;
    const auto refs = m->persistAll(token, 0, buffer);
    appendDurable(pagesPath(m->directory, next), 0, buffer);
    m->writeManifest(refs, next, buffer.size());
    const auto previous = pagesPath(m->directory, m->generation);
    m->generation = next;
    m->token = token;
    m->pageEnd = buffer.size();
    m->refresh(refs);
    AtomicFile::removeDurable(previous);
    m->stats.generation = m->generation;
    m->stats.pageBytes = m->pageEnd;
  } catch (...) {
    m->isBlocked = true;
    throw;
  }
}

Bytes ProtectionStore::exportCheckpoint() {
  m->require();
  m->gate.commit();
  std::string out = "NODO";
  appendUint(out, kCheckpointVersion, 2);
  appendUint(out, kCheckpointFormat, 2);
  appendHash(out, m->contextDigest);
  const auto height = m->gate.lastHeight();
  out.push_back(height ? 1 : 0);
  appendUint(out, height.value_or(0), 8);
  appendHash(out, m->gate.transcript());
  appendHash(out, m->tables().root());
  auto all = m->tables().all();
  std::sort(all.begin(), all.end(),
            [](const auto *a, const auto *b) { return a->name() < b->name(); });
  appendUint(out, all.size(), 4);
  for (ledger::RowsBase *table : all) {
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
  appendHash(out, digest("PROT/STORE-CHECKPOINT", out));
  return Bytes(out.begin(), out.end());
}

std::optional<std::uint64_t> ProtectionStore::height() const { return m->gate.lastHeight(); }

Bytes32 ProtectionStore::root() {
  m->gate.commit();
  return m->tables().root();
}

const Bytes32 &ProtectionStore::transcript() const { return m->gate.transcript(); }

const StoreStats &ProtectionStore::stats() const { return m->stats; }

bool ProtectionStore::blocked() const { return m->isBlocked; }

std::map<std::string, std::uint64_t> ProtectionStore::rowCounts() {
  m->gate.commit();
  std::map<std::string, std::uint64_t> counts;
  for (ledger::RowsBase *table : m->tables().all()) {
    counts[table->name()] = table->tree().size();
  }
  return counts;
}

ProtectionEvidenceGate &ProtectionStore::gate() { return m->gate; }

} // namespace nodo::protection
