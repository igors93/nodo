#pragma once

// Append-only pages and A/B manifests shared by the isolated successor
// stores (roadmaps 3.21 and 3.22, docs/spec/protection-persistence.md and
// docs/spec/funding-persistence.md). A store keeps one page file per
// generation; the manifest written last selects the complete version, so
// every table of a ledger becomes visible together or not at all.

#include "CommittedRows.hpp"

#include "ledger/LedgerStore.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::ledger {

// Bytes and domains that keep the stores of different ledgers apart.
struct StoreFormat {
  std::string_view label;          // messages and fault-hook steps
  std::string_view manifestMagic;  // eight bytes
  std::string_view manifestDomain; // manifest checksum
  std::uint16_t checkpointVersion = 0;
  std::string_view checkpointDomain; // checkpoint checksum
};

// The committed state a store persists.
class LedgerState {
public:
  virtual ~LedgerState() = default;
  virtual std::vector<RowsBase *> tables() = 0;
  // Writes every changed row into its tree.
  virtual void commit() = 0;
  // Rebuilds derived caches after the trees were replaced.
  virtual void reload() = 0;
  // The authenticated root of the committed tables.
  virtual Bytes32 root() = 0;
  virtual Bytes32 transcript() const = 0;
  virtual std::optional<std::uint64_t> height() const = 0;
  // Checks the committed state before it is published or used. Throws
  // StoreBlocked.
  virtual void verify() {}
};

class PagedLedger {
public:
  PagedLedger(std::filesystem::path directory, const StoreFormat &format, Bytes32 context,
              LedgerState &state);
  ~PagedLedger();
  PagedLedger(const PagedLedger &) = delete;
  PagedLedger &operator=(const PagedLedger &) = delete;

  // Selects the newest complete manifest, discards later bytes and
  // unreachable generations and verifies the restored state.
  void recover();
  // Rebuilds every table from a checkpoint in an empty directory, requires
  // its root (and the trusted root, when given) and publishes it.
  void restore(std::span<const std::uint8_t> checkpoint, const std::optional<Bytes32> &trusted);
  // Verifies and publishes the committed state as the next version.
  void publish();
  // Writes the live pages into a new generation and retires the old one.
  void compact();
  Bytes exportCheckpoint();

  void require() const;
  void block() { m_blocked = true; }
  bool blocked() const { return m_blocked; }
  const StoreStats &stats() const { return m_stats; }
  std::map<std::string, std::uint64_t> rowCounts();
  const std::filesystem::path &directory() const { return m_directory; }

private:
  struct TableRef;
  struct Manifest;
  struct PageReader;

  std::filesystem::path manifestPath(int slot) const;
  std::filesystem::path pagesPath(std::uint64_t generation) const;
  core::DomainTree::Loader loader(std::uint64_t generation) const;
  std::uint64_t written();
  void refresh(const std::map<std::string, TableRef> &refs);
  std::map<std::string, TableRef> persistAll(const std::shared_ptr<const void> &store,
                                             std::uint64_t start, std::string &buffer);
  void writeManifest(const std::map<std::string, TableRef> &refs, std::uint64_t generation,
                     std::uint64_t end);
  void appendDurable(const std::filesystem::path &path, std::uint64_t at,
                     const std::string &bytes) const;
  std::string encodeManifest(const Manifest &m) const;
  std::optional<Manifest> decodeManifest(std::string_view bytes) const;
  StoreBlocked fail(const std::string &what) const;

  std::filesystem::path m_directory;
  StoreFormat m_format;
  Bytes32 m_context;
  LedgerState &m_state;
  std::uint64_t m_generation = 1;
  std::shared_ptr<const void> m_token = std::make_shared<int>(0);
  std::uint64_t m_pageEnd = 0;
  std::uint64_t m_sequence = 0;
  int m_active = -1; // manifest slot holding the current version
  std::uint64_t m_sinceRefresh = 0;
  std::uint64_t m_publishedWrites = 0;
  bool m_blocked = false;
  StoreStats m_stats;
};

} // namespace nodo::ledger
