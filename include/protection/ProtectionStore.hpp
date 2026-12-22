#ifndef NODO_PROTECTION_PROTECTION_STORE_HPP
#define NODO_PROTECTION_PROTECTION_STORE_HPP

#include "protection/ProtectionEvidenceGate.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

/*
 * Isolated successor storage for pending protection and settlement state
 * (roadmap 3.21, docs/spec/protection-persistence.md).
 *
 * Every committed table of the admission gate, including obligations,
 * fractional carry, paid identities, receipts, pending lots and their
 * indexes, is persisted as immutable pages in one append-only file. A
 * checksummed A/B manifest written last selects the complete version, so
 * receipts, supply, lots, indexes and state become visible together or not
 * at all. No node service, peer message or block producer uses this store,
 * no lot it records is spendable, and payments stay disabled.
 */
namespace nodo::protection {

// An uncertain or damaged publication. Like the 3.6 barrier, nothing more
// is applied or published until the store reopens from a complete version.
class StoreBlocked : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct StoreStats {
  std::uint64_t publications = 0;
  std::uint64_t lastAppendedBytes = 0;
  std::uint64_t maxAppendedBytes = 0;
  std::uint64_t lastDirtyRows = 0;
  std::uint64_t maxDirtyRows = 0;
  std::uint64_t maxDirtyHeight = 0;
  std::uint64_t generation = 0;
  std::uint64_t pageBytes = 0;
};

class ProtectionStore {
public:
  // Opens or creates the store. Recovers the newest complete manifest,
  // discards any later bytes and leftover generations, and verifies the
  // restored root. Throws StoreBlocked for a damaged, foreign or incomplete
  // store.
  static ProtectionStore open(std::filesystem::path directory, GateContext context,
                              const FinalizedChainView &chain);
  // Builds a store from an exported checkpoint in a new directory.
  static ProtectionStore restoreCheckpoint(std::filesystem::path directory, GateContext context,
                                           const FinalizedChainView &chain,
                                           std::span<const std::uint8_t> checkpoint);

  ProtectionStore(ProtectionStore &&) noexcept;
  ProtectionStore &operator=(ProtectionStore &&) noexcept;
  ~ProtectionStore();

  // Applies every record of the next height in order and publishes it.
  // Heights are consecutive once the first is applied.
  std::vector<Decision> applyHeight(std::uint64_t height, const std::vector<Bytes> &records);
  // Applies consecutive heights and publishes them once.
  std::vector<std::vector<Decision>>
  applyBatch(const std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> &heights);
  // Writes the live pages into a new generation, publishes it and retires
  // the previous file.
  void compact();
  // Canonical rows of every table, outstanding obligations included.
  Bytes exportCheckpoint();

  std::optional<std::uint64_t> height() const;
  Bytes32 root();
  const Bytes32 &transcript() const;
  const StoreStats &stats() const;
  bool blocked() const;
  std::map<std::string, std::uint64_t> rowCounts();
  ProtectionEvidenceGate &gate();

private:
  struct Impl;
  explicit ProtectionStore(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> m;
};

} // namespace nodo::protection

#endif
