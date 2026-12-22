#ifndef NODO_FUNDING_FUNDING_STORE_HPP
#define NODO_FUNDING_FUNDING_STORE_HPP

#include "funding/FundingVerifier.hpp"
#include "ledger/LedgerStore.hpp"
#include "protection/ProtectionEvidenceGate.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

/*
 * Isolated successor storage for the restricted principal and the annual
 * funding obligations (roadmap 3.22, docs/spec/funding-persistence.md).
 *
 * One store holds the committed tables of the 2.15 funding books and of the
 * 3.21 protection gate. Each publication appends the changed rows of both
 * to one page file and writes one checksummed A/B manifest last, so credits,
 * burns, receipts, fractional carry, supply counters and lock state become
 * visible together or not at all. Before any publication, and before any
 * record after opening or restoring, the books must pass their consistency
 * check: a missing lock or forged clock or installment progress blocks the
 * store. No node service, peer message, block producer or signer opens
 * this store, no lot it records is spendable and payments stay disabled
 * until roadmap 6.12-6.14.
 */
namespace nodo::funding {

using StoreBlocked = ::nodo::ledger::StoreBlocked;
using StoreStats = ::nodo::ledger::StoreStats;

struct FundingContext {
  Bytes genesis;
  GenesisPins pins;
  // The authenticated continuation the books start from, or the genesis.
  std::optional<Checkpoint> base;
  // Rule activations after genesis. Activations at or below the store's
  // height must equal those it already reached.
  std::vector<RuleActivation> upgrades;
  protection::GateContext protection;
};

// The records one finalized height carries, protection records first.
struct HeightRecords {
  std::uint64_t height = 0;
  std::vector<Bytes> protection;
  std::vector<Bytes> funding;
};

struct HeightDecisions {
  std::vector<protection::Decision> protection;
  std::vector<Decision> funding;
};

class FundingStore {
public:
  // Opens or creates the store, recovering the newest complete manifest.
  // Throws StoreBlocked for a damaged, foreign, incomplete or inconsistent
  // store.
  static FundingStore open(std::filesystem::path directory, FundingContext context,
                           const protection::FinalizedChainView &chain,
                           const HeaderView &headers);
  // Builds a store in a new directory from an exported checkpoint whose
  // root equals the independently authenticated root.
  static FundingStore restoreCheckpoint(std::filesystem::path directory, FundingContext context,
                                        const protection::FinalizedChainView &chain,
                                        const HeaderView &headers,
                                        std::span<const std::uint8_t> checkpoint,
                                        const Bytes32 &trustedRoot);

  FundingStore(FundingStore &&) noexcept;
  FundingStore &operator=(FundingStore &&) noexcept;
  ~FundingStore();

  // Applies the next height and publishes it.
  HeightDecisions applyHeight(const HeightRecords &records);
  // Applies consecutive heights and publishes them once.
  std::vector<HeightDecisions> applyBatch(const std::vector<HeightRecords> &heights);
  // Writes the live pages into a new generation and retires the old one.
  void compact();
  // Canonical rows of every table of both ledgers.
  Bytes exportCheckpoint();

  std::optional<std::uint64_t> height() const;
  // H("FUND/STORE-ROOT", protection ledger root || funding ledger root).
  Bytes32 root();
  Bytes32 transcript() const;
  const StoreStats &stats() const;
  bool blocked() const;
  std::map<std::string, std::uint64_t> rowCounts();
  FundingBooks &books();
  protection::ProtectionEvidenceGate &gate();

private:
  struct Impl;
  explicit FundingStore(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> m;
};

} // namespace nodo::funding

#endif
