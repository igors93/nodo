#ifndef NODO_PROTECTION_PROTECTION_EVIDENCE_GATE_HPP
#define NODO_PROTECTION_PROTECTION_EVIDENCE_GATE_HPP

#include "protection/ProtectionEvidence.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

/*
 * Admission of successor protection evidence before any accounting
 * (roadmap 2.14, docs/spec/protection-evidence.md#admission-gate).
 *
 * The gate authenticates, binds and deduplicates records against finalized
 * facts. It recomputes summary and credit arithmetic only to refuse
 * inconsistent records and never debits, mints, transfers or counts supply.
 * Settlement stays disabled until roadmap 6.4-6.5, 6.9 and 6.11-6.14 qualify it.
 */
namespace nodo::protection {

namespace ledger {
struct GateTables;
}

inline constexpr bool kProtectionPaymentsEnabled = false;

class PaymentsDisabled : public std::logic_error {
public:
  PaymentsDisabled()
      : std::logic_error("cooperative protection payments are disabled before roadmap "
                         "6.4-6.5, 6.9 and 6.11-6.14") {}
};

enum class Decision : std::uint8_t {
  ACCEPTED = 0,
  DUPLICATE = 1,
  MALFORMED = 2,
  WRONG_NETWORK = 3,
  UNKNOWN_RULES = 4,
  WRONG_PROFILE = 5,
  INACTIVE = 6,
  UNKNOWN_REFERENCE = 7,
  BINDING_MISMATCH = 8,
  STALE = 9,
  OUTSIDE_WINDOW = 10,
  REPLAYED = 11,
  CONFLICT = 12,
  CONSUMED = 13,
  LIMIT = 14,
  PAUSED = 15,
  PREMATURE = 16,
  INCONSISTENT = 17,
  BAD_SIGNATURE = 18
};

std::string_view decisionName(Decision decision);

struct ServicePolicy {
  std::uint8_t service = 0;
  bool enabled = false;
  std::uint32_t weight = 0;
  Bytes32 program;
  Bytes32 generator;
  std::optional<Binding> verifier;
  std::optional<Binding> fallback;
};

struct RulePolicy {
  Bytes32 ruleHash;
  std::uint8_t profile = 1;
  std::uint64_t activation = 0;
  std::uint64_t target = 0;
  std::vector<ServicePolicy> services;
};

struct ValidatorEntry {
  Bytes32 id;
  Bytes32 key;
  std::uint64_t weight = 0;
  Bytes32 operatorId;
};

struct GateContext {
  std::string chainId;
  Bytes32 genesis;
  std::int64_t origin = 0;
  std::vector<RulePolicy> rules;
  std::vector<ValidatorEntry> validators;
};

struct FinalizedHeader {
  Bytes32 id;
  std::int64_t time = 0;
};

// Finalized headers only. Times never decrease with height.
class FinalizedChainView {
public:
  virtual ~FinalizedChainView() = default;
  virtual std::optional<FinalizedHeader> header(std::uint64_t height) const = 0;
};

class ProtectionEvidenceGate {
public:
  ProtectionEvidenceGate(GateContext context, const FinalizedChainView &chain);
  ~ProtectionEvidenceGate();
  ProtectionEvidenceGate(ProtectionEvidenceGate &&) noexcept;
  ProtectionEvidenceGate &operator=(ProtectionEvidenceGate &&) noexcept;
  ProtectionEvidenceGate(const ProtectionEvidenceGate &) = delete;
  ProtectionEvidenceGate &operator=(const ProtectionEvidenceGate &) = delete;

  // Heights must not decrease. A rejected record changes nothing except the
  // transcript. Throws std::invalid_argument for a height without a header.
  Decision apply(std::uint64_t height, std::span<const std::uint8_t> bytes);

  const Bytes32 &transcript() const;
  std::size_t acceptedCount() const;
  Bytes32 contextDigest() const;

  // Versioned, checksummed local snapshot bound to the context digest. It
  // holds the accepted records with their heights and the transcript.
  Bytes snapshot() const;
  // Replays every accepted record and requires each to be accepted again.
  // Throws CodecError for a corrupt, foreign or noncanonical snapshot.
  static ProtectionEvidenceGate restore(GateContext context, const FinalizedChainView &chain,
                                        std::span<const std::uint8_t> snapshot);

  // Accounting is outside roadmap 2.14. Always throws PaymentsDisabled.
  [[noreturn]] static void settle();

  // --- committed state (roadmap 3.21, docs/spec/protection-persistence.md) ---
  // Runs the retirements due at a height that carries no record. Heights
  // must not decrease. Throws std::invalid_argument without a header.
  void advance(std::uint64_t height);
  // Writes the rows changed at the current height into their tables.
  void commit();
  // Root of every committed table, after commit().
  Bytes32 ledgerRoot();
  // The tables, for the isolated successor store.
  ledger::GateTables &tables();
  // Re-reads the transcript and last height after the store replaced the
  // tables with persisted ones.
  void reload();
  // The legacy 2.14 snapshot keeps every accepted record; the store does not.
  void keepJournal(bool keep);
  std::optional<std::uint64_t> lastHeight() const;

  static Bytes32 contextDigest(const GateContext &context);

private:
  struct State;
  std::unique_ptr<State> m_state;
};

} // namespace nodo::protection

#endif
