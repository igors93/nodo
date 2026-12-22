#ifndef NODO_FUNDING_FUNDING_VERIFIER_HPP
#define NODO_FUNDING_FUNDING_VERIFIER_HPP

#include "funding/FundingEvidence.hpp"

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/*
 * Genesis verification and funding books of roadmap 2.15
 * (docs/spec/funding-evidence.md).
 *
 * The genesis verifier checks a GENESIS record against pins published
 * independently of its author. The books admit post-genesis records in order
 * and refuse every other record without effect. Since roadmap 3.22
 * (docs/spec/funding-persistence.md) every book entry is a committed row, so
 * FundingStore can persist the books atomically. Both serve tests only. No
 * accepted record moves spendable funds, mints or grants authority:
 * kFundingPaymentsEnabled stays false until roadmap 6.12-6.14.
 */
namespace nodo::funding {

inline constexpr bool kFundingPaymentsEnabled = false;

enum class Decision : std::uint8_t {
  ACCEPTED = 0,
  DUPLICATE = 1,
  MALFORMED = 2,
  WRONG_NETWORK = 3,
  SUBSTITUTED = 4,
  UNPINNED = 5,
  BAD_SIGNATURE = 6,
  UNBOUND = 7,
  UNAPPROVED = 8,
  TEST_KEY = 9,
  ALIASED = 10,
  UNKNOWN_REFERENCE = 11,
  PREMATURE = 12,
  REPLAYED = 13,
  CONFLICT = 14,
  INCONSISTENT = 15
};

std::string_view decisionName(Decision decision);

// Published independently of the genesis author.
struct GenesisPins {
  std::string chainId;
  std::int64_t genesisTime = 0;
  Bytes32 ruleHash;
  Bytes32 manifestDigest;
  Bytes32 creatorKey;
  // Approved owner keys with their control entities, and the creator's.
  std::vector<std::pair<Bytes32, Bytes32>> review;
  Bytes32 creatorControl;
  std::vector<Bytes32> testKeys;
};

struct GenesisCheck {
  Decision decision = Decision::MALFORMED;
  std::optional<Genesis> genesis;
  Bytes32 id;
};

GenesisCheck verifyGenesis(std::span<const std::uint8_t> bytes, const GenesisPins &pins);

// Frozen active weight and set root of one epoch.
struct EpochWeight {
  std::uint64_t weight = 0;
  Bytes32 root;
};

// Authenticated headers of the successor chain.
class HeaderView {
public:
  virtual ~HeaderView() = default;
  virtual std::optional<std::int64_t> time(std::uint64_t height) const = 0;
  virtual std::optional<EpochWeight> epoch(std::uint64_t epoch) const = 0;
};

struct FoundingState {
  std::uint64_t withdrawn = 0;
  std::uint64_t slashed = 0;
  std::uint64_t sequence = 0;
};

// An authenticated continuation of the books. `minted` is the issuance
// accepted before it; burns are the founding slashes.
struct Checkpoint {
  Bytes clock;
  std::uint64_t protectionReserve = 0;
  std::uint64_t validatorReserve = 0;
  std::map<Bytes32, FoundingState> lots;
  std::uint64_t minted = 0;
};

// A rule hash that replaces the previous one from an activation height on.
struct RuleActivation {
  Bytes32 rule;
  std::uint64_t height = 0;
  bool operator==(const RuleActivation &) const = default;
};

// Live supply split into restricted and liquid principal.
struct SupplyTotals {
  std::uint64_t supply = 0;
  std::uint64_t restricted = 0;
  std::uint64_t liquid = 0;
  std::uint64_t minted = 0;
  std::uint64_t burned = 0;
};

namespace ledger {
struct BooksTables;
struct BooksState;
}

class FundingBooks {
public:
  // Throws std::invalid_argument unless the genesis verifies under the pins,
  // the checkpoint, if any, belongs to it and the activations ascend above
  // height zero.
  FundingBooks(std::span<const std::uint8_t> genesis, const GenesisPins &pins,
               const HeaderView &headers, const std::optional<Checkpoint> &checkpoint,
               std::vector<RuleActivation> upgrades = {});
  ~FundingBooks();
  FundingBooks(FundingBooks &&) noexcept;
  FundingBooks &operator=(FundingBooks &&) = delete;
  FundingBooks(const FundingBooks &) = delete;
  FundingBooks &operator=(const FundingBooks &) = delete;

  // The 2.15 decision of a record in order.
  Decision apply(std::span<const std::uint8_t> bytes);
  // The decision of a record carried at a block height (roadmap 3.22): the
  // rule of that height applies and the record's own height must equal it.
  // Heights never decrease.
  Decision apply(std::uint64_t height, std::span<const std::uint8_t> bytes);
  // Reaches a height without records.
  void advance(std::uint64_t height);

  const Bytes32 &transcript() const { return m_transcript; }
  const Bytes32 &genesisId() const { return m_genesis; }
  std::uint16_t paid() const;
  std::uint64_t reserve(std::uint8_t category) const;
  FoundingState founding(const Bytes32 &lot) const;
  std::optional<std::uint64_t> height() const;
  SupplyTotals supply() const;
  // The rule that applies at a height.
  const Bytes32 &ruleAt(std::uint64_t height) const;

  // Committed rows (roadmap 3.22).
  void commit();
  void reload();
  Bytes32 ledgerRoot();
  ledger::BooksTables &tables();
  // The first inconsistency of the committed books, if any: a missing or
  // altered lock, forged clock or installment progress, broken supply
  // conservation or an incompatible rule schedule. A full check also walks
  // the installment, test, window and source history.
  std::optional<std::string> inconsistency(bool full);

private:
  Decision decide(const Decoded &decoded, std::optional<std::uint64_t> carrying);
  Decision coverage(const Decoded &decoded, const Coverage &r);
  Decision release(const Decoded &decoded, const Release &r);
  Decision clock(const Decoded &decoded, const Clock &r);
  Decision reservation(const Reservation &r);
  Decision debit(const Decoded &decoded, const Debit &r);
  Decision slash(const Decoded &decoded, const Slash &r);
  Decision fold(Decision decision, const Bytes32 &id, std::uint8_t kind);
  void reach(std::uint64_t height);
  void receipt(const Bytes32 &id, ledger::BooksState &st, std::uint8_t kind,
               std::uint64_t height, const Bytes32 &subject, std::uint8_t category,
               std::uint64_t principal, std::uint64_t mint, std::uint64_t burn,
               std::optional<Bytes32> lot, std::vector<std::pair<Bytes32, std::uint64_t>> sources);

  const HeaderView *m_headers;
  Bytes32 m_genesis;
  std::string m_chain;
  Bytes32 m_rule;
  std::vector<RuleActivation> m_upgrades;
  Bytes32 m_beneficiary;
  Bytes32 m_creatorLot;
  std::vector<Lot> m_allocation;
  std::map<Bytes32, Lot> m_foundingLots;
  std::uint64_t m_operating = 0;
  // The configured start: the genesis or an authenticated checkpoint.
  std::optional<Bytes32> m_baseClock;
  std::uint16_t m_basePaid = 0;
  std::uint64_t m_baseMinted = 0;
  std::uint64_t m_baseReserves[2] = {0, 0};
  std::map<Bytes32, FoundingState> m_baseLots;
  std::unique_ptr<ledger::BooksTables> m_tables;
  Bytes32 m_transcript;
};

} // namespace nodo::funding

#endif
