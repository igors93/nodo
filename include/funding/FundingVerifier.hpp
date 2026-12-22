#ifndef NODO_FUNDING_FUNDING_VERIFIER_HPP
#define NODO_FUNDING_FUNDING_VERIFIER_HPP

#include "funding/FundingEvidence.hpp"

#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

/*
 * Genesis verification and funding books of roadmap 2.15
 * (docs/spec/funding-evidence.md).
 *
 * The genesis verifier checks a GENESIS record against pins published
 * independently of its author. The books admit post-genesis records in order
 * and refuse every other record without effect. Both serve tests only. No
 * accepted record moves principal, mints or grants authority:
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

// An authenticated continuation of the books.
struct Checkpoint {
  Bytes clock;
  std::uint64_t protectionReserve = 0;
  std::uint64_t validatorReserve = 0;
  std::map<Bytes32, FoundingState> lots;
};

class FundingBooks {
public:
  // Throws std::invalid_argument unless the genesis verifies under the pins
  // and the checkpoint, if any, belongs to it.
  FundingBooks(std::span<const std::uint8_t> genesis, const GenesisPins &pins,
               const HeaderView &headers, const std::optional<Checkpoint> &checkpoint);

  Decision apply(std::span<const std::uint8_t> bytes);

  const Bytes32 &transcript() const { return m_transcript; }
  const Bytes32 &genesisId() const { return m_genesis; }
  std::uint16_t paid() const { return m_paid; }
  std::uint64_t reserve(std::uint8_t category) const;
  FoundingState founding(const Bytes32 &lot) const;

private:
  struct Test {
    Bytes32 id;
    bool covered = false;
    std::uint16_t installment = 0;
  };
  struct Interval {
    std::uint8_t category = 0;
    std::uint32_t year = 0;
    std::uint32_t first = 0;
    std::uint32_t last = 0;
  };

  Decision decide(const Decoded &decoded);
  Decision coverage(const Decoded &decoded, const Coverage &r);
  Decision release(const Release &r);
  Decision clock(const Decoded &decoded, const Clock &r);
  Decision reservation(const Reservation &r);
  Decision debit(const Debit &r);

  const HeaderView &m_headers;
  Bytes32 m_genesis;
  std::string m_chain;
  Bytes32 m_rule;
  Bytes32 m_beneficiary;
  Bytes32 m_creatorLot;
  std::map<Bytes32, Lot> m_foundingLots;
  std::map<Bytes32, FoundingState> m_lots;

  std::optional<Bytes32> m_clockId;
  std::uint64_t m_clockHeight = 0;
  std::uint64_t m_lastDay = 0;
  std::uint16_t m_clockPaid = 0;
  std::uint16_t m_paid = 0;
  std::uint16_t m_since = 0;
  std::map<std::uint64_t, Test> m_pending;
  std::map<std::uint64_t, Test> m_tests;

  std::uint64_t m_reserves[2] = {0, 0};
  std::vector<Interval> m_intervals;
  std::map<Bytes32, std::pair<std::uint8_t, std::uint64_t>> m_reservations;
  std::set<Bytes32> m_debited;
  std::set<Bytes32> m_accepted;
  Bytes32 m_transcript;
};

} // namespace nodo::funding

#endif
