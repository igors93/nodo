#pragma once

// Committed successor funding books (roadmap 3.22,
// docs/spec/funding-persistence.md). Every table is a DomainTree of
// canonical rows; a height writes only the rows its records change.

#include "../ledger/CommittedRows.hpp"
#include "funding/FundingEvidence.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace nodo::funding {

// Found by argument-dependent lookup from the generic row codec.
template <typename A> void io(A &a, Lot &lot) {
  using nodo::ledger::io;
  io(a, lot.lotId);
  io(a, lot.origin);
  io(a, lot.amount);
  io(a, lot.owner);
  io(a, lot.validatorId);
  io(a, lot.restriction);
}

} // namespace nodo::funding

namespace nodo::funding::ledger {

using nodo::ledger::decode;
using nodo::ledger::encode;
using nodo::ledger::In;
using nodo::ledger::io;
using nodo::ledger::Out;
using nodo::ledger::Rows;
using nodo::ledger::RowsBase;

// Restricted principal of one genesis lot: a service reserve (origin 1 or
// 2), the creator lock (3) or a founding stake (4). `released` is the
// principal paid by debits, released installments or withdrawals.
struct LockState {
  std::uint8_t origin = 0;
  std::uint64_t principal = 0;
  std::uint64_t released = 0;
  std::uint64_t slashed = 0;
  std::uint64_t sequence = 0;
  bool operator==(const LockState &) const = default;
};
template <typename A> void io(A &a, LockState &s) {
  io(a, s.origin);
  io(a, s.principal);
  io(a, s.released);
  io(a, s.slashed);
  io(a, s.sequence);
}

// A coverage test with the stake snapshot it was decided against.
struct TestState {
  Bytes32 id;
  std::uint8_t covered = 0;
  std::uint16_t installment = 0;
  std::uint64_t day = 0;
  std::uint64_t previousEpoch = 0;
  std::uint64_t previousWeight = 0;
  Bytes32 previousRoot;
  std::uint64_t currentWeight = 0;
  Bytes32 currentRoot;
};
template <typename A> void io(A &a, TestState &s) {
  io(a, s.id);
  io(a, s.covered);
  io(a, s.installment);
  io(a, s.day);
  io(a, s.previousEpoch);
  io(a, s.previousWeight);
  io(a, s.previousRoot);
  io(a, s.currentWeight);
  io(a, s.currentRoot);
}

// A paid creator installment.
struct InstallmentState {
  Bytes32 release;
  Bytes32 coverage;
  std::uint64_t height = 0;
  std::uint64_t amount = 0;
  Bytes32 lot;
};
template <typename A> void io(A &a, InstallmentState &s) {
  io(a, s.release);
  io(a, s.coverage);
  io(a, s.height);
  io(a, s.amount);
  io(a, s.lot);
}

// A reservation authorization (protection) or the aggregate of an epoch
// and year (validator) or of a year (treasury): what it reserved and what
// debits consumed. The difference is the pending source obligation.
struct SourceState {
  std::uint8_t category = 0;
  std::uint32_t year = 0;
  std::uint64_t epoch = 0;
  std::uint64_t reserved = 0;
  std::uint64_t consumed = 0;
  std::uint32_t reservations = 0;
};
template <typename A> void io(A &a, SourceState &s) {
  io(a, s.category);
  io(a, s.year);
  io(a, s.epoch);
  io(a, s.reserved);
  io(a, s.consumed);
  io(a, s.reservations);
}

// Reserved window amounts of one service year, bounded by its ceiling.
struct LimitState {
  std::uint64_t reserved = 0;
  std::uint32_t intervals = 0;
};
template <typename A> void io(A &a, LimitState &s) {
  io(a, s.reserved);
  io(a, s.intervals);
}

// A lot created by an accepted release or debit. Nothing can spend it
// before roadmap 6.12-6.14.
struct OutputLot {
  std::uint8_t kind = 0; // 1 installment, 2 withdrawal, 3-5 debit category 1-3
  Bytes32 owner;         // beneficiary, or the credit of a debit
  std::uint64_t principal = 0;
  std::uint64_t mint = 0;
  std::uint64_t height = 0;
  Bytes32 record;
};
template <typename A> void io(A &a, OutputLot &s) {
  io(a, s.kind);
  io(a, s.owner);
  io(a, s.principal);
  io(a, s.mint);
  io(a, s.height);
  io(a, s.record);
}

// The receipt of every accepted release, debit and slash.
struct FundingReceipt {
  std::uint8_t kind = 0; // record kind
  std::uint64_t height = 0;
  Bytes32 subject; // source lot, or the credit of a debit
  std::uint8_t category = 0;
  std::uint64_t principal = 0;
  std::uint64_t mint = 0;
  std::uint64_t burn = 0;
  std::optional<Bytes32> lot;
  std::vector<std::pair<Bytes32, std::uint64_t>> sources;
  std::uint64_t supply = 0; // live supply after the record
};
template <typename A> void io(A &a, FundingReceipt &s) {
  io(a, s.kind);
  io(a, s.height);
  io(a, s.subject);
  io(a, s.category);
  io(a, s.principal);
  io(a, s.mint);
  io(a, s.burn);
  io(a, s.lot);
  io(a, s.sources);
  io(a, s.supply);
}

// Clock, paid installment index, supply counters, transcript and the rule
// activations already reached.
struct BooksState {
  Bytes32 transcript;
  std::optional<std::uint64_t> height;
  std::optional<Bytes32> clockId;
  std::uint64_t clockHeight = 0;
  std::uint64_t lastDay = 0;
  std::uint16_t clockPaid = 0;
  std::uint16_t paid = 0;
  std::uint16_t since = 0;
  std::vector<std::uint64_t> pending;
  std::uint16_t basePaid = 0;
  std::optional<Bytes32> baseClock;
  std::uint64_t baseMinted = 0;
  std::uint64_t mintedProtection = 0;
  std::uint64_t mintedValidator = 0;
  std::uint64_t mintedTreasury = 0;
  std::uint64_t burned = 0;
  std::uint64_t supply = 0;
  std::uint64_t decisions = 0;
  std::uint64_t accepted = 0;
  std::vector<std::pair<std::uint64_t, Bytes32>> rules;
};
template <typename A> void io(A &a, BooksState &s) {
  io(a, s.transcript);
  io(a, s.height);
  io(a, s.clockId);
  io(a, s.clockHeight);
  io(a, s.lastDay);
  io(a, s.clockPaid);
  io(a, s.paid);
  io(a, s.since);
  io(a, s.pending);
  io(a, s.basePaid);
  io(a, s.baseClock);
  io(a, s.baseMinted);
  io(a, s.mintedProtection);
  io(a, s.mintedValidator);
  io(a, s.mintedTreasury);
  io(a, s.burned);
  io(a, s.supply);
  io(a, s.decisions);
  io(a, s.accepted);
  io(a, s.rules);
}

// Interval occupancy per service year as a segment tree over the seconds
// [0, 2^25): a reserved interval marks its canonical nodes full (2) and
// their ancestors partial (1).
using WindowKey = std::tuple<std::uint8_t, std::uint32_t, std::uint32_t>;

struct BooksTables {
  Rows<std::uint8_t, BooksState> state{"funding-state"};
  Rows<Bytes32, Lot> allocation{"funding-allocation"};
  Rows<Bytes32, LockState> locks{"funding-locks"};
  Rows<std::uint64_t, TestState> tests{"funding-tests"};
  Rows<std::uint16_t, InstallmentState> installments{"funding-installments"};
  Rows<WindowKey, std::uint8_t> windows{"funding-windows"};
  Rows<std::pair<std::uint8_t, std::uint32_t>, LimitState> limits{"funding-limits"};
  Rows<Bytes32, SourceState> sources{"funding-sources"};
  Rows<Bytes32, Bytes32> credits{"funding-credits"};
  Rows<Bytes32, std::uint8_t> accepted{"funding-accepted"};
  Rows<Bytes32, Bytes32> evidence{"funding-evidence"};
  Rows<Bytes32, OutputLot> lots{"funding-lots"};
  Rows<Bytes32, FundingReceipt> receipts{"funding-receipts"};

  std::vector<RowsBase *> all() {
    return {&state,  &allocation, &locks,    &tests,  &installments, &windows, &limits,
            &sources, &credits,   &accepted, &evidence, &lots,       &receipts};
  }
  void flush() {
    for (RowsBase *table : all()) {
      table->flush();
    }
  }
  // H("FUND/LEDGER-ROOT", for each table by name: str(name) || root || u64(rows)).
  Bytes32 root() { return nodo::ledger::tablesRoot("FUND/LEDGER-ROOT", all()); }
};

} // namespace nodo::funding::ledger
