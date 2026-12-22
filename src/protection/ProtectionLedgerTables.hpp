#pragma once

// Committed successor protection state (roadmap 3.21,
// docs/spec/protection-persistence.md). Every table is a DomainTree of
// canonical rows. A table caches the rows touched at one height, records
// which rows changed and writes only those into its tree, so per-height work
// depends on the records and retirements of that height, never on the size
// of the history or of the participant set.

#include "../ledger/CommittedRows.hpp"
#include "protection/ProtectionEvidence.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace nodo::protection::ledger {

using nodo::ledger::decode;
using nodo::ledger::encode;
using nodo::ledger::In;
using nodo::ledger::io;
using nodo::ledger::Out;
using nodo::ledger::Rows;
using nodo::ledger::RowsBase;

// --- entities ------------------------------------------------------------------------

struct EnrollmentState {
  Bytes32 beneficiary;
  Bytes32 workKey;
  std::int64_t expiry = 0;
};
template <typename A> void io(A &a, EnrollmentState &s) {
  io(a, s.beneficiary);
  io(a, s.workKey);
  io(a, s.expiry);
}

enum class RequestPhase : std::uint8_t { WAITING = 0, STARTED = 1, CANCELED = 2 };

struct RequestState {
  Bytes32 beneficiary;
  Bytes32 workKey;
  Bytes32 session;
  std::uint8_t kind = 0;
  std::uint64_t cycle = 0;
  std::uint8_t mask = 0;
  std::uint8_t size = 0;
  std::uint8_t jobs = 0;
  std::int64_t expiry = 0;
  RequestPhase phase = RequestPhase::WAITING;
  std::optional<Bytes32> start; // ID of the accepted SESSION-START
};
template <typename A> void io(A &a, RequestState &s) {
  io(a, s.beneficiary);
  io(a, s.workKey);
  io(a, s.session);
  io(a, s.kind);
  io(a, s.cycle);
  io(a, s.mask);
  io(a, s.size);
  io(a, s.jobs);
  io(a, s.expiry);
  auto phase = static_cast<std::uint8_t>(s.phase);
  io(a, phase);
  if (phase > 2) {
    throw std::runtime_error("protection ledger request phase");
  }
  s.phase = static_cast<RequestPhase>(phase);
  io(a, s.start);
}

// Memoized final status of a cycle: 0 none, 1 qualified, 2 failed.
struct CycleState {
  std::int64_t start = 0;
  std::uint64_t firstSlot = 0;
  std::uint8_t mask = 0;
  std::uint8_t size = 0;
  std::uint8_t jobs = 0;
  std::uint8_t memo = 0;
  std::uint64_t assigned = 0; // retained assignments of this cycle
};
template <typename A> void io(A &a, CycleState &s) {
  io(a, s.start);
  io(a, s.firstSlot);
  io(a, s.mask);
  io(a, s.size);
  io(a, s.jobs);
  io(a, s.memo);
  io(a, s.assigned);
}

struct SessionState {
  Bytes32 beneficiary;
  std::optional<std::int64_t> stopped;
  std::map<std::uint64_t, CycleState> cycles;
  std::uint64_t jobs = 0; // retained assignments of this session
  std::optional<Bytes32> stop; // ID of the accepted SESSION-STOP
};
template <typename A> void io(A &a, SessionState &s) {
  io(a, s.beneficiary);
  io(a, s.stopped);
  io(a, s.cycles);
  io(a, s.jobs);
  io(a, s.stop);
}

struct AssignmentState {
  Bytes record; // the complete ASSIGNMENT record
  Assignment body;
  Bytes32 rule;
  std::uint8_t profile = 1;
  Bytes32 needId;
  Bytes32 inputsDigest;
  Bytes verifier;
  Bytes fallback;
  std::int64_t time = 0;
};
template <typename A> void io(A &a, AssignmentState &s) {
  io(a, s.record);
  if constexpr (A::reading) {
    s.body = ProtectionEvidenceCodec::decode(s.record).record.as<Assignment>();
  }
  io(a, s.rule);
  io(a, s.profile);
  io(a, s.needId);
  io(a, s.inputsDigest);
  io(a, s.verifier);
  io(a, s.fallback);
  io(a, s.time);
}

struct RoundState {
  std::uint64_t trigger = 0;
  std::vector<Bytes32> attempts;
};
template <typename A> void io(A &a, RoundState &s) {
  io(a, s.trigger);
  io(a, s.attempts);
}

struct NeedState {
  bool consumed = false;
  std::map<std::uint32_t, RoundState> rounds;
  std::uint32_t maxRound = 0;
  std::uint64_t original = 0;
  std::uint64_t live = 0; // retained assignments of this need
};
template <typename A> void io(A &a, NeedState &s) {
  std::uint8_t consumed = s.consumed ? 1 : 0;
  io(a, consumed);
  if (consumed > 1) {
    throw std::runtime_error("protection ledger need flag");
  }
  s.consumed = consumed == 1;
  io(a, s.rounds);
  io(a, s.maxRound);
  io(a, s.original);
  io(a, s.live);
}

struct ChallengeState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 seed;
};
template <typename A> void io(A &a, ChallengeState &s) {
  io(a, s.id);
  io(a, s.height);
  io(a, s.seed);
}

struct SealState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 answer;
  Bytes32 output;
};
template <typename A> void io(A &a, SealState &s) {
  io(a, s.id);
  io(a, s.height);
  io(a, s.answer);
  io(a, s.output);
}

struct DeliveryState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 output;
};
template <typename A> void io(A &a, DeliveryState &s) {
  io(a, s.id);
  io(a, s.height);
  io(a, s.output);
}

struct ProofState {
  std::uint8_t result = 0;
  Bytes verifier;
};
template <typename A> void io(A &a, ProofState &s) {
  io(a, s.result);
  io(a, s.verifier);
}

struct OutcomeState {
  Bytes32 id;
  std::uint8_t disposition = 0;
  std::uint32_t weight = 0;
  std::int64_t time = 0;
};
template <typename A> void io(A &a, OutcomeState &s) {
  io(a, s.id);
  io(a, s.disposition);
  io(a, s.weight);
  io(a, s.time);
}

using CycleKey = std::pair<Bytes32, std::uint64_t>;

struct SummaryEntry {
  std::uint64_t accepted = 0;
  std::uint64_t released = 0;
  std::optional<std::uint64_t> qualified;
  std::uint64_t height = 0;
  std::map<CycleKey, std::uint64_t> weights;
};
template <typename A> void io(A &a, SummaryEntry &s) {
  io(a, s.accepted);
  io(a, s.released);
  io(a, s.qualified);
  io(a, s.height);
  io(a, s.weights);
}

struct SummaryState {
  std::optional<SummaryEntry> provisional;
  std::optional<SummaryEntry> final;
};
template <typename A> void io(A &a, SummaryState &s) {
  io(a, s.provisional);
  io(a, s.final);
}

using PauseBinding = std::pair<std::uint8_t, Bytes>;

struct PauseDecision {
  PauseBinding binding;
  std::uint64_t effective = 0;
  std::set<Bytes32> counted;
  bool approved = false;
};
template <typename A> void io(A &a, PauseDecision &s) {
  io(a, s.binding);
  io(a, s.effective);
  io(a, s.counted);
  std::uint8_t approved = s.approved ? 1 : 0;
  io(a, approved);
  if (approved > 1) {
    throw std::runtime_error("protection ledger pause flag");
  }
  s.approved = approved == 1;
}

struct RecoveryState {
  std::uint8_t klass = 0;
  Bytes32 object;
  std::uint32_t position = 0;
  Bytes32 provider;
  std::uint8_t result = 0;
  std::uint64_t height = 0;
};
template <typename A> void io(A &a, RecoveryState &s) {
  io(a, s.klass);
  io(a, s.object);
  io(a, s.position);
  io(a, s.provider);
  io(a, s.result);
  io(a, s.height);
}

// Records and paid identities of one slot, retired together once the slot
// has settled and its retention delay has passed.
struct SlotLedger {
  std::vector<Bytes32> records;
  std::vector<Bytes32> credits;
  std::optional<std::int64_t> settled;
};
template <typename A> void io(A &a, SlotLedger &s) {
  io(a, s.records);
  io(a, s.credits);
  io(a, s.settled);
}

// A work-key index entry: the enrollments that name this key.
using KeyEnrollments = std::map<Bytes32, std::pair<Bytes32, std::int64_t>>;

// A deadline names a table and a key to examine at its minute.
enum class Due : std::uint8_t {
  ENROLLMENT = 1,
  REQUEST = 2,
  SESSION = 3,
  SLOT = 4,
  NEED = 5,
  RECOVERY = 6,
  RECOVERY_KEY = 7,
  DECISION = 8,
  ACCEPTED = 9
};
using DueEntry = std::pair<std::uint8_t, Bytes>;

// --- settlement ----------------------------------------------------------------------

// An entitlement awaiting its CREDIT, in accounting subdivisions.
struct Obligation {
  std::uint64_t slot = 0;
  Bytes32 beneficiary;
  Bytes32 session;
  std::uint64_t cycle = 0;
  std::uint8_t phase = 0; // 1 base, 2 supplement
  std::uint64_t subdivisions = 0;
};
template <typename A> void io(A &a, Obligation &s) {
  io(a, s.slot);
  io(a, s.beneficiary);
  io(a, s.session);
  io(a, s.cycle);
  io(a, s.phase);
  io(a, s.subdivisions);
}

// Fractional carry of one beneficiary: sources in earning order with their
// remaining subdivisions, summing to at most 99.
using Carry = std::vector<std::pair<Bytes32, std::uint64_t>>;

struct Receipt {
  std::uint64_t height = 0;
  Bytes32 beneficiary;
  std::uint64_t units = 0;
  std::vector<std::pair<Bytes32, std::uint64_t>> sources;
  std::uint64_t carry = 0;
  std::optional<Bytes32> lot;
};
template <typename A> void io(A &a, Receipt &s) {
  io(a, s.height);
  io(a, s.beneficiary);
  io(a, s.units);
  io(a, s.sources);
  io(a, s.carry);
  io(a, s.lot);
}

// A whole-unit entitlement held for Phase 6. Never spendable here.
struct PendingLot {
  Bytes32 beneficiary;
  std::uint64_t units = 0;
  std::uint64_t height = 0;
  Bytes32 credit;
};
template <typename A> void io(A &a, PendingLot &s) {
  io(a, s.beneficiary);
  io(a, s.units);
  io(a, s.height);
  io(a, s.credit);
}

// Every table of the committed protection state, in one place so that the
// store can persist, restore and authenticate them together.
struct GateTables {
  // Scalars: registry, retained counts, cursors and settlement totals.
  Rows<std::string, std::uint64_t> meta{"meta"};
  Rows<std::uint8_t, Bytes32> hashes{"hashes"};
  // Admission.
  Rows<Bytes32, std::uint8_t> accepted{"accepted"};
  Rows<Bytes32, EnrollmentState> enrollments{"enrollments"};
  Rows<Bytes32, KeyEnrollments> keyEnrollments{"enrollment-keys"};
  Rows<Bytes32, std::uint32_t> beneficiaryEnrollments{"enrollment-beneficiaries"};
  Rows<Bytes32, std::uint64_t> enrollSequence{"enrollment-sequences"};
  Rows<Bytes32, std::uint64_t> requestSequence{"request-sequences"};
  Rows<Bytes32, RequestState> requests{"requests"};
  Rows<Bytes32, Bytes32> waiting{"waiting"};
  Rows<std::uint8_t, std::vector<std::pair<std::int64_t, Bytes32>>> waitingQueue{
      "waiting-queue"};
  Rows<Bytes32, SessionState> sessions{"sessions"};
  Rows<Bytes32, std::set<Bytes32>> beneficiarySessions{"session-beneficiaries"};
  Rows<Bytes32, AssignmentState> assignments{"assignments"};
  Rows<Bytes32, NeedState> needs{"needs"};
  Rows<std::uint64_t, Bytes32> slotRule{"slot-rules"};
  Rows<std::uint64_t, std::vector<Bytes32>> slotJobs{"slot-jobs"};
  Rows<std::pair<std::uint64_t, std::uint8_t>, Bytes32> lanes{"lanes"};
  Rows<Bytes32, ChallengeState> challenges{"challenges"};
  Rows<Bytes32, SealState> seals{"seals"};
  Rows<Bytes32, DeliveryState> deliveries{"deliveries"};
  Rows<Bytes32, std::map<std::pair<Bytes32, std::uint8_t>, ProofState>> coverage{"coverage"};
  Rows<Bytes32, std::map<Bytes32, Bytes32>> disputes{"disputes"};
  Rows<Bytes32, OutcomeState> outcomes{"outcomes"};
  Rows<std::uint64_t, SummaryState> summaries{"summaries"};
  Rows<std::uint64_t, SlotLedger> slots{"slots"};
  Rows<Bytes32, std::pair<std::uint64_t, Bytes32>> creditIds{"paid-identities"};
  // Pause keys are H("PROT/PAUSE-BINDING", u8(service) || binding) and, for
  // the service-independent index, H("PROT/PAUSED-VERIFIER", binding).
  Rows<Bytes32, std::uint64_t> pauses{"pauses"};
  Rows<Bytes32, std::uint64_t> pausedBindings{"paused-bindings"};
  Rows<Bytes32, PauseDecision> decisions{"pause-decisions"};
  Rows<Bytes32, Bytes32> openDecisions{"open-pause-decisions"};
  Rows<Bytes32, std::uint8_t> packages{"packages"};
  Rows<std::tuple<std::uint8_t, Bytes32, Bytes32>, std::uint8_t> bindings{"package-bindings"};
  Rows<std::pair<Bytes32, std::uint16_t>, std::set<std::uint8_t>> events{"package-events"};
  Rows<Bytes32, RecoveryState> recoveries{"recoveries"};
  Rows<std::tuple<std::uint8_t, Bytes32, std::uint32_t, Bytes32, std::uint64_t>, std::uint8_t>
      recoveryKeys{"recovery-keys"};
  Rows<std::tuple<std::uint8_t, Bytes32, std::uint32_t>, Bytes32> holders{"holders"};
  Rows<std::uint64_t, std::vector<DueEntry>> deadlines{"deadlines"};
  // Pending settlement.
  Rows<Bytes32, Obligation> obligations{"obligations"};
  Rows<Bytes32, Carry> carries{"carries"};
  Rows<Bytes32, Receipt> receipts{"receipts"};
  Rows<Bytes32, PendingLot> lots{"pending-lots"};

  std::vector<RowsBase *> all() {
    return {&meta,        &hashes,        &accepted,      &enrollments,  &keyEnrollments,
            &beneficiaryEnrollments, &enrollSequence, &requestSequence, &requests, &waiting,
            &waitingQueue, &sessions,     &beneficiarySessions, &assignments, &needs,
            &slotRule,    &slotJobs,      &lanes,         &challenges,   &seals,
            &deliveries,  &coverage,      &disputes,      &outcomes,     &summaries,
            &slots,       &creditIds,     &pauses,        &pausedBindings, &decisions,
            &openDecisions, &packages,    &bindings,      &events,       &recoveries,
            &recoveryKeys, &holders,      &deadlines,     &obligations,  &carries,
            &receipts,    &lots};
  }
  std::uint64_t scalar(const std::string &name) const {
    const auto *value = meta.find(name);
    return value ? *value : 0;
  }
  void setScalar(const std::string &name, std::uint64_t value) {
    if (value == 0) {
      if (meta.contains(name)) {
        meta.erase(name);
      }
    } else if (scalar(name) != value) {
      meta.put(name, value);
    }
  }
  std::size_t dirty() {
    std::size_t total = 0;
    for (RowsBase *table : all()) {
      total += table->dirty();
    }
    return total;
  }
  void flush() {
    for (RowsBase *table : all()) {
      table->flush();
    }
  }
  // H("PROT/LEDGER-ROOT", for each table by name: str(name) || root || u64(rows)).
  Bytes32 root() { return nodo::ledger::tablesRoot("PROT/LEDGER-ROOT", all()); }
};

} // namespace nodo::protection::ledger
