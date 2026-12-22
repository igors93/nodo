#pragma once

// Committed successor protection state (roadmap 3.21,
// docs/spec/protection-persistence.md). Every table is a DomainTree of
// canonical rows. A table caches the rows touched at one height, records
// which rows changed and writes only those into its tree, so per-height work
// depends on the records and retirements of that height, never on the size
// of the history or of the participant set.

#include "core/DomainTree.hpp"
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

// --- canonical row encoding ---------------------------------------------------------

struct Out {
  static constexpr bool reading = false;
  std::string bytes;
};

struct In {
  static constexpr bool reading = true;
  std::string_view bytes;
  std::size_t at = 0;

  std::string_view take(std::size_t size) {
    if (size > bytes.size() - at) {
      throw std::runtime_error("protection ledger row is truncated");
    }
    const auto part = bytes.substr(at, size);
    at += size;
    return part;
  }
};

template <typename A> void uint(A &a, std::uint64_t &value, std::size_t width) {
  if constexpr (A::reading) {
    value = 0;
    for (const char c : a.take(width)) {
      value = (value << 8) | static_cast<std::uint8_t>(c);
    }
  } else {
    for (std::size_t index = width; index-- > 0;) {
      a.bytes.push_back(static_cast<char>(static_cast<std::uint8_t>(value >> (8 * index))));
    }
  }
}

// Containers nest each other, so every overload is declared before use.
template <typename A, typename T>
  requires std::is_integral_v<T>
void io(A &a, T &value);
template <typename A> void io(A &a, Bytes32 &value);
template <typename A> void io(A &a, Bytes &value);
template <typename A> void io(A &a, std::string &value);
template <typename A, typename T> void io(A &a, std::vector<T> &values);
template <typename A, typename T> void io(A &a, std::optional<T> &value);
template <typename A, typename X, typename Y> void io(A &a, std::pair<X, Y> &value);
template <typename A, typename... T> void io(A &a, std::tuple<T...> &value);
template <typename A, typename K, typename V> void io(A &a, std::map<K, V> &values);
template <typename A, typename T> void io(A &a, std::set<T> &values);

template <typename A, typename T>
  requires std::is_integral_v<T>
void io(A &a, T &value) {
  std::uint64_t wide = static_cast<std::uint64_t>(value);
  uint(a, wide, sizeof(T));
  if constexpr (A::reading) {
    value = static_cast<T>(wide);
  }
}

template <typename A> void io(A &a, Bytes32 &value) {
  if constexpr (A::reading) {
    const auto part = a.take(32);
    value = *Bytes32::fromBytes(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t *>(part.data()), part.size()));
  } else {
    a.bytes.append(reinterpret_cast<const char *>(value.data()), 32);
  }
}

template <typename A> void io(A &a, Bytes &value) {
  std::uint64_t size = value.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    const auto part = a.take(static_cast<std::size_t>(size));
    value.assign(part.begin(), part.end());
  } else {
    a.bytes.append(reinterpret_cast<const char *>(value.data()), value.size());
  }
}

template <typename A> void io(A &a, std::string &value) {
  std::uint64_t size = value.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    value = std::string(a.take(static_cast<std::size_t>(size)));
  } else {
    a.bytes.append(value);
  }
}

template <typename A, typename T> void io(A &a, std::vector<T> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    if (size > a.bytes.size() - a.at) {
      throw std::runtime_error("protection ledger row count exceeds its input");
    }
    values.resize(static_cast<std::size_t>(size));
  }
  for (T &value : values) {
    io(a, value);
  }
}

template <typename A, typename T> void io(A &a, std::optional<T> &value) {
  std::uint8_t present = value.has_value() ? 1 : 0;
  io(a, present);
  if (present > 1) {
    throw std::runtime_error("protection ledger optional flag");
  }
  if (present) {
    if (!value) {
      value.emplace();
    }
    io(a, *value);
  } else if constexpr (A::reading) {
    value.reset();
  }
}

template <typename A, typename X, typename Y> void io(A &a, std::pair<X, Y> &value) {
  io(a, value.first);
  io(a, value.second);
}

template <typename A, typename... T> void io(A &a, std::tuple<T...> &value) {
  std::apply([&](auto &...items) { (io(a, items), ...); }, value);
}

template <typename A, typename K, typename V> void io(A &a, std::map<K, V> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    values.clear();
    for (std::uint64_t index = 0; index < size; ++index) {
      std::pair<K, V> entry;
      io(a, entry);
      if (!values.empty() && !(values.rbegin()->first < entry.first)) {
        throw std::runtime_error("protection ledger map order");
      }
      values.emplace_hint(values.end(), std::move(entry));
    }
  } else {
    for (auto &[key, value] : values) {
      K copy = key;
      io(a, copy);
      io(a, value);
    }
  }
}

template <typename A, typename T> void io(A &a, std::set<T> &values) {
  std::uint64_t size = values.size();
  uint(a, size, 4);
  if constexpr (A::reading) {
    values.clear();
    for (std::uint64_t index = 0; index < size; ++index) {
      T entry{};
      io(a, entry);
      if (!values.empty() && !(*values.rbegin() < entry)) {
        throw std::runtime_error("protection ledger set order");
      }
      values.emplace_hint(values.end(), std::move(entry));
    }
  } else {
    for (const T &value : values) {
      T copy = value;
      io(a, copy);
    }
  }
}

template <typename T> std::string encode(const T &value) {
  Out out;
  T copy = value;
  io(out, copy);
  return std::move(out.bytes);
}

template <typename T> T decode(std::string_view bytes) {
  In in{bytes};
  T value{};
  io(in, value);
  if (in.at != bytes.size()) {
    throw std::runtime_error("protection ledger row has trailing bytes");
  }
  return value;
}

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

// --- tables --------------------------------------------------------------------------

class RowsBase {
public:
  explicit RowsBase(std::string name) : m_name(std::move(name)) {}
  virtual ~RowsBase() = default;
  RowsBase(const RowsBase &) = delete;
  RowsBase &operator=(const RowsBase &) = delete;

  const std::string &name() const { return m_name; }
  core::DomainTree &tree() { return m_tree; }
  const core::DomainTree &tree() const { return m_tree; }
  // Writes the changed rows into the tree and drops the height cache.
  virtual void flush() = 0;
  virtual std::size_t dirty() const = 0;
  // Rows written into the tree since the table was created.
  std::uint64_t written() const { return m_written; }
  // Replaces the tree, for example by its lazily loaded persisted copy.
  void replace(core::DomainTree tree) {
    if (dirty() != 0) {
      throw std::logic_error("protection ledger table replaced with unflushed rows");
    }
    m_tree = std::move(tree);
    drop();
  }

protected:
  virtual void drop() = 0;
  std::string m_name;
  core::DomainTree m_tree;
  std::uint64_t m_written = 0;
};

template <typename K, typename V> class Rows final : public RowsBase {
public:
  using RowsBase::RowsBase;

  const V *find(const K &key) const {
    const auto cached = m_cache.find(key);
    if (cached != m_cache.end()) {
      return cached->second ? &*cached->second : nullptr;
    }
    auto &slot = m_cache[key];
    if (const std::string *raw = m_tree.get(encode(key))) {
      slot = decode<V>(*raw);
    }
    return slot ? &*slot : nullptr;
  }
  bool contains(const K &key) const { return find(key) != nullptr; }
  const V &at(const K &key) const {
    const V *value = find(key);
    if (value == nullptr) {
      throw std::logic_error("protection ledger row is missing from " + m_name);
    }
    return *value;
  }
  // Loads or default-constructs the row and marks it changed.
  V &edit(const K &key) {
    (void)find(key);
    auto &slot = m_cache[key];
    if (!slot) {
      slot.emplace();
    }
    m_dirty.insert(key);
    return *slot;
  }
  void put(const K &key, V value) {
    m_cache[key] = std::move(value);
    m_dirty.insert(key);
  }
  void erase(const K &key) {
    m_cache[key].reset();
    m_dirty.insert(key);
  }
  void flush() override {
    m_written += m_dirty.size();
    for (const K &key : m_dirty) {
      const auto &slot = m_cache.at(key);
      if (slot) {
        m_tree.set(encode(key), encode(*slot));
      } else {
        m_tree.erase(encode(key));
      }
    }
    m_dirty.clear();
    m_cache.clear();
  }
  std::size_t dirty() const override { return m_dirty.size(); }

private:
  void drop() override { m_cache.clear(); }
  mutable std::map<K, std::optional<V>> m_cache;
  std::set<K> m_dirty;
};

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
  Bytes32 root() {
    std::vector<RowsBase *> tables = all();
    std::sort(tables.begin(), tables.end(),
              [](const RowsBase *a, const RowsBase *b) { return a->name() < b->name(); });
    std::string data;
    for (RowsBase *table : tables) {
      std::string name = table->name();
      Out out;
      io(out, name);
      Bytes32 root = table->tree().root();
      io(out, root);
      std::uint64_t rows = table->tree().size();
      io(out, rows);
      data += out.bytes;
    }
    return crypto::taggedHash("PROT/LEDGER-ROOT", data);
  }
};

} // namespace nodo::protection::ledger
