#include "protection/ProtectionEvidenceGate.hpp"

#include "ProtectionLedgerTables.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace nodo::protection {
namespace {

using I128 = __int128;
using U128 = unsigned __int128;
using Codec = ProtectionEvidenceCodec;
using namespace ledger;

constexpr std::int64_t kSlice = 60;
constexpr std::int64_t kCycle = 3600;
constexpr std::int64_t kGrace = 120;
constexpr std::uint16_t kSnapshotVersion = 0x50FF;
constexpr std::uint16_t kSnapshotFormat = 1;

// Retention and resource bounds of the committed state (roadmap 3.21).
constexpr std::int64_t kRetain = 3600;                // after settlement or the end of use
constexpr std::int64_t kRequestRetain = 3600;         // after a request's expiry
constexpr std::int64_t kEnrollmentRetain = 2592000;   // after an enrollment's expiry
constexpr std::int64_t kRecoveryRetain = 7776000;     // one archive recovery window
constexpr std::uint64_t kNeedWindow = 129600;         // slices from a need's original trigger
constexpr std::uint64_t kMaxEnrollments = 65536;
constexpr std::uint64_t kMaxSessions = 1024;
constexpr std::uint64_t kMaxCycles = 256;
constexpr std::size_t kRetireBudget = 4096;           // deadline entries per height
constexpr std::size_t kRetireRows = 512;              // rows changed by retirement per height
constexpr std::uint64_t kMinuteBudget = 1440;         // empty minutes stepped per height

struct Reject {
  Decision code;
};

void deny(bool condition, Decision code) {
  if (condition) {
    throw Reject{code};
  }
}

void appendUint(Bytes &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * index)));
  }
}

void append(Bytes &out, std::span<const std::uint8_t> data) {
  out.insert(out.end(), data.begin(), data.end());
}

void appendText(Bytes &out, std::string_view text) {
  appendUint(out, text.size(), 4);
  append(out, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(text.data()),
                                            text.size()));
}

Bytes bindingBytes(const Binding &binding) { return Codec::encodeBinding(binding); }

Bytes optionalBinding(const std::optional<Binding> &binding) {
  return binding ? bindingBytes(*binding) : Bytes{};
}

Bytes32 bindingKey(const PauseBinding &binding) {
  Bytes data = {binding.first};
  append(data, binding.second);
  return crypto::taggedHash("PROT/PAUSE-BINDING", data);
}

Bytes32 verifierKey(const Bytes &binding) {
  return crypto::taggedHash("PROT/PAUSED-VERIFIER", binding);
}

template <typename T> Bytes keyBytes(const T &key) {
  const std::string encoded = encode(key);
  return Bytes(encoded.begin(), encoded.end());
}

template <typename T> T keyOf(const Bytes &bytes) {
  return decode<T>(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()));
}

std::int64_t clampTime(I128 value) {
  return value > std::numeric_limits<std::int64_t>::max()
             ? std::numeric_limits<std::int64_t>::max()
             : static_cast<std::int64_t>(value);
}

enum class Status { QUALIFIED, FAILED, UNRESOLVED };

} // namespace

struct ProtectionEvidenceGate::State : GateTables {
  GateContext context;
  const FinalizedChainView *chain = nullptr;
  std::map<Bytes32, const RulePolicy *> rules;
  std::map<Bytes32, const ValidatorEntry *> validators;

  Bytes32 transcript;
  std::optional<std::uint64_t> lastHeight;
  bool keepJournal = true;
  std::vector<std::pair<std::uint64_t, Bytes>> journal;
  std::optional<std::uint64_t> counterHeight;
  std::map<std::string, std::uint32_t> counters;

  State(GateContext input, const FinalizedChainView &view)
      : context(std::move(input)), chain(&view),
        transcript(crypto::taggedHash("PROT/GATE-TRANSCRIPT", std::string_view{})) {
    for (const auto &rule : context.rules) {
      if (!rules.emplace(rule.ruleHash, &rule).second) {
        throw std::invalid_argument("duplicate protection rule hash");
      }
    }
    for (const auto &validator : context.validators) {
      if (!validators.emplace(validator.id, &validator).second) {
        throw std::invalid_argument("duplicate validator");
      }
    }
  }

  // --- finalized facts ---------------------------------------------------------
  std::optional<FinalizedHeader> header(std::uint64_t height) const {
    return chain->header(height);
  }
  std::int64_t time(std::uint64_t height) const {
    const auto found = header(height);
    if (!found) {
      throw std::invalid_argument("no finalized header at the inclusion height");
    }
    return found->time;
  }
  I128 slotStart(std::uint64_t slot) const {
    return static_cast<I128>(context.origin) + static_cast<I128>(kSlice) * slot;
  }
  I128 slotOf(std::int64_t moment) const {
    const I128 delta = static_cast<I128>(moment) - context.origin;
    return delta >= 0 ? delta / kSlice : -((-delta + kSlice - 1) / kSlice);
  }
  // First height at or below `limit` whose time reaches `moment`, else limit + 1.
  std::uint64_t firstAt(I128 moment, std::uint64_t limit) const {
    if (time(limit) < moment) {
      return limit + 1;
    }
    std::uint64_t low = 0;
    std::uint64_t high = limit;
    while (low < high) {
      const std::uint64_t middle = low + (high - low) / 2;
      if (time(middle) < moment) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    return low;
  }
  bool anchorFresh(const Anchor &anchor, std::uint64_t h, std::int64_t t) const {
    if (anchor.height >= h) {
      return false;
    }
    const auto found = header(anchor.height);
    return found && found->id == anchor.id && static_cast<I128>(found->time) >= t - 600;
  }
  std::optional<Bytes32> currentRule(std::uint64_t h) const {
    const RulePolicy *best = nullptr;
    for (const auto &rule : context.rules) {
      if (rule.activation <= h && (best == nullptr || rule.activation > best->activation)) {
        best = &rule;
      }
    }
    return best ? std::optional<Bytes32>(best->ruleHash) : std::nullopt;
  }
  static const ServicePolicy *policy(const RulePolicy &rule, std::uint8_t service) {
    for (const auto &entry : rule.services) {
      if (entry.service == service) {
        return &entry;
      }
    }
    return nullptr;
  }

  // --- scheduling and retirement -------------------------------------------------
  std::uint64_t minuteOf(std::int64_t moment) const {
    return moment <= 0 ? 0 : static_cast<std::uint64_t>(moment) / 60;
  }
  void schedule(std::int64_t moment, Due kind, Bytes key) {
    const std::uint64_t minute = std::max(minuteOf(moment), scalar("deadline-minute"));
    deadlines.edit(minute).emplace_back(static_cast<std::uint8_t>(kind), std::move(key));
  }
  void bumpScalar(const std::string &name, std::int64_t delta) {
    const std::uint64_t value = scalar(name);
    if (delta < 0 && value < static_cast<std::uint64_t>(-delta)) {
      throw std::logic_error("protection ledger counter underflow: " + name);
    }
    setScalar(name, static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta));
  }
  void forget(const Bytes32 &id) {
    if (accepted.contains(id)) {
      accepted.erase(id);
    }
  }

  // Runs before the first record of a height, and for heights without records.
  void enter(std::uint64_t h, std::int64_t t) {
    GateTables::flush();
    if (scalar("deadline-minute") == 0) {
      setScalar("deadline-minute", std::max<std::uint64_t>(minuteOf(t), 1));
    }
    if (const auto *queue = waitingQueue.find(0)) {
      if (std::any_of(queue->begin(), queue->end(),
                      [&](const auto &entry) { return entry.first < t; })) {
        auto &edited = waitingQueue.edit(0);
        std::erase_if(edited, [&](const auto &entry) { return entry.first < t; });
        if (edited.empty()) {
          waitingQueue.erase(0);
        }
      }
    }
    std::size_t work = 0;
    std::uint64_t steps = 0;
    std::uint64_t minute = scalar("deadline-minute");
    const auto full = [&] { return work >= kRetireBudget || GateTables::dirty() >= kRetireRows; };
    while (minute < minuteOf(t) && !full() && steps < kMinuteBudget) {
      ++steps;
      const auto *bucket = deadlines.find(minute);
      if (bucket == nullptr) {
        ++minute;
        continue;
      }
      std::vector<DueEntry> entries = *bucket;
      std::size_t done = 0;
      while (done < entries.size() && !full()) {
        due(static_cast<Due>(entries[done].first), entries[done].second, h, t);
        ++done;
        ++work;
      }
      // Entries scheduled into this minute while it was processed come last.
      std::vector<DueEntry> rest(entries.begin() + static_cast<std::ptrdiff_t>(done),
                                 entries.end());
      const auto *now = deadlines.find(minute);
      if (now != nullptr && now->size() > entries.size()) {
        rest.insert(rest.end(), now->begin() + static_cast<std::ptrdiff_t>(entries.size()),
                    now->end());
      }
      if (rest.empty()) {
        deadlines.erase(minute);
        ++minute;
      } else {
        deadlines.put(minute, std::move(rest));
        break;
      }
    }
    setScalar("deadline-minute", minute);
  }

  void due(Due kind, const Bytes &key, std::uint64_t h, std::int64_t t) {
    switch (kind) {
    case Due::ENROLLMENT: {
      const Bytes32 id = keyOf<Bytes32>(key);
      const EnrollmentState *e = enrollments.find(id);
      if (e == nullptr) {
        return;
      }
      if (static_cast<I128>(t) < static_cast<I128>(e->expiry) + kEnrollmentRetain) {
        schedule(clampTime(static_cast<I128>(e->expiry) + kEnrollmentRetain), kind, key);
        return;
      }
      retireEnrollment(id, *e);
      return;
    }
    case Due::REQUEST: {
      const Bytes32 id = keyOf<Bytes32>(key);
      const RequestState *r = requests.find(id);
      if (r == nullptr) {
        return;
      }
      if (static_cast<I128>(t) <= static_cast<I128>(r->expiry) + kRequestRetain) {
        schedule(clampTime(static_cast<I128>(r->expiry) + kRequestRetain + 1), kind, key);
        return;
      }
      const RequestState request = *r;
      if (const Bytes32 *pending = waiting.find(request.beneficiary); pending && *pending == id) {
        waiting.erase(request.beneficiary);
      }
      unqueue(id);
      forget(id);
      if (request.start) {
        forget(*request.start);
      }
      requests.erase(id);
      return;
    }
    case Due::SESSION: {
      const Bytes32 id = keyOf<Bytes32>(key);
      const SessionState *s = sessions.find(id);
      if (s == nullptr) {
        return;
      }
      const I128 end = effectiveEnd(*s);
      if (end > t || static_cast<I128>(t) < end + kRetain) {
        schedule(clampTime(std::max<I128>(end, t) + kRetain), kind, key);
        return;
      }
      if (s->jobs > 0) {
        return; // the last retired slot schedules the session again
      }
      const SessionState session = *s;
      auto &owned = beneficiarySessions.edit(session.beneficiary);
      owned.erase(id);
      if (owned.empty()) {
        beneficiarySessions.erase(session.beneficiary);
      }
      bumpScalar("sessions", -1);
      bumpScalar("cycles", -static_cast<std::int64_t>(session.cycles.size()));
      if (session.stop) {
        forget(*session.stop);
      }
      sessions.erase(id);
      return;
    }
    case Due::SLOT: {
      const auto slot = keyOf<std::uint64_t>(key);
      const SlotLedger *ledger = slots.find(slot);
      if (ledger == nullptr || !ledger->settled) {
        return;
      }
      if (static_cast<I128>(t) < static_cast<I128>(*ledger->settled) + kRetain) {
        schedule(clampTime(static_cast<I128>(*ledger->settled) + kRetain), kind, key);
        return;
      }
      retireSlot(slot, t);
      return;
    }
    case Due::NEED: {
      const Bytes32 id = keyOf<Bytes32>(key);
      const NeedState *n = needs.find(id);
      if (n == nullptr) {
        return;
      }
      const std::int64_t deadline = needDeadline(n->original);
      if (n->live > 0 || t < deadline) {
        schedule(std::max<std::int64_t>(deadline, clampTime(static_cast<I128>(t) + kRetain)), kind,
                 key);
        return;
      }
      needs.erase(id);
      return;
    }
    case Due::RECOVERY: {
      const Bytes32 id = keyOf<Bytes32>(key);
      if (recoveries.contains(id)) {
        recoveries.erase(id);
      }
      forget(id);
      return;
    }
    case Due::RECOVERY_KEY: {
      using RecoveryKey = std::tuple<std::uint8_t, Bytes32, std::uint32_t, Bytes32, std::uint64_t>;
      const auto recoveryKey = keyOf<RecoveryKey>(key);
      if (recoveryKeys.contains(recoveryKey)) {
        recoveryKeys.erase(recoveryKey);
      }
      return;
    }
    case Due::DECISION: {
      const Bytes32 id = keyOf<Bytes32>(key);
      const PauseDecision *d = decisions.find(id);
      if (d == nullptr) {
        return;
      }
      if (h < d->effective) {
        schedule(clampTime(static_cast<I128>(t) + kRetain), kind, key);
        return;
      }
      const Bytes32 binding = bindingKey(d->binding);
      if (const Bytes32 *open = openDecisions.find(binding); open && *open == id) {
        openDecisions.erase(binding);
      }
      decisions.erase(id);
      return;
    }
    case Due::ACCEPTED:
      forget(keyOf<Bytes32>(key));
      return;
    }
    throw std::logic_error("unknown protection ledger deadline");
  }

  std::int64_t needDeadline(std::uint64_t original) const {
    return clampTime(slotStart(original) + static_cast<I128>(kSlice) * (kNeedWindow + 1));
  }

  void retireEnrollment(const Bytes32 &id, const EnrollmentState &e) {
    const EnrollmentState enrollment = e;
    auto &index = keyEnrollments.edit(enrollment.workKey);
    index.erase(id);
    if (index.empty()) {
      keyEnrollments.erase(enrollment.workKey);
    }
    const std::uint32_t count = beneficiaryEnrollments.at(enrollment.beneficiary);
    if (count <= 1) {
      beneficiaryEnrollments.erase(enrollment.beneficiary);
      if (enrollSequence.contains(enrollment.beneficiary)) {
        enrollSequence.erase(enrollment.beneficiary);
      }
      if (requestSequence.contains(enrollment.beneficiary)) {
        requestSequence.erase(enrollment.beneficiary);
      }
    } else {
      beneficiaryEnrollments.put(enrollment.beneficiary, count - 1);
    }
    bumpScalar("enrollments", -1);
    forget(id);
    enrollments.erase(id);
  }

  void unqueue(const Bytes32 &request) {
    if (const auto *queue = waitingQueue.find(0)) {
      if (std::any_of(queue->begin(), queue->end(),
                      [&](const auto &entry) { return entry.second == request; })) {
        auto &edited = waitingQueue.edit(0);
        std::erase_if(edited, [&](const auto &entry) { return entry.second == request; });
        if (edited.empty()) {
          waitingQueue.erase(0);
        }
      }
    }
  }

  void retireSlot(std::uint64_t slot, std::int64_t t) {
    const SlotLedger ledger = slots.at(slot);
    const std::vector<Bytes32> jobs =
        slotJobs.find(slot) != nullptr ? slotJobs.at(slot) : std::vector<Bytes32>{};
    for (const Bytes32 &id : jobs) {
      const AssignmentState *found = assignments.find(id);
      if (found == nullptr) {
        continue;
      }
      const Assignment body = found->body;
      const Bytes32 needId = found->needId;
      const std::pair<std::uint64_t, std::uint8_t> lane{slot, body.lane};
      if (const Bytes32 *holder = lanes.find(lane); holder && *holder == id) {
        lanes.erase(lane);
      }
      if (sessions.contains(body.session)) {
        SessionState &session = sessions.edit(body.session);
        session.jobs -= 1;
        auto cycle = session.cycles.find(body.cycle);
        if (cycle != session.cycles.end()) {
          cycle->second.assigned -= 1;
          const bool last = std::next(cycle) == session.cycles.end();
          const I128 end = static_cast<I128>(cycle->second.start) + kCycle;
          if (!last && cycle->second.assigned == 0 && end <= t) {
            session.cycles.erase(cycle);
            bumpScalar("cycles", -1);
          }
        }
        if (session.jobs == 0) {
          schedule(t, Due::SESSION, keyBytes(body.session));
        }
      }
      if (needs.contains(needId)) {
        needs.edit(needId).live -= 1;
      }
      assignments.erase(id);
      if (challenges.contains(id)) challenges.erase(id);
      if (seals.contains(id)) seals.erase(id);
      if (deliveries.contains(id)) deliveries.erase(id);
      if (coverage.contains(id)) coverage.erase(id);
      if (disputes.contains(id)) disputes.erase(id);
      if (outcomes.contains(id)) outcomes.erase(id);
    }
    for (const Bytes32 &record : ledger.records) {
      forget(record);
    }
    for (const Bytes32 &identity : ledger.credits) {
      if (creditIds.contains(identity)) {
        creditIds.erase(identity);
      }
      if (obligations.contains(identity)) {
        obligations.erase(identity);
      }
    }
    if (slotJobs.contains(slot)) slotJobs.erase(slot);
    if (slotRule.contains(slot)) slotRule.erase(slot);
    if (summaries.contains(slot)) summaries.erase(slot);
    slots.erase(slot);
  }

  // --- derived state -------------------------------------------------------------
  bool liveWorkKey(const Bytes32 &beneficiary, const Bytes32 &key, std::int64_t t) const {
    const KeyEnrollments *index = keyEnrollments.find(key);
    return index != nullptr &&
           std::any_of(index->begin(), index->end(), [&](const auto &entry) {
             return entry.second.first == beneficiary && entry.second.second > t;
           });
  }
  bool enrolledEver(const Bytes32 &beneficiary, const Bytes32 &key) const {
    const KeyEnrollments *index = keyEnrollments.find(key);
    return index != nullptr && std::any_of(index->begin(), index->end(), [&](const auto &entry) {
             return entry.second.first == beneficiary;
           });
  }
  static I128 sessionEnd(const SessionState &session) {
    return static_cast<I128>(session.cycles.rbegin()->second.start) + kCycle;
  }
  static I128 effectiveEnd(const SessionState &session) {
    const I128 end = sessionEnd(session);
    return session.stopped ? std::min<I128>(end, *session.stopped) : end;
  }
  bool stoppedBefore(const AssignmentState &a, I128 moment) const {
    const auto &session = sessions.at(a.body.session);
    return session.stopped && static_cast<I128>(*session.stopped) < moment;
  }
  bool paused(const Bytes &binding, std::uint64_t h) const {
    if (binding.empty()) {
      return false;
    }
    const std::uint64_t *effective = pausedBindings.find(verifierKey(binding));
    return effective != nullptr && *effective <= h;
  }
  bool allPathsPaused(const AssignmentState &a, std::uint64_t h) const {
    return a.profile == 2 && paused(a.verifier, h) &&
           (a.fallback.empty() || paused(a.fallback, h));
  }
  const RequestState *waitingRequest(const Bytes32 &beneficiary, std::int64_t t) const {
    const Bytes32 *found = waiting.find(beneficiary);
    if (found == nullptr) {
      return nullptr;
    }
    const RequestState &request = requests.at(*found);
    return request.phase == RequestPhase::WAITING && t <= request.expiry ? &request : nullptr;
  }
  Status cycleStatus(const Bytes32 &sessionId, std::uint64_t cycle, std::int64_t t) const {
    const SessionState &session = sessions.at(sessionId);
    const CycleState &record = session.cycles.at(cycle);
    if (record.memo == 1) {
      return Status::QUALIFIED;
    }
    if (record.memo == 2) {
      return Status::FAILED;
    }
    const I128 end = static_cast<I128>(record.start) + kCycle;
    if (session.stopped && static_cast<I128>(*session.stopped) < end) {
      return Status::FAILED;
    }
    bool covered = true;
    bool gap = false;
    for (std::uint64_t slot = record.firstSlot; slot < record.firstSlot + 60; ++slot) {
      bool accepted = false;
      bool allClosed = true;
      if (const auto *jobs = slotJobs.find(slot)) {
        for (const Bytes32 &id : *jobs) {
          const auto &job = assignments.at(id).body;
          if (job.session != sessionId || job.cycle != cycle) {
            continue;
          }
          const OutcomeState *outcome = outcomes.find(id);
          if (outcome == nullptr) {
            allClosed = false;
          } else if (outcome->disposition == 1) {
            accepted = true;
          }
        }
      }
      if (accepted) {
        continue;
      }
      covered = false;
      if (static_cast<I128>(t) >= slotStart(slot) + kSlice + kGrace && allClosed) {
        gap = true;
      }
    }
    if (covered) {
      return Status::QUALIFIED;
    }
    return gap ? Status::FAILED : Status::UNRESOLVED;
  }
  bool over(const std::string &name, std::uint32_t limit, std::uint64_t h) {
    if (counterHeight != h) {
      counterHeight = h;
      counters.clear();
    }
    return counters[name] >= limit;
  }
  void bump(const Record &record, std::uint64_t h) {
    if (counterHeight != h) {
      counterHeight = h;
      counters.clear();
    }
    switch (record.kind()) {
    case Kind::ENROLLMENT:
    case Kind::SESSION_REQUEST:
    case Kind::SESSION_STOP:
      ++counters["admission"];
      break;
    case Kind::DISPUTE:
      ++counters["dispute"];
      break;
    case Kind::PAUSE:
      ++counters["pause"];
      break;
    case Kind::SESSION_START:
      if (requests.at(record.as<SessionStart>().request).kind == 1) {
        ++counters["start"];
      }
      break;
    default:
      break;
    }
  }

  Bytes32 creditIdentity(const Bytes32 &rule, std::uint64_t slot, const Bytes32 &beneficiary,
                         const Bytes32 &session, std::uint64_t cycle, std::uint8_t phase) const {
    const std::uint64_t year = slot / 525600 + 1;
    Bytes source;
    appendText(source, context.chainId);
    append(source, context.genesis.span());
    append(source, rule.span());
    source.push_back(1);
    appendUint(source, year, 4);
    appendUint(source, slot, 8);
    const Bytes32 authorization = crypto::taggedHash("PROT/SOURCE", source);
    Bytes data;
    appendText(data, context.chainId);
    append(data, context.genesis.span());
    append(data, rule.span());
    appendUint(data, slot, 8);
    append(data, authorization.span());
    append(data, beneficiary.span());
    append(data, session.span());
    appendUint(data, cycle, 8);
    data.push_back(phase);
    return crypto::taggedHash("PROT/CREDIT", data);
  }

  void note(std::uint64_t slot, const Bytes32 &record) {
    slots.edit(slot).records.push_back(record);
  }

  // --- settlement ------------------------------------------------------------------
  struct Entitlement {
    Bytes32 first;
    Bytes32 second;
    U128 total = 0;
    U128 base = 0;
  };
  Entitlement entitlement(std::uint64_t slot, const SummaryEntry &final, const CycleKey &cycle,
                          std::uint64_t weight) const {
    const Bytes32 rule = slotRule.at(slot);
    const Bytes32 beneficiary = sessions.at(cycle.first).beneficiary;
    Entitlement e;
    e.first = creditIdentity(rule, slot, beneficiary, cycle.first, cycle.second, 1);
    e.second = creditIdentity(rule, slot, beneficiary, cycle.first, cycle.second, 2);
    e.total = final.qualified && *final.qualified
                  ? static_cast<U128>(final.released) * 100 * weight / *final.qualified
                  : 0;
    e.base = final.accepted ? static_cast<U128>(final.released) * 100 * weight / final.accepted
                            : 0;
    return e;
  }
  void obligation(const Bytes32 &identity, std::uint64_t slot, const CycleKey &cycle,
                  std::uint8_t phase, U128 amount) {
    if (creditIds.contains(identity) || amount == 0) {
      if (obligations.contains(identity)) {
        obligations.erase(identity);
      }
      return;
    }
    obligations.put(identity, Obligation{slot, sessions.at(cycle.first).beneficiary, cycle.first,
                                         cycle.second, phase,
                                         static_cast<std::uint64_t>(amount)});
  }
  // After a summary: memoize final statuses and record what remains owed.
  void settleSummary(std::uint64_t slot, std::int64_t t, const SummaryState &state) {
    const SummaryEntry &chosen = state.final ? *state.final : *state.provisional;
    for (const auto &[cycle, weight] : chosen.weights) {
      const Status status = cycleStatus(cycle.first, cycle.second, t);
      if (status != Status::UNRESOLVED) {
        auto &record = sessions.edit(cycle.first).cycles.at(cycle.second);
        record.memo = status == Status::QUALIFIED ? 1 : 2;
      }
      const Bytes32 rule = slotRule.at(slot);
      const Bytes32 beneficiary = sessions.at(cycle.first).beneficiary;
      const Bytes32 first = creditIdentity(rule, slot, beneficiary, cycle.first, cycle.second, 1);
      const Bytes32 second = creditIdentity(rule, slot, beneficiary, cycle.first, cycle.second, 2);
      if (status == Status::FAILED) {
        obligation(first, slot, cycle, 1, 0);
        obligation(second, slot, cycle, 2, 0);
        continue;
      }
      if (!state.final) {
        const U128 base = chosen.accepted
                              ? static_cast<U128>(chosen.released) * 100 * weight / chosen.accepted
                              : 0;
        obligation(first, slot, cycle, 1, base);
        continue;
      }
      const Entitlement e = entitlement(slot, *state.final, cycle, weight);
      obligation(first, slot, cycle, 1, e.base);
      obligation(second, slot, cycle, 2, e.total > e.base ? e.total - e.base : 0);
    }
    checkSettled(slot, t);
  }
  bool entitlementSettled(std::uint64_t slot, const SummaryEntry &final, const CycleKey &cycle,
                          std::uint64_t weight) const {
    const SessionState &session = sessions.at(cycle.first);
    const CycleState &record = session.cycles.at(cycle.second);
    if (record.memo == 2) {
      return true;
    }
    if (record.memo != 1) {
      return false;
    }
    const Entitlement e = entitlement(slot, final, cycle, weight);
    if (e.total == 0 || creditIds.contains(e.second)) {
      return true;
    }
    return e.total <= e.base && (e.base == 0 || creditIds.contains(e.first));
  }
  void checkSettled(std::uint64_t slot, std::int64_t t) {
    const SlotLedger *ledger = slots.find(slot);
    const SummaryState *summary = summaries.find(slot);
    if (ledger == nullptr || ledger->settled || summary == nullptr || !summary->final) {
      return;
    }
    for (const auto &[cycle, weight] : summary->final->weights) {
      if (!entitlementSettled(slot, *summary->final, cycle, weight)) {
        return;
      }
    }
    slots.edit(slot).settled = t;
    schedule(clampTime(static_cast<I128>(t) + kRetain), Due::SLOT, keyBytes(slot));
  }
  // Whole units leave the carry oldest source first; at most 99 subdivisions stay.
  void pay(const Decoded &d, const Credit &r, std::uint64_t h,
           const std::vector<std::pair<Bytes32, std::uint64_t>> &sources) {
    Carry carry = carries.find(r.beneficiary) ? carries.at(r.beneficiary) : Carry{};
    for (const auto &source : sources) {
      if (source.second > 0) {
        carry.push_back(source);
      }
    }
    U128 total = 0;
    for (const auto &source : carry) {
      total += source.second;
    }
    const U128 units = total / 100;
    if (units > std::numeric_limits<std::uint64_t>::max()) {
      throw Reject{Decision::INCONSISTENT};
    }
    U128 owed = units * 100;
    Receipt receipt;
    receipt.height = h;
    receipt.beneficiary = r.beneficiary;
    receipt.units = static_cast<std::uint64_t>(units);
    Carry rest;
    for (const auto &source : carry) {
      const U128 taken = std::min<U128>(owed, source.second);
      owed -= taken;
      if (taken > 0) {
        receipt.sources.emplace_back(source.first, static_cast<std::uint64_t>(taken));
      }
      if (source.second > taken) {
        rest.emplace_back(source.first, source.second - static_cast<std::uint64_t>(taken));
      }
    }
    receipt.carry = static_cast<std::uint64_t>(total - units * 100);
    if (rest.empty()) {
      if (carries.contains(r.beneficiary)) {
        carries.erase(r.beneficiary);
      }
    } else {
      carries.put(r.beneficiary, std::move(rest));
    }
    if (units > 0) {
      const Bytes32 lot = crypto::taggedHash("PROT/PENDING-LOT", d.id.span());
      receipt.lot = lot;
      lots.put(lot, PendingLot{r.beneficiary, static_cast<std::uint64_t>(units), h, d.id});
      bumpScalar("pending-units", static_cast<std::int64_t>(units));
      bumpScalar("pending-lots", 1);
    }
    receipts.put(d.id, std::move(receipt));
    bumpScalar("settled-credits", 1);
    hashes.put(1, d.id); // settlement cursor: the last credit settled
  }

  // --- admission ---------------------------------------------------------------------
  void admit(const Decoded &decoded, std::uint64_t h, std::int64_t t) {
    const Record &record = decoded.record;
    const RulePolicy *rule = nullptr;
    const Kind kind = record.kind();
    if (kind != Kind::PACKAGE) {
      deny(record.chainId != context.chainId || record.genesis != context.genesis,
           Decision::WRONG_NETWORK);
      const auto found = rules.find(record.rule);
      deny(found == rules.end(), Decision::UNKNOWN_RULES);
      rule = found->second;
      deny(record.profile != rule->profile, Decision::WRONG_PROFILE);
      deny(rule->activation > h, Decision::INACTIVE);
      const auto current = currentRule(h);
      switch (kind) {
      case Kind::ENROLLMENT:
      case Kind::SESSION_REQUEST:
      case Kind::SESSION_START:
      case Kind::SESSION_STOP:
      case Kind::PAUSE:
      case Kind::BINDING:
      case Kind::HANDOVER:
      case Kind::RECOVERY:
        deny(!current || record.rule != *current, Decision::INACTIVE);
        break;
      case Kind::ASSIGNMENT: {
        const Bytes32 *pinned = slotRule.find(record.as<Assignment>().slot);
        const auto expected = pinned != nullptr ? std::optional<Bytes32>(*pinned) : current;
        deny(!expected || record.rule != *expected, Decision::INACTIVE);
        break;
      }
      case Kind::SUMMARY:
      case Kind::CREDIT: {
        const std::uint64_t slot = kind == Kind::SUMMARY ? record.as<Summary>().slot
                                                         : record.as<Credit>().slot;
        const Bytes32 *pinned = slotRule.find(slot);
        deny(pinned != nullptr && *pinned != record.rule, Decision::INACTIVE);
        break;
      }
      default: {
        const Bytes32 reference = std::visit(
            [](const auto &body) -> Bytes32 {
              if constexpr (requires { body.assignment; }) {
                return body.assignment;
              } else {
                return Bytes32{};
              }
            },
            record.body);
        const AssignmentState *known = assignments.find(reference);
        deny(known != nullptr && known->rule != record.rule, Decision::INACTIVE);
        break;
      }
      }
    }
    deny(accepted.contains(decoded.id), Decision::DUPLICATE);
    switch (kind) {
    case Kind::ENROLLMENT: enrollment(decoded, h, t); break;
    case Kind::SESSION_REQUEST: sessionRequest(decoded, h, t); break;
    case Kind::SESSION_START: sessionStart(decoded, h, t); break;
    case Kind::SESSION_STOP: sessionStop(decoded, h, t); break;
    case Kind::ASSIGNMENT: assignment(decoded, *rule, h, t); break;
    case Kind::CHALLENGE: challenge(decoded, *rule, h, t); break;
    case Kind::SEAL: seal(decoded, h, t); break;
    case Kind::DELIVERY: delivery(decoded, h, t); break;
    case Kind::COVERAGE: coverageProof(decoded, h, t); break;
    case Kind::DISPUTE: dispute(decoded, h, t); break;
    case Kind::OUTCOME: outcome(decoded, h, t); break;
    case Kind::SUMMARY: summary(decoded, *rule, h, t); break;
    case Kind::CREDIT: credit(decoded, h, t); break;
    case Kind::PAUSE: pause(decoded, *rule, h, t); break;
    case Kind::PACKAGE: package(decoded); break;
    case Kind::BINDING: binding(decoded, h); break;
    case Kind::HANDOVER: handover(decoded, h, t); break;
    case Kind::RECOVERY: recovery(decoded, h, t); break;
    }
    bump(record, h);
    accepted.put(decoded.id, 1);
    bumpScalar("accepted-total", 1);
  }

  void enrollment(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Enrollment>();
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    deny(!(t < r.expiry &&
           static_cast<I128>(r.expiry) <= static_cast<I128>(time(r.anchor.height)) + 2592000),
         Decision::STALE);
    const Bytes32 beneficiary = Codec::account(r.beneficiaryKey);
    const std::uint64_t *sequence = enrollSequence.find(beneficiary);
    deny(sequence != nullptr && r.sequence <= *sequence, Decision::REPLAYED);
    const KeyEnrollments *index = keyEnrollments.find(r.workKey);
    deny(index != nullptr && std::any_of(index->begin(), index->end(),
                                         [&](const auto &entry) {
                                           return entry.second.first != beneficiary &&
                                                  entry.second.second > t;
                                         }),
         Decision::CONFLICT);
    deny(over("admission", 16, h), Decision::LIMIT);
    deny(scalar("enrollments") >= kMaxEnrollments, Decision::LIMIT);
    enrollments.put(d.id, EnrollmentState{beneficiary, r.workKey, r.expiry});
    keyEnrollments.edit(r.workKey)[d.id] = {beneficiary, r.expiry};
    beneficiaryEnrollments.edit(beneficiary) += 1;
    enrollSequence.put(beneficiary, r.sequence);
    bumpScalar("enrollments", 1);
    schedule(clampTime(static_cast<I128>(r.expiry) + kEnrollmentRetain), Due::ENROLLMENT,
             keyBytes(d.id));
  }

  void sessionRequest(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionRequest>();
    const EnrollmentState *enrolled = enrollments.find(r.enrollment);
    deny(enrolled == nullptr, Decision::UNKNOWN_REFERENCE);
    const SessionState *session = nullptr;
    if (r.requestKind == 2) {
      session = sessions.find(r.session);
      deny(session == nullptr, Decision::UNKNOWN_REFERENCE);
    }
    deny(enrolled->beneficiary != r.beneficiary || enrolled->workKey != r.workKey,
         Decision::BINDING_MISMATCH);
    deny(session != nullptr && session->beneficiary != r.beneficiary,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t) || enrolled->expiry <= t, Decision::STALE);
    deny(session != nullptr && session->stopped.has_value(), Decision::STALE);
    if (session != nullptr) {
      const I128 end = sessionEnd(*session);
      deny(!(end - kSlice <= t && t < end), Decision::OUTSIDE_WINDOW);
    }
    const std::uint64_t *sequence = requestSequence.find(r.beneficiary);
    deny(sequence != nullptr && r.sequence <= *sequence, Decision::REPLAYED);
    deny(waitingRequest(r.beneficiary, t) != nullptr, Decision::CONFLICT);
    if (r.requestKind == 1) {
      bool live = false;
      if (const auto *owned = beneficiarySessions.find(r.beneficiary)) {
        for (const Bytes32 &id : *owned) {
          const SessionState &other = sessions.at(id);
          live = live || (!other.stopped && sessionEnd(other) > t);
        }
      }
      deny(live, Decision::CONFLICT);
    }
    deny(over("admission", 16, h), Decision::LIMIT);
    const auto *queue = waitingQueue.find(0);
    deny(queue != nullptr && queue->size() >= 64, Decision::LIMIT);
    deny(session != nullptr && r.cycle != session->cycles.rbegin()->first + 1,
         Decision::INCONSISTENT);
    RequestState request;
    request.beneficiary = r.beneficiary;
    request.workKey = r.workKey;
    request.session = r.session;
    request.kind = r.requestKind;
    request.cycle = r.cycle;
    request.mask = r.serviceMask;
    request.size = r.sizeClass;
    request.jobs = r.maxJobs;
    request.expiry = session == nullptr ? t + kSlice
                                        : static_cast<std::int64_t>(sessionEnd(*session));
    const std::int64_t expiry = request.expiry;
    requests.put(d.id, std::move(request));
    waiting.put(r.beneficiary, d.id);
    waitingQueue.edit(0).emplace_back(expiry, d.id);
    requestSequence.put(r.beneficiary, r.sequence);
    schedule(clampTime(static_cast<I128>(expiry) + kRequestRetain + 1), Due::REQUEST,
             keyBytes(d.id));
  }

  void sessionStart(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionStart>();
    const RequestState *found = requests.find(r.request);
    deny(found == nullptr, Decision::UNKNOWN_REFERENCE);
    const RequestState &request = *found;
    const Bytes32 expected = request.kind == 1 ? r.request : request.session;
    deny(request.beneficiary != r.beneficiary || request.workKey != r.workKey ||
             request.cycle != r.cycle || r.session != expected,
         Decision::BINDING_MISMATCH);
    deny(request.phase == RequestPhase::WAITING && t > request.expiry, Decision::STALE);
    const SessionState *session = nullptr;
    if (request.kind == 2) {
      session = &sessions.at(r.session);
      deny(session->stopped.has_value(), Decision::STALE);
    }
    deny(request.phase != RequestPhase::WAITING, Decision::CONFLICT);
    deny(request.kind == 1 && over("start", 8, h), Decision::LIMIT);
    deny((request.kind == 1 && scalar("sessions") >= kMaxSessions) ||
             scalar("cycles") >= kMaxCycles,
         Decision::LIMIT);
    if (request.kind == 1) {
      const I128 elapsed = static_cast<I128>(t) - context.origin;
      const I128 first = (elapsed + kSlice - 1) / kSlice;
      deny(static_cast<I128>(r.firstSlot) != first ||
               static_cast<I128>(r.cycleStart) != context.origin + kSlice * first,
           Decision::INCONSISTENT);
      bool overlap = false;
      if (const auto *owned = beneficiarySessions.find(r.beneficiary)) {
        for (const Bytes32 &id : *owned) {
          overlap = overlap || effectiveEnd(sessions.at(id)) > r.cycleStart;
        }
      }
      deny(overlap, Decision::INCONSISTENT);
    } else {
      const CycleState &previous = session->cycles.rbegin()->second;
      deny(static_cast<I128>(r.cycleStart) != static_cast<I128>(previous.start) + kCycle ||
               static_cast<I128>(r.firstSlot) !=
                   (static_cast<I128>(r.cycleStart) - context.origin) / kSlice ||
               r.cycleStart < t,
           Decision::INCONSISTENT);
    }
    CycleState cycle;
    cycle.start = r.cycleStart;
    cycle.firstSlot = r.firstSlot;
    cycle.mask = request.mask;
    cycle.size = request.size;
    cycle.jobs = request.jobs;
    const std::uint8_t kind = request.kind;
    if (kind == 1) {
      SessionState created;
      created.beneficiary = r.beneficiary;
      created.cycles[0] = cycle;
      sessions.put(r.session, std::move(created));
      beneficiarySessions.edit(r.beneficiary).insert(r.session);
      bumpScalar("sessions", 1);
    } else {
      sessions.edit(r.session).cycles[r.cycle] = cycle;
    }
    bumpScalar("cycles", 1);
    RequestState &started = requests.edit(r.request);
    started.phase = RequestPhase::STARTED;
    started.start = d.id;
    waiting.erase(r.beneficiary);
    unqueue(r.request);
    schedule(clampTime(static_cast<I128>(r.cycleStart) + kCycle + kRetain), Due::SESSION,
             keyBytes(r.session));
  }

  void sessionStop(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionStop>();
    const SessionState *found = sessions.find(r.session);
    deny(found == nullptr, Decision::UNKNOWN_REFERENCE);
    const SessionState &session = *found;
    deny(session.beneficiary != r.beneficiary, Decision::BINDING_MISMATCH);
    deny(r.role == 1 && Codec::account(r.signer) != r.beneficiary, Decision::BINDING_MISMATCH);
    deny(r.role == 2 && !liveWorkKey(r.beneficiary, r.signer, t), Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    deny(session.stopped.has_value() || sessionEnd(session) <= t, Decision::STALE);
    deny(over("admission", 16, h), Decision::LIMIT);
    SessionState &stopped = sessions.edit(r.session);
    stopped.stopped = t;
    stopped.stop = d.id;
    if (const Bytes32 *pending = waiting.find(r.beneficiary)) {
      const Bytes32 requestId = *pending;
      const RequestState &request = requests.at(requestId);
      if (request.phase == RequestPhase::WAITING && t <= request.expiry && request.kind == 2 &&
          request.session == r.session) {
        requests.edit(requestId).phase = RequestPhase::CANCELED;
        waiting.erase(r.beneficiary);
        unqueue(requestId);
      }
    }
    schedule(clampTime(static_cast<I128>(t) + kRetain), Due::SESSION, keyBytes(r.session));
  }

  void assignment(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Assignment>();
    const SessionState *foundSession = sessions.find(r.session);
    deny(foundSession == nullptr || foundSession->cycles.count(r.cycle) == 0,
         Decision::UNKNOWN_REFERENCE);
    const SessionState &session = *foundSession;
    const CycleState &cycle = session.cycles.at(r.cycle);
    const ServicePolicy *service = policy(rule, r.service);
    deny(session.beneficiary != r.beneficiary, Decision::BINDING_MISMATCH);
    deny(!(cycle.firstSlot <= r.slot && static_cast<U128>(r.slot) < static_cast<U128>(cycle.firstSlot) + 60),
         Decision::BINDING_MISMATCH);
    deny(!enrolledEver(r.beneficiary, r.workKey), Decision::BINDING_MISMATCH);
    deny(((cycle.mask >> (r.service - 1)) & 1U) == 0, Decision::BINDING_MISMATCH);
    deny(service == nullptr || !service->enabled || service->program != r.program,
         Decision::BINDING_MISMATCH);
    if (d.record.profile == 2) {
      deny(service->verifier != r.verifier, Decision::BINDING_MISMATCH);
      deny(service->fallback != r.fallback, Decision::BINDING_MISMATCH);
      deny(Codec::account(r.checker) == r.beneficiary || enrolledEver(r.beneficiary, r.checker),
           Decision::BINDING_MISMATCH);
    }
    deny(session.stopped.has_value(), Decision::STALE);
    deny(!liveWorkKey(r.beneficiary, r.workKey, t), Decision::STALE);
    deny(static_cast<I128>(t) >= slotStart(r.slot), Decision::OUTSIDE_WINDOW);
    deny(static_cast<U128>(r.slot) > static_cast<U128>(r.originalTrigger) + kNeedWindow,
         Decision::OUTSIDE_WINDOW);
    const Bytes32 needId = Codec::needId(d.record.chainId, d.record.genesis, r.need);
    const NeedState *need = needs.find(needId);
    deny(lanes.contains({r.slot, r.lane}), Decision::CONFLICT);
    const RoundState *thisRound = nullptr;
    const RoundState *previous = nullptr;
    if (need != nullptr) {
      const auto current = need->rounds.find(r.round);
      thisRound = current == need->rounds.end() ? nullptr : &current->second;
      if (r.round >= 1) {
        const auto prior = need->rounds.find(r.round - 1);
        previous = prior == need->rounds.end() ? nullptr : &prior->second;
      }
    }
    const auto unresolved = [&](const RoundState *round) {
      return round != nullptr &&
             std::any_of(round->attempts.begin(), round->attempts.end(),
                         [&](const Bytes32 &id) { return !outcomes.contains(id); });
    };
    deny(unresolved(thisRound), Decision::CONFLICT);
    deny(unresolved(previous), Decision::CONFLICT);
    deny(need != nullptr && need->consumed, Decision::CONSUMED);
    deny(r.maxInputBytes > (std::uint64_t{1} << (19 + cycle.size)), Decision::LIMIT);
    const std::size_t attempts = thisRound ? thisRound->attempts.size() : 0;
    deny(attempts >= 3, Decision::LIMIT);
    std::size_t jobs = 0;
    if (const auto *inSlot = slotJobs.find(r.slot)) {
      for (const Bytes32 &id : *inSlot) {
        const OutcomeState *outcome = outcomes.find(id);
        if (assignments.at(id).body.beneficiary == r.beneficiary &&
            !(outcome != nullptr && outcome->disposition == 7)) {
          ++jobs;
        }
      }
    }
    deny(jobs >= cycle.jobs, Decision::LIMIT);
    if (d.record.profile == 2) {
      deny(paused(bindingBytes(r.verifier), h), Decision::PAUSED);
    }
    if (r.round >= 1 && thisRound == nullptr) {
      const I128 priorTrigger = previous ? previous->trigger : r.originalTrigger;
      const std::size_t priorAttempts = previous ? previous->attempts.size() : 0;
      deny(priorAttempts < 3 && slotOf(t) < priorTrigger + 121, Decision::PREMATURE);
    }
    const I128 age = slotOf(t) - static_cast<I128>(r.trigger);
    deny(age < 0, Decision::INCONSISTENT);
    deny(static_cast<std::uint64_t>(r.weight) !=
             static_cast<std::uint64_t>(service->weight) * (age >= 60 ? 2 : 1),
         Decision::INCONSISTENT);
    deny(r.attempt != attempts + 1, Decision::INCONSISTENT);
    if (need != nullptr) {
      deny(r.originalTrigger != need->original, Decision::INCONSISTENT);
      deny(r.round < need->maxRound || static_cast<std::uint64_t>(r.round) > need->maxRound + 1ULL,
           Decision::INCONSISTENT);
    } else {
      deny(r.round > 1, Decision::INCONSISTENT);
    }
    if (thisRound != nullptr) {
      deny(r.trigger != thisRound->trigger, Decision::INCONSISTENT);
    } else if (r.round >= 1) {
      deny(previous == nullptr && r.round != 1, Decision::INCONSISTENT);
      const I128 priorTrigger = previous ? previous->trigger : r.originalTrigger;
      I128 close = priorTrigger + 121;
      if (previous != nullptr) {
        if (previous->attempts.size() == 3) {
          close = slotOf(assignments.at(previous->attempts[2]).time);
        }
        for (const Bytes32 &id : previous->attempts) {
          close = std::max(close, slotOf(outcomes.at(id).time));
        }
      }
      deny(static_cast<I128>(r.trigger) < close + 120, Decision::INCONSISTENT);
    }
    AssignmentState state;
    state.record = d.bytes;
    state.body = r;
    state.rule = d.record.rule;
    state.profile = d.record.profile;
    state.needId = needId;
    state.inputsDigest = Codec::inputsDigest(r.inputs);
    if (d.record.profile == 2) {
      state.verifier = bindingBytes(r.verifier);
      state.fallback = optionalBinding(r.fallback);
    }
    state.time = t;
    const bool created = need == nullptr;
    assignments.put(d.id, std::move(state));
    if (!slotRule.contains(r.slot)) {
      slotRule.put(r.slot, d.record.rule);
    }
    slotJobs.edit(r.slot).push_back(d.id);
    lanes.put({r.slot, r.lane}, d.id);
    NeedState &entry = needs.edit(needId);
    if (created) {
      entry.maxRound = r.round;
      entry.original = r.originalTrigger;
      schedule(needDeadline(r.originalTrigger), Due::NEED, keyBytes(needId));
    }
    entry.maxRound = std::max(entry.maxRound, r.round);
    entry.live += 1;
    auto &round = entry.rounds[r.round];
    if (round.attempts.empty()) {
      round.trigger = r.trigger;
    }
    round.attempts.push_back(d.id);
    SessionState &owner = sessions.edit(r.session);
    owner.jobs += 1;
    owner.cycles.at(r.cycle).assigned += 1;
    note(r.slot, d.id);
  }

  std::pair<I128, I128> window(const AssignmentState &a) const {
    const I128 start = slotStart(a.body.slot);
    return {start, start + kSlice};
  }

  void challenge(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Challenge>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr, Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    deny(policy(rule, a.body.service)->generator != r.generator, Decision::BINDING_MISMATCH);
    const auto [s, e] = window(a);
    const auto opening = header(r.openingHeight);
    deny(!opening || opening->id != r.openingId || opening->time != r.openingTime,
         Decision::STALE);
    deny(stoppedBefore(a, e) || outcomes.contains(r.assignment), Decision::STALE);
    deny(r.openingHeight >= h, Decision::OUTSIDE_WINDOW);
    deny(!(s <= r.openingTime && r.openingTime < s + 20), Decision::OUTSIDE_WINDOW);
    deny(r.openingHeight > 0 && static_cast<I128>(time(r.openingHeight - 1)) >= s,
         Decision::OUTSIDE_WINDOW);
    deny(static_cast<I128>(t) >= e, Decision::OUTSIDE_WINDOW);
    deny(challenges.contains(r.assignment), Decision::CONFLICT);
    const std::uint64_t slot = a.body.slot;
    challenges.put(r.assignment,
                   ChallengeState{d.id, h, Codec::challengeSeed(r.generator, r.openingId,
                                                                r.assignment)});
    note(slot, d.id);
  }

  static bool sameJob(const Assignment &a, const Bytes32 &beneficiary, const Bytes32 &workKey,
                      const Bytes32 &session, std::uint64_t cycle, std::uint64_t slot) {
    return beneficiary == a.beneficiary && workKey == a.workKey && session == a.session &&
           cycle == a.cycle && slot == a.slot;
  }

  void seal(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Seal>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr || !challenges.contains(r.assignment), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    const ChallengeState &chal = challenges.at(r.assignment);
    deny(chal.id != r.challenge ||
             !sameJob(a.body, r.beneficiary, r.workKey, r.session, r.cycle, r.slot),
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    deny(stoppedBefore(a, e) || outcomes.contains(r.assignment), Decision::STALE);
    deny(chal.height >= h || !(s + 40 <= t && t < e), Decision::OUTSIDE_WINDOW);
    deny(seals.contains(r.assignment), Decision::CONFLICT);
    const std::uint64_t slot = a.body.slot;
    seals.put(r.assignment, SealState{d.id, h, r.answer, r.output});
    note(slot, d.id);
  }

  void delivery(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Delivery>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr || !seals.contains(r.assignment), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    const SealState &sealed = seals.at(r.assignment);
    const Evidence &ev = r.evidence;
    deny(sealed.id != r.seal ||
             !sameJob(a.body, r.beneficiary, r.workKey, r.session, r.cycle, r.slot),
         Decision::BINDING_MISMATCH);
    deny(Codec::answerCommitment(ev) != sealed.answer, Decision::BINDING_MISMATCH);
    deny(ev.inputsDigest != a.inputsDigest || ev.program != a.body.program ||
             ev.output != sealed.output,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    (void)s;
    deny(stoppedBefore(a, e) || outcomes.contains(r.assignment), Decision::STALE);
    deny(sealed.height >= h || static_cast<I128>(t) > e + 60, Decision::OUTSIDE_WINDOW);
    deny(deliveries.contains(r.assignment), Decision::CONFLICT);
    std::vector<std::uint32_t> expected;
    const auto service = a.body.service;
    if (service == 1 || service == 5) {
      const auto &inputs = a.body.inputs;
      const std::uint64_t population =
          service == 5 ? inputs.encoding.totalShards
                       : inputs.objectBytes / inputs.pieceBytes +
                             (inputs.objectBytes % inputs.pieceBytes != 0 ? 1 : 0);
      const std::uint32_t count = service == 5 ? inputs.sampleCount : inputs.pieceCount;
      try {
        expected = Codec::select(challenges.at(r.assignment).seed, population, count);
      } catch (const CodecError &) {
        throw Reject{Decision::INCONSISTENT};
      }
    }
    deny(ev.selection != expected, Decision::INCONSISTENT);
    const std::uint64_t slot = a.body.slot;
    deliveries.put(r.assignment, DeliveryState{d.id, h, ev.output});
    note(slot, d.id);
  }

  void coverageProof(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Coverage>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr || !deliveries.contains(r.assignment), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    const DeliveryState &delivered = deliveries.at(r.assignment);
    deny(delivered.id != r.delivery || r.slot != a.body.slot, Decision::BINDING_MISMATCH);
    deny(r.checker == a.body.workKey || Codec::account(r.checker) == a.body.beneficiary ||
             enrolledEver(a.body.beneficiary, r.checker),
         Decision::BINDING_MISMATCH);
    Bytes verifier;
    if (d.record.profile == 1) {
      deny(r.verifierHash != a.body.program, Decision::BINDING_MISMATCH);
      verifier.assign(r.verifierHash.bytes().begin(), r.verifierHash.bytes().end());
    } else {
      deny(r.checker != a.body.checker, Decision::BINDING_MISMATCH);
      verifier = bindingBytes(r.verifier);
      const Bytes &pinned = r.path == 1 ? a.verifier : a.fallback;
      deny(pinned.empty() || pinned != verifier, Decision::BINDING_MISMATCH);
    }
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    (void)s;
    deny(stoppedBefore(a, e) || outcomes.contains(r.assignment), Decision::STALE);
    deny(delivered.height >= h || static_cast<I128>(t) > e + kGrace, Decision::OUTSIDE_WINDOW);
    const auto *proofs = coverage.find(r.assignment);
    deny(proofs != nullptr && proofs->count({r.checker, r.path}) != 0, Decision::CONFLICT);
    deny(d.record.profile == 2 && paused(verifier, h), Decision::PAUSED);
    deny(r.checkedOutput != delivered.output, Decision::INCONSISTENT);
    const std::uint64_t slot = a.body.slot;
    coverage.edit(r.assignment)[{r.checker, r.path}] = ProofState{r.result, verifier};
    note(slot, d.id);
  }

  void dispute(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Dispute>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr || !deliveries.contains(r.assignment), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    const DeliveryState &delivered = deliveries.at(r.assignment);
    deny(delivered.id != r.delivery || r.disputant == a.body.workKey,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    (void)s;
    deny(stoppedBefore(a, e) || outcomes.contains(r.assignment), Decision::STALE);
    deny(delivered.height >= h || static_cast<I128>(t) > e + kGrace, Decision::OUTSIDE_WINDOW);
    const auto *claims = disputes.find(r.assignment);
    const std::size_t existing = claims == nullptr ? 0 : claims->size();
    deny(claims != nullptr && claims->count(r.disputant) != 0, Decision::CONFLICT);
    deny(existing >= 4 || over("dispute", 24, h), Decision::LIMIT);
    const std::uint64_t slot = a.body.slot;
    disputes.edit(r.assignment)[r.disputant] = d.id;
    note(slot, d.id);
  }

  void outcome(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Outcome>();
    const AssignmentState *found = assignments.find(r.assignment);
    deny(found == nullptr, Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = *found;
    deny(r.slot != a.body.slot, Decision::BINDING_MISMATCH);
    deny(outcomes.contains(r.assignment), Decision::CONFLICT);
    const auto [s, e] = window(a);
    const std::uint8_t disposition = r.disposition;
    if (stoppedBefore(a, e)) {
      deny(!(disposition == 7 && r.cause == 2), Decision::INCONSISTENT);
    } else if (allPathsPaused(a, h)) {
      deny(disposition != 8, Decision::PAUSED);
    } else if (disposition == 7) {
      deny(r.cause != 1 || challenges.contains(r.assignment) || static_cast<I128>(t) >= s + 20,
           Decision::INCONSISTENT);
    } else {
      deny(static_cast<I128>(t) < e + kGrace, Decision::PREMATURE);
      bool confirmed = false;
      bool usable = false;
      if (const auto *proofs = coverage.find(r.assignment)) {
        for (const auto &entry : *proofs) {
          if (entry.second.result != 1) {
            continue;
          }
          confirmed = true;
          if (!(a.profile == 2 && paused(entry.second.verifier, h))) {
            usable = true;
          }
        }
      }
      std::set<std::uint8_t> stage;
      const bool delivered = deliveries.contains(r.assignment);
      if (!challenges.contains(r.assignment)) {
        stage.insert(2);
      } else if (!seals.contains(r.assignment)) {
        stage.insert(3);
      } else if (!delivered) {
        stage.insert(4);
      } else {
        stage.insert(usable ? 1 : 5);
        const auto *claims = disputes.find(r.assignment);
        if (claims != nullptr && !claims->empty()) {
          stage.insert(6);
        }
      }
      deny(disposition == 1 && stage.count(1) == 0 && confirmed && delivered, Decision::PAUSED);
      deny(stage.count(disposition) == 0, Decision::INCONSISTENT);
      deny(disposition == 1 && r.weight != a.body.weight, Decision::INCONSISTENT);
      if (disposition == 6) {
        const auto &claims = disputes.at(r.assignment);
        deny(std::none_of(claims.begin(), claims.end(),
                          [&](const auto &entry) { return entry.second == *r.refutation; }),
             Decision::INCONSISTENT);
      }
    }
    const Bytes32 needId = a.needId;
    const std::uint64_t slot = a.body.slot;
    const std::uint8_t lane = a.body.lane;
    outcomes.put(r.assignment, OutcomeState{d.id, disposition, r.weight, t});
    if (disposition == 1) {
      needs.edit(needId).consumed = true;
    }
    if (disposition == 7) {
      lanes.erase({slot, lane});
    }
    note(slot, d.id);
  }

  void summary(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Summary>();
    deny(!slotRule.contains(r.slot), Decision::UNKNOWN_REFERENCE);
    if (const SummaryState *existing = summaries.find(r.slot)) {
      if (!r.qualified) {
        deny(existing->provisional.has_value() || existing->final.has_value(),
             Decision::CONFLICT);
      } else {
        deny(existing->final.has_value(), Decision::CONFLICT);
      }
    }
    deny(static_cast<I128>(t) < slotStart(r.slot) + kSlice + kGrace, Decision::PREMATURE);
    const std::vector<Bytes32> jobs = slotJobs.at(r.slot);
    deny(std::any_of(jobs.begin(), jobs.end(),
                     [&](const Bytes32 &id) { return !outcomes.contains(id); }),
         Decision::PREMATURE);
    std::map<CycleKey, std::uint64_t> weights;
    for (const Bytes32 &id : jobs) {
      const OutcomeState &result = outcomes.at(id);
      if (result.disposition == 1) {
        const auto &job = assignments.at(id).body;
        weights[{job.session, job.cycle}] += result.weight;
      }
    }
    std::map<CycleKey, Status> statuses;
    for (const auto &entry : weights) {
      statuses[entry.first] = cycleStatus(entry.first.first, entry.first.second, t);
    }
    deny(r.qualified.has_value() &&
             std::any_of(statuses.begin(), statuses.end(),
                         [](const auto &entry) { return entry.second == Status::UNRESOLVED; }),
         Decision::PREMATURE);
    deny(r.budget != Codec::slotBudget(r.slot) || r.target != rule.target,
         Decision::INCONSISTENT);
    U128 accepted = 0;
    for (const auto &entry : weights) {
      accepted += entry.second;
    }
    deny(accepted != r.accepted, Decision::INCONSISTENT);
    std::vector<Bytes32> ordered = jobs;
    std::sort(ordered.begin(), ordered.end());
    std::vector<Bytes32> ids;
    for (const Bytes32 &id : ordered) {
      ids.push_back(outcomes.at(id).id);
    }
    deny(r.outcomeRoot != Codec::merkleRoot(ids), Decision::INCONSISTENT);
    if (r.qualified) {
      U128 qualified = 0;
      for (const auto &entry : weights) {
        if (statuses.at(entry.first) == Status::QUALIFIED) {
          qualified += entry.second;
        }
      }
      deny(qualified != *r.qualified, Decision::INCONSISTENT);
    }
    SummaryEntry entry{r.accepted, r.released, r.qualified, h, std::move(weights)};
    SummaryState &state = summaries.edit(r.slot);
    if (r.qualified) {
      state.final = std::move(entry);
    } else {
      state.provisional = std::move(entry);
    }
    const SummaryState snapshot = state;
    note(r.slot, d.id);
    settleSummary(r.slot, t, snapshot);
  }

  void credit(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Credit>();
    const SummaryState *record = summaries.find(r.slot);
    const SessionState *session = sessions.find(r.session);
    deny(record == nullptr || session == nullptr || session->cycles.count(r.cycle) == 0,
         Decision::UNKNOWN_REFERENCE);
    deny(session->beneficiary != r.beneficiary, Decision::BINDING_MISMATCH);
    const Bytes32 first =
        creditIdentity(d.record.rule, r.slot, r.beneficiary, r.session, r.cycle, 1);
    const Bytes32 second =
        creditIdentity(d.record.rule, r.slot, r.beneficiary, r.session, r.cycle, 2);
    std::vector<Bytes32> spent;
    if (r.phase != 2) {
      spent.push_back(first);
    }
    if (r.phase != 1) {
      spent.push_back(second);
    }
    deny(std::any_of(spent.begin(), spent.end(),
                     [&](const Bytes32 &id) { return creditIds.contains(id); }),
         Decision::CONSUMED);
    const Status status = cycleStatus(r.session, r.cycle, t);
    deny(status == Status::UNRESOLVED, Decision::PREMATURE);
    deny(status == Status::FAILED, Decision::INCONSISTENT);
    const SummaryState &summaryState = *record;
    deny(r.phase != 1 && !summaryState.final, Decision::PREMATURE);
    const I128 end = static_cast<I128>(session->cycles.at(r.cycle).start) + kCycle;
    const std::uint64_t ready = firstAt(end + kGrace, h);
    deny(ready > h, Decision::PREMATURE);
    const SummaryEntry &chosen =
        summaryState.final ? *summaryState.final : *summaryState.provisional;
    const auto weightFound = chosen.weights.find({r.session, r.cycle});
    const std::uint64_t weight = weightFound == chosen.weights.end() ? 0 : weightFound->second;
    const U128 base =
        chosen.accepted ? static_cast<U128>(chosen.released) * 100 * weight / chosen.accepted : 0;
    deny(r.phase == 2 && base > 0 && !creditIds.contains(first), Decision::PREMATURE);
    deny(weight == 0, Decision::INCONSISTENT);
    const bool known = summaryState.final && summaryState.final->height <= ready;
    if (r.phase == 1) {
      deny(known, Decision::INCONSISTENT);
      deny(r.readiness != ready || r.base != base, Decision::INCONSISTENT);
    } else {
      const SummaryEntry &final = *summaryState.final;
      const U128 total = static_cast<U128>(final.released) * 100 * weight / *final.qualified;
      const U128 finalBase = static_cast<U128>(final.released) * 100 * weight / final.accepted;
      if (r.phase == 2) {
        deny(known || r.readiness != std::max(ready, final.height), Decision::INCONSISTENT);
        deny(r.extra != total - finalBase, Decision::INCONSISTENT);
      } else {
        deny(!known || r.readiness != ready, Decision::INCONSISTENT);
        deny(r.base != finalBase || r.extra != total - finalBase, Decision::INCONSISTENT);
      }
    }
    std::vector<std::pair<Bytes32, std::uint64_t>> sources;
    if (r.phase != 2) {
      sources.emplace_back(first, r.base);
    }
    if (r.phase != 1) {
      sources.emplace_back(second, r.extra);
    }
    pay(d, r, h, sources);
    SlotLedger &ledger = slots.edit(r.slot);
    for (const Bytes32 &identity : spent) {
      creditIds.put(identity, {r.slot, d.id});
      ledger.credits.push_back(identity);
      if (obligations.contains(identity)) {
        obligations.erase(identity);
      }
    }
    ledger.records.push_back(d.id);
    checkSettled(r.slot, t);
  }

  void pause(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Pause>();
    const ServicePolicy *service = policy(rule, r.service);
    deny(service == nullptr || !service->enabled ||
             !((service->verifier && *service->verifier == r.verifier) ||
               (service->fallback && *service->fallback == r.verifier)),
         Decision::UNKNOWN_REFERENCE);
    deny(std::any_of(r.approvals.begin(), r.approvals.end(),
                     [&](const Approval &a) { return validators.count(a.validator) == 0; }),
         Decision::UNKNOWN_REFERENCE);
    const auto preimage = std::span<const std::uint8_t>(d.bytes).first(d.preimageEnd);
    deny(!std::all_of(r.approvals.begin(), r.approvals.end(),
                      [&](const Approval &a) {
                        return Codec::verify("PROT/SIGN/PAUSE", preimage,
                                             validators.at(a.validator)->key, a.signature);
                      }),
         Decision::BAD_SIGNATURE);
    const PauseBinding binding{r.service, bindingBytes(r.verifier)};
    const Bytes32 bindingId = bindingKey(binding);
    const Bytes32 decisionId = crypto::taggedHash("PROT/PAUSE-DECISION", preimage);
    const PauseDecision *decision = decisions.find(decisionId);
    const auto parent = r.parentHeight < h ? header(r.parentHeight) : std::nullopt;
    deny(!parent || parent->id != r.parentId, Decision::STALE);
    deny(pauses.contains(bindingId) || (decision != nullptr && decision->approved),
         Decision::STALE);
    const std::uint64_t registry = scalar("registry");
    deny(r.registrySequence <= registry, Decision::STALE);
    deny(h >= r.effectiveHeight, Decision::OUTSIDE_WINDOW);
    deny(decision != nullptr &&
             std::any_of(r.approvals.begin(), r.approvals.end(),
                         [&](const Approval &a) { return decision->counted.count(a.validator) != 0; }),
         Decision::CONFLICT);
    if (decision == nullptr) {
      const Bytes32 *open = openDecisions.find(bindingId);
      const PauseDecision *other = open != nullptr ? decisions.find(*open) : nullptr;
      deny(other != nullptr && !other->approved && h < other->effective, Decision::CONFLICT);
    }
    deny(over("pause", 1, h), Decision::LIMIT);
    deny(r.registrySequence > registry + 1, Decision::INCONSISTENT);
    const bool created = decision == nullptr;
    PauseDecision &state = decisions.edit(decisionId);
    if (created) {
      state.binding = binding;
      state.effective = r.effectiveHeight;
      openDecisions.put(bindingId, decisionId);
      schedule(clampTime(static_cast<I128>(t) + kRetain), Due::DECISION, keyBytes(decisionId));
    }
    for (const Approval &a : r.approvals) {
      state.counted.insert(a.validator);
    }
    U128 total = 0;
    U128 approved = 0;
    std::set<Bytes32> operators;
    for (const auto &validator : context.validators) {
      total += validator.weight;
    }
    for (const Bytes32 &id : state.counted) {
      approved += validators.at(id)->weight;
      operators.insert(validators.at(id)->operatorId);
    }
    if (approved * 3 > total * 2 && operators.size() >= 2) {
      state.approved = true;
      pauses.put(bindingId, r.effectiveHeight);
      const Bytes32 verifier = verifierKey(binding.second);
      const std::uint64_t *earlier = pausedBindings.find(verifier);
      if (earlier == nullptr || *earlier > r.effectiveHeight) {
        pausedBindings.put(verifier, r.effectiveHeight);
      }
      if (const Bytes32 *open = openDecisions.find(bindingId); open && *open == decisionId) {
        openDecisions.erase(bindingId);
      }
      setScalar("registry", r.registrySequence);
    }
    schedule(clampTime(static_cast<I128>(t) + kRetain), Due::ACCEPTED, keyBytes(d.id));
  }

  void package(const Decoded &d) {
    const auto &r = d.record.as<Package>();
    deny(std::any_of(r.dependencies.begin(), r.dependencies.end(),
                     [&](const Bytes32 &id) { return !packages.contains(id); }),
         Decision::UNKNOWN_REFERENCE);
    packages.put(d.id, 1);
  }

  void binding(const Decoded &d, std::uint64_t h) {
    const auto &r = d.record.as<PackageBinding>();
    deny(!packages.contains(r.package), Decision::UNKNOWN_REFERENCE);
    deny(bindings.contains({r.event, r.eventId, r.package}), Decision::CONFLICT);
    deny(r.eventHeight > h, Decision::PREMATURE);
    const auto *state = events.find({r.package, r.protocolVersion});
    if (r.event == 3 || r.event == 4) {
      deny(state == nullptr || state->count(2) == 0 || state->count(3) != 0 ||
               state->count(4) != 0,
           Decision::INCONSISTENT);
    }
    bindings.put({r.event, r.eventId, r.package}, 1);
    events.edit({r.package, r.protocolVersion}).insert(r.event);
  }

  void handover(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Handover>();
    const RecoveryState *found = recoveries.find(r.recovery);
    deny(found == nullptr, Decision::UNKNOWN_REFERENCE);
    const RecoveryState &recovered = *found;
    deny(recovered.klass != r.objectClass || recovered.object != r.object ||
             recovered.position != r.position || recovered.provider != r.toOperator,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto key = std::make_tuple(r.objectClass, r.object, r.position);
    const Bytes32 *holder = holders.find(key);
    deny(!anchorFresh(r.anchor, h, t) || (holder != nullptr && *holder != r.fromOperator),
         Decision::STALE);
    deny(recovered.height >= h, Decision::PREMATURE);
    deny(recovered.result != 1, Decision::INCONSISTENT);
    holders.put(key, r.toOperator);
    schedule(clampTime(static_cast<I128>(t) + kRetain), Due::ACCEPTED, keyBytes(d.id));
  }

  void recovery(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Recovery>();
    deny(r.objectClass == 3 && !packages.contains(r.object), Decision::UNKNOWN_REFERENCE);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    const auto key = std::make_tuple(r.objectClass, r.object, r.position, r.provider,
                                     r.anchor.height);
    deny(recoveryKeys.contains(key), Decision::CONFLICT);
    recoveryKeys.put(key, 1);
    recoveries.put(d.id,
                   RecoveryState{r.objectClass, r.object, r.position, r.provider, r.result, h});
    schedule(clampTime(static_cast<I128>(time(r.anchor.height)) + 600 + kRetain),
             Due::RECOVERY_KEY, keyBytes(key));
    schedule(clampTime(static_cast<I128>(t) + kRecoveryRetain), Due::RECOVERY, keyBytes(d.id));
  }

  void record(std::uint64_t height, Decision code, const Bytes32 &id) {
    Bytes data;
    append(data, transcript.span());
    appendUint(data, height, 8);
    data.push_back(static_cast<std::uint8_t>(code));
    append(data, id.span());
    transcript = crypto::taggedHash("PROT/GATE-TRANSCRIPT", data);
  }

  // Scalars live in the tables between heights.
  void store() {
    if (const Bytes32 *saved = hashes.find(0); saved == nullptr || *saved != transcript) {
      hashes.put(0, transcript);
    }
    setScalar("has-height", lastHeight ? 1 : 0);
    setScalar("last-height", lastHeight.value_or(0));
  }
  void load() {
    const Bytes32 *saved = hashes.find(0);
    transcript = saved ? *saved
                       : crypto::taggedHash("PROT/GATE-TRANSCRIPT", std::string_view{});
    lastHeight = scalar("has-height") ? std::optional<std::uint64_t>(scalar("last-height"))
                                      : std::nullopt;
    counterHeight.reset();
    counters.clear();
  }
};

std::string_view decisionName(Decision decision) {
  static constexpr std::array<std::string_view, 19> names = {
      "ACCEPTED",       "DUPLICATE",        "MALFORMED",   "WRONG_NETWORK",
      "UNKNOWN_RULES",  "WRONG_PROFILE",    "INACTIVE",    "UNKNOWN_REFERENCE",
      "BINDING_MISMATCH", "STALE",          "OUTSIDE_WINDOW", "REPLAYED",
      "CONFLICT",       "CONSUMED",         "LIMIT",       "PAUSED",
      "PREMATURE",      "INCONSISTENT",     "BAD_SIGNATURE"};
  const auto index = static_cast<std::size_t>(decision);
  return index < names.size() ? names[index] : std::string_view("UNKNOWN");
}

ProtectionEvidenceGate::ProtectionEvidenceGate(GateContext context,
                                               const FinalizedChainView &chain)
    : m_state(std::make_unique<State>(std::move(context), chain)) {}

ProtectionEvidenceGate::~ProtectionEvidenceGate() = default;
ProtectionEvidenceGate::ProtectionEvidenceGate(ProtectionEvidenceGate &&) noexcept = default;
ProtectionEvidenceGate &
ProtectionEvidenceGate::operator=(ProtectionEvidenceGate &&) noexcept = default;

Decision ProtectionEvidenceGate::apply(std::uint64_t height, std::span<const std::uint8_t> bytes) {
  State &state = *m_state;
  if (state.lastHeight && height < *state.lastHeight) {
    throw std::invalid_argument("protection evidence heights must not decrease");
  }
  const std::int64_t t = state.time(height);
  if (!state.lastHeight || height > *state.lastHeight) {
    state.enter(height, t);
  }
  state.lastHeight = height;
  Decision code = Decision::ACCEPTED;
  Bytes32 id;
  try {
    const Decoded decoded = ProtectionEvidenceCodec::decode(bytes);
    id = decoded.id;
    try {
      state.admit(decoded, height, t);
      if (state.keepJournal) {
        state.journal.emplace_back(height, decoded.bytes);
      }
    } catch (const Reject &reject) {
      code = reject.code;
    }
  } catch (const CodecError &) {
    code = Decision::MALFORMED;
    id = crypto::taggedHash("PROT/REJECTED", bytes);
  }
  state.record(height, code, id);
  return code;
}

void ProtectionEvidenceGate::advance(std::uint64_t height) {
  State &state = *m_state;
  if (state.lastHeight && height < *state.lastHeight) {
    throw std::invalid_argument("protection evidence heights must not decrease");
  }
  if (state.lastHeight && height == *state.lastHeight) {
    return;
  }
  state.enter(height, state.time(height));
  state.lastHeight = height;
}

void ProtectionEvidenceGate::commit() {
  m_state->store();
  m_state->GateTables::flush();
}

Bytes32 ProtectionEvidenceGate::ledgerRoot() {
  commit();
  return m_state->root();
}

ledger::GateTables &ProtectionEvidenceGate::tables() { return *m_state; }

void ProtectionEvidenceGate::reload() { m_state->load(); }

void ProtectionEvidenceGate::keepJournal(bool keep) {
  m_state->keepJournal = keep;
  if (!keep) {
    m_state->journal.clear();
  }
}

std::optional<std::uint64_t> ProtectionEvidenceGate::lastHeight() const {
  return m_state->lastHeight;
}

const Bytes32 &ProtectionEvidenceGate::transcript() const { return m_state->transcript; }

std::size_t ProtectionEvidenceGate::acceptedCount() const {
  return static_cast<std::size_t>(m_state->scalar("accepted-total"));
}

Bytes32 ProtectionEvidenceGate::contextDigest() const { return contextDigest(m_state->context); }

Bytes32 ProtectionEvidenceGate::contextDigest(const GateContext &context) {
  Bytes data;
  appendText(data, context.chainId);
  append(data, context.genesis.span());
  appendUint(data, static_cast<std::uint64_t>(context.origin), 8);
  std::vector<const RulePolicy *> rules;
  for (const auto &rule : context.rules) {
    rules.push_back(&rule);
  }
  std::sort(rules.begin(), rules.end(),
            [](const auto *a, const auto *b) { return a->ruleHash < b->ruleHash; });
  appendUint(data, rules.size(), 4);
  for (const RulePolicy *rule : rules) {
    append(data, rule->ruleHash.span());
    data.push_back(rule->profile);
    appendUint(data, rule->activation, 8);
    appendUint(data, rule->target, 8);
    std::vector<const ServicePolicy *> services;
    for (const auto &service : rule->services) {
      services.push_back(&service);
    }
    std::sort(services.begin(), services.end(),
              [](const auto *a, const auto *b) { return a->service < b->service; });
    appendUint(data, services.size(), 4);
    for (const ServicePolicy *service : services) {
      data.push_back(service->service);
      data.push_back(service->enabled ? 1 : 0);
      appendUint(data, service->weight, 4);
      append(data, service->program.span());
      append(data, service->generator.span());
      for (const auto *binding : {&service->verifier, &service->fallback}) {
        data.push_back(binding->has_value() ? 1 : 0);
        if (binding->has_value()) {
          append(data, bindingBytes(**binding));
        }
      }
    }
  }
  std::vector<const ValidatorEntry *> validators;
  for (const auto &validator : context.validators) {
    validators.push_back(&validator);
  }
  std::sort(validators.begin(), validators.end(),
            [](const auto *a, const auto *b) { return a->id < b->id; });
  appendUint(data, validators.size(), 4);
  for (const ValidatorEntry *validator : validators) {
    append(data, validator->id.span());
    append(data, validator->key.span());
    appendUint(data, validator->weight, 8);
    append(data, validator->operatorId.span());
  }
  return crypto::taggedHash("PROT/GATE-CONTEXT", data);
}

Bytes ProtectionEvidenceGate::snapshot() const {
  const State &state = *m_state;
  if (!state.keepJournal) {
    throw std::logic_error("this gate keeps no journal; use the 3.21 store instead");
  }
  Bytes out = {'N', 'O', 'D', 'O'};
  appendUint(out, kSnapshotVersion, 2);
  appendUint(out, kSnapshotFormat, 2);
  append(out, contextDigest().span());
  append(out, state.transcript.span());
  out.push_back(state.lastHeight ? 1 : 0);
  appendUint(out, state.lastHeight.value_or(0), 8);
  appendUint(out, state.journal.size(), 4);
  for (const auto &[height, bytes] : state.journal) {
    appendUint(out, height, 8);
    appendUint(out, bytes.size(), 4);
    append(out, bytes);
  }
  const Bytes32 checksum = crypto::taggedHash("PROT/GATE-SNAPSHOT", out);
  append(out, checksum.span());
  return out;
}

ProtectionEvidenceGate ProtectionEvidenceGate::restore(GateContext context,
                                                       const FinalizedChainView &chain,
                                                       std::span<const std::uint8_t> snapshot) {
  const auto fail = [](const char *rule) {
    throw CodecError(std::string("protection gate snapshot: ") + rule);
  };
  constexpr std::size_t kHeader = 8 + 32 + 32 + 1 + 8 + 4;
  if (snapshot.size() < kHeader + 32) {
    fail("truncated");
  }
  const auto body = snapshot.first(snapshot.size() - 32);
  const auto checksum = Bytes32::fromBytes(snapshot.last(32));
  if (crypto::taggedHash("PROT/GATE-SNAPSHOT", body) != *checksum) {
    fail("checksum");
  }
  std::size_t at = 0;
  const auto number = [&](std::size_t width) {
    if (width > body.size() - at) {
      fail("truncated");
    }
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < width; ++index) {
      value = (value << 8) | body[at + index];
    }
    at += width;
    return value;
  };
  const auto hash = [&]() {
    if (32 > body.size() - at) {
      fail("truncated");
    }
    const auto value = *Bytes32::fromBytes(body.subspan(at, 32));
    at += 32;
    return value;
  };
  if (number(4) != 0x4e4f444fULL || number(2) != kSnapshotVersion ||
      number(2) != kSnapshotFormat) {
    fail("prefix");
  }
  const Bytes32 digest = hash();
  const Bytes32 transcript = hash();
  const std::uint64_t hasHeight = number(1);
  const std::uint64_t lastHeight = number(8);
  if (hasHeight > 1 || (hasHeight == 0 && lastHeight != 0)) {
    fail("last height");
  }
  if (digest != contextDigest(context)) {
    fail("foreign context");
  }
  ProtectionEvidenceGate gate(std::move(context), chain);
  const std::uint64_t count = number(4);
  if (count * 12 > body.size() - at) {
    fail("entry count");
  }
  std::optional<std::uint64_t> previous;
  for (std::uint64_t index = 0; index < count; ++index) {
    const std::uint64_t height = number(8);
    const std::uint64_t size = number(4);
    if (size > body.size() - at) {
      fail("truncated entry");
    }
    if ((previous && height < *previous) || hasHeight == 0 || height > lastHeight) {
      fail("entry height");
    }
    previous = height;
    if (gate.apply(height, body.subspan(at, size)) != Decision::ACCEPTED) {
      fail("entry is not accepted on replay");
    }
    at += size;
  }
  if (at != body.size()) {
    fail("trailing bytes");
  }
  gate.m_state->transcript = transcript;
  gate.m_state->lastHeight =
      hasHeight ? std::optional<std::uint64_t>(lastHeight) : std::nullopt;
  if (gate.snapshot() != Bytes(snapshot.begin(), snapshot.end())) {
    fail("noncanonical snapshot");
  }
  return gate;
}

void ProtectionEvidenceGate::settle() { throw PaymentsDisabled(); }

} // namespace nodo::protection
