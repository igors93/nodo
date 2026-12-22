#include "protection/ProtectionEvidenceGate.hpp"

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

constexpr std::int64_t kSlice = 60;
constexpr std::int64_t kCycle = 3600;
constexpr std::int64_t kGrace = 120;
constexpr std::uint16_t kSnapshotVersion = 0x50FF;
constexpr std::uint16_t kSnapshotFormat = 1;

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

struct EnrollmentState {
  Bytes32 beneficiary;
  Bytes32 workKey;
  std::int64_t expiry = 0;
};

enum class RequestPhase { WAITING, STARTED, CANCELED };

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
};

struct CycleState {
  std::int64_t start = 0;
  std::uint64_t firstSlot = 0;
  std::uint8_t mask = 0;
  std::uint8_t size = 0;
  std::uint8_t jobs = 0;
};

struct SessionState {
  Bytes32 beneficiary;
  std::optional<std::int64_t> stopped;
  std::map<std::uint64_t, CycleState> cycles;
};

struct AssignmentState {
  Assignment body;
  Bytes32 rule;
  std::uint8_t profile = 1;
  Bytes32 needId;
  Bytes32 inputsDigest;
  Bytes verifier;
  Bytes fallback;
  std::int64_t time = 0;
};

struct RoundState {
  std::uint64_t trigger = 0;
  std::vector<Bytes32> attempts;
};

struct NeedState {
  bool consumed = false;
  std::map<std::uint32_t, RoundState> rounds;
  std::uint32_t maxRound = 0;
  std::uint64_t original = 0;
};

struct ChallengeState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 seed;
};

struct SealState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 answer;
  Bytes32 output;
};

struct DeliveryState {
  Bytes32 id;
  std::uint64_t height = 0;
  Bytes32 output;
};

struct ProofState {
  std::uint8_t result = 0;
  Bytes verifier;
};

struct OutcomeState {
  Bytes32 id;
  std::uint8_t disposition = 0;
  std::uint32_t weight = 0;
  std::int64_t time = 0;
};

using CycleKey = std::pair<Bytes32, std::uint64_t>;

struct SummaryEntry {
  std::uint64_t accepted = 0;
  std::uint64_t released = 0;
  std::optional<std::uint64_t> qualified;
  std::uint64_t height = 0;
  std::map<CycleKey, std::uint64_t> weights;
};

struct SummaryState {
  std::optional<SummaryEntry> provisional;
  std::optional<SummaryEntry> final;
};

struct PauseDecision {
  std::pair<std::uint8_t, Bytes> binding;
  std::uint64_t effective = 0;
  std::set<Bytes32> counted;
  bool approved = false;
};

struct RecoveryState {
  std::uint8_t klass = 0;
  Bytes32 object;
  std::uint32_t position = 0;
  Bytes32 provider;
  std::uint8_t result = 0;
  std::uint64_t height = 0;
};

enum class Status { QUALIFIED, FAILED, UNRESOLVED };

} // namespace

struct ProtectionEvidenceGate::State {
  GateContext context;
  const FinalizedChainView *chain = nullptr;
  std::map<Bytes32, const RulePolicy *> rules;
  std::map<Bytes32, const ValidatorEntry *> validators;

  Bytes32 transcript;
  std::optional<std::uint64_t> lastHeight;
  std::set<Bytes32> accepted;
  std::vector<std::pair<std::uint64_t, Bytes>> journal;

  std::map<Bytes32, EnrollmentState> enrollments;
  std::map<Bytes32, std::uint64_t> enrollSequence;
  std::map<Bytes32, std::uint64_t> requestSequence;
  std::map<Bytes32, RequestState> requests;
  std::map<Bytes32, Bytes32> waiting;
  std::map<Bytes32, SessionState> sessions;
  std::map<Bytes32, AssignmentState> assignments;
  std::map<Bytes32, NeedState> needs;
  std::map<std::uint64_t, Bytes32> slotRule;
  std::map<std::uint64_t, std::vector<Bytes32>> slotJobs;
  std::map<std::pair<std::uint64_t, std::uint8_t>, Bytes32> lanes;
  std::map<Bytes32, ChallengeState> challenges;
  std::map<Bytes32, SealState> seals;
  std::map<Bytes32, DeliveryState> deliveries;
  std::map<Bytes32, std::map<std::pair<Bytes32, std::uint8_t>, ProofState>> coverage;
  std::map<Bytes32, std::map<Bytes32, Bytes32>> disputes;
  std::map<Bytes32, OutcomeState> outcomes;
  std::map<std::uint64_t, SummaryState> summaries;
  std::set<Bytes32> creditIds;
  std::map<std::pair<std::uint8_t, Bytes>, std::uint64_t> pauses;
  std::map<Bytes32, PauseDecision> decisions;
  std::uint64_t registry = 0;
  std::set<Bytes32> packages;
  std::set<std::tuple<std::uint8_t, Bytes32, Bytes32>> bindings;
  std::map<std::pair<Bytes32, std::uint16_t>, std::set<std::uint8_t>> events;
  std::map<Bytes32, RecoveryState> recoveries;
  std::set<std::tuple<std::uint8_t, Bytes32, std::uint32_t, Bytes32, std::uint64_t>> recoveryKeys;
  std::map<std::tuple<std::uint8_t, Bytes32, std::uint32_t>, Bytes32> holders;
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

  // --- derived state -------------------------------------------------------------
  bool liveWorkKey(const Bytes32 &beneficiary, const Bytes32 &key, std::int64_t t) const {
    return std::any_of(enrollments.begin(), enrollments.end(), [&](const auto &entry) {
      return entry.second.beneficiary == beneficiary && entry.second.workKey == key &&
             entry.second.expiry > t;
    });
  }
  bool enrolledEver(const Bytes32 &beneficiary, const Bytes32 &key) const {
    return std::any_of(enrollments.begin(), enrollments.end(), [&](const auto &entry) {
      return entry.second.beneficiary == beneficiary && entry.second.workKey == key;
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
    return std::any_of(pauses.begin(), pauses.end(), [&](const auto &entry) {
      return entry.first.second == binding && entry.second <= h;
    });
  }
  bool allPathsPaused(const AssignmentState &a, std::uint64_t h) const {
    return a.profile == 2 && paused(a.verifier, h) &&
           (a.fallback.empty() || paused(a.fallback, h));
  }
  const RequestState *waitingRequest(const Bytes32 &beneficiary, std::int64_t t) const {
    const auto found = waiting.find(beneficiary);
    if (found == waiting.end()) {
      return nullptr;
    }
    const RequestState &request = requests.at(found->second);
    return request.phase == RequestPhase::WAITING && t <= request.expiry ? &request : nullptr;
  }
  Status cycleStatus(const Bytes32 &sessionId, std::uint64_t cycle, std::int64_t t) const {
    const SessionState &session = sessions.at(sessionId);
    const CycleState &record = session.cycles.at(cycle);
    const I128 end = static_cast<I128>(record.start) + kCycle;
    if (session.stopped && static_cast<I128>(*session.stopped) < end) {
      return Status::FAILED;
    }
    bool covered = true;
    bool gap = false;
    for (std::uint64_t slot = record.firstSlot; slot < record.firstSlot + 60; ++slot) {
      bool accepted = false;
      bool allClosed = true;
      const auto jobs = slotJobs.find(slot);
      if (jobs != slotJobs.end()) {
        for (const Bytes32 &id : jobs->second) {
          const auto &job = assignments.at(id).body;
          if (job.session != sessionId || job.cycle != cycle) {
            continue;
          }
          const auto outcome = outcomes.find(id);
          if (outcome == outcomes.end()) {
            allClosed = false;
          } else if (outcome->second.disposition == 1) {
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

  Bytes32 creditIdentity(const Record &record, const Credit &credit, std::uint8_t phase) const {
    const std::uint64_t year = credit.slot / 525600 + 1;
    Bytes source;
    appendText(source, record.chainId);
    append(source, record.genesis.span());
    append(source, record.rule.span());
    source.push_back(1);
    appendUint(source, year, 4);
    appendUint(source, credit.slot, 8);
    const Bytes32 authorization = crypto::taggedHash("PROT/SOURCE", source);
    Bytes data;
    appendText(data, record.chainId);
    append(data, record.genesis.span());
    append(data, record.rule.span());
    appendUint(data, credit.slot, 8);
    append(data, authorization.span());
    append(data, credit.beneficiary.span());
    append(data, credit.session.span());
    appendUint(data, credit.cycle, 8);
    data.push_back(phase);
    return crypto::taggedHash("PROT/CREDIT", data);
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
        const auto pinned = slotRule.find(record.as<Assignment>().slot);
        const auto expected = pinned != slotRule.end() ? std::optional<Bytes32>(pinned->second)
                                                       : current;
        deny(!expected || record.rule != *expected, Decision::INACTIVE);
        break;
      }
      case Kind::SUMMARY:
      case Kind::CREDIT: {
        const std::uint64_t slot = kind == Kind::SUMMARY ? record.as<Summary>().slot
                                                         : record.as<Credit>().slot;
        const auto pinned = slotRule.find(slot);
        deny(pinned != slotRule.end() && pinned->second != record.rule, Decision::INACTIVE);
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
        const auto known = assignments.find(reference);
        deny(known != assignments.end() && known->second.rule != record.rule,
             Decision::INACTIVE);
        break;
      }
      }
    }
    deny(accepted.count(decoded.id) != 0, Decision::DUPLICATE);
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
    case Kind::PAUSE: pause(decoded, *rule, h); break;
    case Kind::PACKAGE: package(decoded); break;
    case Kind::BINDING: binding(decoded, h); break;
    case Kind::HANDOVER: handover(decoded, h, t); break;
    case Kind::RECOVERY: recovery(decoded, h, t); break;
    }
    bump(record, h);
    accepted.insert(decoded.id);
  }

  void enrollment(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Enrollment>();
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    deny(!(t < r.expiry &&
           static_cast<I128>(r.expiry) <= static_cast<I128>(time(r.anchor.height)) + 2592000),
         Decision::STALE);
    const Bytes32 beneficiary = Codec::account(r.beneficiaryKey);
    const auto sequence = enrollSequence.find(beneficiary);
    deny(sequence != enrollSequence.end() && r.sequence <= sequence->second, Decision::REPLAYED);
    deny(std::any_of(enrollments.begin(), enrollments.end(),
                     [&](const auto &entry) {
                       return entry.second.workKey == r.workKey &&
                              entry.second.beneficiary != beneficiary && entry.second.expiry > t;
                     }),
         Decision::CONFLICT);
    deny(over("admission", 16, h), Decision::LIMIT);
    enrollments[d.id] = EnrollmentState{beneficiary, r.workKey, r.expiry};
    enrollSequence[beneficiary] = r.sequence;
  }

  void sessionRequest(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionRequest>();
    const auto enrolled = enrollments.find(r.enrollment);
    deny(enrolled == enrollments.end(), Decision::UNKNOWN_REFERENCE);
    const SessionState *session = nullptr;
    if (r.requestKind == 2) {
      const auto found = sessions.find(r.session);
      deny(found == sessions.end(), Decision::UNKNOWN_REFERENCE);
      session = &found->second;
    }
    deny(enrolled->second.beneficiary != r.beneficiary || enrolled->second.workKey != r.workKey,
         Decision::BINDING_MISMATCH);
    deny(session != nullptr && session->beneficiary != r.beneficiary,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t) || enrolled->second.expiry <= t, Decision::STALE);
    deny(session != nullptr && session->stopped.has_value(), Decision::STALE);
    if (session != nullptr) {
      const I128 end = sessionEnd(*session);
      deny(!(end - kSlice <= t && t < end), Decision::OUTSIDE_WINDOW);
    }
    const auto sequence = requestSequence.find(r.beneficiary);
    deny(sequence != requestSequence.end() && r.sequence <= sequence->second,
         Decision::REPLAYED);
    deny(waitingRequest(r.beneficiary, t) != nullptr, Decision::CONFLICT);
    if (r.requestKind == 1) {
      deny(std::any_of(sessions.begin(), sessions.end(),
                       [&](const auto &entry) {
                         return entry.second.beneficiary == r.beneficiary &&
                                !entry.second.stopped && sessionEnd(entry.second) > t;
                       }),
           Decision::CONFLICT);
    }
    deny(over("admission", 16, h), Decision::LIMIT);
    const auto live = std::count_if(requests.begin(), requests.end(), [&](const auto &entry) {
      return entry.second.phase == RequestPhase::WAITING && t <= entry.second.expiry;
    });
    deny(live >= 64, Decision::LIMIT);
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
    requests[d.id] = request;
    waiting[r.beneficiary] = d.id;
    requestSequence[r.beneficiary] = r.sequence;
  }

  void sessionStart(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionStart>();
    const auto found = requests.find(r.request);
    deny(found == requests.end(), Decision::UNKNOWN_REFERENCE);
    RequestState &request = found->second;
    const Bytes32 expected = request.kind == 1 ? r.request : request.session;
    deny(request.beneficiary != r.beneficiary || request.workKey != r.workKey ||
             request.cycle != r.cycle || r.session != expected,
         Decision::BINDING_MISMATCH);
    deny(request.phase == RequestPhase::WAITING && t > request.expiry, Decision::STALE);
    SessionState *session = nullptr;
    if (request.kind == 2) {
      session = &sessions.at(r.session);
      deny(session->stopped.has_value(), Decision::STALE);
    }
    deny(request.phase != RequestPhase::WAITING, Decision::CONFLICT);
    deny(request.kind == 1 && over("start", 8, h), Decision::LIMIT);
    if (request.kind == 1) {
      const I128 elapsed = static_cast<I128>(t) - context.origin;
      const I128 first = (elapsed + kSlice - 1) / kSlice;
      deny(static_cast<I128>(r.firstSlot) != first ||
               static_cast<I128>(r.cycleStart) != context.origin + kSlice * first,
           Decision::INCONSISTENT);
      deny(std::any_of(sessions.begin(), sessions.end(),
                       [&](const auto &entry) {
                         return entry.second.beneficiary == r.beneficiary &&
                                effectiveEnd(entry.second) > r.cycleStart;
                       }),
           Decision::INCONSISTENT);
    } else {
      const CycleState &previous = session->cycles.rbegin()->second;
      deny(static_cast<I128>(r.cycleStart) != static_cast<I128>(previous.start) + kCycle ||
               static_cast<I128>(r.firstSlot) !=
                   (static_cast<I128>(r.cycleStart) - context.origin) / kSlice ||
               r.cycleStart < t,
           Decision::INCONSISTENT);
    }
    const CycleState cycle{r.cycleStart, r.firstSlot, request.mask, request.size, request.jobs};
    if (session == nullptr) {
      SessionState created;
      created.beneficiary = r.beneficiary;
      created.cycles[0] = cycle;
      sessions[r.session] = std::move(created);
    } else {
      session->cycles[r.cycle] = cycle;
    }
    request.phase = RequestPhase::STARTED;
    waiting.erase(r.beneficiary);
  }

  void sessionStop(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<SessionStop>();
    const auto found = sessions.find(r.session);
    deny(found == sessions.end(), Decision::UNKNOWN_REFERENCE);
    SessionState &session = found->second;
    deny(session.beneficiary != r.beneficiary, Decision::BINDING_MISMATCH);
    deny(r.role == 1 && Codec::account(r.signer) != r.beneficiary, Decision::BINDING_MISMATCH);
    deny(r.role == 2 && !liveWorkKey(r.beneficiary, r.signer, t), Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    deny(session.stopped.has_value() || sessionEnd(session) <= t, Decision::STALE);
    deny(over("admission", 16, h), Decision::LIMIT);
    session.stopped = t;
    const auto pending = waiting.find(r.beneficiary);
    if (pending != waiting.end()) {
      RequestState &request = requests.at(pending->second);
      if (request.phase == RequestPhase::WAITING && t <= request.expiry && request.kind == 2 &&
          request.session == r.session) {
        request.phase = RequestPhase::CANCELED;
        waiting.erase(pending);
      }
    }
  }

  void assignment(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Assignment>();
    const auto foundSession = sessions.find(r.session);
    deny(foundSession == sessions.end() || foundSession->second.cycles.count(r.cycle) == 0,
         Decision::UNKNOWN_REFERENCE);
    const SessionState &session = foundSession->second;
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
    const Bytes32 needId = Codec::needId(d.record.chainId, d.record.genesis, r.need);
    const auto foundNeed = needs.find(needId);
    const NeedState *need = foundNeed == needs.end() ? nullptr : &foundNeed->second;
    deny(lanes.count({r.slot, r.lane}) != 0, Decision::CONFLICT);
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
                         [&](const Bytes32 &id) { return outcomes.count(id) == 0; });
    };
    deny(unresolved(thisRound), Decision::CONFLICT);
    deny(unresolved(previous), Decision::CONFLICT);
    deny(need != nullptr && need->consumed, Decision::CONSUMED);
    deny(r.maxInputBytes > (std::uint64_t{1} << (19 + cycle.size)), Decision::LIMIT);
    const std::size_t attempts = thisRound ? thisRound->attempts.size() : 0;
    deny(attempts >= 3, Decision::LIMIT);
    std::size_t jobs = 0;
    const auto inSlot = slotJobs.find(r.slot);
    if (inSlot != slotJobs.end()) {
      for (const Bytes32 &id : inSlot->second) {
        const auto outcome = outcomes.find(id);
        if (assignments.at(id).body.beneficiary == r.beneficiary &&
            !(outcome != outcomes.end() && outcome->second.disposition == 7)) {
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
    assignments[d.id] = std::move(state);
    slotRule.emplace(r.slot, d.record.rule);
    slotJobs[r.slot].push_back(d.id);
    lanes[{r.slot, r.lane}] = d.id;
    NeedState &entry = needs[needId];
    if (need == nullptr) {
      entry.maxRound = r.round;
      entry.original = r.originalTrigger;
    }
    entry.maxRound = std::max(entry.maxRound, r.round);
    auto &round = entry.rounds[r.round];
    if (round.attempts.empty()) {
      round.trigger = r.trigger;
    }
    round.attempts.push_back(d.id);
  }

  std::pair<I128, I128> window(const AssignmentState &a) const {
    const I128 start = slotStart(a.body.slot);
    return {start, start + kSlice};
  }

  void challenge(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Challenge>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end(), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
    deny(policy(rule, a.body.service)->generator != r.generator, Decision::BINDING_MISMATCH);
    const auto [s, e] = window(a);
    const auto opening = header(r.openingHeight);
    deny(!opening || opening->id != r.openingId || opening->time != r.openingTime,
         Decision::STALE);
    deny(stoppedBefore(a, e) || outcomes.count(r.assignment) != 0, Decision::STALE);
    deny(r.openingHeight >= h, Decision::OUTSIDE_WINDOW);
    deny(!(s <= r.openingTime && r.openingTime < s + 20), Decision::OUTSIDE_WINDOW);
    deny(r.openingHeight > 0 && static_cast<I128>(time(r.openingHeight - 1)) >= s,
         Decision::OUTSIDE_WINDOW);
    deny(static_cast<I128>(t) >= e, Decision::OUTSIDE_WINDOW);
    deny(challenges.count(r.assignment) != 0, Decision::CONFLICT);
    challenges[r.assignment] =
        ChallengeState{d.id, h, Codec::challengeSeed(r.generator, r.openingId, r.assignment)};
  }

  static bool sameJob(const Assignment &a, const Bytes32 &beneficiary, const Bytes32 &workKey,
                      const Bytes32 &session, std::uint64_t cycle, std::uint64_t slot) {
    return beneficiary == a.beneficiary && workKey == a.workKey && session == a.session &&
           cycle == a.cycle && slot == a.slot;
  }

  void seal(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Seal>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end() || challenges.count(r.assignment) == 0,
         Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
    const ChallengeState &chal = challenges.at(r.assignment);
    deny(chal.id != r.challenge ||
             !sameJob(a.body, r.beneficiary, r.workKey, r.session, r.cycle, r.slot),
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    deny(stoppedBefore(a, e) || outcomes.count(r.assignment) != 0, Decision::STALE);
    deny(chal.height >= h || !(s + 40 <= t && t < e), Decision::OUTSIDE_WINDOW);
    deny(seals.count(r.assignment) != 0, Decision::CONFLICT);
    seals[r.assignment] = SealState{d.id, h, r.answer, r.output};
  }

  void delivery(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Delivery>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end() || seals.count(r.assignment) == 0,
         Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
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
    deny(stoppedBefore(a, e) || outcomes.count(r.assignment) != 0, Decision::STALE);
    deny(sealed.height >= h || static_cast<I128>(t) > e + 60, Decision::OUTSIDE_WINDOW);
    deny(deliveries.count(r.assignment) != 0, Decision::CONFLICT);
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
    deliveries[r.assignment] = DeliveryState{d.id, h, ev.output};
  }

  void coverageProof(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Coverage>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end() || deliveries.count(r.assignment) == 0,
         Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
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
    deny(stoppedBefore(a, e) || outcomes.count(r.assignment) != 0, Decision::STALE);
    deny(delivered.height >= h || static_cast<I128>(t) > e + kGrace, Decision::OUTSIDE_WINDOW);
    const auto proofs = coverage.find(r.assignment);
    deny(proofs != coverage.end() && proofs->second.count({r.checker, r.path}) != 0,
         Decision::CONFLICT);
    deny(d.record.profile == 2 && paused(verifier, h), Decision::PAUSED);
    deny(r.checkedOutput != delivered.output, Decision::INCONSISTENT);
    coverage[r.assignment][{r.checker, r.path}] = ProofState{r.result, verifier};
  }

  void dispute(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Dispute>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end() || deliveries.count(r.assignment) == 0,
         Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
    const DeliveryState &delivered = deliveries.at(r.assignment);
    deny(delivered.id != r.delivery || r.disputant == a.body.workKey,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto [s, e] = window(a);
    (void)s;
    deny(stoppedBefore(a, e) || outcomes.count(r.assignment) != 0, Decision::STALE);
    deny(delivered.height >= h || static_cast<I128>(t) > e + kGrace, Decision::OUTSIDE_WINDOW);
    const auto claims = disputes.find(r.assignment);
    const std::size_t existing = claims == disputes.end() ? 0 : claims->second.size();
    deny(claims != disputes.end() && claims->second.count(r.disputant) != 0, Decision::CONFLICT);
    deny(existing >= 4 || over("dispute", 24, h), Decision::LIMIT);
    disputes[r.assignment][r.disputant] = d.id;
  }

  void outcome(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Outcome>();
    const auto found = assignments.find(r.assignment);
    deny(found == assignments.end(), Decision::UNKNOWN_REFERENCE);
    const AssignmentState &a = found->second;
    deny(r.slot != a.body.slot, Decision::BINDING_MISMATCH);
    deny(outcomes.count(r.assignment) != 0, Decision::CONFLICT);
    const auto [s, e] = window(a);
    const std::uint8_t disposition = r.disposition;
    if (stoppedBefore(a, e)) {
      deny(!(disposition == 7 && r.cause == 2), Decision::INCONSISTENT);
    } else if (allPathsPaused(a, h)) {
      deny(disposition != 8, Decision::PAUSED);
    } else if (disposition == 7) {
      deny(r.cause != 1 || challenges.count(r.assignment) != 0 || static_cast<I128>(t) >= s + 20,
           Decision::INCONSISTENT);
    } else {
      deny(static_cast<I128>(t) < e + kGrace, Decision::PREMATURE);
      bool confirmed = false;
      bool usable = false;
      const auto proofs = coverage.find(r.assignment);
      if (proofs != coverage.end()) {
        for (const auto &entry : proofs->second) {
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
      const bool delivered = deliveries.count(r.assignment) != 0;
      if (challenges.count(r.assignment) == 0) {
        stage.insert(2);
      } else if (seals.count(r.assignment) == 0) {
        stage.insert(3);
      } else if (!delivered) {
        stage.insert(4);
      } else {
        stage.insert(usable ? 1 : 5);
        const auto claims = disputes.find(r.assignment);
        if (claims != disputes.end() && !claims->second.empty()) {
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
    outcomes[r.assignment] = OutcomeState{d.id, disposition, r.weight, t};
    if (disposition == 1) {
      needs.at(a.needId).consumed = true;
    }
    if (disposition == 7) {
      lanes.erase({a.body.slot, a.body.lane});
    }
  }

  void summary(const Decoded &d, const RulePolicy &rule, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Summary>();
    deny(slotRule.count(r.slot) == 0, Decision::UNKNOWN_REFERENCE);
    const auto existing = summaries.find(r.slot);
    if (existing != summaries.end()) {
      if (!r.qualified) {
        deny(existing->second.provisional.has_value() || existing->second.final.has_value(),
             Decision::CONFLICT);
      } else {
        deny(existing->second.final.has_value(), Decision::CONFLICT);
      }
    }
    deny(static_cast<I128>(t) < slotStart(r.slot) + kSlice + kGrace, Decision::PREMATURE);
    const auto &jobs = slotJobs.at(r.slot);
    deny(std::any_of(jobs.begin(), jobs.end(),
                     [&](const Bytes32 &id) { return outcomes.count(id) == 0; }),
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
    SummaryState &state = summaries[r.slot];
    if (r.qualified) {
      state.final = std::move(entry);
    } else {
      state.provisional = std::move(entry);
    }
  }

  void credit(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Credit>();
    const auto record = summaries.find(r.slot);
    const auto session = sessions.find(r.session);
    deny(record == summaries.end() || session == sessions.end() ||
             session->second.cycles.count(r.cycle) == 0,
         Decision::UNKNOWN_REFERENCE);
    deny(session->second.beneficiary != r.beneficiary, Decision::BINDING_MISMATCH);
    const Bytes32 first = creditIdentity(d.record, r, 1);
    const Bytes32 second = creditIdentity(d.record, r, 2);
    std::vector<Bytes32> spent;
    if (r.phase != 2) {
      spent.push_back(first);
    }
    if (r.phase != 1) {
      spent.push_back(second);
    }
    deny(std::any_of(spent.begin(), spent.end(),
                     [&](const Bytes32 &id) { return creditIds.count(id) != 0; }),
         Decision::CONSUMED);
    const Status status = cycleStatus(r.session, r.cycle, t);
    deny(status == Status::UNRESOLVED, Decision::PREMATURE);
    deny(status == Status::FAILED, Decision::INCONSISTENT);
    const SummaryState &summaryState = record->second;
    deny(r.phase != 1 && !summaryState.final, Decision::PREMATURE);
    const I128 end = static_cast<I128>(session->second.cycles.at(r.cycle).start) + kCycle;
    const std::uint64_t ready = firstAt(end + kGrace, h);
    deny(ready > h, Decision::PREMATURE);
    const SummaryEntry &chosen =
        summaryState.final ? *summaryState.final : *summaryState.provisional;
    const auto weightFound = chosen.weights.find({r.session, r.cycle});
    const std::uint64_t weight = weightFound == chosen.weights.end() ? 0 : weightFound->second;
    const U128 base =
        chosen.accepted ? static_cast<U128>(chosen.released) * 100 * weight / chosen.accepted : 0;
    deny(r.phase == 2 && base > 0 && creditIds.count(first) == 0, Decision::PREMATURE);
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
    creditIds.insert(spent.begin(), spent.end());
  }

  void pause(const Decoded &d, const RulePolicy &rule, std::uint64_t h) {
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
    const std::pair<std::uint8_t, Bytes> binding{r.service, bindingBytes(r.verifier)};
    const Bytes32 decisionId = crypto::taggedHash("PROT/PAUSE-DECISION", preimage);
    const auto existing = decisions.find(decisionId);
    const PauseDecision *decision = existing == decisions.end() ? nullptr : &existing->second;
    const auto parent = r.parentHeight < h ? header(r.parentHeight) : std::nullopt;
    deny(!parent || parent->id != r.parentId, Decision::STALE);
    deny(pauses.count(binding) != 0 || (decision != nullptr && decision->approved),
         Decision::STALE);
    deny(r.registrySequence <= registry, Decision::STALE);
    deny(h >= r.effectiveHeight, Decision::OUTSIDE_WINDOW);
    deny(decision != nullptr &&
             std::any_of(r.approvals.begin(), r.approvals.end(),
                         [&](const Approval &a) { return decision->counted.count(a.validator) != 0; }),
         Decision::CONFLICT);
    deny(decision == nullptr &&
             std::any_of(decisions.begin(), decisions.end(),
                         [&](const auto &entry) {
                           return entry.second.binding == binding && !entry.second.approved &&
                                  h < entry.second.effective;
                         }),
         Decision::CONFLICT);
    deny(over("pause", 1, h), Decision::LIMIT);
    deny(r.registrySequence > registry + 1, Decision::INCONSISTENT);
    PauseDecision &state = decisions[decisionId];
    if (decision == nullptr) {
      state.binding = binding;
      state.effective = r.effectiveHeight;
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
      pauses[binding] = r.effectiveHeight;
      registry = r.registrySequence;
    }
  }

  void package(const Decoded &d) {
    const auto &r = d.record.as<Package>();
    deny(std::any_of(r.dependencies.begin(), r.dependencies.end(),
                     [&](const Bytes32 &id) { return packages.count(id) == 0; }),
         Decision::UNKNOWN_REFERENCE);
    packages.insert(d.id);
  }

  void binding(const Decoded &d, std::uint64_t h) {
    const auto &r = d.record.as<PackageBinding>();
    deny(packages.count(r.package) == 0, Decision::UNKNOWN_REFERENCE);
    deny(bindings.count({r.event, r.eventId, r.package}) != 0, Decision::CONFLICT);
    deny(r.eventHeight > h, Decision::PREMATURE);
    const auto state = events.find({r.package, r.protocolVersion});
    if (r.event == 3 || r.event == 4) {
      deny(state == events.end() || state->second.count(2) == 0 || state->second.count(3) != 0 ||
               state->second.count(4) != 0,
           Decision::INCONSISTENT);
    }
    bindings.insert({r.event, r.eventId, r.package});
    events[{r.package, r.protocolVersion}].insert(r.event);
  }

  void handover(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Handover>();
    const auto found = recoveries.find(r.recovery);
    deny(found == recoveries.end(), Decision::UNKNOWN_REFERENCE);
    const RecoveryState &recovered = found->second;
    deny(recovered.klass != r.objectClass || recovered.object != r.object ||
             recovered.position != r.position || recovered.provider != r.toOperator,
         Decision::BINDING_MISMATCH);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    const auto key = std::make_tuple(r.objectClass, r.object, r.position);
    const auto holder = holders.find(key);
    deny(!anchorFresh(r.anchor, h, t) ||
             (holder != holders.end() && holder->second != r.fromOperator),
         Decision::STALE);
    deny(recovered.height >= h, Decision::PREMATURE);
    deny(recovered.result != 1, Decision::INCONSISTENT);
    holders[key] = r.toOperator;
  }

  void recovery(const Decoded &d, std::uint64_t h, std::int64_t t) {
    const auto &r = d.record.as<Recovery>();
    deny(r.objectClass == 3 && packages.count(r.object) == 0, Decision::UNKNOWN_REFERENCE);
    deny(!Codec::signaturesValid(d), Decision::BAD_SIGNATURE);
    deny(!anchorFresh(r.anchor, h, t), Decision::STALE);
    const auto key = std::make_tuple(r.objectClass, r.object, r.position, r.provider,
                                     r.anchor.height);
    deny(recoveryKeys.count(key) != 0, Decision::CONFLICT);
    recoveryKeys.insert(key);
    recoveries[d.id] = RecoveryState{r.objectClass, r.object, r.position, r.provider, r.result, h};
  }

  void record(std::uint64_t height, Decision code, const Bytes32 &id) {
    Bytes data;
    append(data, transcript.span());
    appendUint(data, height, 8);
    data.push_back(static_cast<std::uint8_t>(code));
    append(data, id.span());
    transcript = crypto::taggedHash("PROT/GATE-TRANSCRIPT", data);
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
  state.lastHeight = height;
  Decision code = Decision::ACCEPTED;
  Bytes32 id;
  try {
    const Decoded decoded = ProtectionEvidenceCodec::decode(bytes);
    id = decoded.id;
    try {
      state.admit(decoded, height, t);
      state.journal.emplace_back(height, decoded.bytes);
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

const Bytes32 &ProtectionEvidenceGate::transcript() const { return m_state->transcript; }

std::size_t ProtectionEvidenceGate::acceptedCount() const { return m_state->accepted.size(); }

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
