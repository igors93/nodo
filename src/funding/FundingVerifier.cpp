#include "funding/FundingVerifier.hpp"

#include "FundingLedgerTables.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <stdexcept>

namespace nodo::funding {
namespace {

using Codec = FundingEvidenceCodec;

constexpr std::array<std::string_view, 16> kDecisionNames = {
    "ACCEPTED",     "DUPLICATE",  "MALFORMED",  "WRONG_NETWORK",    "SUBSTITUTED", "UNPINNED",
    "BAD_SIGNATURE", "UNBOUND",   "UNAPPROVED", "TEST_KEY",         "ALIASED",
    "UNKNOWN_REFERENCE", "PREMATURE", "REPLAYED", "CONFLICT", "INCONSISTENT"};

template <typename T> bool distinct(std::vector<T> values) {
  std::sort(values.begin(), values.end());
  return std::adjacent_find(values.begin(), values.end()) == values.end();
}

} // namespace

std::string_view decisionName(Decision decision) {
  return kDecisionNames.at(static_cast<std::size_t>(decision));
}

GenesisCheck verifyGenesis(std::span<const std::uint8_t> bytes, const GenesisPins &pins) {
  GenesisCheck result;
  Decoded decoded;
  try {
    decoded = Codec::decode(bytes);
  } catch (const CodecError &) {
    return result;
  }
  if (decoded.kind() != Kind::GENESIS) {
    return result;
  }
  const Genesis &g = std::get<Genesis>(decoded.record);
  result.genesis = g;
  result.id = decoded.id;
  const Manifest &m = g.manifest;
  const Terms &t = m.terms;
  const auto decide = [&](Decision decision) {
    result.decision = decision;
    return result;
  };
  if (m.pre.chainId != pins.chainId || m.pre.genesisTime != pins.genesisTime ||
      m.pre.ruleHash != pins.ruleHash) {
    return decide(Decision::WRONG_NETWORK);
  }
  if (t.creatorKey != pins.creatorKey) {
    return decide(Decision::SUBSTITUTED);
  }
  // The manifest bytes follow the prefix and their length, before the signature.
  const auto manifestBytes =
      std::span<const std::uint8_t>(decoded.bytes).subspan(12, decoded.bytes.size() - 12 - 64);
  if (Codec::manifestDigest(manifestBytes) != pins.manifestDigest) {
    return decide(Decision::UNPINNED);
  }
  if (!Codec::verify("FUND/SIGN/GENESIS/CREATOR", manifestBytes, t.creatorKey,
                     g.creatorSignature)) {
    return decide(Decision::BAD_SIGNATURE);
  }
  for (const Operator &op : m.operators) {
    const Bytes preimage = Codec::operatorPreimage(op);
    if (!Codec::verify("FUND/SIGN/OPERATOR/OWNER", preimage, op.ownerKey, op.ownerSignature) ||
        !Codec::verify("FUND/SIGN/OPERATOR/POSSESSION", preimage, op.consensusKey,
                       op.possessionSignature)) {
      return decide(Decision::BAD_SIGNATURE);
    }
  }
  const Bytes32 termsDigest = Codec::termsDigest(Codec::encode(Record(t)));
  for (const Operator &op : m.operators) {
    if (op.termsDigest != termsDigest) {
      return decide(Decision::UNBOUND);
    }
  }
  if (Codec::reviewRoot(pins.review, pins.creatorControl) != t.reviewRoot) {
    return decide(Decision::UNAPPROVED);
  }
  for (const Operator &op : m.operators) {
    const auto entry = std::find_if(pins.review.begin(), pins.review.end(),
                                    [&](const auto &e) { return e.first == op.ownerKey; });
    if (entry == pins.review.end() || entry->second != op.control) {
      return decide(Decision::UNAPPROVED);
    }
  }
  std::vector<Bytes32> keys = {t.creatorKey};
  for (const Operator &op : m.operators) {
    keys.push_back(op.ownerKey);
    keys.push_back(op.consensusKey);
  }
  for (const Bytes32 &key : keys) {
    if (std::find(pins.testKeys.begin(), pins.testKeys.end(), key) != pins.testKeys.end()) {
      return decide(Decision::TEST_KEY);
    }
  }
  // Each operator's own accounts may coincide; no account may cross roles.
  std::vector<Bytes32> accounts = {t.creatorBeneficiary};
  std::vector<Bytes32> controls = {pins.creatorControl};
  for (const Operator &op : m.operators) {
    std::vector<Bytes32> own = {Codec::account(op.ownerKey), op.operatingAccount,
                                op.payoutAccount};
    std::sort(own.begin(), own.end());
    own.erase(std::unique(own.begin(), own.end()), own.end());
    accounts.insert(accounts.end(), own.begin(), own.end());
    controls.push_back(op.control);
  }
  if (!distinct(keys) || !distinct(accounts) || !distinct(controls)) {
    return decide(Decision::ALIASED);
  }
  return decide(Decision::ACCEPTED);
}

namespace {

using U128 = unsigned __int128;
using ledger::BooksState;
using ledger::LockState;
using ledger::SourceState;
using ledger::TestState;

constexpr std::uint64_t kAmountMax = 0x7fff'ffff'ffff'ffffULL;
// The key of the single books state row, as an lvalue for the row lookups.
constexpr std::uint8_t kStateRow = 0;
// Segment tree over the seconds of a year: 2^25 > 31,536,000.
constexpr std::uint64_t kWindowLeaves = std::uint64_t{1} << 25;

// day() saturates below the lock; 5h fits in 128 bits.
std::uint64_t dayAt(std::uint64_t height) {
  const U128 progress = static_cast<U128>(height) * Reference::kCadence;
  return progress > UINT64_MAX ? UINT64_MAX : Codec::day(static_cast<std::uint64_t>(progress));
}

void canonical(std::uint32_t node, std::uint64_t lo, std::uint64_t hi, std::uint64_t a,
               std::uint64_t b, std::vector<std::uint32_t> &out) {
  if (b <= lo || hi <= a) {
    return;
  }
  if (a <= lo && hi <= b) {
    out.push_back(node);
    return;
  }
  const std::uint64_t mid = lo + (hi - lo) / 2;
  canonical(2 * node, lo, mid, a, b, out);
  canonical(2 * node + 1, mid, hi, a, b, out);
}

std::uint64_t recordHeight(const Record &record) {
  return std::visit(
      [](const auto &body) -> std::uint64_t {
        if constexpr (requires { body.height; }) {
          return body.height;
        } else {
          return 0;
        }
      },
      record);
}

} // namespace

FundingBooks::FundingBooks(std::span<const std::uint8_t> genesis, const GenesisPins &pins,
                           const HeaderView &headers,
                           const std::optional<Checkpoint> &checkpoint,
                           std::vector<RuleActivation> upgrades)
    : m_headers(&headers), m_upgrades(std::move(upgrades)),
      m_tables(std::make_unique<ledger::BooksTables>()) {
  const GenesisCheck check = verifyGenesis(genesis, pins);
  if (check.decision != Decision::ACCEPTED) {
    throw std::invalid_argument("funding books need a verified genesis");
  }
  const Manifest &m = check.genesis->manifest;
  m_genesis = check.id;
  m_chain = m.pre.chainId;
  m_rule = m.pre.ruleHash;
  m_beneficiary = m.terms.creatorBeneficiary;
  m_creatorLot = m.lots.at(2).lotId;
  m_allocation = m.lots;
  for (const Lot &lot : m.lots) {
    if (lot.origin == 4) {
      m_foundingLots.emplace(lot.lotId, lot);
    } else if (lot.origin == 5) {
      m_operating += lot.amount;
    }
  }
  std::uint64_t previous = 0;
  for (const RuleActivation &upgrade : m_upgrades) {
    if (upgrade.height <= previous) {
      throw std::invalid_argument("rule activations ascend above height zero");
    }
    previous = upgrade.height;
  }
  BooksState st;
  st.transcript = crypto::taggedHash("FUND/TRANSCRIPT", Bytes{});
  std::uint64_t reserves[2] = {m.terms.protectionReserve, m.terms.validatorReserve};
  std::map<Bytes32, FoundingState> lots;
  if (checkpoint) {
    Decoded clock;
    try {
      clock = Codec::decode(checkpoint->clock);
    } catch (const CodecError &) {
      throw std::invalid_argument("checkpoint clock is malformed");
    }
    if (clock.kind() != Kind::CLOCK) {
      throw std::invalid_argument("checkpoint needs a clock");
    }
    const Clock &c = std::get<Clock>(clock.record);
    if (c.post != PostGenesis{m_chain, m_genesis, m_rule}) {
      throw std::invalid_argument("checkpoint clock of another network");
    }
    if (checkpoint->protectionReserve > m.terms.protectionReserve ||
        checkpoint->validatorReserve > m.terms.validatorReserve) {
      throw std::invalid_argument("checkpoint reserves exceed the genesis");
    }
    for (const auto &[lotId, state] : checkpoint->lots) {
      const auto found = m_foundingLots.find(lotId);
      if (found == m_foundingLots.end() || state.slashed > found->second.amount ||
          state.withdrawn > found->second.amount - state.slashed ||
          state.withdrawn > Codec::limit(found->second.amount, c.lastDay)) {
        throw std::invalid_argument("checkpoint lot state");
      }
      lots[lotId] = state;
    }
    if (checkpoint->minted > kAmountMax) {
      throw std::invalid_argument("checkpoint issuance");
    }
    st.clockId = clock.id;
    st.baseClock = clock.id;
    st.clockHeight = c.height;
    st.lastDay = c.lastDay;
    st.clockPaid = st.paid = st.basePaid = c.paid;
    st.baseMinted = checkpoint->minted;
    reserves[0] = checkpoint->protectionReserve;
    reserves[1] = checkpoint->validatorReserve;
  }
  ledger::BooksTables &t = *m_tables;
  for (const Lot &lot : m.lots) {
    t.allocation.put(lot.lotId, lot);
    if (lot.origin == 1 || lot.origin == 2) {
      t.locks.put(lot.lotId, LockState{lot.origin, lot.amount,
                                       lot.amount - reserves[lot.origin - 1], 0, 0});
    } else if (lot.origin == 3) {
      t.locks.put(lot.lotId, LockState{3, lot.amount,
                                       Codec::limit(Reference::kCreatorGrant, st.paid), 0, 0});
    } else if (lot.origin == 4) {
      const FoundingState state = lots.count(lot.lotId) ? lots.at(lot.lotId) : FoundingState{};
      t.locks.put(lot.lotId,
                  LockState{4, lot.amount, state.withdrawn, state.slashed, state.sequence});
      st.burned += state.slashed;
    }
  }
  st.supply = Reference::kSupply + st.baseMinted - st.burned;
  m_baseClock = st.baseClock;
  m_basePaid = st.basePaid;
  m_baseMinted = st.baseMinted;
  m_baseReserves[0] = reserves[0];
  m_baseReserves[1] = reserves[1];
  m_baseLots = lots;
  m_transcript = st.transcript;
  t.state.put(kStateRow, std::move(st));
}

FundingBooks::~FundingBooks() = default;
FundingBooks::FundingBooks(FundingBooks &&) noexcept = default;

const Bytes32 &FundingBooks::ruleAt(std::uint64_t height) const {
  const Bytes32 *rule = &m_rule;
  for (const RuleActivation &upgrade : m_upgrades) {
    if (upgrade.height <= height) {
      rule = &upgrade.rule;
    }
  }
  return *rule;
}

std::uint16_t FundingBooks::paid() const { return m_tables->state.at(kStateRow).paid; }

std::optional<std::uint64_t> FundingBooks::height() const {
  return m_tables->state.at(kStateRow).height;
}

std::uint64_t FundingBooks::reserve(std::uint8_t category) const {
  if (category != 1 && category != 2) {
    return 0;
  }
  const LockState &lock = m_tables->locks.at(m_allocation.at(category - 1).lotId);
  return lock.principal - lock.released;
}

FoundingState FundingBooks::founding(const Bytes32 &lot) const {
  if (!m_foundingLots.contains(lot)) {
    return FoundingState{};
  }
  const LockState &lock = m_tables->locks.at(lot);
  return FoundingState{lock.released, lock.slashed, lock.sequence};
}

SupplyTotals FundingBooks::supply() const {
  const BooksState &st = m_tables->state.at(kStateRow);
  SupplyTotals totals;
  totals.supply = st.supply;
  totals.minted = st.baseMinted + st.mintedProtection + st.mintedValidator + st.mintedTreasury;
  totals.burned = st.burned;
  std::uint64_t released = 0;
  for (const Lot &lot : m_allocation) {
    if (lot.origin <= 4) {
      const LockState &lock = m_tables->locks.at(lot.lotId);
      totals.restricted += lock.principal - lock.released - lock.slashed;
      released += lock.released;
    }
  }
  totals.liquid = m_operating + released + totals.minted;
  return totals;
}

void FundingBooks::reach(std::uint64_t height) {
  BooksState &st = m_tables->state.edit(kStateRow);
  if (st.height && height < *st.height) {
    throw std::invalid_argument("funding book heights never decrease");
  }
  st.height = height;
  for (const RuleActivation &upgrade : m_upgrades) {
    if (upgrade.height <= height && (st.rules.empty() || st.rules.back().first < upgrade.height)) {
      st.rules.emplace_back(upgrade.height, upgrade.rule);
    }
  }
}

void FundingBooks::advance(std::uint64_t height) { reach(height); }

Decision FundingBooks::apply(std::span<const std::uint8_t> bytes) {
  Decision decision = Decision::MALFORMED;
  Bytes32 id;
  std::uint8_t kind = 0;
  try {
    const Decoded decoded = Codec::decode(bytes);
    id = decoded.id;
    kind = static_cast<std::uint8_t>(decoded.kind());
    decision = decide(decoded, std::nullopt);
  } catch (const CodecError &) {
    id = crypto::taggedHash("FUND/REJECTED", bytes);
  }
  return fold(decision, id, kind);
}

Decision FundingBooks::apply(std::uint64_t height, std::span<const std::uint8_t> bytes) {
  reach(height);
  Decision decision = Decision::MALFORMED;
  Bytes32 id;
  std::uint8_t kind = 0;
  try {
    const Decoded decoded = Codec::decode(bytes);
    id = decoded.id;
    kind = static_cast<std::uint8_t>(decoded.kind());
    decision = decide(decoded, height);
  } catch (const CodecError &) {
    id = crypto::taggedHash("FUND/REJECTED", bytes);
  }
  return fold(decision, id, kind);
}

Decision FundingBooks::fold(Decision decision, const Bytes32 &id, std::uint8_t kind) {
  BooksState &st = m_tables->state.edit(kStateRow);
  if (decision == Decision::ACCEPTED) {
    m_tables->accepted.put(id, kind);
    st.accepted += 1;
  }
  Bytes data(st.transcript.bytes().begin(), st.transcript.bytes().end());
  data.push_back(static_cast<std::uint8_t>(decision));
  data.insert(data.end(), id.bytes().begin(), id.bytes().end());
  st.transcript = crypto::taggedHash("FUND/TRANSCRIPT", data);
  st.decisions += 1;
  m_transcript = st.transcript;
  return decision;
}

Decision FundingBooks::decide(const Decoded &decoded, std::optional<std::uint64_t> carrying) {
  const Kind kind = decoded.kind();
  if (static_cast<int>(kind) <= static_cast<int>(Kind::GENESIS)) {
    return Decision::CONFLICT;
  }
  // Compare inside the visitor: no reference outlives the visit.
  const Bytes32 &rule = ruleAt(carrying ? *carrying : height().value_or(0));
  const bool sameNetwork = std::visit(
      [&](const auto &body) -> bool {
        if constexpr (requires { body.post; }) {
          const auto &post = body.post;
          return post.chainId == m_chain && post.genesisHash == m_genesis &&
                 post.ruleHash == rule;
        } else {
          throw std::logic_error("pre-genesis kind");
        }
      },
      decoded.record);
  if (!sameNetwork) {
    return Decision::WRONG_NETWORK;
  }
  if (m_tables->accepted.contains(decoded.id)) {
    return Decision::DUPLICATE;
  }
  if (carrying && recordHeight(decoded.record) != *carrying) {
    return Decision::INCONSISTENT;
  }
  switch (kind) {
  case Kind::CLOCK:
    return clock(decoded, std::get<Clock>(decoded.record));
  case Kind::COVERAGE:
    return coverage(decoded, std::get<Coverage>(decoded.record));
  case Kind::RELEASE:
    return release(decoded, std::get<Release>(decoded.record));
  case Kind::RESERVATION:
    return reservation(std::get<Reservation>(decoded.record));
  case Kind::DEBIT:
    return debit(decoded, std::get<Debit>(decoded.record));
  default:
    return slash(decoded, std::get<Slash>(decoded.record));
  }
}

Decision FundingBooks::coverage(const Decoded &decoded, const Coverage &r) {
  ledger::BooksTables &t = *m_tables;
  const BooksState &st = t.state.at(kStateRow);
  const std::uint64_t h = r.height;
  if (h <= st.clockHeight) {
    return Decision::REPLAYED;
  }
  if (dayAt(h) != st.lastDay + 1 || dayAt(h - 1) != st.lastDay ||
      st.paid >= Reference::kInstallments) {
    return Decision::PREMATURE;
  }
  if (t.tests.contains(h)) {
    return Decision::CONFLICT;
  }
  const std::uint64_t e = (h - 1) / Reference::kEpochLength;
  const auto previous = e >= 1 ? m_headers->epoch(e - 1) : std::nullopt;
  const auto current = m_headers->epoch(e);
  const std::uint64_t k = st.paid;
  if (e < 1 || r.installment != k + 1 || r.day != dayAt(h) ||
      r.nextTotal != Codec::limit(Reference::kCreatorGrant, k + 1) ||
      r.previousEpoch != e - 1 || r.currentEpoch != e || !previous || !current ||
      previous->weight != r.previousWeight || previous->root != r.previousRoot ||
      current->weight != r.currentWeight || current->root != r.currentRoot) {
    return Decision::INCONSISTENT;
  }
  t.tests.put(h, TestState{decoded.id, r.covered, r.installment, r.day, r.previousEpoch,
                           r.previousWeight, r.previousRoot, r.currentWeight, r.currentRoot});
  BooksState &edit = t.state.edit(kStateRow);
  edit.pending.insert(std::upper_bound(edit.pending.begin(), edit.pending.end(), h), h);
  return Decision::ACCEPTED;
}

Decision FundingBooks::release(const Decoded &decoded, const Release &r) {
  ledger::BooksTables &t = *m_tables;
  const BooksState &st = t.state.at(kStateRow);
  if (r.releaseKind == 1) {
    const TestState *test = t.tests.find(r.height);
    if (test == nullptr || test->id != r.evidence) {
      return Decision::UNKNOWN_REFERENCE;
    }
    if (r.beneficiary != m_beneficiary || r.sourceLot != m_creatorLot) {
      return Decision::SUBSTITUTED;
    }
    if (test->covered == 0) {
      return Decision::PREMATURE;
    }
    const std::uint64_t k = st.paid;
    if (r.index <= k) {
      return Decision::REPLAYED;
    }
    if (r.index != k + 1 || r.index != test->installment ||
        r.amount != Codec::limit(Reference::kCreatorGrant, k + 1) -
                        Codec::limit(Reference::kCreatorGrant, k)) {
      return Decision::INCONSISTENT;
    }
    BooksState &edit = t.state.edit(kStateRow);
    edit.paid += 1;
    edit.since += 1;
    t.locks.edit(m_creatorLot).released += r.amount;
    t.installments.put(static_cast<std::uint16_t>(r.index),
                       ledger::InstallmentState{decoded.id, r.evidence, r.height, r.amount,
                                                r.newLot});
    t.lots.put(r.newLot, ledger::OutputLot{1, r.beneficiary, r.amount, 0, r.height, decoded.id});
    receipt(decoded.id, edit, 7, r.height, r.sourceLot, 1, r.amount, 0, 0, r.newLot, {});
    return Decision::ACCEPTED;
  }
  const auto lot = m_foundingLots.find(r.sourceLot);
  if (lot == m_foundingLots.end()) {
    return Decision::UNKNOWN_REFERENCE;
  }
  if (r.beneficiary != lot->second.owner) {
    return Decision::SUBSTITUTED;
  }
  if (!st.clockId || r.evidence != *st.clockId) {
    return Decision::UNKNOWN_REFERENCE;
  }
  const LockState &state = t.locks.at(r.sourceLot);
  if (r.index <= state.sequence) {
    return Decision::REPLAYED;
  }
  if (st.lastDay == 0) {
    return Decision::PREMATURE;
  }
  const std::uint64_t p = lot->second.amount;
  const std::uint64_t ceiling = std::min(Codec::limit(p, st.lastDay), p - state.slashed);
  if (r.index != state.sequence + 1 || r.height < st.clockHeight || state.released > ceiling ||
      r.amount > ceiling - state.released) {
    return Decision::INCONSISTENT;
  }
  LockState &edit = t.locks.edit(r.sourceLot);
  edit.released += r.amount;
  edit.sequence = r.index;
  t.lots.put(r.newLot, ledger::OutputLot{2, r.beneficiary, r.amount, 0, r.height, decoded.id});
  receipt(decoded.id, t.state.edit(kStateRow), 7, r.height, r.sourceLot, 2, r.amount, 0, 0, r.newLot,
          {});
  return Decision::ACCEPTED;
}

Decision FundingBooks::clock(const Decoded &decoded, const Clock &r) {
  ledger::BooksTables &t = *m_tables;
  const BooksState &st = t.state.at(kStateRow);
  const auto header = m_headers->time(r.height);
  if (r.height <= st.clockHeight || !header || *header != r.time) {
    return Decision::INCONSISTENT;
  }
  if (r.lastDay < st.lastDay) {
    return Decision::INCONSISTENT;
  }
  const std::uint64_t crossed = r.lastDay - st.lastDay;
  if (crossed > 1 || (!st.pending.empty() && st.pending.back() > r.height)) {
    return Decision::INCONSISTENT;
  }
  if (crossed == 1 && st.clockPaid < Reference::kInstallments && st.pending.empty()) {
    return Decision::INCONSISTENT;
  }
  const bool passed = std::any_of(st.pending.begin(), st.pending.end(), [&](std::uint64_t h) {
    return t.tests.at(h).covered != 0;
  });
  if ((passed && st.since == 0) || r.paid != st.clockPaid + st.since) {
    return Decision::INCONSISTENT;
  }
  BooksState &edit = t.state.edit(kStateRow);
  edit.clockId = decoded.id;
  edit.clockHeight = r.height;
  edit.lastDay = r.lastDay;
  edit.clockPaid = r.paid;
  edit.since = 0;
  edit.pending.clear();
  return Decision::ACCEPTED;
}

Decision FundingBooks::reservation(const Reservation &r) {
  ledger::BooksTables &t = *m_tables;
  std::vector<std::uint32_t> nodes;
  canonical(1, 0, kWindowLeaves, r.first, r.last, nodes);
  std::set<std::uint32_t> ancestors;
  for (const std::uint32_t node : nodes) {
    for (std::uint32_t parent = node >> 1; parent >= 1; parent >>= 1) {
      ancestors.insert(parent);
    }
  }
  for (const std::uint32_t node : nodes) {
    if (t.windows.contains({r.category, r.year, node})) {
      return Decision::CONFLICT;
    }
  }
  for (const std::uint32_t parent : ancestors) {
    const std::uint8_t *mark = t.windows.find({r.category, r.year, parent});
    if (mark != nullptr && *mark == 2) {
      return Decision::CONFLICT;
    }
  }
  for (const std::uint32_t node : nodes) {
    t.windows.put({r.category, r.year, node}, 2);
  }
  for (const std::uint32_t parent : ancestors) {
    if (!t.windows.contains({r.category, r.year, parent})) {
      t.windows.put({r.category, r.year, parent}, 1);
    }
  }
  ledger::LimitState &limit = t.limits.edit({r.category, r.year});
  limit.reserved += r.amount;
  limit.intervals += 1;
  // Protection debits name the reservation; validator and treasury debits
  // name the aggregate of an epoch and year, or of a year.
  const std::uint64_t epoch = r.category == 2 ? (r.height - 1) / Reference::kEpochLength : 0;
  const Bytes32 key =
      r.category == 1 ? r.authorization : Codec::aggregate(r.post, r.category, epoch, r.year);
  if (!t.sources.contains(key)) {
    t.sources.put(key, SourceState{r.category, r.year, epoch, 0, 0, 0});
  }
  SourceState &source = t.sources.edit(key);
  source.reserved += r.amount;
  source.reservations += 1;
  return Decision::ACCEPTED;
}

Decision FundingBooks::debit(const Decoded &decoded, const Debit &r) {
  ledger::BooksTables &t = *m_tables;
  if (t.credits.contains(r.credit)) {
    return Decision::REPLAYED;
  }
  for (const Source &source : r.sources) {
    const SourceState *found = t.sources.find(source.authorization);
    if (found == nullptr || found->category != r.category) {
      return Decision::UNKNOWN_REFERENCE;
    }
  }
  if (r.remaining != reserve(r.category)) {
    return Decision::INCONSISTENT;
  }
  for (const Source &source : r.sources) {
    const SourceState &found = t.sources.at(source.authorization);
    if (source.amount > found.reserved - found.consumed) {
      return Decision::INCONSISTENT;
    }
  }
  const BooksState &st = t.state.at(kStateRow);
  if (static_cast<U128>(st.supply) + r.mint > kAmountMax) {
    return Decision::INCONSISTENT;
  }
  BooksState &edit = t.state.edit(kStateRow);
  if (r.category < 3) {
    t.locks.edit(m_allocation.at(r.category - 1).lotId).released += r.reserveDebit;
  }
  (r.category == 1 ? edit.mintedProtection
                   : r.category == 2 ? edit.mintedValidator : edit.mintedTreasury) += r.mint;
  edit.supply += r.mint;
  std::vector<std::pair<Bytes32, std::uint64_t>> sources;
  for (const Source &source : r.sources) {
    t.sources.edit(source.authorization).consumed += source.amount;
    sources.emplace_back(source.authorization, source.amount);
  }
  t.credits.put(r.credit, decoded.id);
  t.lots.put(r.lot, ledger::OutputLot{static_cast<std::uint8_t>(2 + r.category), r.credit,
                                      r.reserveDebit, r.mint, r.height, decoded.id});
  receipt(decoded.id, edit, 9, r.height, r.credit, r.category, r.reserveDebit, r.mint, 0, r.lot,
          std::move(sources));
  return Decision::ACCEPTED;
}

Decision FundingBooks::slash(const Decoded &decoded, const Slash &r) {
  ledger::BooksTables &t = *m_tables;
  const auto lot = m_foundingLots.find(r.lot);
  if (lot == m_foundingLots.end()) {
    return Decision::UNKNOWN_REFERENCE;
  }
  if (t.evidence.contains(r.evidence)) {
    return Decision::REPLAYED;
  }
  const LockState &state = t.locks.at(r.lot);
  if (static_cast<U128>(state.released) + state.slashed + r.amount > lot->second.amount) {
    return Decision::INCONSISTENT;
  }
  t.locks.edit(r.lot).slashed += r.amount;
  BooksState &edit = t.state.edit(kStateRow);
  edit.burned += r.amount;
  edit.supply -= r.amount;
  t.evidence.put(r.evidence, decoded.id);
  receipt(decoded.id, edit, 10, r.height, r.lot, 0, 0, 0, r.amount, std::nullopt, {});
  return Decision::ACCEPTED;
}

void FundingBooks::receipt(const Bytes32 &id, BooksState &st, std::uint8_t kind,
                           std::uint64_t height, const Bytes32 &subject, std::uint8_t category,
                           std::uint64_t principal, std::uint64_t mint, std::uint64_t burn,
                           std::optional<Bytes32> lot,
                           std::vector<std::pair<Bytes32, std::uint64_t>> sources) {
  m_tables->receipts.put(id, ledger::FundingReceipt{kind, height, subject, category, principal,
                                                    mint, burn, lot, std::move(sources),
                                                    st.supply});
}

void FundingBooks::commit() { m_tables->flush(); }

void FundingBooks::reload() { m_transcript = m_tables->state.at(kStateRow).transcript; }

Bytes32 FundingBooks::ledgerRoot() {
  commit();
  return m_tables->root();
}

ledger::BooksTables &FundingBooks::tables() { return *m_tables; }

std::optional<std::string> FundingBooks::inconsistency(bool full) {
  ledger::BooksTables &t = *m_tables;
  const BooksState *found = t.state.find(kStateRow);
  if (found == nullptr) {
    return "the books state is missing";
  }
  const BooksState &st = *found;
  if (t.allocation.tree().size() != m_allocation.size()) {
    return "the original allocation holds other lots";
  }
  U128 restricted = 0;
  U128 released = 0;
  U128 slashed = 0;
  std::uint64_t locks = 0;
  for (const Lot &lot : m_allocation) {
    const Lot *row = t.allocation.find(lot.lotId);
    if (row == nullptr || !(*row == lot)) {
      return "the original allocation differs from the genesis";
    }
    if (lot.origin > 4) {
      continue;
    }
    ++locks;
    const LockState *lock = t.locks.find(lot.lotId);
    if (lock == nullptr) {
      return "a restricted lock is missing";
    }
    if (lock->origin != lot.origin || lock->principal != lot.amount ||
        static_cast<U128>(lock->released) + lock->slashed > lock->principal) {
      return "a lock exceeds its original principal";
    }
    if (lot.origin != 4 && (lock->slashed != 0 || lock->sequence != 0)) {
      return "only founding stakes carry slashes and withdrawal sequences";
    }
    if (lot.origin == 3 && lock->released != Codec::limit(Reference::kCreatorGrant, st.paid)) {
      return "the creator lock disagrees with the paid installments";
    }
    if (lot.origin == 4 && lock->released > Codec::limit(lot.amount, st.lastDay)) {
      return "a founding withdrawal exceeds its time limit";
    }
    restricted += lock->principal - lock->released - lock->slashed;
    released += lock->released;
    slashed += lock->slashed;
  }
  if (t.locks.tree().size() != locks) {
    return "the locks table holds other rows";
  }
  if (st.baseClock != m_baseClock || st.basePaid != m_basePaid ||
      st.baseMinted != m_baseMinted) {
    return "the books start from another base";
  }
  if (st.lastDay != dayAt(st.clockHeight)) {
    return "the clock's last day is not derived from its height";
  }
  if (st.clockPaid > std::min<std::uint64_t>(st.lastDay, Reference::kInstallments) ||
      st.paid != st.clockPaid + st.since || st.paid > Reference::kInstallments ||
      st.clockPaid < st.basePaid) {
    return "forged installment progress";
  }
  if (st.height && st.clockHeight > *st.height) {
    return "the clock is above the books";
  }
  if ((!st.clockId && st.clockHeight != 0) ||
      (st.clockId && st.clockId != st.baseClock && !t.accepted.contains(*st.clockId))) {
    return "the clock was never accepted";
  }
  if (t.installments.tree().size() != static_cast<std::uint64_t>(st.paid - st.basePaid)) {
    return "the paid installment index lacks an installment";
  }
  if (st.paid > st.basePaid) {
    const ledger::InstallmentState *last = t.installments.find(st.paid);
    const TestState *test = last ? t.tests.find(last->height) : nullptr;
    if (last == nullptr ||
        last->amount != Codec::limit(Reference::kCreatorGrant, st.paid) -
                            Codec::limit(Reference::kCreatorGrant, st.paid - 1u) ||
        test == nullptr || test->id != last->coverage || test->covered == 0 ||
        test->installment != st.paid) {
      return "the last installment lacks its covered test";
    }
  }
  for (std::size_t index = 0; index < st.pending.size(); ++index) {
    const std::uint64_t h = st.pending[index];
    if (h <= st.clockHeight || !t.tests.contains(h) ||
        (index > 0 && st.pending[index - 1] >= h)) {
      return "a pending coverage test is missing";
    }
  }
  if (slashed != st.burned) {
    return "burns differ from the founding slashes";
  }
  const U128 minted = static_cast<U128>(st.baseMinted) + st.mintedProtection +
                      st.mintedValidator + st.mintedTreasury;
  if (static_cast<U128>(st.supply) + st.burned != Reference::kSupply + minted ||
      restricted + m_operating + released + minted != st.supply) {
    return "supply is not conserved";
  }
  if (t.accepted.tree().size() != st.accepted) {
    return "consumed record IDs differ from the accepted count";
  }
  std::vector<std::pair<std::uint64_t, Bytes32>> rules;
  for (const RuleActivation &upgrade : m_upgrades) {
    if (st.height && upgrade.height <= *st.height) {
      rules.emplace_back(upgrade.height, upgrade.rule);
    }
  }
  if (rules != st.rules) {
    return "the rule schedule differs from the activations already reached";
  }
  if (!full) {
    return std::nullopt;
  }
  std::optional<std::string> problem;
  for (std::uint64_t index = st.basePaid + 1u; index <= st.paid && !problem; ++index) {
    const ledger::InstallmentState *row =
        t.installments.find(static_cast<std::uint16_t>(index));
    const TestState *test = row ? t.tests.find(row->height) : nullptr;
    if (row == nullptr || test == nullptr || test->id != row->coverage ||
        test->covered == 0 || test->installment != index ||
        row->amount != Codec::limit(Reference::kCreatorGrant, index) -
                           Codec::limit(Reference::kCreatorGrant, index - 1) ||
        !t.receipts.contains(row->release)) {
      problem = "installment " + std::to_string(index) + " lacks its test or receipt";
    }
  }
  t.tests.tree().forEach([&](const std::string &key, const std::string &value) {
    if (problem) {
      return;
    }
    const auto h = ledger::decode<std::uint64_t>(key);
    const auto test = ledger::decode<TestState>(value);
    const std::uint64_t e = (h - 1) / Reference::kEpochLength;
    const auto previous = e >= 1 ? m_headers->epoch(e - 1) : std::nullopt;
    const auto current = m_headers->epoch(e);
    if (!previous || !current || previous->weight != test.previousWeight ||
        previous->root != test.previousRoot || current->weight != test.currentWeight ||
        current->root != test.currentRoot || !t.accepted.contains(test.id)) {
      problem = "the stake snapshot of the test at " + std::to_string(h) +
                " differs from the headers";
    }
  });
  std::map<std::uint8_t, U128> windowTotals;
  t.limits.tree().forEach([&](const std::string &key, const std::string &value) {
    const auto [category, year] = ledger::decode<std::pair<std::uint8_t, std::uint32_t>>(key);
    const auto limit = ledger::decode<ledger::LimitState>(value);
    windowTotals[category] += limit.reserved;
    if (!problem && limit.reserved > Codec::annualCeiling(category, year)) {
      problem = "reserved windows exceed the annual ceiling";
    }
  });
  std::map<std::uint8_t, U128> sourceTotals;
  t.sources.tree().forEach([&](const std::string &, const std::string &value) {
    const auto source = ledger::decode<SourceState>(value);
    sourceTotals[source.category] += source.reserved;
    if (!problem && source.consumed > source.reserved) {
      problem = "a source paid more than it reserved";
    }
  });
  if (!problem && windowTotals != sourceTotals) {
    problem = "window limits differ from the pending sources";
  }
  // Every movement since the base has its receipt: released installments,
  // withdrawals, reserve debits, issuance and burns add up to the books.
  U128 installments = 0;
  std::map<Bytes32, U128> withdrawn;
  std::map<Bytes32, U128> burns;
  U128 debited[3] = {0, 0, 0};
  U128 issued[3] = {0, 0, 0};
  t.receipts.tree().forEach([&](const std::string &, const std::string &value) {
    const auto receipt = ledger::decode<ledger::FundingReceipt>(value);
    if (receipt.kind == static_cast<std::uint8_t>(Kind::RELEASE)) {
      (receipt.category == 1 ? installments : withdrawn[receipt.subject]) += receipt.principal;
    } else if (receipt.kind == static_cast<std::uint8_t>(Kind::DEBIT) &&
               receipt.category >= 1 && receipt.category <= 3) {
      debited[receipt.category - 1] += receipt.principal;
      issued[receipt.category - 1] += receipt.mint;
    } else if (receipt.kind == static_cast<std::uint8_t>(Kind::SLASH)) {
      burns[receipt.subject] += receipt.burn;
    } else if (!problem) {
      problem = "a receipt of an unknown movement";
    }
  });
  if (!problem &&
      installments != Codec::limit(Reference::kCreatorGrant, st.paid) -
                          Codec::limit(Reference::kCreatorGrant, st.basePaid)) {
    problem = "released installments differ from their receipts";
  }
  for (std::uint8_t category = 1; category <= 2 && !problem; ++category) {
    const Lot &lot = m_allocation.at(category - 1);
    const LockState &lock = t.locks.at(lot.lotId);
    if (lock.released != lot.amount - m_baseReserves[category - 1] + debited[category - 1]) {
      problem = "a service reserve differs from its debit receipts";
    }
  }
  if (!problem && (debited[2] != 0 || issued[0] != st.mintedProtection ||
                   issued[1] != st.mintedValidator || issued[2] != st.mintedTreasury)) {
    problem = "issuance differs from the debit receipts";
  }
  for (const auto &[lotId, lot] : m_foundingLots) {
    if (problem) {
      break;
    }
    const LockState &lock = t.locks.at(lotId);
    const auto base = m_baseLots.count(lotId) ? m_baseLots.at(lotId) : FoundingState{};
    if (lock.released != base.withdrawn + withdrawn[lotId] ||
        lock.slashed != base.slashed + burns[lotId] || lock.sequence < base.sequence) {
      problem = "a founding stake differs from its receipts";
    }
  }
  return problem;
}

} // namespace nodo::funding
