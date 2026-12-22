#include "funding/FundingVerifier.hpp"

#include <algorithm>
#include <array>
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

FundingBooks::FundingBooks(std::span<const std::uint8_t> genesis, const GenesisPins &pins,
                           const HeaderView &headers,
                           const std::optional<Checkpoint> &checkpoint)
    : m_headers(headers), m_transcript(crypto::taggedHash("FUND/TRANSCRIPT", Bytes{})) {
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
  for (const Lot &lot : m.lots) {
    if (lot.origin == 4) {
      m_foundingLots.emplace(lot.lotId, lot);
      m_lots.emplace(lot.lotId, FoundingState{});
    }
  }
  if (!checkpoint) {
    m_reserves[0] = m.terms.protectionReserve;
    m_reserves[1] = m.terms.validatorReserve;
    return;
  }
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
        state.withdrawn > found->second.amount - state.slashed) {
      throw std::invalid_argument("checkpoint lot state");
    }
    m_lots[lotId] = state;
  }
  m_clockId = clock.id;
  m_clockHeight = c.height;
  m_lastDay = c.lastDay;
  m_clockPaid = m_paid = c.paid;
  m_reserves[0] = checkpoint->protectionReserve;
  m_reserves[1] = checkpoint->validatorReserve;
}

std::uint64_t FundingBooks::reserve(std::uint8_t category) const {
  return category == 1 || category == 2 ? m_reserves[category - 1] : 0;
}

FoundingState FundingBooks::founding(const Bytes32 &lot) const {
  const auto found = m_lots.find(lot);
  return found == m_lots.end() ? FoundingState{} : found->second;
}

Decision FundingBooks::apply(std::span<const std::uint8_t> bytes) {
  Decision decision = Decision::MALFORMED;
  Bytes32 id;
  try {
    const Decoded decoded = Codec::decode(bytes);
    id = decoded.id;
    decision = decide(decoded);
  } catch (const CodecError &) {
    id = crypto::taggedHash("FUND/REJECTED", bytes);
  }
  if (decision == Decision::ACCEPTED) {
    m_accepted.insert(id);
  }
  Bytes fold(m_transcript.bytes().begin(), m_transcript.bytes().end());
  fold.push_back(static_cast<std::uint8_t>(decision));
  fold.insert(fold.end(), id.bytes().begin(), id.bytes().end());
  m_transcript = crypto::taggedHash("FUND/TRANSCRIPT", fold);
  return decision;
}

Decision FundingBooks::decide(const Decoded &decoded) {
  const Kind kind = decoded.kind();
  if (static_cast<int>(kind) <= static_cast<int>(Kind::GENESIS)) {
    return Decision::CONFLICT;
  }
  const bool sameNetwork = std::visit(
      [this](const auto &body) -> bool {
        if constexpr (requires { body.post; }) {
          const auto &post = body.post;
          return post.chainId == m_chain && post.genesisHash == m_genesis && post.ruleHash == m_rule;
        } else {
          throw std::logic_error("pre-genesis kind");
        }
      },
      decoded.record);
  if (!sameNetwork) {
    return Decision::WRONG_NETWORK;
  }
  if (m_accepted.contains(decoded.id)) {
    return Decision::DUPLICATE;
  }
  switch (kind) {
  case Kind::CLOCK:
    return clock(decoded, std::get<Clock>(decoded.record));
  case Kind::COVERAGE:
    return coverage(decoded, std::get<Coverage>(decoded.record));
  case Kind::RELEASE:
    return release(std::get<Release>(decoded.record));
  case Kind::RESERVATION:
    return reservation(std::get<Reservation>(decoded.record));
  default:
    return debit(std::get<Debit>(decoded.record));
  }
}

Decision FundingBooks::coverage(const Decoded &decoded, const Coverage &r) {
  const std::uint64_t h = r.height;
  if (h <= m_clockHeight) {
    return Decision::REPLAYED;
  }
  // h > 0 here, and 5h fits in 128 bits; day() saturates below the lock.
  const auto dayAt = [](std::uint64_t height) {
    const unsigned __int128 progress = static_cast<unsigned __int128>(height) *
                                       Reference::kCadence;
    return progress > UINT64_MAX ? UINT64_MAX
                                 : Codec::day(static_cast<std::uint64_t>(progress));
  };
  if (dayAt(h) != m_lastDay + 1 || dayAt(h - 1) != m_lastDay ||
      m_paid >= Reference::kInstallments) {
    return Decision::PREMATURE;
  }
  if (m_tests.contains(h)) {
    return Decision::CONFLICT;
  }
  const std::uint64_t e = (h - 1) / Reference::kEpochLength;
  const auto previous = e >= 1 ? m_headers.epoch(e - 1) : std::nullopt;
  const auto current = m_headers.epoch(e);
  const std::uint64_t k = m_paid;
  if (e < 1 || r.installment != k + 1 || r.day != dayAt(h) ||
      r.nextTotal != Codec::limit(Reference::kCreatorGrant, k + 1) ||
      r.previousEpoch != e - 1 || r.currentEpoch != e || !previous || !current ||
      previous->weight != r.previousWeight || previous->root != r.previousRoot ||
      current->weight != r.currentWeight || current->root != r.currentRoot) {
    return Decision::INCONSISTENT;
  }
  const Test test{decoded.id, r.covered == 1, r.installment};
  m_pending[h] = test;
  m_tests[h] = test;
  return Decision::ACCEPTED;
}

Decision FundingBooks::release(const Release &r) {
  if (r.releaseKind == 1) {
    const auto test = m_tests.find(r.height);
    if (test == m_tests.end() || test->second.id != r.evidence) {
      return Decision::UNKNOWN_REFERENCE;
    }
    if (r.beneficiary != m_beneficiary || r.sourceLot != m_creatorLot) {
      return Decision::SUBSTITUTED;
    }
    if (!test->second.covered) {
      return Decision::PREMATURE;
    }
    const std::uint64_t k = m_paid;
    if (r.index <= k) {
      return Decision::REPLAYED;
    }
    if (r.index != k + 1 || r.index != test->second.installment ||
        r.amount != Codec::limit(Reference::kCreatorGrant, k + 1) -
                        Codec::limit(Reference::kCreatorGrant, k)) {
      return Decision::INCONSISTENT;
    }
    ++m_paid;
    ++m_since;
    return Decision::ACCEPTED;
  }
  const auto lot = m_foundingLots.find(r.sourceLot);
  if (lot == m_foundingLots.end()) {
    return Decision::UNKNOWN_REFERENCE;
  }
  if (r.beneficiary != lot->second.owner) {
    return Decision::SUBSTITUTED;
  }
  if (!m_clockId || r.evidence != *m_clockId) {
    return Decision::UNKNOWN_REFERENCE;
  }
  FoundingState &state = m_lots[r.sourceLot];
  if (r.index <= state.sequence) {
    return Decision::REPLAYED;
  }
  if (m_lastDay == 0) {
    return Decision::PREMATURE;
  }
  const std::uint64_t p = lot->second.amount;
  const std::uint64_t ceiling = std::min(Codec::limit(p, m_lastDay), p - state.slashed);
  if (r.index != state.sequence + 1 || r.height < m_clockHeight ||
      state.withdrawn > ceiling || r.amount > ceiling - state.withdrawn) {
    return Decision::INCONSISTENT;
  }
  state.withdrawn += r.amount;
  state.sequence = r.index;
  return Decision::ACCEPTED;
}

Decision FundingBooks::clock(const Decoded &decoded, const Clock &r) {
  const auto header = m_headers.time(r.height);
  if (r.height <= m_clockHeight || !header || *header != r.time) {
    return Decision::INCONSISTENT;
  }
  const std::uint64_t crossed = r.lastDay - m_lastDay;
  if (r.lastDay < m_lastDay || crossed > 1 ||
      (!m_pending.empty() && m_pending.rbegin()->first > r.height)) {
    return Decision::INCONSISTENT;
  }
  if (crossed == 1 && m_clockPaid < Reference::kInstallments && m_pending.empty()) {
    return Decision::INCONSISTENT;
  }
  const bool passed = std::any_of(m_pending.begin(), m_pending.end(),
                                  [](const auto &entry) { return entry.second.covered; });
  if ((passed && m_since == 0) || r.paid != m_clockPaid + m_since) {
    return Decision::INCONSISTENT;
  }
  m_clockId = decoded.id;
  m_clockHeight = r.height;
  m_lastDay = r.lastDay;
  m_clockPaid = r.paid;
  m_since = 0;
  m_pending.clear();
  return Decision::ACCEPTED;
}

Decision FundingBooks::reservation(const Reservation &r) {
  for (const Interval &other : m_intervals) {
    if (other.category == r.category && other.year == r.year && r.first < other.last &&
        other.first < r.last) {
      return Decision::CONFLICT;
    }
  }
  m_intervals.push_back({r.category, r.year, r.first, r.last});
  // Protection debits name the reservation; validator and treasury debits
  // name the aggregate of an epoch and year, or of a year.
  const Bytes32 key =
      r.category == 1
          ? r.authorization
          : Codec::aggregate(r.post, r.category,
                             r.category == 2 ? (r.height - 1) / Reference::kEpochLength : 0,
                             r.year);
  auto &entry = m_reservations[key];
  entry.first = r.category;
  entry.second += r.amount;
  return Decision::ACCEPTED;
}

Decision FundingBooks::debit(const Debit &r) {
  if (m_debited.contains(r.credit)) {
    return Decision::REPLAYED;
  }
  for (const Source &source : r.sources) {
    const auto found = m_reservations.find(source.authorization);
    if (found == m_reservations.end() || found->second.first != r.category) {
      return Decision::UNKNOWN_REFERENCE;
    }
  }
  if (r.remaining != reserve(r.category)) {
    return Decision::INCONSISTENT;
  }
  for (const Source &source : r.sources) {
    if (source.amount > m_reservations.at(source.authorization).second) {
      return Decision::INCONSISTENT;
    }
  }
  if (r.category < 3) {
    m_reserves[r.category - 1] -= r.reserveDebit;
  }
  for (const Source &source : r.sources) {
    m_reservations.at(source.authorization).second -= source.amount;
  }
  m_debited.insert(r.credit);
  return Decision::ACCEPTED;
}

} // namespace nodo::funding
