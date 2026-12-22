#include "funding/FundingEvidence.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <limits>
#include <set>

namespace nodo::funding {
namespace {

using U128 = unsigned __int128;

constexpr std::uint64_t kAmountMax = static_cast<std::uint64_t>(
    std::numeric_limits<std::int64_t>::max());
constexpr std::size_t kLastKind = 10;
constexpr std::array<std::size_t, kLastKind + 1> kCaps = {0,   512, 512, 65536, 65536, 512,
                                                          512, 512, 512, 8192,  512};
constexpr std::array<std::string_view, kLastKind + 1> kNames = {
    "",      "TERMS",    "OPERATOR", "MANIFEST",    "GENESIS", "CLOCK",
    "COVERAGE", "RELEASE", "RESERVATION", "DEBIT", "SLASH"};
constexpr std::array<std::string_view, 3> kSigningDomains = {
    "FUND/SIGN/OPERATOR/OWNER", "FUND/SIGN/OPERATOR/POSSESSION", "FUND/SIGN/GENESIS/CREATOR"};
constexpr std::size_t kMaxSources = 100;

[[noreturn]] void fail(const char *rule) {
  throw CodecError(std::string("funding evidence: ") + rule);
}

void require(bool condition, const char *rule) {
  if (!condition) {
    fail(rule);
  }
}

void append(Bytes &out, std::span<const std::uint8_t> data) {
  out.insert(out.end(), data.begin(), data.end());
}

void appendUint(Bytes &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * index)));
  }
}

void appendText(Bytes &out, std::string_view text) {
  appendUint(out, text.size(), 4);
  append(out, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(text.data()),
                                            text.size()));
}

bool chainAlphabet(std::string_view chain) {
  return !chain.empty() && chain.size() <= 64 &&
         std::all_of(chain.begin(), chain.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
         });
}

// --- byte-level reader and writer sharing one schema per kind -----------------

class Reader {
public:
  static constexpr bool reading = true;
  explicit Reader(std::span<const std::uint8_t> data) : m_data(data) {}

  std::span<const std::uint8_t> take(std::size_t size) {
    require(size <= m_data.size() - m_at, "truncated");
    const auto part = m_data.subspan(m_at, size);
    m_at += size;
    return part;
  }
  std::uint64_t number(std::size_t width) {
    std::uint64_t value = 0;
    for (const std::uint8_t byte : take(width)) {
      value = (value << 8) | byte;
    }
    return value;
  }
  void u8(std::uint8_t &value) { value = static_cast<std::uint8_t>(number(1)); }
  void u16(std::uint16_t &value) { value = static_cast<std::uint16_t>(number(2)); }
  void u32(std::uint32_t &value) { value = static_cast<std::uint32_t>(number(4)); }
  void u64(std::uint64_t &value) { value = number(8); }
  void time(std::int64_t &value) {
    value = static_cast<std::int64_t>(number(8));
    require(value > 0, "time");
  }
  void hash(Bytes32 &value, bool nonzero = true) {
    value = *Bytes32::fromBytes(take(32));
    require(!nonzero || !value.isZero(), "zero hash");
  }
  void sig(Signature &value) {
    const auto part = take(64);
    std::copy(part.begin(), part.end(), value.begin());
  }
  void bytes(Bytes &value) {
    const auto size = static_cast<std::size_t>(number(4));
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void text(std::string &value) {
    const auto size = static_cast<std::size_t>(number(4));
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void count(std::uint32_t &value, std::size_t minimum) {
    u32(value);
    require(static_cast<U128>(value) * minimum <= m_data.size() - m_at, "count");
  }
  template <typename Function> void nested(Function &&function) {
    const auto size = static_cast<std::size_t>(number(4));
    Reader inner(take(size));
    function(inner);
    inner.end();
  }
  void end() const { require(m_at == m_data.size(), "trailing bytes"); }

private:
  std::span<const std::uint8_t> m_data;
  std::size_t m_at = 0;
};

class Writer {
public:
  static constexpr bool reading = false;

  void u8(std::uint8_t &value) { appendUint(m_out, value, 1); }
  void u16(std::uint16_t &value) { appendUint(m_out, value, 2); }
  void u32(std::uint32_t &value) { appendUint(m_out, value, 4); }
  void u64(std::uint64_t &value) { appendUint(m_out, value, 8); }
  void time(std::int64_t &value) {
    require(value > 0, "time");
    appendUint(m_out, static_cast<std::uint64_t>(value), 8);
  }
  void hash(Bytes32 &value, bool nonzero = true) {
    require(!nonzero || !value.isZero(), "zero hash");
    append(m_out, value.span());
  }
  void sig(Signature &value) { append(m_out, value); }
  void bytes(Bytes &value) {
    require(value.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendUint(m_out, value.size(), 4);
    append(m_out, value);
  }
  void text(std::string &value) {
    require(value.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendText(m_out, value);
  }
  void count(std::uint32_t &value, std::size_t) { appendUint(m_out, value, 4); }
  template <typename Function> void nested(Function &&function) {
    Writer inner;
    function(inner);
    require(inner.m_out.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendUint(m_out, inner.m_out.size(), 4);
    append(m_out, inner.m_out);
  }
  void end() const {}
  Bytes &out() { return m_out; }

private:
  Bytes m_out;
};

template <typename IO> void amount(IO &io, std::uint64_t &value) {
  if constexpr (!IO::reading) {
    require(value <= kAmountMax, "amount");
  }
  io.u64(value);
  require(value <= kAmountMax, "amount");
}

template <typename IO> void chain(IO &io, std::string &value) {
  if constexpr (!IO::reading) {
    require(chainAlphabet(value), "chain ID");
  }
  io.text(value);
  require(chainAlphabet(value), "chain ID");
}

template <typename IO, typename T, typename Function>
void list(IO &io, std::vector<T> &values, std::uint32_t maximum, Function element) {
  require(values.size() <= maximum, "list size");
  auto count = static_cast<std::uint32_t>(values.size());
  io.count(count, 4);
  require(count <= maximum, "list size");
  if constexpr (IO::reading) {
    values.resize(count);
  }
  for (T &value : values) {
    io.nested([&](auto &inner) { element(inner, value); });
  }
}

// A complete record nested as u32(length) || bytes.
template <typename T> void nestedRecord(Reader &io, T &value) {
  Bytes raw;
  io.bytes(raw);
  auto decoded = FundingEvidenceCodec::decode(raw);
  require(std::holds_alternative<T>(decoded.record), "nested kind");
  value = std::move(std::get<T>(decoded.record));
}

template <typename T> void nestedRecord(Writer &io, T &value) {
  Bytes raw = FundingEvidenceCodec::encode(Record(value));
  io.bytes(raw);
}

template <typename IO> void schema(IO &io, PreGenesis &p) {
  chain(io, p.chainId);
  io.time(p.genesisTime);
  io.hash(p.ruleHash);
}

template <typename IO> void schema(IO &io, PostGenesis &p) {
  chain(io, p.chainId);
  io.hash(p.genesisHash);
  io.hash(p.ruleHash);
}

template <typename IO> void schema(IO &io, Terms &r) {
  schema(io, r.pre);
  io.u16(r.protocolVersion);
  io.u32(r.cadence);
  io.u64(r.epochLength);
  io.u64(r.minimumStake);
  io.u16(r.operators);
  io.u64(r.stakePerOperator);
  io.u64(r.liquidPerOperator);
  io.u64(r.protectionReserve);
  io.u64(r.validatorReserve);
  io.u64(r.creatorGrant);
  io.u64(r.lockSeconds);
  io.u16(r.installments);
  io.u32(r.daySeconds);
  io.u32(r.yearSeconds);
  io.u64(r.treasuryCap);
  io.hash(r.creatorKey);
  io.hash(r.creatorBeneficiary);
  io.hash(r.reviewRoot);
}

template <typename IO> void schema(IO &io, Operator &r) {
  schema(io, r.pre);
  io.hash(r.termsDigest);
  io.hash(r.ownerKey);
  io.hash(r.consensusKey);
  io.hash(r.operatingAccount);
  io.hash(r.payoutAccount);
  io.hash(r.control);
  io.sig(r.ownerSignature);
  io.sig(r.possessionSignature);
}

template <typename IO> void schema(IO &io, Lot &lot) {
  io.hash(lot.lotId);
  io.u8(lot.origin);
  amount(io, lot.amount);
  io.hash(lot.owner, false);
  io.hash(lot.validatorId, false);
  io.u8(lot.restriction);
}

template <typename IO> void schema(IO &io, Manifest &r) {
  schema(io, r.pre);
  nestedRecord(io, r.terms);
  require(r.operators.size() <= Reference::kOperators, "operator count");
  auto count = static_cast<std::uint32_t>(r.operators.size());
  io.count(count, 4);
  require(count <= Reference::kOperators, "operator count");
  if constexpr (IO::reading) {
    r.operators.resize(count);
  }
  for (Operator &op : r.operators) {
    nestedRecord(io, op);
  }
  list(io, r.lots, static_cast<std::uint32_t>(Reference::kLots),
       [](auto &inner, Lot &lot) { schema(inner, lot); });
}

template <typename IO> void schema(IO &io, Genesis &r) {
  nestedRecord(io, r.manifest);
  io.sig(r.creatorSignature);
}

template <typename IO> void schema(IO &io, Clock &r) {
  schema(io, r.post);
  io.u64(r.height);
  io.time(r.time);
  io.u64(r.progress);
  io.u64(r.lastDay);
  io.u16(r.paid);
  io.u64(r.released);
}

template <typename IO> void schema(IO &io, Coverage &r) {
  schema(io, r.post);
  io.u64(r.height);
  io.u64(r.day);
  io.u16(r.installment);
  amount(io, r.nextTotal);
  io.u64(r.previousEpoch);
  io.u64(r.previousWeight);
  io.u64(r.currentEpoch);
  io.u64(r.currentWeight);
  io.hash(r.previousRoot);
  io.hash(r.currentRoot);
  io.u8(r.covered);
}

template <typename IO> void schema(IO &io, Release &r) {
  schema(io, r.post);
  io.u8(r.releaseKind);
  io.u64(r.height);
  io.hash(r.sourceLot);
  io.u64(r.index);
  amount(io, r.amount);
  io.hash(r.beneficiary);
  io.hash(r.newLot);
  io.hash(r.evidence);
}

template <typename IO> void schema(IO &io, Reservation &r) {
  schema(io, r.post);
  io.u8(r.category);
  io.u64(r.height);
  io.u32(r.year);
  io.u32(r.first);
  io.u32(r.last);
  io.u64(r.amount);
  io.hash(r.authorization);
}

template <typename IO> void schema(IO &io, Debit &r) {
  schema(io, r.post);
  io.u8(r.category);
  io.hash(r.credit);
  io.u64(r.height);
  amount(io, r.payment);
  amount(io, r.remaining);
  io.u64(r.reserveDebit);
  io.u64(r.mint);
  list(io, r.sources, static_cast<std::uint32_t>(kMaxSources), [](auto &inner, Source &s) {
    inner.hash(s.authorization);
    amount(inner, s.amount);
  });
  io.hash(r.lot);
}

template <typename IO> void schema(IO &io, Slash &r) {
  schema(io, r.post);
  io.u64(r.height);
  io.hash(r.lot);
  amount(io, r.amount);
  io.hash(r.evidence);
}

// --- intrinsic checks ---------------------------------------------------------------

void validate(const Terms &t) {
  require(t.protocolVersion == 1 && t.cadence == Reference::kCadence &&
              t.epochLength == Reference::kEpochLength &&
              t.minimumStake == Reference::kMinimumStake &&
              t.operators == Reference::kOperators &&
              t.stakePerOperator == Reference::kStakePerOperator &&
              t.liquidPerOperator == Reference::kLiquidPerOperator &&
              t.protectionReserve == Reference::kProtectionReserve &&
              t.validatorReserve == Reference::kValidatorReserve &&
              t.creatorGrant == Reference::kCreatorGrant &&
              t.lockSeconds == Reference::kLockSeconds &&
              t.installments == Reference::kInstallments &&
              t.daySeconds == Reference::kDaySeconds &&
              t.yearSeconds == Reference::kYearSeconds &&
              t.treasuryCap == Reference::kTreasuryCap,
          "reference values");
  const U128 supply = static_cast<U128>(t.protectionReserve) + t.validatorReserve +
                      t.creatorGrant +
                      static_cast<U128>(t.operators) *
                          (static_cast<U128>(t.stakePerOperator) + t.liquidPerOperator);
  require(supply == Reference::kSupply, "supply");
  require(t.creatorBeneficiary == FundingEvidenceCodec::account(t.creatorKey), "beneficiary");
}

void validate(const Operator &r) {
  require(r.ownerKey != r.consensusKey, "one key for two roles");
}

void validate(const Manifest &m) {
  require(m.terms.pre == m.pre, "terms context");
  require(m.operators.size() == Reference::kOperators, "operator count");
  for (std::size_t index = 0; index < m.operators.size(); ++index) {
    require(m.operators[index].pre == m.pre, "operator context");
    if (index > 0) {
      require(FundingEvidenceCodec::validatorId(m.operators[index - 1].ownerKey) <
                  FundingEvidenceCodec::validatorId(m.operators[index].ownerKey),
              "operator order");
    }
  }
  require(m.lots == FundingEvidenceCodec::deriveLots(m.pre, m.terms, m.operators), "lots");
}

void validate(const Genesis &) {}

void validate(const Clock &c) {
  require(static_cast<U128>(c.progress) == static_cast<U128>(c.height) * Reference::kCadence,
          "progress");
  require(c.lastDay == FundingEvidenceCodec::day(c.progress), "last day");
  require(c.paid <= std::min<std::uint64_t>(c.lastDay, Reference::kInstallments), "paid");
  require(c.released == FundingEvidenceCodec::limit(Reference::kCreatorGrant, c.paid),
          "released");
}

void validate(const Coverage &c) {
  require(c.installment >= 1 && c.installment <= Reference::kInstallments, "installment");
  require(c.previousEpoch < std::numeric_limits<std::uint64_t>::max() &&
              c.currentEpoch == c.previousEpoch + 1,
          "epochs");
  const bool covered = static_cast<U128>(c.nextTotal) * 4 <=
                       std::min(c.previousWeight, c.currentWeight);
  require(c.covered == (covered ? 1 : 0), "covered flag");
}

void validate(const Release &r) {
  require(r.releaseKind == 1 || r.releaseKind == 2, "release kind");
  require(r.index >= 1 && r.amount >= 1, "index and amount");
  require(r.releaseKind == 2 || r.index <= Reference::kInstallments, "creator index");
  require(r.newLot == FundingEvidenceCodec::releaseLot(r.post.genesisHash, r.sourceLot,
                                                       r.releaseKind, r.index),
          "new lot");
}

void validate(const Reservation &r) {
  require(r.category >= 1 && r.category <= 3 && r.year >= 1 && r.height >= 1,
          "category, year or height");
  require(r.first < r.last && r.last <= Reference::kYearSeconds, "interval");
  if (r.category == 1) {
    require(r.first % 60 == 0 && r.last % 60 == 0, "whole minutes");
  } else {
    require(r.last - r.first <= Reference::kCadence, "one transition");
  }
  require(r.amount == FundingEvidenceCodec::window(r.category, r.year, r.first, r.last),
          "window");
  require(r.authorization ==
              FundingEvidenceCodec::authorization(r.post, r.category, r.year, r.first, r.last),
          "authorization");
}

void validate(const Debit &d) {
  require(d.category >= 1 && d.category <= 3, "category");
  require(d.reserveDebit == std::min(d.payment, d.remaining), "reserve debit");
  require(d.mint == d.payment - d.reserveDebit, "mint");
  require(d.category != 3 || d.remaining == 0, "treasury reserve");
  require(!d.sources.empty() && d.sources.size() <= kMaxSources, "source count");
  std::set<Bytes32> seen;
  U128 sum = 0;
  for (const Source &source : d.sources) {
    require(source.amount >= 1, "source amount");
    require(seen.insert(source.authorization).second, "duplicate source");
    sum += source.amount;
  }
  require(sum == d.payment, "source sum");
  require(d.lot == FundingEvidenceCodec::paymentLot(d.post.genesisHash, d.credit, d.category,
                                                    d.height),
          "payment lot");
}

void validate(const Slash &s) {
  require(s.height >= 1 && s.amount >= 1, "height and amount");
}

template <typename IO> void frame(IO &io, Record &record) {
  std::visit([&](auto &body) { schema(io, body); }, record);
}

EVP_PKEY *privateKey(const std::array<std::uint8_t, 32> &seed) {
  EVP_PKEY *key =
      EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, seed.data(), seed.size());
  if (key == nullptr) {
    throw std::runtime_error("OpenSSL rejected an Ed25519 seed");
  }
  return key;
}

Bytes header(Kind kind) {
  Bytes out = {'N', 'O', 'D', 'O'};
  appendUint(out, kFundingVersion, 2);
  appendUint(out, static_cast<std::uint16_t>(kind), 2);
  return out;
}

} // namespace

Kind kindOf(const Record &record) { return static_cast<Kind>(record.index() + 1); }

std::size_t FundingEvidenceCodec::maxBytes(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= kLastKind, "kind");
  return kCaps[index];
}

std::string_view FundingEvidenceCodec::name(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= kLastKind, "kind");
  return kNames[index];
}

Decoded FundingEvidenceCodec::decode(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "truncated");
  require(bytes[0] == 'N' && bytes[1] == 'O' && bytes[2] == 'D' && bytes[3] == 'O', "magic");
  require(((bytes[4] << 8) | bytes[5]) == kFundingVersion, "version");
  const auto index = static_cast<std::size_t>((bytes[6] << 8) | bytes[7]);
  require(index >= 1 && index <= kLastKind, "kind");
  require(bytes.size() <= kCaps[index], "cap");
  Record record;
  switch (index) {
  case 1: record = Terms{}; break;
  case 2: record = Operator{}; break;
  case 3: record = Manifest{}; break;
  case 4: record = Genesis{}; break;
  case 5: record = Clock{}; break;
  case 6: record = Coverage{}; break;
  case 7: record = Release{}; break;
  case 8: record = Reservation{}; break;
  case 9: record = Debit{}; break;
  default: record = Slash{}; break;
  }
  Reader reader(bytes.subspan(8));
  frame(reader, record);
  reader.end();
  std::visit([](const auto &body) { validate(body); }, record);
  Decoded decoded{std::move(record), Bytes(bytes.begin(), bytes.end()), recordId(bytes)};
  return decoded;
}

Bytes FundingEvidenceCodec::encode(const Record &record) {
  Record copy = record;
  std::visit([](const auto &body) { validate(body); }, copy);
  const Kind kind = kindOf(copy);
  Writer writer;
  frame(writer, copy);
  Bytes out = header(kind);
  append(out, writer.out());
  require(out.size() <= maxBytes(kind), "cap");
  return out;
}

Bytes32 FundingEvidenceCodec::recordId(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "truncated");
  const auto kind = static_cast<Kind>((bytes[6] << 8) | bytes[7]);
  return crypto::taggedHash(std::string("FUND/ID/") + std::string(name(kind)), bytes);
}

Bytes FundingEvidenceCodec::operatorPreimage(const Operator &record) {
  Bytes bytes = encode(Record(record));
  bytes.resize(bytes.size() - 128);
  return bytes;
}

Bytes32 FundingEvidenceCodec::termsDigest(std::span<const std::uint8_t> termsBytes) {
  return crypto::taggedHash("FUND/TERMS", termsBytes);
}

Bytes32 FundingEvidenceCodec::manifestDigest(std::span<const std::uint8_t> manifestBytes) {
  return crypto::taggedHash("FUND/MANIFEST", manifestBytes);
}

Bytes32 FundingEvidenceCodec::account(const Bytes32 &publicKey) {
  return crypto::taggedHash("ACCOUNT", publicKey.span());
}

Bytes32 FundingEvidenceCodec::validatorId(const Bytes32 &ownerKey) {
  return crypto::taggedHash("VALIDATOR", ownerKey.span());
}

Bytes32 FundingEvidenceCodec::lotId(const PreGenesis &pre, std::uint8_t origin,
                                    const Bytes32 &owner, const Bytes32 &validator) {
  Bytes data;
  appendText(data, pre.chainId);
  appendUint(data, static_cast<std::uint64_t>(pre.genesisTime), 8);
  append(data, pre.ruleHash.span());
  appendUint(data, origin, 1);
  append(data, owner.span());
  append(data, validator.span());
  return crypto::taggedHash("FUND/LOT", data);
}

std::vector<Lot> FundingEvidenceCodec::deriveLots(const PreGenesis &pre, const Terms &terms,
                                                  const std::vector<Operator> &operators) {
  const Bytes32 zero;
  const auto lot = [&](std::uint8_t origin, const Bytes32 &owner, const Bytes32 &validator,
                       std::uint64_t value) {
    static constexpr std::array<std::uint8_t, 6> kRestriction = {0, 1, 1, 2, 3, 4};
    return Lot{lotId(pre, origin, owner, validator), origin, value, owner, validator,
               kRestriction[origin]};
  };
  std::vector<Lot> lots = {lot(1, zero, zero, terms.protectionReserve),
                           lot(2, zero, zero, terms.validatorReserve),
                           lot(3, terms.creatorBeneficiary, zero, terms.creatorGrant)};
  for (const Operator &op : operators) {
    lots.push_back(lot(4, account(op.ownerKey), validatorId(op.ownerKey),
                       terms.stakePerOperator));
    lots.push_back(lot(5, op.operatingAccount, zero, terms.liquidPerOperator));
  }
  return lots;
}

Bytes32 FundingEvidenceCodec::reviewRoot(std::vector<std::pair<Bytes32, Bytes32>> review,
                                         const Bytes32 &creatorControl) {
  std::sort(review.begin(), review.end());
  Bytes data;
  appendUint(data, review.size(), 4);
  for (const auto &[owner, control] : review) {
    append(data, owner.span());
    append(data, control.span());
  }
  append(data, creatorControl.span());
  return crypto::taggedHash("FUND/REVIEW", data);
}

Bytes32 FundingEvidenceCodec::releaseLot(const Bytes32 &genesis, const Bytes32 &source,
                                         std::uint8_t kind, std::uint64_t index) {
  Bytes data;
  append(data, genesis.span());
  append(data, source.span());
  appendUint(data, kind, 1);
  appendUint(data, index, 8);
  return crypto::taggedHash("FUND/RELEASE-LOT", data);
}

Bytes32 FundingEvidenceCodec::authorization(const PostGenesis &post, std::uint8_t category,
                                            std::uint32_t year, std::uint32_t first,
                                            std::uint32_t last) {
  Bytes data;
  appendText(data, post.chainId);
  append(data, post.genesisHash.span());
  append(data, post.ruleHash.span());
  appendUint(data, category, 1);
  appendUint(data, year, 4);
  appendUint(data, first, 4);
  appendUint(data, last, 4);
  return crypto::taggedHash("FUND/AUTHORIZATION", data);
}

Bytes32 FundingEvidenceCodec::paymentLot(const Bytes32 &genesis, const Bytes32 &credit,
                                         std::uint8_t category, std::uint64_t height) {
  Bytes data;
  append(data, genesis.span());
  append(data, credit.span());
  appendUint(data, category, 1);
  appendUint(data, height, 8);
  return crypto::taggedHash("FUND/PAYMENT-LOT", data);
}

Bytes32 FundingEvidenceCodec::aggregate(const PostGenesis &post, std::uint8_t category,
                                        std::uint64_t epoch, std::uint32_t year) {
  Bytes data;
  appendText(data, post.chainId);
  append(data, post.genesisHash.span());
  append(data, post.ruleHash.span());
  appendUint(data, category, 1);
  appendUint(data, epoch, 8);
  appendUint(data, year, 4);
  return crypto::taggedHash("FUND/AGGREGATE", data);
}

std::uint64_t FundingEvidenceCodec::day(std::uint64_t progress) {
  return progress <= Reference::kLockSeconds
             ? 0
             : (progress - Reference::kLockSeconds) / Reference::kDaySeconds;
}

std::uint64_t FundingEvidenceCodec::limit(std::uint64_t principal, std::uint64_t installments) {
  const std::uint64_t n = std::min<std::uint64_t>(installments, Reference::kInstallments);
  return static_cast<std::uint64_t>(static_cast<U128>(principal) * n /
                                    Reference::kInstallments);
}

std::uint64_t FundingEvidenceCodec::annualCeiling(std::uint8_t category, std::uint32_t year) {
  require(category >= 1 && category <= 3 && year >= 1, "category or year");
  // Branch on the year before multiplying, as 1.19 requires.
  const std::uint64_t bps = year <= 10 ? 300 - 25 * (static_cast<std::uint64_t>(year) - 1) : 50;
  const U128 annual = static_cast<U128>(Reference::kSupply) * bps / 10'000;
  static constexpr std::array<std::uint64_t, 4> kShare = {0, 50, 40, 10};
  return static_cast<std::uint64_t>(annual * kShare[category] / 100);
}

std::uint64_t FundingEvidenceCodec::window(std::uint8_t category, std::uint32_t year,
                                           std::uint32_t first, std::uint32_t last) {
  require(first <= last && last <= Reference::kYearSeconds, "interval");
  const U128 ceiling = annualCeiling(category, year);
  return static_cast<std::uint64_t>(ceiling * last / Reference::kYearSeconds -
                                    ceiling * first / Reference::kYearSeconds);
}

bool FundingEvidenceCodec::isSigningDomain(std::string_view domain) {
  return std::find(kSigningDomains.begin(), kSigningDomains.end(), domain) !=
         kSigningDomains.end();
}

Bytes32 FundingEvidenceCodec::publicKey(const std::array<std::uint8_t, 32> &seed) {
  EVP_PKEY *key = privateKey(seed);
  std::array<std::uint8_t, 32> raw{};
  std::size_t size = raw.size();
  const int ok = EVP_PKEY_get_raw_public_key(key, raw.data(), &size);
  EVP_PKEY_free(key);
  if (ok != 1 || size != raw.size()) {
    throw std::runtime_error("OpenSSL failed to derive an Ed25519 key");
  }
  return Bytes32(raw);
}

Signature FundingEvidenceCodec::sign(std::string_view domain,
                                     std::span<const std::uint8_t> preimage,
                                     const std::array<std::uint8_t, 32> &seed) {
  if (!isSigningDomain(domain)) {
    throw std::invalid_argument("not a funding signing domain");
  }
  const Bytes32 digest = crypto::taggedHash(domain, preimage);
  EVP_PKEY *key = privateKey(seed);
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  Signature signature{};
  std::size_t size = signature.size();
  const bool ok = context != nullptr &&
                  EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key) == 1 &&
                  EVP_DigestSign(context, signature.data(), &size, digest.data(),
                                 digest.size()) == 1 &&
                  size == signature.size();
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  if (!ok) {
    throw std::runtime_error("OpenSSL Ed25519 signing failed");
  }
  return signature;
}

bool FundingEvidenceCodec::verify(std::string_view domain, std::span<const std::uint8_t> preimage,
                                  const Bytes32 &publicKey, const Signature &signature) {
  if (!isSigningDomain(domain)) {
    return false;
  }
  const Bytes32 digest = crypto::taggedHash(domain, preimage);
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, publicKey.data(),
                                                 publicKey.size());
  if (key == nullptr) {
    return false;
  }
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  const int status =
      context != nullptr && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1
          ? EVP_DigestVerify(context, signature.data(), signature.size(), digest.data(),
                             digest.size())
          : 0;
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  return status == 1;
}

} // namespace nodo::funding
