#include "protection/ProtectionEvidence.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <limits>
#include <set>
#include <string>
#include <utility>

namespace nodo::protection {
namespace {

using U128 = unsigned __int128;

constexpr std::array<std::size_t, 19> kCaps = {
    0, 512, 512, 512, 512, 16384, 512, 512, 32768, 512, 1024, 512, 512, 256,
    16384, 1048576, 512, 1024, 512};
constexpr std::array<std::string_view, 19> kNames = {
    "",          "ENROLLMENT", "SESSION-REQUEST", "SESSION-START", "SESSION-STOP",
    "ASSIGNMENT", "CHALLENGE",  "SEAL",            "DELIVERY",      "COVERAGE",
    "DISPUTE",    "OUTCOME",    "SUMMARY",         "CREDIT",        "PAUSE",
    "PACKAGE",    "BINDING",    "HANDOVER",        "RECOVERY"};
constexpr std::array<std::string_view, 13> kSigningDomains = {
    "PROT/SIGN/ENROLLMENT/BENEFICIARY", "PROT/SIGN/ENROLLMENT/WORKER",
    "PROT/SIGN/SESSION-REQUEST",        "PROT/SIGN/SESSION-STOP/BENEFICIARY",
    "PROT/SIGN/SESSION-STOP/WORKER",    "PROT/SIGN/SEAL",
    "PROT/SIGN/DELIVERY",               "PROT/SIGN/COVERAGE",
    "PROT/SIGN/DISPUTE",                "PROT/SIGN/PAUSE",
    "PROT/SIGN/HANDOVER/FROM",          "PROT/SIGN/HANDOVER/TO",
    "PROT/SIGN/RECOVERY"};
constexpr std::array<std::string_view, 8> kReservedDomains = {
    "PROT/SIGN/SESSION-START", "PROT/SIGN/ASSIGNMENT", "PROT/SIGN/CHALLENGE",
    "PROT/SIGN/OUTCOME",       "PROT/SIGN/SUMMARY",    "PROT/SIGN/CREDIT",
    "PROT/SIGN/PACKAGE",       "PROT/SIGN/BINDING"};

[[noreturn]] void fail(const char *rule) {
  throw CodecError(std::string("protection evidence: ") + rule);
}

void require(bool condition, const char *rule) {
  if (!condition) {
    fail(rule);
  }
}

Bytes32 tagged(std::string_view domain, std::span<const std::uint8_t> data) {
  return crypto::taggedHash(domain, data);
}

void append(Bytes &out, std::span<const std::uint8_t> data) {
  out.insert(out.end(), data.begin(), data.end());
}

void appendUint(Bytes &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * index)));
  }
}

// --- byte-level readers and writers sharing one schema per kind ---------------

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
    std::uint32_t size = 0;
    u32(size);
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void text(std::string &value) {
    std::uint32_t size = 0;
    u32(size);
    const auto part = take(size);
    value.assign(part.begin(), part.end());
  }
  void count(std::uint32_t &value, std::size_t minimum) {
    u32(value);
    require(static_cast<U128>(value) * minimum <= m_data.size() - m_at, "count");
  }
  void flag(bool &present) {
    std::uint8_t value = 0;
    u8(value);
    require(value <= 1, "optional flag");
    present = value == 1;
  }
  template <typename Function> Bytes nested(Function &&function) {
    std::uint32_t size = 0;
    u32(size);
    const auto part = take(size);
    Reader inner(part);
    function(inner);
    inner.end();
    return Bytes(part.begin(), part.end());
  }
  void mark() { m_mark = m_at; }
  std::size_t marked() const { return m_mark; }
  void end() const { require(m_at == m_data.size(), "trailing bytes"); }

private:
  std::span<const std::uint8_t> m_data;
  std::size_t m_at = 0;
  std::size_t m_mark = 0;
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
    appendUint(m_out, value.size(), 4);
    append(m_out, std::span<const std::uint8_t>(
                      reinterpret_cast<const std::uint8_t *>(value.data()), value.size()));
  }
  void count(std::uint32_t &value, std::size_t) { appendUint(m_out, value, 4); }
  void flag(bool &present) { appendUint(m_out, present ? 1 : 0, 1); }
  template <typename Function> Bytes nested(Function &&function) {
    Writer inner;
    function(inner);
    require(inner.m_out.size() <= std::numeric_limits<std::uint32_t>::max(), "length");
    appendUint(m_out, inner.m_out.size(), 4);
    append(m_out, inner.m_out);
    return inner.m_out;
  }
  void mark() { m_mark = m_out.size(); }
  std::size_t marked() const { return m_mark; }
  void end() const {}
  Bytes &out() { return m_out; }

private:
  Bytes m_out;
  std::size_t m_mark = 0;
};

template <typename IO, typename T, typename Function>
void list(IO &io, std::vector<T> &values, std::size_t minimum, std::uint32_t maximum,
          Function element) {
  require(values.size() <= maximum, "list size");
  auto count = static_cast<std::uint32_t>(values.size());
  io.count(count, minimum);
  require(count <= maximum, "list size");
  if constexpr (IO::reading) {
    values.resize(count);
  }
  for (T &value : values) {
    element(io, value);
  }
}

template <typename IO, typename T, typename Function>
void optional(IO &io, std::optional<T> &value, Function element) {
  bool present = value.has_value();
  io.flag(present);
  if (present) {
    if (!value) {
      value.emplace();
    }
    element(io, *value);
  }
}

template <typename IO> void schema(IO &io, Anchor &anchor) {
  io.u64(anchor.height);
  io.hash(anchor.id);
}

template <typename IO> void schema(IO &io, Need &need) {
  io.u8(need.klass);
  switch (need.klass) {
  case 1:
    io.hash(need.object);
    io.u32(need.position);
    io.u64(need.generation);
    break;
  case 2:
    io.hash(need.object);
    io.u32(need.position);
    io.u64(need.height);
    break;
  case 3:
    io.u64(need.height);
    io.u64(need.generation);
    break;
  case 4:
    io.hash(need.object);
    break;
  default:
    fail("need class");
  }
}

template <typename IO> void schema(IO &io, Binding &binding) {
  io.hash(binding.program);
  io.u32(binding.version);
  io.hash(binding.dependencies);
}

template <typename IO> void schema(IO &io, Encoding &encoding) {
  std::uint8_t scheme = 1;
  io.u8(scheme);
  require(scheme == 1, "encoding scheme");
  io.u16(encoding.dataShards);
  io.u16(encoding.totalShards);
  io.u32(encoding.shardBytes);
  io.u64(encoding.originalLength);
  io.hash(encoding.object);
  io.hash(encoding.shardRoot);
}

template <typename IO> void schema(IO &io, PublicInputs &inputs) {
  std::uint16_t version = 1;
  io.u16(version);
  require(version == 1, "inputs version");
  io.u8(inputs.kind);
  switch (inputs.kind) {
  case 1:
    io.u64(inputs.first);
    io.u64(inputs.last);
    io.hash(inputs.header);
    io.hash(inputs.opening);
    io.hash(inputs.rules);
    io.hash(inputs.inputs);
    break;
  case 2:
    io.hash(inputs.program);
    io.u64(inputs.first);
    io.u64(inputs.last);
    io.hash(inputs.opening);
    io.hash(inputs.closing);
    io.hash(inputs.inputs);
    list(io, inputs.components, 4, 64, [](IO &outer, Component &part) {
      outer.nested([&](auto &inner) {
        inner.u64(part.first);
        inner.u64(part.last);
        inner.hash(part.opening);
        inner.hash(part.closing);
        inner.hash(part.work);
      });
    });
    break;
  case 3:
    io.nested([&](auto &inner) { schema(inner, inputs.encoding); });
    io.hash(inputs.destination);
    io.u32(inputs.position);
    list(io, inputs.indices, 2, 256,
         [](IO &outer, std::uint16_t &index) { outer.u16(index); });
    break;
  case 4:
    io.nested([&](auto &inner) { schema(inner, inputs.encoding); });
    io.u8(inputs.sampleCount);
    break;
  case 5:
    io.u64(inputs.objectBytes);
    io.u32(inputs.pieceBytes);
    io.u8(inputs.pieceCount);
    io.hash(inputs.bond);
    io.u64(inputs.lastRecoverySlot);
    break;
  default:
    fail("inputs kind");
  }
}

template <typename IO> void schema(IO &io, Evidence &evidence) {
  std::uint16_t version = 1;
  io.u16(version);
  require(version == 1, "evidence version");
  io.hash(evidence.inputsDigest);
  io.hash(evidence.program);
  io.hash(evidence.output);
  list(io, evidence.selection, 4, 16,
       [](IO &outer, std::uint32_t &position) { outer.u32(position); });
  io.bytes(evidence.proof);
}

template <typename IO> void schema(IO &io, Enrollment &r, int) {
  schema(io, r.anchor);
  io.hash(r.beneficiaryKey);
  io.hash(r.workKey);
  io.u64(r.sequence);
  io.time(r.expiry);
  io.mark();
  io.sig(r.beneficiarySignature);
  io.sig(r.workSignature);
}

template <typename IO> void schema(IO &io, SessionRequest &r, int) {
  schema(io, r.anchor);
  io.hash(r.enrollment);
  io.hash(r.beneficiary);
  io.hash(r.workKey);
  io.u64(r.sequence);
  io.u8(r.requestKind);
  io.hash(r.session, false);
  io.u64(r.cycle);
  io.u8(r.serviceMask);
  io.u8(r.sizeClass);
  io.u8(r.maxJobs);
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, SessionStart &r, int) {
  io.hash(r.request);
  io.hash(r.session);
  io.hash(r.beneficiary);
  io.hash(r.workKey);
  io.u64(r.cycle);
  io.time(r.cycleStart);
  io.u64(r.firstSlot);
}

template <typename IO> void schema(IO &io, SessionStop &r, int) {
  schema(io, r.anchor);
  io.hash(r.session);
  io.hash(r.beneficiary);
  io.u8(r.role);
  io.hash(r.signer);
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Assignment &r, int profile) {
  io.nested([&](auto &inner) { schema(inner, r.need); });
  io.u8(r.service);
  io.hash(r.program);
  io.nested([&](auto &inner) { schema(inner, r.inputs); });
  if (profile == 2) {
    io.u32(r.round);
  }
  io.u8(r.attempt);
  io.hash(r.beneficiary);
  io.hash(r.workKey);
  io.hash(r.session);
  io.u64(r.cycle);
  io.u64(r.slot);
  io.u64(r.trigger);
  if (profile == 2) {
    io.u64(r.originalTrigger);
  } else if constexpr (IO::reading) {
    r.originalTrigger = r.trigger;
  }
  io.u32(r.weight);
  io.u8(r.lane);
  io.u32(r.maxInputBytes);
  io.u32(r.maxVerifyUnits);
  if (profile == 2) {
    io.nested([&](auto &inner) { schema(inner, r.verifier); });
    optional(io, r.fallback, [](IO &outer, Binding &binding) {
      outer.nested([&](auto &inner) { schema(inner, binding); });
    });
    io.hash(r.checker);
  }
}

template <typename IO> void schema(IO &io, Challenge &r, int) {
  io.hash(r.assignment);
  io.u64(r.openingHeight);
  io.hash(r.openingId);
  io.time(r.openingTime);
  io.hash(r.generator);
}

template <typename IO> void schema(IO &io, Seal &r, int) {
  io.hash(r.assignment);
  io.hash(r.challenge);
  io.hash(r.beneficiary);
  io.hash(r.workKey);
  io.hash(r.session);
  io.u64(r.cycle);
  io.u64(r.slot);
  io.hash(r.answer);
  io.hash(r.output);
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Delivery &r, int) {
  io.hash(r.assignment);
  io.hash(r.seal);
  io.hash(r.beneficiary);
  io.hash(r.workKey);
  io.hash(r.session);
  io.u64(r.cycle);
  io.u64(r.slot);
  io.nested([&](auto &inner) { schema(inner, r.evidence); });
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Coverage &r, int profile) {
  io.hash(r.assignment);
  io.hash(r.delivery);
  io.u64(r.slot);
  io.hash(r.checker);
  if (profile == 1) {
    io.hash(r.verifierHash);
  } else {
    io.u8(r.path);
    io.nested([&](auto &inner) { schema(inner, r.verifier); });
  }
  io.u8(r.result);
  io.hash(r.checkedOutput);
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Dispute &r, int) {
  io.hash(r.assignment);
  io.hash(r.delivery);
  io.hash(r.disputant);
  io.u8(r.contradiction);
  io.bytes(r.counterevidence);
  io.mark();
  io.sig(r.signature);
}

template <typename IO> void schema(IO &io, Outcome &r, int) {
  io.hash(r.assignment);
  io.u64(r.slot);
  io.u8(r.disposition);
  io.u8(r.cause);
  io.u32(r.weight);
  optional(io, r.refutation, [](IO &outer, Bytes32 &value) { outer.hash(value); });
}

template <typename IO> void schema(IO &io, Summary &r, int) {
  io.u64(r.slot);
  io.u64(r.budget);
  io.u64(r.target);
  io.u64(r.accepted);
  io.u64(r.released);
  optional(io, r.qualified, [](IO &outer, std::uint64_t &value) { outer.u64(value); });
  io.hash(r.outcomeRoot);
}

template <typename IO> void schema(IO &io, Credit &r, int) {
  io.u64(r.slot);
  io.hash(r.beneficiary);
  io.hash(r.session);
  io.u64(r.cycle);
  io.u8(r.phase);
  io.u64(r.readiness);
  io.u64(r.base);
  io.u64(r.extra);
}

template <typename IO> void schema(IO &io, Pause &r, int) {
  io.u8(r.service);
  io.nested([&](auto &inner) { schema(inner, r.verifier); });
  io.hash(r.evidence);
  io.u8(r.reason);
  io.u64(r.parentHeight);
  io.hash(r.parentId);
  io.u64(r.registrySequence);
  io.u64(r.effectiveHeight);
  io.mark();
  list(io, r.approvals, 4, 128, [](IO &outer, Approval &approval) {
    outer.nested([&](auto &inner) {
      inner.hash(approval.validator);
      inner.sig(approval.signature);
    });
  });
}

template <typename IO> void schema(IO &io, Package &r, int) {
  io.u16(r.format);
  io.u8(r.packageKind);
  io.u64(r.totalBytes);
  io.u32(r.chunkCount);
  io.hash(r.chunkRoot);
  list(io, r.files, 4, 4096, [](IO &outer, PackageFile &file) {
    outer.nested([&](auto &inner) {
      inner.text(file.path);
      inner.u64(file.length);
      inner.hash(file.digest);
    });
  });
  list(io, r.dependencies, 32, 256, [](IO &outer, Bytes32 &value) { outer.hash(value); });
}

template <typename IO> void schema(IO &io, PackageBinding &r, int) {
  io.u16(r.protocolVersion);
  io.u8(r.event);
  io.u64(r.eventHeight);
  io.hash(r.eventId);
  io.hash(r.package);
  io.hash(r.decisionEvidence);
}

template <typename IO> void schema(IO &io, Handover &r, int) {
  schema(io, r.anchor);
  io.u8(r.objectClass);
  io.hash(r.object);
  io.u32(r.position);
  io.hash(r.fromOperator);
  io.hash(r.fromKey);
  io.hash(r.toOperator);
  io.hash(r.toKey);
  io.hash(r.toBond);
  io.hash(r.recovery);
  io.mark();
  io.sig(r.fromSignature);
  io.sig(r.toSignature);
}

template <typename IO> void schema(IO &io, Recovery &r, int) {
  schema(io, r.anchor);
  io.u8(r.objectClass);
  io.hash(r.object);
  io.u32(r.position);
  io.hash(r.provider);
  io.hash(r.checkerOperator);
  io.hash(r.checker);
  io.hash(r.challenge);
  io.u64(r.fetchedBytes);
  io.hash(r.fetchedRoot, false);
  io.u8(r.result);
  optional(io, r.buildIdentity, [](IO &outer, Bytes32 &value) { outer.hash(value); });
  io.mark();
  io.sig(r.signature);
}

// --- intrinsic checks -------------------------------------------------------------

bool chainAlphabet(std::string_view chain) {
  return !chain.empty() && chain.size() <= 64 &&
         std::all_of(chain.begin(), chain.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
         });
}

void validate(const Need &need) {
  require(need.klass >= 1 && need.klass <= 4, "need class");
  if (need.klass == 2 || need.klass == 3) {
    require(need.height >= 1, "need height");
  }
}

void validate(const Binding &binding) {
  require(!binding.program.isZero() && !binding.dependencies.isZero(), "binding hash");
  require(binding.version >= 1, "binding version");
}

void validate(const Encoding &e) {
  require(e.dataShards >= 1 && e.dataShards < e.totalShards && e.totalShards <= 256,
          "encoding shards");
  require(e.shardBytes >= 1 && e.shardBytes <= 1048576, "shard size");
  const U128 below = static_cast<U128>(e.dataShards - 1U) * e.shardBytes;
  const U128 above = static_cast<U128>(e.dataShards) * e.shardBytes;
  require(below < e.originalLength && e.originalLength <= above, "encoding length");
}

void validate(const PublicInputs &p) {
  switch (p.kind) {
  case 1:
  case 2:
    require(p.first < p.last && p.last - p.first <= 4096, "range");
    if (p.kind == 2) {
      require(!p.components.empty() && p.components.size() <= 64, "components");
      const auto &parts = p.components;
      require(parts.front().first == p.first && parts.back().last == p.last, "coverage");
      require(parts.front().opening == p.opening && parts.back().closing == p.closing,
              "state roots");
      std::set<Bytes32> work;
      for (std::size_t index = 0; index < parts.size(); ++index) {
        require(parts[index].first < parts[index].last, "component span");
        if (index + 1 < parts.size()) {
          require(parts[index].last == parts[index + 1].first &&
                      parts[index].closing == parts[index + 1].opening,
                  "adjacency");
        }
        require(work.insert(parts[index].work).second, "work identities");
      }
    }
    break;
  case 3:
    validate(p.encoding);
    require(p.indices.size() == p.encoding.dataShards, "index count");
    for (std::size_t index = 1; index < p.indices.size(); ++index) {
      require(p.indices[index - 1] < p.indices[index], "index order");
    }
    require(p.indices.back() < p.encoding.totalShards, "index range");
    break;
  case 4:
    validate(p.encoding);
    require(p.sampleCount == 8 && p.encoding.totalShards >= 8, "sampling");
    break;
  case 5: {
    require(p.objectBytes >= 1 && p.pieceBytes >= 1 && p.pieceBytes <= 1048576, "pieces");
    const std::uint64_t population =
        p.objectBytes / p.pieceBytes + (p.objectBytes % p.pieceBytes != 0 ? 1 : 0);
    require(p.pieceCount >= 1 && p.pieceCount <= 16 && p.pieceCount <= population &&
                population <= std::numeric_limits<std::uint32_t>::max(),
            "piece count");
    break;
  }
  default:
    fail("inputs kind");
  }
}

bool safePath(const std::string &path) {
  if (path.empty() || path.size() > 192) {
    return false;
  }
  for (const char c : path) {
    const bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
                         c == '/';
    if (!allowed) {
      return false;
    }
  }
  std::size_t begin = 0;
  while (true) {
    const std::size_t slash = path.find('/', begin);
    const std::string segment =
        path.substr(begin, slash == std::string::npos ? std::string::npos : slash - begin);
    if (segment.empty() || segment == "." || segment == "..") {
      return false;
    }
    if (slash == std::string::npos) {
      return true;
    }
    begin = slash + 1;
  }
}

constexpr std::uint8_t serviceClass(std::uint8_t service) {
  constexpr std::array<std::uint8_t, 6> classes = {0, 1, 2, 3, 3, 4};
  return classes[service];
}

constexpr std::uint8_t serviceInputs(std::uint8_t service) {
  constexpr std::array<std::uint8_t, 6> inputs = {0, 5, 3, 1, 2, 4};
  return inputs[service];
}

struct Validator {
  const Record &record;

  void operator()(const Enrollment &r) const {
    require(!r.beneficiaryKey.isZero() && !r.workKey.isZero(), "zero key");
    require(r.beneficiaryKey != r.workKey && r.sequence >= 1, "enrollment");
  }
  void operator()(const SessionRequest &r) const {
    require(r.sequence >= 1 && (r.requestKind == 1 || r.requestKind == 2), "request");
    if (r.requestKind == 1) {
      require(r.session.isZero() && r.cycle == 0, "new request");
    } else {
      require(!r.session.isZero() && r.cycle >= 1, "renewal");
    }
    require(r.serviceMask >= 1 && r.serviceMask <= 31 && r.sizeClass >= 1 &&
                r.sizeClass <= 4 && (r.maxJobs == 1 || r.maxJobs == 2),
            "offer");
  }
  void operator()(const SessionStart &) const {}
  void operator()(const SessionStop &r) const {
    require(r.role == 1 || r.role == 2, "role");
  }
  void operator()(const Assignment &r) const {
    validate(r.need);
    validate(r.inputs);
    require(r.service >= 1 && r.service <= 5 && serviceClass(r.service) == r.need.klass,
            "service need");
    require(r.service != 4 || r.need.generation == 0, "execution generation");
    require(serviceInputs(r.service) == r.inputs.kind, "service inputs");
    require(r.attempt >= 1 && r.attempt <= 3 && r.lane <= 7 && r.weight >= 1,
            "assignment range");
    require(r.maxInputBytes >= 1 && r.maxInputBytes <= 8388608 && r.maxVerifyUnits >= 1 &&
                r.maxVerifyUnits <= 65536,
            "caps");
    require(static_cast<U128>(r.trigger) + 1 <= r.slot &&
                r.slot <= static_cast<U128>(r.trigger) + 120,
            "trigger window");
    if (r.service == 3 || r.service == 4) {
      require(r.inputs.first == r.need.height - 1 && r.inputs.last == r.need.height, "range");
    }
    if (r.service == 4) {
      require(r.inputs.components.size() == 1 &&
                  r.inputs.components.front().work ==
                      ProtectionEvidenceCodec::needId(record.chainId, record.genesis, r.need),
              "execution component");
    }
    if (r.service == 2) {
      require(r.inputs.encoding.object == r.need.object &&
                  r.inputs.position == r.need.position,
              "repair inputs");
    }
    if (r.service == 5) {
      require(r.inputs.encoding.object == r.need.object, "sampling object");
    }
    if (r.service == 1) {
      const std::uint64_t oldest = r.slot > 1440 ? r.slot - 1440 : 0;
      require(oldest <= r.inputs.lastRecoverySlot && r.inputs.lastRecoverySlot < r.slot,
              "custody recovery");
    }
    if (record.profile == 2) {
      require((r.round == 0) == (r.trigger == r.originalTrigger) &&
                  r.trigger >= r.originalTrigger,
              "round trigger");
      validate(r.verifier);
      if (r.fallback) {
        validate(*r.fallback);
        require(r.fallback->program != r.verifier.program, "fallback");
      }
      require(!r.checker.isZero() && r.checker != r.workKey, "checker");
    } else {
      require(r.round == 0 && r.originalTrigger == r.trigger && !r.fallback, "profile 1");
    }
  }
  void operator()(const Challenge &) const {}
  void operator()(const Seal &) const {}
  void operator()(const Delivery &r) const {
    const auto &e = r.evidence;
    require(!e.inputsDigest.isZero() && !e.program.isZero() && !e.output.isZero(),
            "evidence hash");
    require(e.selection.size() <= 16 && !e.proof.empty(), "evidence size");
    for (std::size_t index = 1; index < e.selection.size(); ++index) {
      require(e.selection[index - 1] < e.selection[index], "selection order");
    }
  }
  void operator()(const Coverage &r) const {
    if (record.profile == 2) {
      require(r.path == 1 || r.path == 2, "path");
      validate(r.verifier);
    } else {
      require(r.path == 1, "path");
    }
    require(r.result == 1 || r.result == 2, "result");
  }
  void operator()(const Dispute &r) const {
    require(r.contradiction >= 1 && r.contradiction <= 4 && !r.counterevidence.empty(),
            "dispute");
  }
  void operator()(const Outcome &r) const {
    const std::uint8_t d = r.disposition;
    const std::uint8_t c = r.cause;
    bool allowed = false;
    if (d == 1) {
      allowed = c == 0;
    } else if (d == 2 || d == 8) {
      allowed = c == 1 && (d == 2 || record.profile == 2);
    } else if (d >= 3 && d <= 6) {
      allowed = c == 3;
    } else if (d == 7) {
      allowed = c == 1 || c == 2;
    }
    require(allowed, "disposition");
    require((r.weight > 0) == (d == 1), "outcome weight");
    require(r.refutation.has_value() == (d == 6), "refutation");
    require(!r.refutation || !r.refutation->isZero(), "zero hash");
  }
  void operator()(const Summary &r) const {
    require(r.target >= 1, "target");
    const U128 released = static_cast<U128>(r.budget) * std::min(r.accepted, r.target) / r.target;
    require(released == r.released, "released");
    require(!r.qualified || *r.qualified <= r.accepted, "qualified");
  }
  void operator()(const Credit &r) const {
    if (r.phase == 1) {
      require(r.base > 0 && r.extra == 0, "base phase");
    } else if (r.phase == 2) {
      require(r.base == 0 && r.extra > 0, "supplement phase");
    } else {
      require(r.phase == 3 && r.base <= std::numeric_limits<std::uint64_t>::max() - r.extra &&
                  r.base + r.extra > 0,
              "combined phase");
    }
  }
  void operator()(const Pause &r) const {
    validate(r.verifier);
    require(!r.approvals.empty() && r.approvals.size() <= 128, "approvals");
    for (std::size_t index = 0; index < r.approvals.size(); ++index) {
      require(!r.approvals[index].validator.isZero(), "zero hash");
      if (index > 0) {
        require(r.approvals[index - 1].validator < r.approvals[index].validator,
                "approval order");
      }
    }
    require(r.service >= 1 && r.service <= 5 && r.reason >= 1 && r.reason <= 5 &&
                r.registrySequence >= 1,
            "pause");
    require(r.parentHeight < r.effectiveHeight &&
                r.effectiveHeight - r.parentHeight >= 2 &&
                r.effectiveHeight - r.parentHeight <= 128,
            "pause window");
  }
  void operator()(const Package &r) const {
    require(r.format == 1, "format");
    require(r.packageKind >= 1 && r.packageKind <= 5 && r.totalBytes >= 1, "package");
    const std::uint64_t chunks = r.totalBytes / 1048576 + (r.totalBytes % 1048576 != 0 ? 1 : 0);
    require(r.chunkCount == chunks && chunks <= 65536, "chunks");
    require(!r.files.empty() && r.files.size() <= 4096, "file count");
    U128 sum = 0;
    std::set<std::string> names;
    for (std::size_t index = 0; index < r.files.size(); ++index) {
      const auto &file = r.files[index];
      require(safePath(file.path), "path");
      require(!file.digest.isZero(), "zero hash");
      if (index > 0) {
        require(r.files[index - 1].path < file.path, "path order");
      }
      sum += file.length;
      names.insert(file.path);
    }
    for (const auto &file : r.files) {
      for (std::size_t slash = file.path.find('/'); slash != std::string::npos;
           slash = file.path.find('/', slash + 1)) {
        require(names.count(file.path.substr(0, slash)) == 0, "file is a directory");
      }
    }
    require(sum == r.totalBytes, "length sum");
    require((r.packageKind != 1 && r.packageKind != 4 && r.packageKind != 5) ||
                r.totalBytes <= 16777216,
            "rule size");
    require(r.dependencies.size() <= 256, "dependency count");
    for (std::size_t index = 0; index < r.dependencies.size(); ++index) {
      require(!r.dependencies[index].isZero(), "zero hash");
      if (index > 0) {
        require(r.dependencies[index - 1] < r.dependencies[index], "dependency order");
      }
    }
  }
  void operator()(const PackageBinding &r) const {
    require(r.protocolVersion >= 1 && r.event >= 1 && r.event <= 4, "binding");
    require(r.event != 1 || r.eventHeight == 0, "genesis height");
  }
  void operator()(const Handover &r) const {
    require(r.objectClass >= 1 && r.objectClass <= 3, "class");
    require(r.fromOperator != r.toOperator && r.fromKey != r.toKey, "handover parties");
  }
  void operator()(const Recovery &r) const {
    require(r.objectClass >= 1 && r.objectClass <= 3 && (r.result == 1 || r.result == 2),
            "recovery");
    require(r.provider != r.checkerOperator, "recovery operators");
    require(r.challenge == ProtectionEvidenceCodec::recoveryChallenge(
                               r.anchor.id, r.object, r.position, r.provider),
            "recovery challenge");
    require(r.result != 1 || (r.fetchedBytes > 0 && r.fetchedRoot == r.object),
            "recovered bytes");
    require(!r.buildIdentity || (r.objectClass == 3 && !r.buildIdentity->isZero()),
            "build identity");
  }
};

Body emptyBody(std::uint16_t kind) {
  switch (kind) {
  case 1: return Enrollment{};
  case 2: return SessionRequest{};
  case 3: return SessionStart{};
  case 4: return SessionStop{};
  case 5: return Assignment{};
  case 6: return Challenge{};
  case 7: return Seal{};
  case 8: return Delivery{};
  case 9: return Coverage{};
  case 10: return Dispute{};
  case 11: return Outcome{};
  case 12: return Summary{};
  case 13: return Credit{};
  case 14: return Pause{};
  case 15: return Package{};
  case 16: return PackageBinding{};
  case 17: return Handover{};
  case 18: return Recovery{};
  default: fail("kind");
  }
}

template <typename IO> std::size_t serialize(IO &io, Record &record) {
  if (record.kind() != Kind::PACKAGE) {
    io.text(record.chainId);
    require(chainAlphabet(record.chainId), "chain identifier");
    io.hash(record.genesis);
    io.hash(record.rule);
  }
  std::visit([&](auto &body) { schema(io, body, record.profile); }, record.body);
  io.end();
  return io.marked();
}

Bytes32 kindDomain(std::string_view prefix, std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "short record");
  const std::uint16_t kind = static_cast<std::uint16_t>((bytes[6] << 8) | bytes[7]);
  require(kind >= 1 && kind <= 18, "kind");
  return tagged(std::string(prefix) + std::string(kNames[kind]), bytes);
}

EVP_PKEY *privateKey(const std::array<std::uint8_t, 32> &seed) {
  EVP_PKEY *key =
      EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, seed.data(), seed.size());
  if (key == nullptr) {
    throw std::runtime_error("OpenSSL rejected an Ed25519 seed");
  }
  return key;
}

} // namespace

std::size_t ProtectionEvidenceCodec::maxBytes(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= 18, "kind");
  return kCaps[index];
}

std::string_view ProtectionEvidenceCodec::name(Kind kind) {
  const auto index = static_cast<std::size_t>(kind);
  require(index >= 1 && index <= 18, "kind");
  return kNames[index];
}

Decoded ProtectionEvidenceCodec::decode(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8 && bytes[0] == 'N' && bytes[1] == 'O' && bytes[2] == 'D' &&
              bytes[3] == 'O',
          "magic");
  const auto version = static_cast<std::uint16_t>((bytes[4] << 8) | bytes[5]);
  const auto kind = static_cast<std::uint16_t>((bytes[6] << 8) | bytes[7]);
  require(version == kProfile1 || version == kProfile2, "version");
  Record record;
  record.profile = static_cast<std::uint8_t>(version - 0x5000);
  require(kind >= 1 && kind <= (record.profile == 1 ? 13 : 18), "kind");
  require(bytes.size() <= kCaps[kind], "byte cap");
  record.body = emptyBody(kind);
  Reader io(bytes);
  io.take(8);
  const std::size_t preimage = serialize(io, record);
  std::visit(Validator{record}, record.body);
  Decoded decoded;
  decoded.bytes.assign(bytes.begin(), bytes.end());
  decoded.id = recordId(bytes);
  decoded.preimageEnd = preimage;
  decoded.record = std::move(record);
  return decoded;
}

Bytes ProtectionEvidenceCodec::encode(const Record &input) {
  require(input.profile == 1 || input.profile == 2, "version");
  const auto kind = static_cast<std::uint16_t>(input.kind());
  require(kind <= (input.profile == 1 ? 13 : 18), "kind");
  std::visit(Validator{input}, input.body);
  Record record = input;
  Writer io;
  for (const char c : std::string_view("NODO")) {
    io.out().push_back(static_cast<std::uint8_t>(c));
  }
  appendUint(io.out(), 0x5000U + record.profile, 2);
  appendUint(io.out(), kind, 2);
  serialize(io, record);
  require(io.out().size() <= kCaps[kind], "byte cap");
  return io.out();
}

PublicInputs ProtectionEvidenceCodec::decodePublicInputs(std::span<const std::uint8_t> bytes) {
  require(bytes.size() <= kCaps[5], "byte cap");
  PublicInputs inputs;
  Reader io(bytes);
  schema(io, inputs);
  io.end();
  validate(inputs);
  return inputs;
}

Bytes ProtectionEvidenceCodec::encodePublicInputs(const PublicInputs &input) {
  validate(input);
  PublicInputs inputs = input;
  Writer io;
  schema(io, inputs);
  return io.out();
}

Bytes ProtectionEvidenceCodec::encodeNeed(const Need &input) {
  validate(input);
  Need need = input;
  Writer io;
  schema(io, need);
  return io.out();
}

Bytes ProtectionEvidenceCodec::encodeEvidence(const Evidence &input) {
  Evidence evidence = input;
  Writer io;
  schema(io, evidence);
  return io.out();
}

Bytes ProtectionEvidenceCodec::encodeBinding(const Binding &input) {
  Binding binding = input;
  Writer io;
  schema(io, binding);
  return io.out();
}

Bytes32 ProtectionEvidenceCodec::recordId(std::span<const std::uint8_t> bytes) {
  return kindDomain("PROT/ID/", bytes);
}

Bytes32 ProtectionEvidenceCodec::recordLeaf(std::span<const std::uint8_t> bytes) {
  require(bytes.size() >= 8, "short record");
  const std::uint16_t kind = static_cast<std::uint16_t>((bytes[6] << 8) | bytes[7]);
  const bool system = kind == 3 || kind == 5 || kind == 6 || kind == 11 || kind == 12 ||
                      kind == 13 || kind == 16;
  require(system, "not a system record");
  return kindDomain("PROT/LEAF/", bytes);
}

Bytes32 ProtectionEvidenceCodec::merkleRoot(const std::vector<Bytes32> &elements) {
  if (elements.empty()) {
    return tagged("PROT/MERKLE-EMPTY", {});
  }
  require(elements.size() <= std::numeric_limits<std::uint32_t>::max(), "tree size");
  const auto tree = [&](const auto &self, std::size_t first, std::size_t last) -> Bytes32 {
    if (last - first == 1) {
      Bytes leaf;
      appendUint(leaf, first, 4);
      append(leaf, elements[first].span());
      return tagged("PROT/MERKLE-LEAF", leaf);
    }
    std::size_t split = 1;
    while (split * 2 < last - first) {
      split *= 2;
    }
    Bytes node;
    append(node, self(self, first, first + split).span());
    append(node, self(self, first + split, last).span());
    return tagged("PROT/MERKLE-NODE", node);
  };
  Bytes root;
  appendUint(root, elements.size(), 4);
  append(root, tree(tree, 0, elements.size()).span());
  return tagged("PROT/MERKLE-ROOT", root);
}

Bytes32 ProtectionEvidenceCodec::needId(std::string_view chainId, const Bytes32 &genesis,
                                        const Need &need) {
  Bytes data;
  appendUint(data, chainId.size(), 4);
  append(data, std::span<const std::uint8_t>(
                   reinterpret_cast<const std::uint8_t *>(chainId.data()), chainId.size()));
  append(data, genesis.span());
  append(data, encodeNeed(need));
  return tagged("PROT/NEED", data);
}

Bytes32 ProtectionEvidenceCodec::inputsDigest(const PublicInputs &inputs) {
  return tagged("PROT/PUBLIC-INPUTS", encodePublicInputs(inputs));
}

Bytes32 ProtectionEvidenceCodec::answerCommitment(const Evidence &evidence) {
  return tagged("PROT/ANSWER", encodeEvidence(evidence));
}

Bytes32 ProtectionEvidenceCodec::challengeSeed(const Bytes32 &generator,
                                               const Bytes32 &openingId,
                                               const Bytes32 &assignment) {
  Bytes data;
  append(data, generator.span());
  append(data, openingId.span());
  append(data, assignment.span());
  return tagged("PROT/CHALLENGE-SEED", data);
}

Bytes32 ProtectionEvidenceCodec::recoveryChallenge(const Bytes32 &anchorId,
                                                   const Bytes32 &object,
                                                   std::uint32_t position,
                                                   const Bytes32 &provider) {
  Bytes data;
  append(data, anchorId.span());
  append(data, object.span());
  appendUint(data, position, 4);
  append(data, provider.span());
  return tagged("PROT/RECOVERY-CHALLENGE", data);
}

Bytes32 ProtectionEvidenceCodec::account(const Bytes32 &publicKey) {
  return tagged("ACCOUNT", publicKey.span());
}

std::vector<std::uint32_t> ProtectionEvidenceCodec::select(const Bytes32 &seed,
                                                          std::uint64_t population,
                                                          std::uint32_t count) {
  require(population >= 1 && population <= std::numeric_limits<std::uint32_t>::max() &&
              count <= population && count <= 65536,
          "selection");
  const U128 range = static_cast<U128>(1) << 64;
  const U128 bound = range - range % population;
  std::vector<std::uint32_t> chosen;
  std::set<std::uint32_t> seen;
  for (std::uint32_t draw = 0; chosen.size() < count; ++draw) {
    require(draw < 65536, "selection draws");
    Bytes data;
    append(data, seed.span());
    appendUint(data, draw, 4);
    const Bytes32 value = tagged("PROT/SELECT", data);
    std::uint64_t x = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      x = (x << 8) | value.bytes()[index];
    }
    if (x >= bound) {
      continue;
    }
    const auto position = static_cast<std::uint32_t>(x % population);
    if (seen.insert(position).second) {
      chosen.push_back(position);
    }
  }
  std::sort(chosen.begin(), chosen.end());
  return chosen;
}

std::uint64_t ProtectionEvidenceCodec::slotBudget(std::uint64_t slot) {
  const std::uint64_t year = slot / 525600 + 1;
  const U128 offset = static_cast<U128>(slot % 525600) * 60;
  const U128 rate = year <= 10 ? 300 - 25 * (year - 1) : 50;
  const U128 allowance = static_cast<U128>(2400000000000000ULL) * rate / 10000 * 50 / 100;
  const U128 year_seconds = 31536000;
  return static_cast<std::uint64_t>(allowance * (offset + 60) / year_seconds -
                                    allowance * offset / year_seconds);
}

bool ProtectionEvidenceCodec::isSigningDomain(std::string_view domain) {
  return std::find(kSigningDomains.begin(), kSigningDomains.end(), domain) !=
         kSigningDomains.end();
}

bool ProtectionEvidenceCodec::isReservedDomain(std::string_view domain) {
  return std::find(kReservedDomains.begin(), kReservedDomains.end(), domain) !=
         kReservedDomains.end();
}

Bytes32 ProtectionEvidenceCodec::publicKey(const std::array<std::uint8_t, 32> &seed) {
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

Signature ProtectionEvidenceCodec::sign(std::string_view domain,
                                        std::span<const std::uint8_t> preimage,
                                        const std::array<std::uint8_t, 32> &seed) {
  if (!isSigningDomain(domain)) {
    throw std::invalid_argument("not a protection signing domain");
  }
  const Bytes32 digest = tagged(domain, preimage);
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

bool ProtectionEvidenceCodec::verify(std::string_view domain,
                                     std::span<const std::uint8_t> preimage,
                                     const Bytes32 &publicKey, const Signature &signature) {
  if (!isSigningDomain(domain)) {
    return false;
  }
  const Bytes32 digest = tagged(domain, preimage);
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr,
                                                 publicKey.data(), publicKey.size());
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

bool ProtectionEvidenceCodec::signaturesValid(const Decoded &decoded) {
  const auto preimage =
      std::span<const std::uint8_t>(decoded.bytes).first(decoded.preimageEnd);
  const auto check = [&](std::string_view domain, const Bytes32 &key,
                         const Signature &signature) {
    return verify(domain, preimage, key, signature);
  };
  const Record &r = decoded.record;
  switch (r.kind()) {
  case Kind::ENROLLMENT: {
    const auto &b = r.as<Enrollment>();
    return check("PROT/SIGN/ENROLLMENT/BENEFICIARY", b.beneficiaryKey,
                 b.beneficiarySignature) &&
           check("PROT/SIGN/ENROLLMENT/WORKER", b.workKey, b.workSignature);
  }
  case Kind::SESSION_REQUEST: {
    const auto &b = r.as<SessionRequest>();
    return check("PROT/SIGN/SESSION-REQUEST", b.workKey, b.signature);
  }
  case Kind::SESSION_STOP: {
    const auto &b = r.as<SessionStop>();
    return check(b.role == 1 ? "PROT/SIGN/SESSION-STOP/BENEFICIARY"
                             : "PROT/SIGN/SESSION-STOP/WORKER",
                 b.signer, b.signature);
  }
  case Kind::SEAL: {
    const auto &b = r.as<Seal>();
    return check("PROT/SIGN/SEAL", b.workKey, b.signature);
  }
  case Kind::DELIVERY: {
    const auto &b = r.as<Delivery>();
    return check("PROT/SIGN/DELIVERY", b.workKey, b.signature);
  }
  case Kind::COVERAGE: {
    const auto &b = r.as<Coverage>();
    return check("PROT/SIGN/COVERAGE", b.checker, b.signature);
  }
  case Kind::DISPUTE: {
    const auto &b = r.as<Dispute>();
    return check("PROT/SIGN/DISPUTE", b.disputant, b.signature);
  }
  case Kind::HANDOVER: {
    const auto &b = r.as<Handover>();
    return check("PROT/SIGN/HANDOVER/FROM", b.fromKey, b.fromSignature) &&
           check("PROT/SIGN/HANDOVER/TO", b.toKey, b.toSignature);
  }
  case Kind::RECOVERY: {
    const auto &b = r.as<Recovery>();
    return check("PROT/SIGN/RECOVERY", b.checker, b.signature);
  }
  default:
    return true;
  }
}

} // namespace nodo::protection
