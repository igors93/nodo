#ifndef NODO_FUZZ_PROTECTION_FIXTURE_HPP
#define NODO_FUZZ_PROTECTION_FIXTURE_HPP

// A fixed successor context for the protection evidence fuzzer and its seeds:
// one profile 1 rule, five-second synthetic headers and a started session.

#include "protection/ProtectionEvidenceGate.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::fuzz::protection {

using nodo::protection::Bytes;
using nodo::protection::Bytes32;
using Codec = nodo::protection::ProtectionEvidenceCodec;

inline constexpr std::int64_t kOrigin = 1900000000;
inline constexpr char kChain[] = "nodo-fuzz";

inline Bytes32 label(std::string_view name) {
  return crypto::taggedHash("PROT/FUZZ-LABEL", name);
}

inline nodo::protection::GateContext context() {
  nodo::protection::GateContext context;
  context.chainId = kChain;
  context.genesis = label("genesis");
  context.origin = kOrigin;
  nodo::protection::RulePolicy rule;
  rule.ruleHash = label("rule");
  rule.profile = 1;
  rule.activation = 0;
  rule.target = 100;
  for (std::uint8_t service = 1; service <= 5; ++service) {
    constexpr std::array<std::uint32_t, 6> weights = {0, 10, 20, 5, 15, 2};
    rule.services.push_back({service, true, weights[service],
                             label("program-" + std::to_string(service)),
                             label("generator-" + std::to_string(service)), std::nullopt,
                             std::nullopt});
  }
  context.rules.push_back(rule);
  return context;
}

class Chain final : public nodo::protection::FinalizedChainView {
public:
  std::optional<nodo::protection::FinalizedHeader> header(std::uint64_t height) const override {
    if (height > 1000000) {
      return std::nullopt;
    }
    const Bytes32 genesis = label("genesis");
    Bytes data(genesis.bytes().begin(), genesis.bytes().end());
    for (int shift = 56; shift >= 0; shift -= 8) {
      data.push_back(static_cast<std::uint8_t>(height >> shift));
    }
    return nodo::protection::FinalizedHeader{crypto::taggedHash("PROT/TEST-BLOCK", data),
                                             kOrigin + 5 * static_cast<std::int64_t>(height)};
  }
};

inline std::array<std::uint8_t, 32> seed(std::string_view name) {
  return label(name).bytes();
}

inline nodo::protection::Record base(nodo::protection::Body body) {
  nodo::protection::Record record;
  record.profile = 1;
  record.chainId = kChain;
  record.genesis = label("genesis");
  record.rule = label("rule");
  record.body = std::move(body);
  return record;
}

// Signs the record's preimage with each role in order and returns its bytes.
template <typename Sign> Bytes sealed(nodo::protection::Record record, Sign &&sign) {
  Bytes bytes = Codec::encode(record);
  const auto decoded = Codec::decode(bytes);
  const auto preimage = std::span<const std::uint8_t>(bytes).first(decoded.preimageEnd);
  sign(record, preimage);
  return Codec::encode(record);
}

struct Records {
  Bytes enrollment;
  Bytes request;
  Bytes start;
  Bytes assignment;
  Bytes stop;
};

inline Records records() {
  const Chain chain;
  const auto beneficiary = seed("beneficiary");
  const auto worker = seed("worker");
  const Bytes32 beneficiaryKey = Codec::publicKey(beneficiary);
  const Bytes32 workKey = Codec::publicKey(worker);
  const Bytes32 account = Codec::account(beneficiaryKey);
  Records out;

  nodo::protection::Enrollment enrollment;
  enrollment.anchor = {0, chain.header(0)->id};
  enrollment.beneficiaryKey = beneficiaryKey;
  enrollment.workKey = workKey;
  enrollment.sequence = 1;
  enrollment.expiry = kOrigin + 86400;
  out.enrollment = sealed(base(enrollment), [&](auto &record, auto preimage) {
    auto &body = std::get<nodo::protection::Enrollment>(record.body);
    body.beneficiarySignature =
        Codec::sign("PROT/SIGN/ENROLLMENT/BENEFICIARY", preimage, beneficiary);
    body.workSignature = Codec::sign("PROT/SIGN/ENROLLMENT/WORKER", preimage, worker);
  });

  nodo::protection::SessionRequest request;
  request.anchor = {1, chain.header(1)->id};
  request.enrollment = Codec::recordId(out.enrollment);
  request.beneficiary = account;
  request.workKey = workKey;
  request.sequence = 1;
  request.requestKind = 1;
  request.serviceMask = 31;
  request.sizeClass = 1;
  request.maxJobs = 2;
  out.request = sealed(base(request), [&](auto &record, auto preimage) {
    std::get<nodo::protection::SessionRequest>(record.body).signature =
        Codec::sign("PROT/SIGN/SESSION-REQUEST", preimage, worker);
  });

  const Bytes32 session = Codec::recordId(out.request);
  nodo::protection::SessionStart start;
  start.request = session;
  start.session = session;
  start.beneficiary = account;
  start.workKey = workKey;
  start.cycle = 0;
  start.cycleStart = kOrigin + 60;
  start.firstSlot = 1;
  out.start = Codec::encode(base(start));

  nodo::protection::Assignment assignment;
  assignment.need = {3, Bytes32{}, 0, 1, 0};
  assignment.service = 3;
  assignment.program = label("program-3");
  assignment.inputs.kind = 1;
  assignment.inputs.first = 0;
  assignment.inputs.last = 1;
  assignment.inputs.header = chain.header(0)->id;
  assignment.inputs.opening = label("state-0");
  assignment.inputs.rules = label("rules");
  assignment.inputs.inputs = label("inputs-1");
  assignment.attempt = 1;
  assignment.beneficiary = account;
  assignment.workKey = workKey;
  assignment.session = session;
  assignment.slot = 1;
  assignment.trigger = 0;
  assignment.originalTrigger = 0;
  assignment.weight = 5;
  assignment.maxInputBytes = 1048576;
  assignment.maxVerifyUnits = 65536;
  out.assignment = Codec::encode(base(assignment));

  nodo::protection::SessionStop stop;
  stop.anchor = {3, chain.header(3)->id};
  stop.session = session;
  stop.beneficiary = account;
  stop.role = 1;
  stop.signer = beneficiaryKey;
  out.stop = sealed(base(stop), [&](auto &record, auto preimage) {
    std::get<nodo::protection::SessionStop>(record.body).signature =
        Codec::sign("PROT/SIGN/SESSION-STOP/BENEFICIARY", preimage, beneficiary);
  });
  return out;
}

// A gate holding the enrollment, request and session start at heights 1-3.
inline nodo::protection::ProtectionEvidenceGate session(const Chain &chain, const Records &r) {
  nodo::protection::ProtectionEvidenceGate gate(context(), chain);
  (void)gate.apply(1, r.enrollment);
  (void)gate.apply(2, r.request);
  (void)gate.apply(3, r.start);
  return gate;
}

} // namespace nodo::fuzz::protection

#endif
