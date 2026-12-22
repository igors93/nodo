#ifndef NODO_TESTS_PROTECTION_PROTECTION_VECTOR_SUPPORT_HPP
#define NODO_TESTS_PROTECTION_PROTECTION_VECTOR_SUPPORT_HPP

#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"

#include "crypto/Hex.hpp"
#include "protection/ProtectionEvidenceGate.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace nodo::test::protection {

using nodo::protection::Bytes;
using nodo::protection::Bytes32;
using Json = nlohmann::json;

inline Json vectors() {
  return Json::parse(readSpecFile("protection-evidence-vectors.json"));
}

inline Bytes hexBytes(const Json &value) {
  const auto raw = crypto::hexDecode(value.get<std::string>());
  return Bytes(raw.begin(), raw.end());
}

inline Bytes32 hash(const Json &value) {
  return Bytes32::parseHex(value.get<std::string>());
}

inline std::optional<nodo::protection::Binding> binding(const Json &value) {
  if (value.is_null()) {
    return std::nullopt;
  }
  return nodo::protection::Binding{hash(value.at("program")),
                                   value.at("version").get<std::uint32_t>(),
                                   hash(value.at("dependencies"))};
}

inline nodo::protection::GateContext context(const Json &raw) {
  nodo::protection::GateContext context;
  context.chainId = raw.at("chain_id").get<std::string>();
  context.genesis = hash(raw.at("genesis_hash"));
  context.origin = raw.at("origin").get<std::int64_t>();
  for (const auto &rule : raw.at("rules")) {
    nodo::protection::RulePolicy policy;
    policy.ruleHash = hash(rule.at("rule_hash"));
    policy.profile = rule.at("profile").get<std::uint8_t>();
    policy.activation = rule.at("activation").get<std::uint64_t>();
    policy.target = rule.at("target").get<std::uint64_t>();
    for (const auto &service : rule.at("services")) {
      nodo::protection::ServicePolicy entry;
      entry.service = service.at("service").get<std::uint8_t>();
      entry.enabled = service.at("enabled").get<bool>();
      entry.weight = service.at("weight").get<std::uint32_t>();
      entry.program = hash(service.at("program"));
      entry.generator = hash(service.at("generator"));
      entry.verifier = binding(service.at("verifier"));
      entry.fallback = binding(service.at("fallback"));
      policy.services.push_back(entry);
    }
    context.rules.push_back(policy);
  }
  for (const auto &validator : raw.at("validators")) {
    context.validators.push_back({hash(validator.at("id")), hash(validator.at("key")),
                                  validator.at("weight").get<std::uint64_t>(),
                                  hash(validator.at("operator"))});
  }
  return context;
}

// Synthetic finalized headers of the vectors: piecewise constant spacing and
// block IDs H("PROT/TEST-BLOCK", genesis || u64(height)).
class SyntheticChain final : public nodo::protection::FinalizedChainView {
public:
  explicit SyntheticChain(const Json &raw)
      : m_genesis(hash(raw.at("genesis_hash"))), m_origin(raw.at("origin").get<std::int64_t>()),
        m_spacing(raw.at("spacing").get<std::int64_t>()) {
    for (const auto &jump : raw.at("jumps")) {
      m_jumps.emplace_back(jump.at(0).get<std::uint64_t>(), jump.at(1).get<std::int64_t>());
    }
  }

  std::optional<nodo::protection::FinalizedHeader> header(std::uint64_t height) const override {
    std::uint64_t baseHeight = 0;
    std::int64_t baseTime = m_origin;
    for (const auto &[jumpHeight, jumpTime] : m_jumps) {
      if (jumpHeight <= height) {
        baseHeight = jumpHeight;
        baseTime = jumpTime;
      }
    }
    Bytes data(m_genesis.bytes().begin(), m_genesis.bytes().end());
    for (int shift = 56; shift >= 0; shift -= 8) {
      data.push_back(static_cast<std::uint8_t>(height >> shift));
    }
    return nodo::protection::FinalizedHeader{
        crypto::taggedHash("PROT/TEST-BLOCK", data),
        baseTime + m_spacing * static_cast<std::int64_t>(height - baseHeight)};
  }

private:
  Bytes32 m_genesis;
  std::int64_t m_origin;
  std::int64_t m_spacing;
  std::vector<std::pair<std::uint64_t, std::int64_t>> m_jumps;
};

} // namespace nodo::test::protection

#endif
