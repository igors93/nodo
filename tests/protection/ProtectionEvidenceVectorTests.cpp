#include "ProtectionVectorSupport.hpp"
#include "../../fuzz/ProtectionFixture.hpp"

#include "crypto/SigningDomain.hpp"
#include "serialization/ObjectCodec.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::protection;
using nodo::protection::CodecError;
using nodo::protection::Decision;
using nodo::protection::ProtectionEvidenceCodec;
using nodo::protection::ProtectionEvidenceGate;
using nodo::test::require;

template <typename Function> bool throwsCodec(Function &&function) {
  try {
    function();
  } catch (const CodecError &) {
    return true;
  }
  return false;
}

// Each published record decodes, re-encodes byte for byte, matches its ID
// and verifies its own signatures. Every negative case is refused.
void testCodecVectors(const Json &all) {
  std::size_t valid = 0;
  std::size_t invalid = 0;
  for (const auto &vector : all.at("codec")) {
    const std::string name = vector.at("name").get<std::string>();
    const Bytes bytes = hexBytes(vector.at("hex"));
    if (vector.at("valid").get<bool>()) {
      const auto decoded = ProtectionEvidenceCodec::decode(bytes);
      require(ProtectionEvidenceCodec::encode(decoded.record) == bytes,
              name + " does not re-encode canonically");
      require(decoded.id == hash(vector.at("id")), name + " record ID");
      require(ProtectionEvidenceCodec::signaturesValid(decoded), name + " signatures");
      require(decoded.bytes.size() <= ProtectionEvidenceCodec::maxBytes(decoded.record.kind()),
              name + " cap");
      ++valid;
    } else {
      require(throwsCodec([&] { (void)ProtectionEvidenceCodec::decode(bytes); }),
              name + " must be refused");
      ++invalid;
    }
  }
  require(valid == 31 && invalid >= 150, "unexpected codec vector inventory");
}

void testPublicInputsAndDerivations(const Json &all) {
  for (const auto &vector : all.at("inputs")) {
    const std::string name = vector.at("name").get<std::string>();
    const Bytes bytes = hexBytes(vector.at("hex"));
    if (vector.at("valid").get<bool>()) {
      const auto inputs = ProtectionEvidenceCodec::decodePublicInputs(bytes);
      require(ProtectionEvidenceCodec::encodePublicInputs(inputs) == bytes,
              name + " does not re-encode");
    } else {
      require(throwsCodec([&] { (void)ProtectionEvidenceCodec::decodePublicInputs(bytes); }),
              name + " must be refused");
    }
  }
  for (const auto &vector : all.at("selection")) {
    const auto positions = ProtectionEvidenceCodec::select(
        hash(vector.at("seed")), vector.at("population").get<std::uint64_t>(),
        vector.at("count").get<std::uint32_t>());
    require(positions == vector.at("positions").get<std::vector<std::uint32_t>>(),
            "selection differs from the vectors");
  }
  for (const auto &vector : all.at("budgets")) {
    require(ProtectionEvidenceCodec::slotBudget(vector.at("slot").get<std::uint64_t>()) ==
                vector.at("budget").get<std::uint64_t>(),
            "slot budget differs from the vectors");
  }
}

// The C++ gate reproduces every expected decision and transcript.
void testScenarios(const Json &all) {
  const auto &codes = all.at("codes");
  std::size_t decisions = 0;
  for (const auto &scenario : all.at("scenarios")) {
    const std::string name = scenario.at("name").get<std::string>();
    const SyntheticChain chain(scenario.at("context"));
    ProtectionEvidenceGate gate(context(scenario.at("context")), chain);
    std::size_t index = 0;
    for (const auto &step : scenario.at("steps")) {
      const Decision code =
          gate.apply(step.at("height").get<std::uint64_t>(), hexBytes(step.at("hex")));
      const std::string expected = step.at("expect").get<std::string>();
      require(std::string(nodo::protection::decisionName(code)) == expected &&
                  codes.at(static_cast<std::size_t>(code)).get<std::string>() == expected,
              name + " step " + std::to_string(index) + ": got " +
                  std::string(nodo::protection::decisionName(code)) + ", expected " + expected);
      ++index;
      ++decisions;
    }
    require(gate.transcript() == hash(scenario.at("transcript")), name + " transcript");
  }
  require(decisions > 1000, "scenario inventory");
}

// V1 and the development runtime stay closed to successor records.
void testV1AndRuntimeStayClosed(const Json &all) {
  using V1 = serialization::V1CanonicalCodec;
  for (const auto &vector : all.at("codec")) {
    if (!vector.at("valid").get<bool>()) {
      continue;
    }
    const Bytes bytes = hexBytes(vector.at("hex"));
    const std::vector<unsigned char> raw(bytes.begin(), bytes.end());
    bool refused = false;
    try {
      (void)V1::decodeTopLevel(raw);
    } catch (const std::exception &) {
      refused = true;
    }
    require(refused, "the V1 decoder accepted a successor record");
    const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    require(!serialization::objectKindOf(text).has_value(),
            "the runtime codec recognized a successor prefix");
  }
  const std::vector<unsigned char> preimage = {1, 2, 3};
  for (const char *domain : {"PROT/SIGN/SEAL", "PROT/SIGN/ENROLLMENT/WORKER", "PROT/SIGN/PAUSE"}) {
    bool refused = false;
    try {
      (void)V1::signDomainPreimage(domain, preimage, {});
    } catch (const std::invalid_argument &) {
      refused = true;
    }
    require(refused, "the V1 signer accepted a successor domain");
    require(!V1::verifyDomainPreimage(domain, preimage, {}, {}),
            "the V1 verifier accepted a successor domain");
    require(crypto::signingDomainFromString(domain) == crypto::SigningDomain::UNKNOWN,
            "the development registry knows a successor domain");
  }
}

// Signing uses only the signed-record domains. System-record domains are
// reserved, and a signature never verifies under another domain.
void testSigningDomains() {
  std::array<std::uint8_t, 32> seed{};
  seed[0] = 7;
  const Bytes32 key = ProtectionEvidenceCodec::publicKey(seed);
  const Bytes preimage = {'N', 'O', 'D', 'O', 0x50, 0x01, 0, 7, 1, 2, 3};
  const auto signature = ProtectionEvidenceCodec::sign("PROT/SIGN/SEAL", preimage, seed);
  require(ProtectionEvidenceCodec::verify("PROT/SIGN/SEAL", preimage, key, signature),
          "seal signature");
  require(!ProtectionEvidenceCodec::verify("PROT/SIGN/DELIVERY", preimage, key, signature),
          "a seal signature verified as a delivery");
  Bytes altered = preimage;
  altered.back() ^= 1;
  require(!ProtectionEvidenceCodec::verify("PROT/SIGN/SEAL", altered, key, signature),
          "altered preimage verified");
  for (const char *domain :
       {"PROT/SIGN/SESSION-START", "PROT/SIGN/ASSIGNMENT", "PROT/SIGN/CHALLENGE",
        "PROT/SIGN/OUTCOME", "PROT/SIGN/SUMMARY", "PROT/SIGN/CREDIT", "PROT/SIGN/PACKAGE",
        "PROT/SIGN/BINDING", "SIGN/TX", "PROT/SIGN/UNKNOWN"}) {
    bool refused = false;
    try {
      (void)ProtectionEvidenceCodec::sign(domain, preimage, seed);
    } catch (const std::invalid_argument &) {
      refused = true;
    }
    require(refused, std::string("signing accepted ") + domain);
    require(!ProtectionEvidenceCodec::verify(domain, preimage, key, signature),
            std::string("verification accepted ") + domain);
  }
  require(ProtectionEvidenceCodec::isReservedDomain("PROT/SIGN/CREDIT") &&
              !ProtectionEvidenceCodec::isSigningDomain("PROT/SIGN/CREDIT"),
          "credit domain must be reserved");
}

// System records commit through typed leaves. A record of one kind cannot
// stand in for another under the same records root.
void testRecordLeaves(const Json &all) {
  std::vector<Bytes32> leaves;
  for (const auto &vector : all.at("codec")) {
    if (!vector.at("valid").get<bool>()) {
      continue;
    }
    const Bytes bytes = hexBytes(vector.at("hex"));
    const auto kind = ProtectionEvidenceCodec::decode(bytes).record.kind();
    const bool system = kind == nodo::protection::Kind::SESSION_START ||
                        kind == nodo::protection::Kind::ASSIGNMENT ||
                        kind == nodo::protection::Kind::CHALLENGE ||
                        kind == nodo::protection::Kind::OUTCOME ||
                        kind == nodo::protection::Kind::SUMMARY ||
                        kind == nodo::protection::Kind::CREDIT ||
                        kind == nodo::protection::Kind::BINDING;
    if (!system) {
      require(throwsCodec([&] { (void)ProtectionEvidenceCodec::recordLeaf(bytes); }),
              "a signed record received a system leaf");
      continue;
    }
    const Bytes32 leaf = ProtectionEvidenceCodec::recordLeaf(bytes);
    require(leaf != ProtectionEvidenceCodec::recordId(bytes), "leaf equals the record ID");
    Bytes relabeled = bytes;
    relabeled[7] = relabeled[7] == 11 ? 12 : 11;
    require(ProtectionEvidenceCodec::recordLeaf(relabeled) != leaf,
            "a kind change kept the same leaf");
    leaves.push_back(leaf);
  }
  require(leaves.size() == 13, "system record inventory");
  const Bytes32 root = ProtectionEvidenceCodec::merkleRoot(leaves);
  std::swap(leaves[0], leaves[1]);
  require(ProtectionEvidenceCodec::merkleRoot(leaves) != root, "records root ignores order");
  leaves.pop_back();
  require(ProtectionEvidenceCodec::merkleRoot(leaves) != root, "records root ignores count");
}

// No profile, context or record can enable payment from this module.
void testPaymentsStayDisabled() {
  static_assert(!nodo::protection::kProtectionPaymentsEnabled);
  bool refused = false;
  try {
    ProtectionEvidenceGate::settle();
  } catch (const nodo::protection::PaymentsDisabled &) {
    refused = true;
  }
  require(refused, "settlement must stay disabled");
}

// The fuzz fixture builds its records with the C++ encoder and signer. Its
// gate must accept them, so the fuzzer explores admission past the session.
void testFuzzFixture() {
  namespace fixture = nodo::fuzz::protection;
  const fixture::Chain chain;
  const auto records = fixture::records();
  ProtectionEvidenceGate gate(fixture::context(), chain);
  for (const auto &[height, bytes] :
       std::vector<std::pair<std::uint64_t, Bytes>>{{1, records.enrollment},
                                                    {2, records.request},
                                                    {3, records.start},
                                                    {4, records.assignment},
                                                    {4, records.stop}}) {
    const Decision code = gate.apply(height, bytes);
    require(code == Decision::ACCEPTED, "fixture record refused at height " +
                                            std::to_string(height) + ": " +
                                            std::string(nodo::protection::decisionName(code)));
  }
  require(gate.apply(5, records.enrollment) == Decision::DUPLICATE, "fixture duplicate");
}

} // namespace

int main() {
  try {
    const Json all = vectors();
    testCodecVectors(all);
    testPublicInputsAndDerivations(all);
    testScenarios(all);
    testV1AndRuntimeStayClosed(all);
    testSigningDomains();
    testRecordLeaves(all);
    testPaymentsStayDisabled();
    testFuzzFixture();
    std::cout << "Protection evidence vector tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Protection evidence vector tests failed: " << error.what() << "\n";
    return 1;
  }
}
