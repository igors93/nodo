#include "FuzzSupport.hpp"
#include "ProtectionFixture.hpp"

// Successor protection evidence (roadmap 2.14): the record and public-input
// codecs, the gate snapshot reader and admission after a started session.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  using namespace nodo;
  using nodo::protection::Decision;
  using nodo::protection::ProtectionEvidenceGate;
  namespace fixture = nodo::fuzz::protection;
  const auto input = fuzz::select(data, size, 4);
  if (!input || input->size > (1U << 20U) + 1) {
    return 0;
  }
  const fuzz::Bytes bytes = input->bytes();
  switch (input->selector) {
  case 0: {
    const auto decoded = fuzz::canonical(
        "ProtectionEvidenceCodec::decode", bytes,
        [&] { return fixture::Codec::decode(bytes); },
        [](const auto &value) { return fixture::Codec::encode(value.record); });
    if (decoded) {
      fuzz::decode("ProtectionEvidenceCodec::signaturesValid",
                   [&] { return fixture::Codec::signaturesValid(*decoded); });
    }
    break;
  }
  case 1:
    fuzz::canonical(
        "ProtectionEvidenceCodec::decodePublicInputs", bytes,
        [&] { return fixture::Codec::decodePublicInputs(bytes); },
        [](const auto &value) { return fixture::Codec::encodePublicInputs(value); });
    break;
  case 2: {
    const fixture::Chain chain;
    fuzz::canonical(
        "ProtectionEvidenceGate::restore", bytes,
        [&] { return ProtectionEvidenceGate::restore(fixture::context(), chain, bytes); },
        [](const auto &gate) { return gate.snapshot(); });
    break;
  }
  default: {
    const fixture::Chain chain;
    static const fixture::Records records = fixture::records();
    auto gate = fixture::session(chain, records);
    const auto before = gate.snapshot();
    const auto code = fuzz::decode("ProtectionEvidenceGate::apply", [&] {
      const Decision decision = gate.apply(4, bytes);
      return decision == Decision::ACCEPTED;
    });
    fuzz::require(code.has_value(), "ProtectionEvidenceGate::apply", "apply must decide");
    if (!*code) {
      const auto after = gate.snapshot();
      // A refusal moves only the transcript and the last height.
      fuzz::require(fuzz::Bytes(before.begin() + 81, before.end() - 32) ==
                        fuzz::Bytes(after.begin() + 81, after.end() - 32),
                    "ProtectionEvidenceGate::apply", "a refused record changed the journal");
    }
    break;
  }
  }
  return 0;
}
