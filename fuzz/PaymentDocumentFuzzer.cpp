#include "FuzzSupport.hpp"

#include "payment/PaymentVerifier.hpp"

// Off-chain payment documents (roadmap 2.16): the link and QR carrier, the
// document codec, and evidence verification under pins taken from the
// bundle itself, so mutations reach the certificate, Merkle and effect checks.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  using namespace nodo;
  using Codec = nodo::payment::PaymentDocumentCodec;
  const auto input = fuzz::select(data, size, 3);
  if (!input || input->size > (1U << 22U)) {
    return 0;
  }
  const fuzz::Bytes bytes = input->bytes();
  switch (input->selector) {
  case 0: {
    const auto opened = fuzz::decode("PaymentDocumentCodec::openCarrier", [&] {
      const auto result = Codec::openCarrier(nodo::payment::Carrier::LINK, bytes);
      if (result.status == nodo::payment::CarrierStatus::OK) {
        const std::string text = Codec::toText(result.document);
        fuzz::require(fuzz::Bytes(text.begin(), text.end()) == bytes,
                      "PaymentDocumentCodec::openCarrier", "a request has a second text");
      }
      return result.status == nodo::payment::CarrierStatus::OK;
    });
    fuzz::require(opened.has_value(), "PaymentDocumentCodec::openCarrier", "carriers decide");
    break;
  }
  case 1:
    fuzz::canonical(
        "PaymentDocumentCodec::decode", bytes, [&] { return Codec::decode(bytes); },
        [](const auto &value) { return Codec::encode(value.document); });
    break;
  default: {
    nodo::payment::EvidencePins pins;
    try {
      const auto decoded = Codec::decode(bytes);
      if (const auto *e = std::get_if<nodo::payment::Evidence>(&decoded.document)) {
        pins = {e->profile, e->chainId, e->genesisHash,
                crypto::taggedHash("VALSET", e->validatorSet)};
      }
    } catch (const nodo::payment::CodecError &) {
    }
    fuzz::decode("PaymentVerifier::verifyEvidence", [&] {
      return nodo::payment::verifyEvidence(bytes, pins).decision ==
             nodo::payment::EvidenceDecision::ACCEPTED;
    });
    break;
  }
  }
  return 0;
}
