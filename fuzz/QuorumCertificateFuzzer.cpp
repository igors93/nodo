#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  using namespace nodo;
  const auto input = fuzz::select(data, size, 3);
  if (!input.has_value()) {
    return 0;
  }
  const auto serialize = [](const auto &value) { return value.serialize(); };

  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(input->bytes(),
                          fuzz::V1::Kind::QUORUM_CERTIFICATE);
    break;
  case 1: {
    const std::string text = input->text();
    const auto certificate = fuzz::canonical(
        "QuorumCertificate::deserialize", text,
        [&] { return consensus::QuorumCertificate::deserialize(text); },
        serialize);
    if (certificate.has_value()) {
      fuzz::require(certificate->isStructurallyValid(),
                    "QuorumCertificate::deserialize",
                    "an accepted certificate must be structurally valid");
      // Nobody is eligible in an empty registry, so nothing may verify.
      const crypto::Bls12381SignatureProvider provider;
      const auto verified = fuzz::decode("QuorumCertificate::verify", [&] {
        return certificate->verify(core::ValidatorRegistry(),
                                   crypto::CryptoPolicy::developmentPolicy(),
                                   provider);
      });
      fuzz::require(verified.has_value() && !*verified,
                    "QuorumCertificate::verify",
                    "a certificate without eligible signers must fail closed");
    }
    break;
  }
  default: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "FinalizedBlockRecord::deserialize", text,
        [&] { return consensus::FinalizedBlockRecord::deserialize(text); },
        serialize);
    break;
  }
  }
  return 0;
}
