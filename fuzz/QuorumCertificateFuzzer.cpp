#include "FuzzSupport.hpp"
#include "RuntimeVectors.hpp"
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
  const auto input = fuzz::select(data, size, 4);
  if (!input.has_value()) {
    return 0;
  }
  const auto encode = [](const auto &value) { return value.encode(); };

  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(input->bytes(),
                          fuzz::V1::Kind::QUORUM_CERTIFICATE);
    break;
  case 1:
  case 3: {
    using Step = consensus::ValidatorVoteDecision;
    const auto step = input->selector == 3 ? Step::PREVOTE : Step::PRECOMMIT;
    const std::string text = input->text();
    const auto certificate = fuzz::canonical(
        "QuorumCertificate::decode", text,
        [&] { return consensus::QuorumCertificate::decode(text, step); },
        encode);
    if (certificate.has_value()) {
      fuzz::require(certificate->isStructurallyValid(),
                    "QuorumCertificate::decode",
                    "an accepted certificate must be structurally valid");
      // Nobody is eligible in an empty registry, so nothing may verify.
      const crypto::Bls12381SignatureProvider provider;
      const auto verified = fuzz::decode("QuorumCertificate::verify", [&] {
        return certificate->verify(core::ValidatorRegistry(),
                                   crypto::CryptoPolicy::developmentPolicy(),
                                   provider, step);
      });
      fuzz::require(verified.has_value() && !*verified,
                    "QuorumCertificate::verify",
                    "a certificate without eligible signers must fail closed");
      const auto &registry = fuzz::RuntimeVectors::get().validators;
      fuzz::observed("QuorumCertificate::verify(BLS)",
                     certificate->verify(registry, crypto::CryptoPolicy::developmentPolicy(),
                                         provider, step));
    }
    break;
  }
  default: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "FinalizedBlockRecord::decode", text,
        [&] { return consensus::FinalizedBlockRecord::decode(text); },
        encode);
    break;
  }
  }
  return 0;
}
