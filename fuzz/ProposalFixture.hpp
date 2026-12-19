#ifndef NODO_FUZZ_PROPOSAL_FIXTURE_HPP
#define NODO_FUZZ_PROPOSAL_FIXTURE_HPP

#include "core/ValidatorRegistry.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyPair.hpp"

#include <stdexcept>
#include <string>

namespace nodo::fuzz {

// Use the same local electorate for seed construction and replay. No field
// supplied by a proposal can register a key or alter the quorum threshold.
struct ProposalFixture {
  const crypto::Bls12381SignatureProvider provider{};
  const crypto::CryptoPolicy policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::KeyPair key =
      crypto::KeyPair::createDeterministicBls12381KeyPair("fuzz-validator");
  const std::string address = key.address().value();
  core::ValidatorRegistry validators;

  ProposalFixture() {
    if (!validators.registerValidator(
            {address, key, 1, "fuzz-proposal", 1900000000}).accepted()) {
      throw std::runtime_error("Unable to initialize fuzz proposal validator");
    }
  }
};

} // namespace nodo::fuzz

#endif
