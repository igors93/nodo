#ifndef NODO_CONSENSUS_VALID_VALUE_HPP
#define NODO_CONSENSUS_VALID_VALUE_HPP

#include "consensus/ProposalJustification.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "core/Block.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>

namespace nodo::consensus {

/*
 * The highest valid proof of ADR 0015: a complete block and the PREVOTE
 * quorum certificate that certified it at `round`. A scheduled proposer
 * signs this block again with the certificate attached instead of building
 * a fresh one. The block carries no round, so the block ID is unchanged.
 */
struct ValidValue {
  std::uint64_t round = 0;
  core::Block block;
  QuorumCertificate certificate;

  // The certificate names this block, its parent and the round. Signatures
  // are not checked here.
  bool isConsistent() const;

  // isConsistent() and a quorum of the frozen set at the block's height.
  bool verify(const core::ValidatorRegistry &validators,
              const crypto::CryptoPolicy &policy,
              const crypto::SignatureProvider &provider) const;

  ProposalJustification justification() const;
};

} // namespace nodo::consensus

#endif
