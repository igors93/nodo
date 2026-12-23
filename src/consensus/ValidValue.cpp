#include "consensus/ValidValue.hpp"

namespace nodo::consensus {

bool ValidValue::isConsistent() const {
  return round > 0 && block.index() > 0 &&
         certificate.decision() == ValidatorVoteDecision::PREVOTE &&
         certificate.isStructurallyValid() &&
         certificate.blockIndex() == block.index() &&
         certificate.blockHash() == block.hash() &&
         certificate.previousHash() == block.previousHash() &&
         certificate.round() == round;
}

bool ValidValue::verify(const core::ValidatorRegistry &validators,
                        const crypto::CryptoPolicy &policy,
                        const crypto::SignatureProvider &provider) const {
  try {
    return isConsistent() &&
           certificate.verify(validators, policy, provider,
                              ValidatorVoteDecision::PREVOTE);
  } catch (...) {
    return false;
  }
}

ProposalJustification ValidValue::justification() const {
  return ProposalJustification::unlockQuorumCertificate(certificate);
}

} // namespace nodo::consensus
