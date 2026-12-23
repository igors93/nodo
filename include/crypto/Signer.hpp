#ifndef NODO_CRYPTO_SIGNER_HPP
#define NODO_CRYPTO_SIGNER_HPP

#include "consensus/ValidatorVoteRecord.hpp"
#include "core/Transaction.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/SigningDomain.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace nodo::consensus {
struct SignedProposalHeader;
}

namespace nodo::crypto {

class SigningGuard;

/*
 * Signer is the protocol boundary for actions that require local key material.
 *
 * Runtime and CLI code should ask a Signer to sign protocol payloads instead of
 * constructing signatures or private keys inline.
 */
class Signer {
public:
  Signer(KeyPair keyPair, const SignatureProvider &provider);

  void setOutofProcessSigner(class OutofProcessSigner *oopSigner);

  // Route every validator vote and proposal through this double-sign
  // guard. Copies of the signer share it. The guard must use the same key.
  void setSigningGuard(std::shared_ptr<SigningGuard> guard);
  const std::shared_ptr<SigningGuard> &signingGuard() const;

  const KeyPair &keyPair() const;
  std::string address() const;

  core::Transaction signTransaction(core::Transaction transaction) const;

  crypto::SignatureBundle
  signValidatorProposal(const consensus::SignedProposalHeader &proposal) const;

  consensus::ValidatorVoteRecord
  signValidatorVote(std::uint64_t blockIndex,
                    const consensus::VoteBlockHash &blockHash,
                    const consensus::VoteBlockHash &previousHash,
                    std::uint64_t round,
                    consensus::ValidatorVoteDecision decision,
                    std::int64_t createdAt) const;

private:
  KeyPair m_keyPair;
  const SignatureProvider *m_provider;
  class OutofProcessSigner *m_oopSigner = nullptr;
  std::shared_ptr<SigningGuard> m_guard;
};

} // namespace nodo::crypto

#endif
