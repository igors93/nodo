#include "crypto/Signer.hpp"

#include "consensus/SignedProposalHeader.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/SigningGuard.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::crypto {
namespace {

void verifyReply(const SignatureBundle &reply, const std::string &payload,
                 SigningDomain domain, const PublicKey &expected,
                 const SignatureProvider &provider) {
  const auto &signatures = reply.signatures();
  if (signatures.size() != 1 || signatures.front().publicKey() != expected ||
      signatures.front().domain() != domain ||
      !provider.verify(payload, signatures.front()).success()) {
    throw std::runtime_error("Invalid external validator signature.");
  }
}

} // namespace

Signer::Signer(KeyPair keyPair, const SignatureProvider &provider)
    : m_keyPair(std::move(keyPair)), m_provider(&provider) {
  if (!m_keyPair.isValid()) {
    throw std::invalid_argument("Signer requires a valid KeyPair.");
  }

  if (m_provider->algorithm() != m_keyPair.algorithm()) {
    throw std::invalid_argument(
        "Signer provider does not match KeyPair algorithm.");
  }
}

void Signer::setOutofProcessSigner(OutofProcessSigner *oopSigner) {
  if (oopSigner && oopSigner->validatorPublicKey() != m_keyPair.publicKey()) {
    throw std::invalid_argument("External signer key does not match validator.");
  }
  m_oopSigner = oopSigner;
}

void Signer::setSigningGuard(std::shared_ptr<SigningGuard> guard) {
  if (guard && guard->key() != m_keyPair.publicKey()) {
    throw std::invalid_argument("Signing guard key does not match validator.");
  }
  m_guard = std::move(guard);
}

const std::shared_ptr<SigningGuard> &Signer::signingGuard() const { return m_guard; }

const KeyPair &Signer::keyPair() const { return m_keyPair; }

std::string Signer::address() const { return m_keyPair.address().value(); }

core::Transaction Signer::signTransaction(core::Transaction transaction) const {
  transaction.attachSignatureBundle(
      m_keyPair.sign(transaction.signingPayload(), *m_provider,
                     SigningDomain::USER_TRANSACTION));

  return transaction;
}

SignatureBundle Signer::signValidatorProposal(
    const consensus::SignedProposalHeader &proposal) const {
  if (!proposal.signature.empty() || !proposal.hasValidSigningFields() ||
      proposal.proposerAddress != address() ||
      m_keyPair.algorithm() != CryptoAlgorithm::BLS12_381) {
    throw std::invalid_argument("Invalid validator proposal request.");
  }
  const auto payload = proposal.signingPayload();
  constexpr auto domain = SigningDomain::VALIDATOR_BLOCK_PROPOSAL;
  const auto sign = [&] {
    if (!m_oopSigner) {
      return m_keyPair.sign(payload, *m_provider, domain);
    }
    SignatureBundle bundle;
    if (!m_oopSigner->signBlockProposal(proposal, bundle)) {
      throw std::runtime_error("External signer rejected proposal.");
    }
    verifyReply(bundle, payload, domain, m_keyPair.publicKey(), *m_provider);
    return bundle;
  };
  if (!m_guard) {
    return sign();
  }
  // The header names its height, round, block, genesis and the exact
  // certificate commitment. The guard checks all of them.
  return m_guard->authorize({SigningStep::PROPOSAL, proposal.header.height, proposal.round,
                             proposal.header.blockId(), signingDigest(domain, payload),
                             proposal.genesisId},
                            sign);
}

consensus::ValidatorVoteRecord Signer::signValidatorVote(
    std::uint64_t blockIndex, const consensus::VoteBlockHash &blockHash,
    const consensus::VoteBlockHash &previousHash, std::uint64_t round,
    consensus::ValidatorVoteDecision decision, std::int64_t createdAt) const {
  const ValidatorVoteRequest vote{
      blockIndex, blockHash, previousHash, round, decision, createdAt};
  const auto payload = vote.signingPayload(m_keyPair.publicKey());
  constexpr auto domain = SigningDomain::VALIDATOR_VOTE;
  const auto sign = [&] {
    SignatureBundle bundle;
    if (m_oopSigner) {
      if (!m_oopSigner->signVote(vote, bundle)) {
        throw std::runtime_error("External signer rejected vote.");
      }
      verifyReply(bundle, payload, domain, m_keyPair.publicKey(), *m_provider);
    } else {
      bundle = m_keyPair.sign(payload, *m_provider, domain);
    }
    return bundle;
  };
  SignatureBundle bundle;
  if (!m_guard) {
    bundle = sign();
  } else {
    if (decision != consensus::ValidatorVoteDecision::PREVOTE &&
        decision != consensus::ValidatorVoteDecision::PRECOMMIT) {
      throw std::invalid_argument("A guarded vote requires a PREVOTE or PRECOMMIT step.");
    }
    bundle = m_guard->authorize(
        {decision == consensus::ValidatorVoteDecision::PREVOTE ? SigningStep::PREVOTE
                                                               : SigningStep::PRECOMMIT,
         blockIndex, round, blockHash, signingDigest(domain, payload), std::nullopt},
        sign);
  }

  return consensus::ValidatorVoteRecord(
      address(), m_keyPair.publicKey(), blockIndex, blockHash, previousHash,
      round, decision, consensus::VoteReason::forDecision(decision, !blockHash),
      createdAt, std::move(bundle));
}

} // namespace nodo::crypto
