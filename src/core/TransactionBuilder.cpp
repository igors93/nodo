#include "core/TransactionBuilder.hpp"
#include "crypto/AddressDerivation.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::core {

TransactionBuildRequest::TransactionBuildRequest()
    : m_toAddress(""), m_amount(utils::Amount::fromRawUnits(0)),
      m_fee(utils::Amount::fromRawUnits(0)), m_nonce(0), m_timestamp(0) {}

TransactionBuildRequest::TransactionBuildRequest(std::string toAddress,
                                                 utils::Amount amount,
                                                 utils::Amount fee,
                                                 std::uint64_t nonce,
                                                 std::int64_t timestamp)
    : m_toAddress(std::move(toAddress)), m_amount(amount), m_fee(fee),
      m_nonce(nonce), m_timestamp(timestamp) {}

const std::string &TransactionBuildRequest::toAddress() const {
  return m_toAddress;
}

utils::Amount TransactionBuildRequest::amount() const { return m_amount; }

utils::Amount TransactionBuildRequest::fee() const { return m_fee; }

std::uint64_t TransactionBuildRequest::nonce() const { return m_nonce; }

std::int64_t TransactionBuildRequest::timestamp() const { return m_timestamp; }

bool TransactionBuildRequest::isValid() const {
  return !m_toAddress.empty() && m_amount.isPositive() && m_nonce > 0 &&
         m_timestamp > 0;
}

Transaction
TransactionBuilder::buildSignedTransfer(const TransactionBuildRequest &request,
                                        const crypto::Signer &signer,
                                        const std::string &chainId) {
  if (!request.isValid() || !request.amount().tryAdd(request.fee()) ||
      chainId.empty()) {
    throw std::invalid_argument("Transaction build request is invalid.");
  }

  Transaction transaction(TransactionType::TRANSFER, signer.address(),
                          request.toAddress(), request.amount(), request.fee(),
                          request.nonce(), request.timestamp());
  transaction.withChainId(chainId);

  return signer.signTransaction(transaction);
}

Transaction TransactionBuilder::buildSignedStakeDeposit(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (!request.isValid() || !request.amount().tryAdd(request.fee()) ||
      chainId.empty()) {
    throw std::invalid_argument("Stake deposit build request is invalid.");
  }

  Transaction tx(TransactionType::STAKE_DEPOSIT, signer.address(),
                 request.toAddress(), request.amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedStakeTopUp(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (!request.isValid() || !request.amount().tryAdd(request.fee()) ||
      chainId.empty()) {
    throw std::invalid_argument("Stake top-up build request is invalid.");
  }

  Transaction tx(TransactionType::STAKE_TOP_UP, signer.address(),
                 request.toAddress(), request.amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedStakeWithdraw(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (!request.isValid() || chainId.empty()) {
    throw std::invalid_argument("Stake withdraw build request is invalid.");
  }

  Transaction tx(TransactionType::STAKE_WITHDRAW, signer.address(),
                 request.toAddress(), request.amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedStakeUnlock(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (!request.isValid() || chainId.empty()) {
    throw std::invalid_argument("Stake unlock build request is invalid.");
  }

  Transaction tx(TransactionType::STAKE_UNLOCK, signer.address(),
                 request.toAddress(), request.amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction
TransactionBuilder::buildSignedBurn(const TransactionBuildRequest &request,
                                    const crypto::Signer &signer,
                                    const std::string &chainId) {
  if (!request.isValid() || !request.amount().tryAdd(request.fee()) ||
      chainId.empty()) {
    throw std::invalid_argument("Burn build request is invalid.");
  }
  Transaction tx(TransactionType::BURN, signer.address(), "nodo_burn",
                 request.amount(), request.fee(), request.nonce(),
                 request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedValidatorRegistration(
    const TransactionBuildRequest &request,
    const crypto::PublicKey &validatorPublicKey,
    const ValidatorMetadataId &metadataId, const std::string &proofOfPossession,
    const crypto::Signer &signer,
    const std::string &chainId) {
  const ValidatorRegistrationPayload payload(validatorPublicKey, metadataId,
                                             proofOfPossession);
  if (!request.isValid() || !request.amount().tryAdd(request.fee()) ||
      !payload.isValid() || chainId.empty() ||
      request.toAddress() !=
          crypto::AddressDerivation::deriveFromPublicKey(validatorPublicKey)
              .value()) {
    throw std::invalid_argument(
        "Validator registration build request is invalid.");
  }
  Transaction tx(TransactionType::VALIDATOR_REGISTER, signer.address(),
                 request.toAddress(), request.amount(), request.fee(),
                 request.nonce(), request.timestamp(), payload.encode());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedValidatorKeyRotation(
    const TransactionBuildRequest &request,
    const crypto::PublicKey &newValidatorPublicKey,
    const ValidatorMetadataId &metadataId, std::uint64_t activationEpoch,
    const RotationReasonId &rotationReasonId, const std::string &proofOfPossession,
    const crypto::Signer &signer,
    const std::string &chainId) {
  const ValidatorKeyRotationPayload payload(request.toAddress(),
                                            newValidatorPublicKey, metadataId,
                                            activationEpoch, rotationReasonId,
                                            proofOfPossession);
  if (request.toAddress().empty() || request.amount().rawUnits() != 0 ||
      request.nonce() == 0 || request.timestamp() <= 0 || chainId.empty() ||
      !payload.isValid()) {
    throw std::invalid_argument(
        "Validator key rotation build request is invalid.");
  }

  Transaction tx(TransactionType::VALIDATOR_KEY_ROTATE, signer.address(),
                 request.toAddress(), utils::Amount(), request.fee(),
                 request.nonce(), request.timestamp(), payload.encode());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedValidatorExitRequest(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (request.toAddress().empty() ||
      request.nonce() == 0 || request.timestamp() <= 0 || chainId.empty()) {
    throw std::invalid_argument("Validator exit request requires a non-empty "
                                "validator address and non-negative fee.");
  }

  Transaction tx(TransactionType::VALIDATOR_EXIT_REQUEST, signer.address(),
                 request.toAddress(), utils::Amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedValidatorUnjailRequest(
    const TransactionBuildRequest &request, const crypto::Signer &signer,
    const std::string &chainId) {
  if (request.toAddress().empty() ||
      request.nonce() == 0 || request.timestamp() <= 0 || chainId.empty()) {
    throw std::invalid_argument("Validator unjail request requires a non-empty "
                                "validator address and non-negative fee.");
  }

  Transaction tx(TransactionType::VALIDATOR_UNJAIL_REQUEST, signer.address(),
                 request.toAddress(), utils::Amount(), request.fee(),
                 request.nonce(), request.timestamp());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedGovernanceProposal(
    const std::string &proposalPayload, utils::Amount fee, std::uint64_t nonce,
    std::int64_t timestamp, const crypto::Signer &signer,
    const std::string &chainId) {
  if (proposalPayload.empty() || nonce == 0 ||
      timestamp <= 0 || chainId.empty()) {
    throw std::invalid_argument("Governance proposal request is invalid.");
  }
  (void)GovernanceProposalPayload::decode(proposalPayload);

  Transaction transaction(TransactionType::GOVERNANCE_PROPOSE, signer.address(),
                          "nodo_governance", utils::Amount::fromRawUnits(1), fee, nonce,
                          timestamp, proposalPayload);
  transaction.withChainId(chainId);
  return signer.signTransaction(transaction);
}

Transaction TransactionBuilder::buildSignedGovernanceVote(
    const crypto::Hash256 &proposalId, const GovernanceVotePayload &vote,
    utils::Amount fee, std::uint64_t nonce, std::int64_t timestamp,
    const crypto::Signer &signer, const std::string &chainId) {
  if (proposalId.isZero() || !vote.isValid() || nonce == 0 ||
      timestamp <= 0 || chainId.empty() || vote.proposalId() != proposalId) {
    throw std::invalid_argument("Governance vote request is invalid.");
  }
  Transaction tx(TransactionType::GOVERNANCE_VOTE, signer.address(),
                 proposalId.toHex(),
                 utils::Amount(), fee, nonce, timestamp, vote.encode());
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

Transaction TransactionBuilder::buildSignedGovernanceExecute(
    const crypto::Hash256 &proposalId, utils::Amount fee, std::uint64_t nonce,
    std::int64_t timestamp, const crypto::Signer &signer,
    const std::string &chainId) {
  if (proposalId.isZero() || nonce == 0 || timestamp <= 0 ||
      chainId.empty()) {
    throw std::invalid_argument("Governance execute request is invalid.");
  }
  Transaction tx(TransactionType::GOVERNANCE_EXECUTE, signer.address(),
                 proposalId.toHex(), utils::Amount(), fee, nonce, timestamp);
  tx.withChainId(chainId);
  return signer.signTransaction(tx);
}

} // namespace nodo::core
