#include "consensus/ProposalJustification.hpp"

#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::consensus {

std::string proposalJustificationTypeToString(ProposalJustificationType type) {
  switch (type) {
  case ProposalJustificationType::NONE:
    return "NONE";
  case ProposalJustificationType::UNLOCK_QUORUM_CERTIFICATE:
    return "UNLOCK_QC";
  }
  return "NONE";
}

ProposalJustification::ProposalJustification()
    : m_type(ProposalJustificationType::NONE), m_certificate() {}

ProposalJustification ProposalJustification::none() {
  return ProposalJustification();
}

ProposalJustification
ProposalJustification::unlockQuorumCertificate(QuorumCertificate certificate) {
  // Construction preserves the received bytes. Only validFor() checks
  // the certified value and electorate against the candidate.
  ProposalJustification justification;
  justification.m_type = ProposalJustificationType::UNLOCK_QUORUM_CERTIFICATE;
  justification.m_certificate = std::move(certificate);
  return justification;
}

ProposalJustificationType ProposalJustification::type() const { return m_type; }

bool ProposalJustification::hasUnlockCertificate() const {
  return m_type == ProposalJustificationType::UNLOCK_QUORUM_CERTIFICATE;
}

const QuorumCertificate &ProposalJustification::unlockCertificate() const {
  if (!hasUnlockCertificate()) {
    throw std::logic_error(
        "ProposalJustification has no unlock quorum certificate.");
  }
  return m_certificate;
}

bool ProposalJustification::isValid() const {
  switch (m_type) {
  case ProposalJustificationType::NONE:
    return true;
  case ProposalJustificationType::UNLOCK_QUORUM_CERTIFICATE:
    return m_certificate.decision() == ValidatorVoteDecision::PREVOTE &&
           m_certificate.isStructurallyValid();
  }
  return false;
}

std::string ProposalJustification::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::PROPOSAL_JUSTIFICATION);
  writer.writeBool(hasUnlockCertificate());
  if (hasUnlockCertificate()) {
    writer.writeString(m_certificate.encode());
  }
  return writer.byteString();
}

ProposalJustification ProposalJustification::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::PROPOSAL_JUSTIFICATION, bytes,
      3U * 1024U * 1024U);
  ProposalJustification justification =
      reader.readBool() ? unlockQuorumCertificate(
                              QuorumCertificate::decode(reader.readString(),
                                                        ValidatorVoteDecision::PREVOTE))
                        : none();
  reader.requireFullyConsumed();
  return justification;
}

bool ProposalJustification::validFor(
    const core::BlockHeader &header, std::uint64_t proposalRound,
    const core::ValidatorRegistry &validators, const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider) const {
  if (!isValid() || !header.isValid() || header.height == 0 || proposalRound == 0)
    return false;
  if (!hasUnlockCertificate())
    return true;
  return m_certificate.blockIndex() == header.height &&
         m_certificate.previousHash() == header.parentId &&
         m_certificate.blockHash() == header.blockId() &&
         m_certificate.round() > 0 && m_certificate.round() < proposalRound &&
         m_certificate.verify(validators, policy, provider, ValidatorVoteDecision::PREVOTE);
}

bool ProposalJustification::permitsUnlock(
    const ProposalJustification &justification, std::uint64_t lockedRound,
    const core::BlockHeader &candidate, std::uint64_t round,
    const core::ValidatorRegistry &validators, const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider, std::string *reason) {
  if (round <= lockedRound) {
    if (reason != nullptr)
      *reason =
          "justification round does not exceed the current lock's round";
    return false;
  }

  if (!justification.hasUnlockCertificate()) {
    if (reason != nullptr)
      *reason = "no unlock quorum certificate was provided";
    return false;
  }

  const QuorumCertificate &certificate = justification.unlockCertificate();

  if (certificate.round() <= lockedRound || certificate.round() >= round) {
    if (reason != nullptr)
      *reason = "unlock quorum certificate round is outside the lock-to-proposal window";
    return false;
  }

  if (!justification.validFor(candidate, round, validators, policy, provider)) {
    if (reason != nullptr)
      *reason = "unlock quorum certificate does not certify the candidate "
                "block";
    return false;
  }

  if (reason != nullptr)
    *reason = "permitted";
  return true;
}

} // namespace nodo::consensus
