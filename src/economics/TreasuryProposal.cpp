#include "economics/TreasuryProposal.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <utility>

namespace nodo::economics {

TreasuryProposal::TreasuryProposal()
    : m_amount(utils::Amount::fromRawUnits(0)), m_createdAtBlock(0),
      m_requestedEpoch(0), m_valid(false),
      m_rejectionReason("TreasuryProposal: default-constructed.") {}

TreasuryProposal::TreasuryProposal(crypto::Hash256 proposalId,
                                   std::string recipientAddress,
                                   utils::Amount amount, std::string purpose,
                                   std::uint64_t createdAtBlock,
                                   std::uint64_t requestedEpoch,
                                   std::string proposer)
    : m_proposalId(std::move(proposalId)),
      m_recipientAddress(std::move(recipientAddress)), m_amount(amount),
      m_purpose(std::move(purpose)), m_createdAtBlock(createdAtBlock),
      m_requestedEpoch(requestedEpoch), m_proposer(std::move(proposer)),
      m_valid(false), m_rejectionReason("") {
  if (m_proposalId.isZero()) {
    m_rejectionReason = "TreasuryProposal: proposalId must not be empty.";
    return;
  }
  if (m_recipientAddress.empty()) {
    m_rejectionReason = "TreasuryProposal: recipientAddress must not be empty.";
    return;
  }
  if (!m_amount.isPositive()) {
    m_rejectionReason = "TreasuryProposal: amount must be positive.";
    return;
  }
  if (m_purpose.empty()) {
    m_rejectionReason = "TreasuryProposal: purpose must not be empty.";
    return;
  }
  if (m_proposer.empty()) {
    m_rejectionReason = "TreasuryProposal: proposer must not be empty.";
    return;
  }
  m_valid = true;
}

const crypto::Hash256&TreasuryProposal::proposalId() const { return m_proposalId; }
const std::string &TreasuryProposal::recipientAddress() const {
  return m_recipientAddress;
}
utils::Amount TreasuryProposal::amount() const { return m_amount; }
const std::string &TreasuryProposal::purpose() const { return m_purpose; }
std::uint64_t TreasuryProposal::createdAtBlock() const {
  return m_createdAtBlock;
}
std::uint64_t TreasuryProposal::requestedEpoch() const {
  return m_requestedEpoch;
}
const std::string &TreasuryProposal::proposer() const { return m_proposer; }
bool TreasuryProposal::isValid() const { return m_valid; }
const std::string &TreasuryProposal::rejectionReason() const {
  return m_rejectionReason;
}

std::string TreasuryProposal::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_proposalId);
  writer.writeString(m_recipientAddress);
  writer.writeInt64(m_amount.rawUnits());
  writer.writeString(m_purpose);
  writer.writeUInt64(m_createdAtBlock);
  writer.writeUInt64(m_requestedEpoch);
  writer.writeString(m_proposer);
  return writer.byteString();
}

crypto::Hash256 TreasuryProposal::digest() const {
  return crypto::taggedHash("ECONOMICS/TreasuryProposal", encode());
}

} // namespace nodo::economics
