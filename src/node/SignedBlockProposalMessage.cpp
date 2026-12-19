#include "node/SignedBlockProposalMessage.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::node {
namespace {

constexpr std::size_t kProposalPrefixBytes = 8;

} // namespace

SignedBlockProposalMessage::SignedBlockProposalMessage(
    consensus::SignedProposalHeader header, core::Block block,
    consensus::ProposalJustification justification)
    : m_header(std::move(header)), m_block(std::move(block)),
      m_justification(std::move(justification)) {
  if (!isValid()) {
    throw std::invalid_argument("Invalid block proposal or commitment mismatch.");
  }
}

const consensus::SignedProposalHeader &SignedBlockProposalMessage::signedHeader() const {
  return m_header;
}
const core::Block &SignedBlockProposalMessage::block() const { return m_block; }
const std::string &SignedBlockProposalMessage::proposerAddress() const {
  return m_header.proposerAddress;
}
const crypto::PublicKey &SignedBlockProposalMessage::proposerPublicKey() const {
  return m_header.signature.signatures().front().publicKey();
}
std::uint64_t SignedBlockProposalMessage::blockIndex() const { return m_header.header.height; }
std::uint64_t SignedBlockProposalMessage::round() const { return m_header.round; }
const crypto::Hash256 &SignedBlockProposalMessage::blockHash() const { return m_block.hash(); }
std::string SignedBlockProposalMessage::blockBytes() const { return m_block.encode(); }
std::int64_t SignedBlockProposalMessage::proposedAt() const { return m_header.proposedAt; }
const crypto::SignatureBundle &SignedBlockProposalMessage::signatureBundle() const {
  return m_header.signature;
}
const consensus::ProposalJustification &SignedBlockProposalMessage::justification() const {
  return m_justification;
}

consensus::SignedProposalHeader SignedBlockProposalMessage::makeHeader(
    const core::Block &block, const std::string &proposerAddress,
    std::uint64_t round, std::int64_t proposedAt,
    const crypto::Hash256 &genesisId,
    const consensus::ProposalJustification &justification) {
  consensus::SignedProposalHeader header;
  header.header = block.header();
  header.genesisId = genesisId;
  header.proposerAddress = proposerAddress;
  header.round = round;
  header.proposedAt = proposedAt;
  if (justification.hasUnlockCertificate()) {
    const auto &qc = justification.unlockCertificate();
    header.validRound = qc.round();
    header.prevoteQcHash = qc.certificateHash();
  }
  return header;
}

bool SignedBlockProposalMessage::isValid() const {
  if (!m_header.isValid() || !m_block.isValid() ||
      m_header.header != m_block.header() || !m_justification.isValid() ||
      m_header.validRound.has_value() != m_justification.hasUnlockCertificate()) {
    return false;
  }
  if (!m_header.validRound) {
    return true;
  }
  const auto &qc = m_justification.unlockCertificate();
  return *m_header.validRound == qc.round() &&
         m_header.prevoteQcHash == qc.certificateHash();
}

bool SignedBlockProposalMessage::verify(
    const std::string &expectedProposer,
    const core::ValidatorRegistry &validatorRegistry,
    const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider) const {
  return m_header.verify(expectedProposer, validatorRegistry, policy, provider) &&
         verifyAttachedPrevote(validatorRegistry, policy, provider);
}

bool SignedBlockProposalMessage::verifyAttachedPrevote(
    const core::ValidatorRegistry &validatorRegistry,
    const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider) const {
  if (!m_justification.hasUnlockCertificate()) {
    return true;
  }
  // Construction binds the certificate bytes and round to the signature.
  // Check the certified value and electorate even for an unlocked validator.
  const auto &qc = m_justification.unlockCertificate();
  return qc.blockIndex() == blockIndex() && qc.blockHash() == blockHash() &&
         qc.previousHash() == m_block.previousHash() && qc.round() < round() &&
         qc.verify(validatorRegistry, policy, provider,
                   consensus::ValidatorVoteDecision::PREVOTE);
}

std::string SignedBlockProposalMessage::encode() const {
  auto writer = serialization::beginObject(serialization::ObjectKind::PROPOSAL);
  writer.writeRaw(m_header.encode());
  writer.writeString(m_justification.encode());
  writer.writeString(m_block.encode());
  return writer.byteString();
}

consensus::SignedProposalHeader SignedBlockProposalMessage::decodeHeader(std::string_view bytes) {
  if (bytes.size() > core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES ||
      !serialization::isObject(serialization::ObjectKind::PROPOSAL, bytes)) {
    throw std::invalid_argument("Invalid proposal envelope.");
  }
  return consensus::SignedProposalHeader::decode(
      bytes.substr(kProposalPrefixBytes, consensus::SignedProposalHeader::kEncodedBytes));
}

SignedBlockProposalMessage SignedBlockProposalMessage::decode(std::string_view bytes) {
  auto reader = serialization::openObject(serialization::ObjectKind::PROPOSAL, bytes,
                                          core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES);
  auto header = consensus::SignedProposalHeader::decode(
      reader.readRaw(consensus::SignedProposalHeader::kEncodedBytes));
  auto justification = consensus::ProposalJustification::decode(reader.readString());
  auto block = core::Block::decode(reader.readString());
  reader.requireFullyConsumed();
  return SignedBlockProposalMessage(std::move(header), std::move(block),
                                    std::move(justification));
}

SignedBlockProposalMessage SignedBlockProposalMessage::fromSignatureBundle(
    const core::Block &block, const std::string &proposerAddress,
    const crypto::PublicKey &proposerPublicKey, std::uint64_t round,
    std::int64_t proposedAt, crypto::SignatureBundle signatureBundle,
    const crypto::Hash256 &genesisId,
    consensus::ProposalJustification justification) {
  auto header = makeHeader(block, proposerAddress, round, proposedAt, genesisId, justification);
  header.signature = std::move(signatureBundle);
  if (header.signature.signatures().size() != 1 ||
      header.signature.signatures().front().publicKey() != proposerPublicKey) {
    throw std::invalid_argument("Proposal signature key does not match proposer key.");
  }
  return SignedBlockProposalMessage(std::move(header), block, std::move(justification));
}

SignedBlockProposalMessage SignedBlockProposalMessage::sign(
    const core::Block &block, const std::string &proposerAddress,
    const crypto::PublicKey &proposerPublicKey,
    const crypto::PrivateKey &proposerPrivateKey, std::uint64_t round,
    std::int64_t proposedAt, const crypto::SignatureProvider &provider,
    const crypto::Hash256 &genesisId,
    const consensus::ProposalJustification &justification) {
  auto header = makeHeader(block, proposerAddress, round, proposedAt, genesisId, justification);
  header.signature = crypto::SignatureBundle::createSignature(
      header.signingPayload(), proposerPublicKey, proposerPrivateKey, provider,
      crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);
  return SignedBlockProposalMessage(std::move(header), block, justification);
}

} // namespace nodo::node
