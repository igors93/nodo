#include "utils/SafeScalar.hpp"
#include "node/SignedBlockProposalMessage.hpp"

#include "core/ProtocolLimits.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SigningDomain.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

constexpr std::size_t kMaxBlockBytes =
    core::ProtocolLimits::MAX_SERIALIZED_BLOCK_BYTES;

bool isSafeScalar(const std::string &s, std::size_t maxLen = 240) {
  return utils::isSafeIdentifier(s, maxLen, "_-.:/");
}

} // namespace

SignedBlockProposalMessage::SignedBlockProposalMessage()
    : m_proposerAddress(), m_proposerPublicKey(), m_blockIndex(0), m_round(0),
      m_blockHash(), m_blockBytes(), m_proposedAt(0), m_signatureBundle(),
      m_justification() {}

SignedBlockProposalMessage::SignedBlockProposalMessage(
    std::string proposerAddress, crypto::PublicKey proposerPublicKey,
    std::uint64_t blockIndex, std::uint64_t round, crypto::Hash256 blockHash,
    std::string blockBytes, std::int64_t proposedAt,
    crypto::SignatureBundle signatureBundle,
    consensus::ProposalJustification justification)
    : m_proposerAddress(std::move(proposerAddress)),
      m_proposerPublicKey(std::move(proposerPublicKey)),
      m_blockIndex(blockIndex), m_round(round),
      m_blockHash(blockHash),
      m_blockBytes(std::move(blockBytes)), m_proposedAt(proposedAt),
      m_signatureBundle(std::move(signatureBundle)),
      m_justification(std::move(justification)) {}

const std::string &SignedBlockProposalMessage::proposerAddress() const {
  return m_proposerAddress;
}
const crypto::PublicKey &SignedBlockProposalMessage::proposerPublicKey() const {
  return m_proposerPublicKey;
}
std::uint64_t SignedBlockProposalMessage::blockIndex() const {
  return m_blockIndex;
}
std::uint64_t SignedBlockProposalMessage::round() const { return m_round; }
const crypto::Hash256 &SignedBlockProposalMessage::blockHash() const {
  return m_blockHash;
}
const std::string &SignedBlockProposalMessage::blockBytes() const {
  return m_blockBytes;
}
std::int64_t SignedBlockProposalMessage::proposedAt() const {
  return m_proposedAt;
}
const crypto::SignatureBundle &
SignedBlockProposalMessage::signatureBundle() const {
  return m_signatureBundle;
}
const consensus::ProposalJustification &
SignedBlockProposalMessage::justification() const {
  return m_justification;
}

bool SignedBlockProposalMessage::isValid() const {
  return isSafeScalar(m_proposerAddress) && m_proposerPublicKey.isValid() &&
         m_blockIndex > 0 && m_round > 0 && !m_blockHash.isZero() &&
         !m_blockBytes.empty() &&
         m_blockBytes.size() <= kMaxBlockBytes &&
         m_proposedAt > 0 && !m_signatureBundle.empty();
}

// static
std::string SignedBlockProposalMessage::buildSigningPayload(
    const std::string &proposerAddress,
    const crypto::PublicKey &proposerPublicKey, const crypto::Hash256 &blockHash,
    std::uint64_t blockIndex, std::uint64_t round, std::int64_t proposedAt,
    const consensus::ProposalJustification &justification) {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::PROPOSAL);
  serialization::writeAccount(writer, proposerAddress);
  serialization::writePublicKey(writer, proposerPublicKey);
  writer.writeUInt64(blockIndex);
  writer.writeUInt64(round);
  writer.writeHash(blockHash);
  writer.writeInt64(proposedAt);
  writer.writeString(justification.encode());
  return writer.byteString();
}

bool SignedBlockProposalMessage::verify(
    const std::string &expectedProposer,
    const core::ValidatorRegistry &validatorRegistry,
    const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider) const {
  if (!isValid())
    return false;

  if (m_proposerAddress != expectedProposer)
    return false;

  const core::ValidatorRegistryEntry *entry =
      validatorRegistry.entryForAddress(m_proposerAddress);
  if (entry == nullptr)
    return false;

  if (!entry->active())
    return false;

  const crypto::PublicKey &registeredKey =
      entry->registrationRecord().validatorPublicKey();

  if (!registeredKey.isValid())
    return false;
  if (registeredKey.keyMaterial() != m_proposerPublicKey.keyMaterial() ||
      registeredKey.algorithm() != m_proposerPublicKey.algorithm()) {
    return false;
  }

  const std::string payload =
      buildSigningPayload(m_proposerAddress, m_proposerPublicKey, m_blockHash,
                          m_blockIndex, m_round, m_proposedAt, m_justification);

  return m_signatureBundle.verifyForPolicy(
      payload, policy, crypto::SecurityContext::VALIDATOR_OPERATION, provider);
}

std::string SignedBlockProposalMessage::encode() const {
  serialization::CanonicalWriter writer;
  // The signed claim comes first, byte for byte as it was signed.
  writer.writeRaw(buildSigningPayload(
      m_proposerAddress, m_proposerPublicKey, m_blockHash, m_blockIndex,
      m_round, m_proposedAt, m_justification));
  writer.writeString(m_signatureBundle.encode());
  writer.writeString(m_blockBytes);
  return writer.byteString();
}

SignedBlockProposalMessage
SignedBlockProposalMessage::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::PROPOSAL, bytes,
      core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES);
  std::string proposerAddress = serialization::readAccount(reader);
  crypto::PublicKey proposerPublicKey = serialization::readPublicKey(reader);
  const std::uint64_t blockIndex = reader.readUInt64();
  const std::uint64_t round = reader.readUInt64();
  const crypto::Hash256 blockHash = reader.readHash();
  const std::int64_t proposedAt = reader.readInt64();
  consensus::ProposalJustification justification =
      consensus::ProposalJustification::decode(reader.readString());
  crypto::SignatureBundle bundle =
      crypto::SignatureBundle::decode(reader.readString());
  std::string blockBytes = reader.readString();
  reader.requireFullyConsumed();

  for (const crypto::Signature &signature : bundle.signatures()) {
    if (!(signature.publicKey() == proposerPublicKey)) {
      throw std::invalid_argument("SignedBlockProposalMessage: signature key "
                                  "does not match proposer key.");
    }
  }

  SignedBlockProposalMessage message(
      std::move(proposerAddress), std::move(proposerPublicKey), blockIndex,
      round, blockHash, std::move(blockBytes), proposedAt, std::move(bundle),
      std::move(justification));
  if (!message.isValid()) {
    throw std::invalid_argument("Encoded block proposal is invalid.");
  }
  return message;
}

// static
SignedBlockProposalMessage SignedBlockProposalMessage::fromSignatureBundle(
    const core::Block &block, const std::string &proposerAddress,
    const crypto::PublicKey &proposerPublicKey, std::uint64_t round,
    std::int64_t proposedAt, crypto::SignatureBundle signatureBundle,
    consensus::ProposalJustification justification) {
  if (!block.isValid() || proposerAddress.empty() ||
      !proposerPublicKey.isValid() || round == 0 || proposedAt <= 0 ||
      signatureBundle.empty()) {
    throw std::invalid_argument(
        "SignedBlockProposalMessage::fromSignatureBundle: invalid inputs.");
  }

  return SignedBlockProposalMessage(
      proposerAddress, proposerPublicKey, block.index(), round, block.hash(),
      block.encode(), proposedAt, std::move(signatureBundle),
      std::move(justification));
}

// static
SignedBlockProposalMessage SignedBlockProposalMessage::sign(
    const core::Block &block, const std::string &proposerAddress,
    const crypto::PublicKey &proposerPublicKey,
    const crypto::PrivateKey &proposerPrivateKey, std::uint64_t round,
    std::int64_t proposedAt, const crypto::SignatureProvider &provider,
    const consensus::ProposalJustification &justification) {
  if (!block.isValid() || proposerAddress.empty() ||
      !proposerPublicKey.isValid() || round == 0 || proposedAt <= 0) {
    throw std::invalid_argument(
        "SignedBlockProposalMessage::sign: invalid inputs.");
  }

  const std::string blockBytes = block.encode();
  const crypto::Hash256 blockHash = block.hash();

  const std::string payload =
      buildSigningPayload(proposerAddress, proposerPublicKey, blockHash,
                          block.index(), round, proposedAt, justification);

  const crypto::SignatureBundle bundle =
      crypto::SignatureBundle::createSignature(
          payload, proposerPublicKey, proposerPrivateKey, provider,
          crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);

  return SignedBlockProposalMessage(
      proposerAddress, proposerPublicKey, block.index(), round, blockHash,
      std::move(blockBytes), proposedAt, std::move(bundle), justification);
}

} // namespace nodo::node
