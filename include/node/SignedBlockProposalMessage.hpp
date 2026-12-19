#ifndef NODO_NODE_SIGNED_BLOCK_PROPOSAL_MESSAGE_HPP
#define NODO_NODE_SIGNED_BLOCK_PROPOSAL_MESSAGE_HPP

#include "consensus/ProposalJustification.hpp"
#include "consensus/SignedProposalHeader.hpp"
#include "core/Block.hpp"

namespace nodo::node {

class SignedBlockProposalMessage {
public:
  const consensus::SignedProposalHeader &signedHeader() const;
  const core::Block &block() const;
  const std::string &proposerAddress() const;
  const crypto::PublicKey &proposerPublicKey() const;
  std::uint64_t blockIndex() const;
  std::uint64_t round() const;
  const crypto::Hash256 &blockHash() const;
  std::string blockBytes() const;
  std::int64_t proposedAt() const;
  const crypto::SignatureBundle &signatureBundle() const;
  const consensus::ProposalJustification &justification() const;

  bool isValid() const;
  bool verify(const std::string &expectedProposer,
              const core::ValidatorRegistry &validatorRegistry,
              const crypto::CryptoPolicy &policy,
              const crypto::SignatureProvider &provider) const;
  // For consensus after it has separately authenticated the fixed header.
  bool verifyAttachedPrevote(const core::ValidatorRegistry &validatorRegistry,
                             const crypto::CryptoPolicy &policy,
                             const crypto::SignatureProvider &provider) const;

  std::string encode() const;
  static consensus::SignedProposalHeader decodeHeader(std::string_view bytes);
  // Checks the block and QC commitments. verify() authenticates the
  // proposer and verifies any PREVOTE certificate for this exact block.
  static SignedBlockProposalMessage decode(std::string_view bytes);

  static consensus::SignedProposalHeader makeHeader(
      const core::Block &block, const std::string &proposerAddress,
      std::uint64_t round, std::int64_t proposedAt,
      const crypto::Hash256 &genesisId,
      const consensus::ProposalJustification &justification);

  static SignedBlockProposalMessage fromSignatureBundle(
      const core::Block &block, const std::string &proposerAddress,
      const crypto::PublicKey &proposerPublicKey, std::uint64_t round,
      std::int64_t proposedAt, crypto::SignatureBundle signatureBundle,
      const crypto::Hash256 &genesisId,
      consensus::ProposalJustification justification =
          consensus::ProposalJustification::none());

  static SignedBlockProposalMessage
  sign(const core::Block &block, const std::string &proposerAddress,
       const crypto::PublicKey &proposerPublicKey,
       const crypto::PrivateKey &proposerPrivateKey, std::uint64_t round,
       std::int64_t proposedAt, const crypto::SignatureProvider &provider,
       const crypto::Hash256 &genesisId,
       const consensus::ProposalJustification &justification =
           consensus::ProposalJustification::none());

private:
  SignedBlockProposalMessage(consensus::SignedProposalHeader header,
                             core::Block block,
                             consensus::ProposalJustification justification);

  consensus::SignedProposalHeader m_header;
  core::Block m_block;
  consensus::ProposalJustification m_justification;
};

} // namespace nodo::node

#endif
