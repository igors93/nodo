#include "core/ValidatorBlockProposalSignature.hpp"

#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {

namespace {

bool isSafeAddress(
    const std::string& value
) {
    if (value.empty()) {
        return false;
    }

    for (const char character : value) {
        if (character == ';' ||
            character == '{' ||
            character == '}' ||
            character == '\n' ||
            character == '\r' ||
            character == '\t') {
            return false;
        }
    }

    return true;
}

} // namespace

ValidatorBlockProposalSignature::ValidatorBlockProposalSignature()
    : m_validatorAddress(""),
      m_validatorPublicKey(),
      m_signatureBundle(),
      m_signedBlockHash(),
      m_signedBlockIndex(0),
      m_signedPreviousHash(),
      m_signedChainSizeBeforeProposal(0),
      m_signedExpectedPreviousHash(),
      m_proposedAt(0) {}

ValidatorBlockProposalSignature::ValidatorBlockProposalSignature(
    std::string validatorAddress,
    crypto::PublicKey validatorPublicKey,
    crypto::SignatureBundle signatureBundle,
    crypto::Hash256 signedBlockHash,
    std::uint64_t signedBlockIndex,
    crypto::Hash256 signedPreviousHash,
    std::uint64_t signedChainSizeBeforeProposal,
    crypto::Hash256 signedExpectedPreviousHash,
    std::int64_t proposedAt
)
    : m_validatorAddress(std::move(validatorAddress)),
      m_validatorPublicKey(std::move(validatorPublicKey)),
      m_signatureBundle(std::move(signatureBundle)),
      m_signedBlockHash(signedBlockHash),
      m_signedBlockIndex(signedBlockIndex),
      m_signedPreviousHash(signedPreviousHash),
      m_signedChainSizeBeforeProposal(signedChainSizeBeforeProposal),
      m_signedExpectedPreviousHash(signedExpectedPreviousHash),
      m_proposedAt(proposedAt) {}

const std::string& ValidatorBlockProposalSignature::validatorAddress() const {
    return m_validatorAddress;
}

const crypto::PublicKey& ValidatorBlockProposalSignature::validatorPublicKey() const {
    return m_validatorPublicKey;
}

const crypto::SignatureBundle& ValidatorBlockProposalSignature::signatureBundle() const {
    return m_signatureBundle;
}

const crypto::Hash256& ValidatorBlockProposalSignature::signedBlockHash() const {
    return m_signedBlockHash;
}

std::uint64_t ValidatorBlockProposalSignature::signedBlockIndex() const {
    return m_signedBlockIndex;
}

const crypto::Hash256& ValidatorBlockProposalSignature::signedPreviousHash() const {
    return m_signedPreviousHash;
}

std::uint64_t ValidatorBlockProposalSignature::signedChainSizeBeforeProposal() const {
    return m_signedChainSizeBeforeProposal;
}

const crypto::Hash256& ValidatorBlockProposalSignature::signedExpectedPreviousHash() const {
    return m_signedExpectedPreviousHash;
}

std::int64_t ValidatorBlockProposalSignature::proposedAt() const {
    return m_proposedAt;
}

std::string ValidatorBlockProposalSignature::signingPayload(
    const ProtectionBlockProposal& proposal
) const {
    return buildSigningPayload(
        proposal,
        m_validatorAddress,
        m_validatorPublicKey,
        m_proposedAt
    );
}

bool ValidatorBlockProposalSignature::matchesProposal(
    const ProtectionBlockProposal& proposal
) const {
    if (m_signedBlockHash != proposal.block().hash()) {
        return false;
    }

    if (m_signedBlockIndex != proposal.block().index()) {
        return false;
    }

    if (m_signedPreviousHash != proposal.block().previousHash()) {
        return false;
    }

    if (m_signedChainSizeBeforeProposal != proposal.chainSizeBeforeProposal()) {
        return false;
    }

    if (m_signedExpectedPreviousHash != proposal.expectedPreviousHash()) {
        return false;
    }

    return true;
}

bool ValidatorBlockProposalSignature::isStructurallyValid(
    const crypto::CryptoPolicy& policy
) const {
    if (!isSafeAddress(m_validatorAddress)) {
        return false;
    }

    if (!m_validatorPublicKey.isValid()) {
        return false;
    }

    if (m_signatureBundle.empty()) {
        return false;
    }

    if (!m_signatureBundle.isValidForPolicy(
            policy,
            crypto::SecurityContext::VALIDATOR_OPERATION
        )) {
        return false;
    }

    if (m_signedBlockHash.isZero() ||
        m_signedPreviousHash.isZero() ||
        m_signedExpectedPreviousHash.isZero()) {
        return false;
    }

    if (m_proposedAt <= 0) {
        return false;
    }

    return true;
}

bool ValidatorBlockProposalSignature::verifyForProposal(
    const ProtectionBlockProposal& proposal,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) const {
    if (!matchesProposal(proposal)) {
        return false;
    }

    if (!isStructurallyValid(policy)) {
        return false;
    }

    /*
     * Provider verification is intentionally separate from structural policy
     * validation. A signature that looks allowed by policy must still verify
     * against the exact proposal payload.
     */
    return m_signatureBundle.verifyForPolicy(
        signingPayload(proposal),
        policy,
        crypto::SecurityContext::VALIDATOR_OPERATION,
        provider
    );
}

std::string ValidatorBlockProposalSignature::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::BLOCK_PROPOSAL_SIGNATURE);
    serialization::writeAccount(writer, m_validatorAddress);
    serialization::writePublicKey(writer, m_validatorPublicKey);
    writer.writeHash(m_signedBlockHash);
    writer.writeUInt64(m_signedBlockIndex);
    writer.writeHash(m_signedPreviousHash);
    writer.writeUInt64(m_signedChainSizeBeforeProposal);
    writer.writeHash(m_signedExpectedPreviousHash);
    writer.writeInt64(m_proposedAt);
    writer.writeString(m_signatureBundle.encode());
    return writer.byteString();
}

std::string ValidatorBlockProposalSignature::buildSigningPayload(
    const ProtectionBlockProposal& proposal,
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey,
    std::int64_t proposedAt
) {
    if (!isSafeAddress(validatorAddress)) {
        throw std::invalid_argument("Validator address is unsafe for proposal signing.");
    }

    if (!validatorPublicKey.isValid()) {
        throw std::invalid_argument("Validator public key is invalid.");
    }

    if (proposedAt <= 0) {
        throw std::invalid_argument("Proposal signature timestamp must be positive.");
    }

    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::BLOCK_PROPOSAL_SIGNATURE);
    serialization::writeAccount(writer, validatorAddress);
    serialization::writePublicKey(writer, validatorPublicKey);
    writer.writeUInt64(proposal.block().index());
    writer.writeHash(proposal.block().hash());
    writer.writeHash(proposal.block().previousHash());
    writer.writeUInt64(proposal.chainSizeBeforeProposal());
    writer.writeHash(proposal.expectedPreviousHash());
    const std::vector<LedgerRecord>& records =
        proposal.ledgerBuildResult().records();
    writer.writeUInt32(static_cast<std::uint32_t>(records.size()));
    for (const LedgerRecord& record : records) {
        writer.writeHash(record.id());
    }
    writer.writeInt64(proposedAt);
    return writer.byteString();
}

ValidatorBlockProposalSignature ValidatorBlockProposalSignature::createSignature(
    const ProtectionBlockProposal& proposal,
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey,
    const crypto::PrivateKey& validatorPrivateKey,
    std::int64_t proposedAt,
    const crypto::SignatureProvider& provider
) {
    const std::string payload =
        buildSigningPayload(
            proposal,
            validatorAddress,
            validatorPublicKey,
            proposedAt
        );

    crypto::SignatureBundle signatureBundle =
        crypto::SignatureBundle::createSignature(
            payload,
            validatorPublicKey,
            validatorPrivateKey,
            provider,
            crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL
        );

    ValidatorBlockProposalSignature signature(
        validatorAddress,
        validatorPublicKey,
        signatureBundle,
        proposal.block().hash(),
        proposal.block().index(),
        proposal.block().previousHash(),
        proposal.chainSizeBeforeProposal(),
        proposal.expectedPreviousHash(),
        proposedAt
    );

    if (!signature.matchesProposal(proposal)) {
        throw std::logic_error("Created proposal signature does not match proposal.");
    }

    return signature;
}

SignedProtectionBlockProposal::SignedProtectionBlockProposal(
    ProtectionBlockProposal proposal,
    ValidatorBlockProposalSignature proposalSignature
)
    : m_proposal(std::move(proposal)),
      m_proposalSignature(std::move(proposalSignature)) {}

const ProtectionBlockProposal& SignedProtectionBlockProposal::proposal() const {
    return m_proposal;
}

const ValidatorBlockProposalSignature& SignedProtectionBlockProposal::proposalSignature() const {
    return m_proposalSignature;
}

bool SignedProtectionBlockProposal::isValidForBlockchain(
    const Blockchain& blockchain,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) const {
    if (!m_proposal.isValidForBlockchain(blockchain)) {
        return false;
    }

    return m_proposalSignature.verifyForProposal(
        m_proposal,
        policy,
        provider
    );
}

void SignedProtectionBlockProposal::appendToBlockchain(
    Blockchain& blockchain,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) const {
    if (!isValidForBlockchain(blockchain, policy, provider)) {
        throw std::invalid_argument("Invalid signed protection block proposal rejected.");
    }

    m_proposal.appendToBlockchain(blockchain);
}

std::string SignedProtectionBlockProposal::serialize() const {
    std::ostringstream oss;

    oss << "SignedProtectionBlockProposal{"
        << "proposal=" << m_proposal.serialize()
        << ";proposer=" << m_proposalSignature.validatorAddress()
        << "}";

    return oss.str();
}

SignedProtectionBlockProposal ValidatorBlockProposalSigner::signProposal(
    const ProtectionBlockProposal& proposal,
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey,
    const crypto::PrivateKey& validatorPrivateKey,
    std::int64_t proposedAt,
    const crypto::SignatureProvider& provider
) {
    ValidatorBlockProposalSignature signature =
        ValidatorBlockProposalSignature::createSignature(
            proposal,
            validatorAddress,
            validatorPublicKey,
            validatorPrivateKey,
            proposedAt,
            provider
        );

    return SignedProtectionBlockProposal(
        proposal,
        signature
    );
}

} // namespace nodo::core
