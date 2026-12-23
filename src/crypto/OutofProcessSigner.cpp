#include "crypto/OutofProcessSigner.hpp"

#include "consensus/SignedProposalHeader.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SigningDomain.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "serialization/ObjectCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <blst.h>

#include <array>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::crypto {

namespace {

constexpr std::size_t BLS_PRIVATE_KEY_SIZE = 32;
constexpr std::size_t BLS_PUBLIC_KEY_SIZE = 48;

PublicKey publicKeyFromBlsPrivateKey(
    const PrivateKey& privateKey
) {
    const SecureBuffer& privateBytes = privateKey.keyBytesForSigningOnly();
    if (privateKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        privateBytes.size() != BLS_PRIVATE_KEY_SIZE) {
        throw std::invalid_argument("Out-of-process signer requires a BLS12-381 private key.");
    }

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    blst_scalar_from_bendian(&scalar, privateBytes.data());

    if (!blst_sk_check(&scalar)) {
        throw std::invalid_argument("Out-of-process signer private key is not a valid BLS scalar.");
    }

    blst_p1 publicPoint;
    blst_sk_to_pk_in_g1(&publicPoint, &scalar);

    std::array<unsigned char, BLS_PUBLIC_KEY_SIZE> publicBytes = {};
    blst_p1_compress(publicBytes.data(), &publicPoint);

    return PublicKey(
        CryptoAlgorithm::BLS12_381,
        hexEncode(publicBytes.data(), publicBytes.size())
    );
}

} // namespace

std::string ValidatorVoteRequest::signingPayload(const PublicKey& key) const {
    if (key.algorithm() != CryptoAlgorithm::BLS12_381 ||
        blockHash.has_value() != previousHash.has_value() ||
        (blockHash && (blockHash->isZero() || previousHash->isZero()))) {
        throw std::invalid_argument("Invalid vote key or target.");
    }
    return consensus::ValidatorVoteRecord::buildSigningPayload(
        AddressDerivation::deriveFromPublicKey(key).value(), key,
        height, blockHash, previousHash, round, decision,
        consensus::VoteReason::forDecision(decision, !blockHash), createdAt);
}

OutofProcessSigner::OutofProcessSigner(
    const std::string& keyId,
    const std::string& encryptedKeyEnvelope,
    std::string_view password,
    std::filesystem::path stateFile,
    bool inMemoryTestMode,
    std::optional<SigningNetwork> network
) : m_keyId(keyId),
    m_stateFile(std::move(stateFile)) {
    if (m_stateFile.empty() && !inMemoryTestMode) {
        throw std::invalid_argument("OutofProcessSigner requires a persistent state file for real use.");
    }

    if (!decryptKey(encryptedKeyEnvelope, password)) {
        throw std::runtime_error("Failed to decrypt validator private key: incorrect password or corrupted key envelope");
    }

    m_validatorPublicKey =
        publicKeyFromBlsPrivateKey(m_privateKey);
    m_validatorAddress =
        AddressDerivation::deriveFromPublicKey(m_validatorPublicKey).value();

    m_guard = std::make_unique<SigningGuard>(m_stateFile, m_validatorPublicKey,
                                             std::move(network));
}

bool OutofProcessSigner::decryptKey(const std::string& envelope, std::string_view password) {
    // The envelope holds the key's hex text; it is decoded inside secure
    // memory and the decrypted text is wiped on return.
    const SecureBuffer decryptedHex =
        KeyEncryptionService::decrypt(m_keyId, envelope, password);
    if (decryptedHex.empty()) {
        return false;
    }
    m_privateKey = PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, decryptedHex.view());
    return !m_privateKey.keyBytesForSigningOnly().empty();
}

bool OutofProcessSigner::signGuarded(
    const SigningRequest& request, const std::string& payload, SigningDomain domain,
    SignatureBundle& signatureOut) {
    // The guard writes the new watermark before the signature leaves.
    signatureOut = m_guard->authorize(request, [&] {
        const Bls12381SignatureProvider provider;
        auto bundle = SignatureBundle::createSignature(
            payload, m_validatorPublicKey, m_privateKey, provider, domain);
        if (bundle.signatures().size() != 1 ||
            !provider.verify(payload, bundle.signatures().front()).success()) {
            throw std::runtime_error("External signature failed its own check.");
        }
        return bundle;
    });
    return true;
}

bool OutofProcessSigner::signBlockProposal(
    const consensus::SignedProposalHeader& proposal, SignatureBundle& signatureOut) {
    const bool alreadySigned = !proposal.signature.empty();
    signatureOut = {};
    try {
        if (alreadySigned || !proposal.hasValidSigningFields() ||
            proposal.proposerAddress != m_validatorAddress) {
            return false;
        }
        const auto payload = proposal.signingPayload();
        constexpr auto domain = SigningDomain::VALIDATOR_BLOCK_PROPOSAL;
        return signGuarded({SigningStep::PROPOSAL, proposal.header.height, proposal.round,
                            proposal.header.blockId(), signingDigest(domain, payload),
                            proposal.genesisId},
                           payload, domain, signatureOut);
    } catch (const std::exception&) {
        signatureOut = {};
        return false;
    }
}

bool OutofProcessSigner::signVote(
    const ValidatorVoteRequest& vote, SignatureBundle& signatureOut) {
    signatureOut = {};
    try {
        const auto payload = vote.signingPayload(m_validatorPublicKey);
        constexpr auto domain = SigningDomain::VALIDATOR_VOTE;
        const auto step = vote.decision == consensus::ValidatorVoteDecision::PREVOTE
                              ? SigningStep::PREVOTE
                              : vote.decision == consensus::ValidatorVoteDecision::PRECOMMIT
                                    ? SigningStep::PRECOMMIT
                                    : throw std::invalid_argument("A vote requires a step.");
        return signGuarded({step, vote.height, vote.round, vote.blockHash,
                            signingDigest(domain, payload), std::nullopt},
                           payload, domain, signatureOut);
    } catch (const std::exception&) {
        signatureOut = {};
        return false;
    }
}

const std::string& OutofProcessSigner::validatorAddress() const {
    return m_validatorAddress;
}

const PublicKey& OutofProcessSigner::validatorPublicKey() const {
    return m_validatorPublicKey;
}

SigningGuard& OutofProcessSigner::guard() { return *m_guard; }

} // namespace nodo::crypto
