#ifndef NODO_CRYPTO_SIGNATURE_PROVIDER_HPP
#define NODO_CRYPTO_SIGNATURE_PROVIDER_HPP

#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureVerificationResult.hpp"
#include "crypto/SigningDomain.hpp"

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace nodo::crypto {

class Bls12381SignatureProvider;

/*
 * VerifiedBlsPublicKey is an immutable witness that a BLS12-381 public key
 * passed canonical Proof-of-Possession (PoP) verification under BLS_POP_DST.
 *
 * Its constructor is private so callers cannot forge a witness without passing
 * Bls12381SignatureProvider::verifyProofOfPossession.
 */
class VerifiedBlsPublicKey {
public:
    static std::optional<VerifiedBlsPublicKey> tryVerify(
        const PublicKey& publicKey,
        const std::string& proofOfPossessionHex
    );

    const PublicKey& publicKey() const { return m_publicKey; }
    const std::string& proofOfPossession() const { return m_proofOfPossession; }

private:
    friend class Bls12381SignatureProvider;

    VerifiedBlsPublicKey(PublicKey publicKey, std::string proofOfPossession)
        : m_publicKey(std::move(publicKey)),
          m_proofOfPossession(std::move(proofOfPossession)) {}

    PublicKey m_publicKey;
    std::string m_proofOfPossession;
};

/*
 * SignatureProvider is the official boundary for signing and verification.
 *
 * In simple terms:
 * Blockchain code should not know the mathematical details of Ed25519,
 * ECDSA, ML-DSA, or future algorithms. It should ask a provider:
 *
 * - sign this message;
 * - verify this signature.
 *
 * Current providers:
 * - Ed25519 through OpenSSL for user transaction signatures.
 * - BLS12-381 through blst for validator votes and block proposals.
 */
class SignatureProvider {
public:
    virtual ~SignatureProvider() = default;

    virtual CryptoAlgorithm algorithm() const = 0;

    virtual Signature sign(
        const std::string& message,
        const PublicKey& publicKey,
        const PrivateKey& privateKey,
        std::int64_t timestamp,
        SigningDomain domain
    ) const = 0;

    virtual SignatureVerificationResult verify(
        const std::string& message,
        const Signature& signature
    ) const = 0;

    virtual bool supportsAggregateSignatures() const {
        return false;
    }

    virtual std::string aggregateVoteSignatures(
        const std::vector<Signature>& signatures,
        const std::vector<std::string>& proofsOfPossession
    ) const {
        (void)signatures;
        (void)proofsOfPossession;
        throw std::logic_error(
            "Aggregate signatures are not supported by this signature provider."
        );
    }

    virtual std::string aggregateVoteSignaturesVerified(
        const std::vector<Signature>& signatures,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners
    ) const {
        (void)signatures;
        (void)verifiedSigners;
        throw std::logic_error(
            "Aggregate signatures are not supported by this signature provider."
        );
    }

    virtual SignatureVerificationResult verifyAggregate(
        const std::vector<std::string>& messages,
        const std::vector<PublicKey>& publicKeys,
        const std::vector<std::string>& proofsOfPossession,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    ) const {
        (void)messages;
        (void)publicKeys;
        (void)proofsOfPossession;
        (void)aggregateSignatureHex;
        (void)domain;
        return SignatureVerificationResult::invalid(
            "Aggregate signatures are not supported by this signature provider."
        );
    }

    virtual SignatureVerificationResult verifyAggregateVerified(
        const std::vector<std::string>& messages,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    ) const {
        (void)messages;
        (void)verifiedSigners;
        (void)aggregateSignatureHex;
        (void)domain;
        return SignatureVerificationResult::invalid(
            "Aggregate signatures are not supported by this signature provider."
        );
    }
};

} // namespace nodo::crypto

#endif
