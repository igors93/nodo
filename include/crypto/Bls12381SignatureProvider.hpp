#ifndef NODO_CRYPTO_BLS12381_SIGNATURE_PROVIDER_HPP
#define NODO_CRYPTO_BLS12381_SIGNATURE_PROVIDER_HPP

#include "crypto/KeyPair.hpp"
#include "crypto/SignatureProvider.hpp"

#include <string>
#include <vector>

namespace nodo::crypto {

class Bls12381SignatureProvider final : public SignatureProvider {
public:
    CryptoAlgorithm algorithm() const override;

    Signature sign(
        const std::string& message,
        const PublicKey& publicKey,
        const PrivateKey& privateKey,
        SigningDomain domain
    ) const override;

    SignatureVerificationResult verify(
        const std::string& message,
        const Signature& signature
    ) const override;

    bool supportsAggregateSignatures() const override;

    std::string aggregateVoteSignatures(
        const std::vector<Signature>& signatures,
        const std::vector<std::string>& proofsOfPossession
    ) const override;

    std::string aggregateVoteSignaturesVerified(
        const std::vector<Signature>& signatures,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners
    ) const override;

    SignatureVerificationResult verifyAggregate(
        const std::vector<std::string>& messages,
        const std::vector<PublicKey>& publicKeys,
        const std::vector<std::string>& proofsOfPossession,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    ) const override;

    SignatureVerificationResult verifyAggregateVerified(
        const std::vector<std::string>& messages,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    ) const override;

    static KeyPair generateKeyPair();

    static KeyPair deriveKeyPairFromSeed(
        const std::string& seed
    );

    static bool isValidPublicKeyMaterial(
        const std::string& keyMaterial
    );

    static bool isValidPrivateKeyMaterial(
        const PrivateKey& privateKey
    );

    // Derives the compressed G1 public key; the scalar is wiped before return.
    static PublicKey publicKeyFromPrivateKey(
        const PrivateKey& privateKey
    );

    static bool isValidSignatureMaterial(
        const std::string& signatureHex
    );

    // Hex-encoded 96-byte G2 proof over the canonical compressed G1 key.
    // This proof uses a dedicated DST, independent of transaction/vote signing.
    static std::string createProofOfPossession(
        const PublicKey& publicKey, const PrivateKey& privateKey);
    static bool verifyProofOfPossession(
        const PublicKey& publicKey, const std::string& proofHex);

    static std::string aggregateSignatureHex(
        const std::vector<Signature>& signatures,
        const std::vector<std::string>& proofsOfPossession
    );

    static std::string aggregateSignatureHexVerified(
        const std::vector<Signature>& signatures,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners
    );

    static Signature aggregateSignatures(
        const std::vector<Signature>& signatures,
        const std::vector<std::string>& proofsOfPossession
    );

    static SignatureVerificationResult verifyAggregateSignature(
        const std::string& message,
        const std::vector<PublicKey>& publicKeys,
        const std::vector<std::string>& proofsOfPossession,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    );

    static SignatureVerificationResult verifyAggregateSignatureForMessages(
        const std::vector<std::string>& messages,
        const std::vector<PublicKey>& publicKeys,
        const std::vector<std::string>& proofsOfPossession,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    );

    static SignatureVerificationResult verifyAggregateSignatureVerified(
        const std::vector<std::string>& messages,
        const std::vector<VerifiedBlsPublicKey>& verifiedSigners,
        const std::string& aggregateSignatureHex,
        SigningDomain domain
    );
};

} // namespace nodo::crypto

#endif
