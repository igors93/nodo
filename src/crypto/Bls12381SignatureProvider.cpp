#include "crypto/Bls12381SignatureProvider.hpp"

#include "crypto/Hex.hpp"
#include "crypto/SigningDomain.hpp"
#include "crypto/SecureMemory.hpp"

#include <blst.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::crypto {

namespace {

constexpr std::size_t BLS_PRIVATE_KEY_SIZE = 32;
constexpr std::size_t BLS_PUBLIC_KEY_SIZE = 48;
constexpr std::size_t BLS_SIGNATURE_SIZE = 96;
constexpr char BLS_POP_DST[] =
    "NODO_BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_V1";
constexpr char BLS_SEED_PREFIX[] = "NODO_BLS12381_TEST_KEY_SEED_V1|";

std::vector<unsigned char> requireHexBytes(
    const std::string& hex,
    std::size_t expectedSize,
    const std::string& label
) {
    if (!hasHexByteSize(hex, expectedSize)) {
        throw std::invalid_argument(label + " has invalid hex size.");
    }

    return hexDecode(hex);
}

// The exact bytes a key signs: the 32-byte domain digest of the payload.
std::string bindMessage(
    const std::string& message,
    SigningDomain domain
) {
    const Hash256 digest = signingDigest(domain, message);
    return std::string(digest.bytes().begin(), digest.bytes().end());
}

std::string blsDst(
    SigningDomain domain
) {
    if (domain == SigningDomain::UNKNOWN) {
        throw std::invalid_argument("BLS domain cannot be UNKNOWN.");
    }

    return "NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_"
        + signingDomainToString(domain);
}

const SecureBuffer& requirePrivateKeyBytes(
    const PrivateKey& privateKey
) {
    const SecureBuffer& bytes = privateKey.keyBytesForSigningOnly();
    if (bytes.size() != BLS_PRIVATE_KEY_SIZE) {
        throw std::invalid_argument("BLS private key has invalid size.");
    }
    return bytes;
}

// Writes into a caller-owned scalar so the caller's ScopedWipe covers every
// copy; returning the scalar by value could leave an unwiped temporary.
void scalarFromPrivateKey(
    const SecureBuffer& privateBytes,
    blst_scalar& scalar
) {
    blst_scalar_from_bendian(&scalar, privateBytes.data());

    if (!blst_sk_check(&scalar)) {
        throw std::invalid_argument("BLS12-381 private key is invalid.");
    }
}

std::string publicKeyFromScalar(
    const blst_scalar& scalar
) {
    blst_p1 publicPoint;
    blst_sk_to_pk_in_g1(&publicPoint, &scalar);

    std::array<unsigned char, BLS_PUBLIC_KEY_SIZE> output = {};
    blst_p1_compress(output.data(), &publicPoint);

    return hexEncode(output.data(), output.size());
}

SecureBuffer randomIkm() {
    SecureBuffer ikm(BLS_PRIVATE_KEY_SIZE);

    if (RAND_bytes(ikm.data(), static_cast<int>(ikm.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed for BLS key generation.");
    }

    return ikm;
}

SecureBuffer seedToIkm(
    const std::string& seed
) {
    if (seed.empty()) {
        throw std::invalid_argument("BLS deterministic seed cannot be empty.");
    }

    // SHA-256("NODO_BLS12381_TEST_KEY_SEED_V1|" || seed) under the original
    // C-string semantics, hashed in parts straight into secure memory.
    return secureSha256({BLS_SEED_PREFIX, cStringPrefix(seed)});
}

KeyPair keyPairFromIkm(
    const SecureBuffer& ikm
) {
    static constexpr unsigned char kInfo[] =
        "NODO_BLS12381_KEYGEN_V1";

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    blst_keygen(
        &scalar,
        ikm.data(),
        ikm.size(),
        kInfo,
        sizeof(kInfo) - 1U
    );

    if (!blst_sk_check(&scalar)) {
        throw std::runtime_error("blst generated an invalid BLS private key.");
    }

    SecureBuffer privateBytes(BLS_PRIVATE_KEY_SIZE);
    blst_bendian_from_scalar(privateBytes.data(), &scalar);

    PublicKey publicKey(
        CryptoAlgorithm::BLS12_381,
        publicKeyFromScalar(scalar)
    );

    return KeyPair(
        std::move(publicKey),
        PrivateKey(
            CryptoAlgorithm::BLS12_381,
            std::move(privateBytes)
        )
    );
}

} // namespace

std::optional<VerifiedBlsPublicKey> VerifiedBlsPublicKey::tryVerify(
    const PublicKey& publicKey,
    const std::string& proofOfPossessionHex
) {
    if (!Bls12381SignatureProvider::verifyProofOfPossession(
            publicKey, proofOfPossessionHex)) {
        return std::nullopt;
    }
    return VerifiedBlsPublicKey(publicKey, proofOfPossessionHex);
}

CryptoAlgorithm Bls12381SignatureProvider::algorithm() const {
    return CryptoAlgorithm::BLS12_381;
}

Signature Bls12381SignatureProvider::sign(
    const std::string& message,
    const PublicKey& publicKey,
    const PrivateKey& privateKey,
    SigningDomain domain
) const {
    if (message.empty()) {
        throw std::invalid_argument("BLS signature message cannot be empty.");
    }

    if (domain == SigningDomain::UNKNOWN) {
        throw std::invalid_argument("BLS signature domain cannot be UNKNOWN.");
    }

    if (publicKey.algorithm() != algorithm() ||
        privateKey.algorithm() != algorithm()) {
        throw std::invalid_argument("BLS signature requires BLS12-381 keys.");
    }

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    scalarFromPrivateKey(requirePrivateKeyBytes(privateKey), scalar);

    if (publicKey.keyMaterial() != publicKeyFromScalar(scalar)) {
        throw std::invalid_argument("BLS public key does not match private key.");
    }

    const std::string canonicalMessage =
        bindMessage(message, domain);
    const std::string dst =
        blsDst(domain);

    blst_p2 hashPoint;
    blst_hash_to_g2(
        &hashPoint,
        reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
        canonicalMessage.size(),
        reinterpret_cast<const unsigned char*>(dst.data()),
        dst.size(),
        nullptr,
        0
    );

    blst_p2 signaturePoint;
    blst_sign_pk_in_g1(&signaturePoint, &hashPoint, &scalar);

    std::array<unsigned char, BLS_SIGNATURE_SIZE> signatureBytes = {};
    blst_p2_compress(signatureBytes.data(), &signaturePoint);

    return Signature(
        CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
        domain,
        algorithm(),
        publicKey,
        hexEncode(signatureBytes.data(), signatureBytes.size())
    );
}

SignatureVerificationResult Bls12381SignatureProvider::verify(
    const std::string& message,
    const Signature& signature
) const {
    if (message.empty()) {
        return SignatureVerificationResult::invalid("Message is empty.");
    }

    if (!signature.isValid()) {
        return SignatureVerificationResult::invalid("Signature is structurally invalid.");
    }

    if (signature.algorithm() != algorithm() ||
        signature.publicKey().algorithm() != algorithm()) {
        return SignatureVerificationResult::invalid("Signature is not BLS12-381.");
    }

    try {
        const std::vector<unsigned char> publicBytes =
            requireHexBytes(
                signature.publicKey().keyMaterial(),
                BLS_PUBLIC_KEY_SIZE,
                "BLS public key"
            );
        if (hexEncode(publicBytes) != signature.publicKey().keyMaterial()) {
            return SignatureVerificationResult::invalid("BLS public key hex is not canonical.");
        }

        const std::vector<unsigned char> signatureBytes =
            requireHexBytes(
                signature.signatureHex(),
                BLS_SIGNATURE_SIZE,
                "BLS signature"
            );
        if (hexEncode(signatureBytes) != signature.signatureHex()) {
            return SignatureVerificationResult::invalid("BLS signature hex is not canonical.");
        }

        blst_p1_affine publicKey;
        if (blst_p1_uncompress(&publicKey, publicBytes.data()) != BLST_SUCCESS ||
            !blst_p1_affine_in_g1(&publicKey) ||
            blst_p1_affine_is_inf(&publicKey)) {
            return SignatureVerificationResult::invalid("BLS public key is invalid.");
        }

        blst_p2_affine signaturePoint;
        if (blst_p2_uncompress(&signaturePoint, signatureBytes.data()) != BLST_SUCCESS ||
            !blst_p2_affine_in_g2(&signaturePoint) ||
            blst_p2_affine_is_inf(&signaturePoint)) {
            return SignatureVerificationResult::invalid("BLS signature point is invalid.");
        }

        const std::string canonicalMessage =
            bindMessage(message, signature.domain());
        const std::string dst =
            blsDst(signature.domain());

        const BLST_ERROR result =
            blst_core_verify_pk_in_g1(
                &publicKey,
                &signaturePoint,
                true,
                reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
                canonicalMessage.size(),
                reinterpret_cast<const unsigned char*>(dst.data()),
                dst.size(),
                nullptr,
                0
            );

        if (result != BLST_SUCCESS) {
            return SignatureVerificationResult::invalid("BLS signature mismatch.");
        }
    } catch (const std::exception& error) {
        return SignatureVerificationResult::invalid(error.what());
    }

    return SignatureVerificationResult::valid();
}

bool Bls12381SignatureProvider::supportsAggregateSignatures() const {
    return true;
}

std::string Bls12381SignatureProvider::aggregateVoteSignatures(
    const std::vector<Signature>& signatures,
    const std::vector<std::string>& proofsOfPossession
) const {
    return aggregateSignatureHex(signatures, proofsOfPossession);
}

std::string Bls12381SignatureProvider::aggregateVoteSignaturesVerified(
    const std::vector<Signature>& signatures,
    const std::vector<VerifiedBlsPublicKey>& verifiedSigners
) const {
    return aggregateSignatureHexVerified(signatures, verifiedSigners);
}

SignatureVerificationResult Bls12381SignatureProvider::verifyAggregate(
    const std::vector<std::string>& messages,
    const std::vector<PublicKey>& publicKeys,
    const std::vector<std::string>& proofsOfPossession,
    const std::string& aggregateSignatureHex,
    SigningDomain domain
) const {
    return verifyAggregateSignatureForMessages(
        messages,
        publicKeys,
        proofsOfPossession,
        aggregateSignatureHex,
        domain
    );
}

SignatureVerificationResult Bls12381SignatureProvider::verifyAggregateVerified(
    const std::vector<std::string>& messages,
    const std::vector<VerifiedBlsPublicKey>& verifiedSigners,
    const std::string& aggregateSignatureHex,
    SigningDomain domain
) const {
    return verifyAggregateSignatureVerified(
        messages,
        verifiedSigners,
        aggregateSignatureHex,
        domain
    );
}

KeyPair Bls12381SignatureProvider::generateKeyPair() {
    return keyPairFromIkm(randomIkm());
}

KeyPair Bls12381SignatureProvider::deriveKeyPairFromSeed(
    const std::string& seed
) {
    return keyPairFromIkm(seedToIkm(seed));
}

bool Bls12381SignatureProvider::isValidPublicKeyMaterial(
    const std::string& keyMaterial
) {
    if (!hasHexByteSize(keyMaterial, BLS_PUBLIC_KEY_SIZE)) {
        return false;
    }

    try {
        const std::vector<unsigned char> bytes =
            hexDecode(keyMaterial);
        blst_p1_affine publicKey;
        return blst_p1_uncompress(&publicKey, bytes.data()) == BLST_SUCCESS &&
               blst_p1_affine_in_g1(&publicKey) &&
               !blst_p1_affine_is_inf(&publicKey);
    } catch (...) {
        return false;
    }
}

bool Bls12381SignatureProvider::isValidPrivateKeyMaterial(
    const PrivateKey& privateKey
) {
    if (privateKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        privateKey.keyBytesForSigningOnly().size() != BLS_PRIVATE_KEY_SIZE) {
        return false;
    }

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    try {
        scalarFromPrivateKey(privateKey.keyBytesForSigningOnly(), scalar);
        return true;
    } catch (...) {
        return false;
    }
}

PublicKey Bls12381SignatureProvider::publicKeyFromPrivateKey(
    const PrivateKey& privateKey
) {
    if (privateKey.algorithm() != CryptoAlgorithm::BLS12_381) {
        throw std::invalid_argument("BLS public key derivation requires a BLS12-381 private key.");
    }

    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    scalarFromPrivateKey(requirePrivateKeyBytes(privateKey), scalar);

    return PublicKey(
        CryptoAlgorithm::BLS12_381,
        publicKeyFromScalar(scalar)
    );
}

bool Bls12381SignatureProvider::isValidSignatureMaterial(
    const std::string& signatureHex
) {
    if (!hasHexByteSize(signatureHex, BLS_SIGNATURE_SIZE)) {
        return false;
    }

    try {
        const std::vector<unsigned char> bytes = hexDecode(signatureHex);
        if (hexEncode(bytes) != signatureHex) {
            return false;
        }
        blst_p2_affine signaturePoint;
        return blst_p2_uncompress(&signaturePoint, bytes.data()) == BLST_SUCCESS &&
               blst_p2_affine_in_g2(&signaturePoint) &&
               !blst_p2_affine_is_inf(&signaturePoint);
    } catch (...) {
        return false;
    }
}

std::string Bls12381SignatureProvider::createProofOfPossession(
    const PublicKey& publicKey, const PrivateKey& privateKey
) {
    if (publicKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        privateKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        !isValidPublicKeyMaterial(publicKey.keyMaterial())) {
        throw std::invalid_argument("BLS proof requires a valid BLS public key and private key.");
    }
    blst_scalar scalar;
    const ScopedWipe scalarWipe(scalar);
    scalarFromPrivateKey(requirePrivateKeyBytes(privateKey), scalar);
    if (publicKey.keyMaterial() != publicKeyFromScalar(scalar)) {
        throw std::invalid_argument("BLS proof public key does not match private key.");
    }
    const auto publicBytes = requireHexBytes(
        publicKey.keyMaterial(), BLS_PUBLIC_KEY_SIZE, "BLS public key");
    blst_p2 hashPoint;
    blst_hash_to_g2(&hashPoint, publicBytes.data(), publicBytes.size(),
                    reinterpret_cast<const unsigned char*>(BLS_POP_DST),
                    sizeof(BLS_POP_DST) - 1U, nullptr, 0);
    blst_p2 proofPoint;
    blst_sign_pk_in_g1(&proofPoint, &hashPoint, &scalar);
    std::array<unsigned char, BLS_SIGNATURE_SIZE> output = {};
    blst_p2_compress(output.data(), &proofPoint);
    return hexEncode(output.data(), output.size());
}

bool Bls12381SignatureProvider::verifyProofOfPossession(
    const PublicKey& publicKey, const std::string& proofHex
) {
    if (publicKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
        !isValidPublicKeyMaterial(publicKey.keyMaterial()) ||
        !hasHexByteSize(proofHex, BLS_SIGNATURE_SIZE)) {
        return false;
    }
    try {
        const auto publicBytes = hexDecode(publicKey.keyMaterial());
        const auto proofBytes = hexDecode(proofHex);
        if (hexEncode(publicBytes) != publicKey.keyMaterial() ||
            hexEncode(proofBytes) != proofHex) {
            return false;
        }
        blst_p1_affine publicPoint;
        blst_p2_affine proofPoint;
        if (blst_p1_uncompress(&publicPoint, publicBytes.data()) != BLST_SUCCESS ||
            !blst_p1_affine_in_g1(&publicPoint) ||
            blst_p1_affine_is_inf(&publicPoint) ||
            blst_p2_uncompress(&proofPoint, proofBytes.data()) != BLST_SUCCESS ||
            !blst_p2_affine_in_g2(&proofPoint) ||
            blst_p2_affine_is_inf(&proofPoint)) {
            return false;
        }
        return blst_core_verify_pk_in_g1(
            &publicPoint, &proofPoint, true, publicBytes.data(), publicBytes.size(),
            reinterpret_cast<const unsigned char*>(BLS_POP_DST),
            sizeof(BLS_POP_DST) - 1U, nullptr, 0) == BLST_SUCCESS;
    } catch (...) {
        return false;
    }
}

std::string Bls12381SignatureProvider::aggregateSignatureHex(
    const std::vector<Signature>& signatures,
    const std::vector<std::string>& proofsOfPossession
) {
    if (signatures.empty() || signatures.size() != proofsOfPossession.size()) {
        throw std::invalid_argument("BLS aggregate signature input is invalid.");
    }

    std::vector<VerifiedBlsPublicKey> verifiedSigners;
    verifiedSigners.reserve(signatures.size());
    for (std::size_t index = 0; index < signatures.size(); ++index) {
        auto verified = VerifiedBlsPublicKey::tryVerify(
            signatures[index].publicKey(),
            proofsOfPossession[index]
        );
        if (!verified.has_value()) {
            throw std::invalid_argument(
                "BLS aggregate signature contains a key without valid proof of possession."
            );
        }
        verifiedSigners.push_back(std::move(*verified));
    }

    return aggregateSignatureHexVerified(signatures, verifiedSigners);
}

std::string Bls12381SignatureProvider::aggregateSignatureHexVerified(
    const std::vector<Signature>& signatures,
    const std::vector<VerifiedBlsPublicKey>& verifiedSigners
) {
    if (signatures.empty() || signatures.size() != verifiedSigners.size()) {
        throw std::invalid_argument("BLS aggregate signature input is invalid.");
    }

    const Signature& first = signatures.front();

    blst_p2 aggregateSigPoint;
    blst_p1 aggregatePubKeyPoint;
    bool initialized = false;
    std::set<std::string> seenKeys;

    for (std::size_t index = 0; index < signatures.size(); ++index) {
        const Signature& signature = signatures[index];
        const PublicKey& verifiedKey = verifiedSigners[index].publicKey();
        if (!signature.isValid() ||
            signature.suite() != first.suite() ||
            signature.domain() != first.domain() ||
            signature.algorithm() != CryptoAlgorithm::BLS12_381 ||
            signature.publicKey().algorithm() != CryptoAlgorithm::BLS12_381 ||
            signature.publicKey().keyMaterial() != verifiedKey.keyMaterial()) {
            throw std::invalid_argument("BLS aggregate signature contains incompatible signatures.");
        }
        if (!seenKeys.insert(verifiedKey.keyMaterial()).second) {
            throw std::invalid_argument("BLS aggregate signature repeats a signer key.");
        }

        const std::vector<unsigned char> signatureBytes =
            requireHexBytes(signature.signatureHex(), BLS_SIGNATURE_SIZE, "BLS signature");
        if (hexEncode(signatureBytes) != signature.signatureHex()) {
            throw std::invalid_argument("BLS signature hex is not canonical.");
        }

        blst_p2_affine sigAffine;
        if (blst_p2_uncompress(&sigAffine, signatureBytes.data()) != BLST_SUCCESS ||
            !blst_p2_affine_in_g2(&sigAffine) ||
            blst_p2_affine_is_inf(&sigAffine)) {
            throw std::invalid_argument("BLS aggregate signature contains an invalid signature point.");
        }

        const std::vector<unsigned char> pubKeyBytes =
            requireHexBytes(verifiedKey.keyMaterial(), BLS_PUBLIC_KEY_SIZE, "BLS public key");
        if (hexEncode(pubKeyBytes) != verifiedKey.keyMaterial()) {
            throw std::invalid_argument("BLS public key hex is not canonical.");
        }

        blst_p1_affine pubKeyAffine;
        if (blst_p1_uncompress(&pubKeyAffine, pubKeyBytes.data()) != BLST_SUCCESS ||
            !blst_p1_affine_in_g1(&pubKeyAffine) ||
            blst_p1_affine_is_inf(&pubKeyAffine)) {
            throw std::invalid_argument("BLS aggregate signature contains an invalid public key point.");
        }

        if (!initialized) {
            blst_p2_from_affine(&aggregateSigPoint, &sigAffine);
            blst_p1_from_affine(&aggregatePubKeyPoint, &pubKeyAffine);
            initialized = true;
        } else {
            blst_p2_add_or_double_affine(&aggregateSigPoint, &aggregateSigPoint, &sigAffine);
            blst_p1_add_or_double_affine(&aggregatePubKeyPoint, &aggregatePubKeyPoint, &pubKeyAffine);
        }
    }

    if (blst_p1_is_inf(&aggregatePubKeyPoint) ||
        blst_p2_is_inf(&aggregateSigPoint)) {
        throw std::invalid_argument("BLS aggregate signature is the point at infinity.");
    }

    std::array<unsigned char, BLS_SIGNATURE_SIZE> sigOutput = {};
    blst_p2_compress(sigOutput.data(), &aggregateSigPoint);
    return hexEncode(sigOutput.data(), sigOutput.size());
}

Signature Bls12381SignatureProvider::aggregateSignatures(
    const std::vector<Signature>& signatures,
    const std::vector<std::string>& proofsOfPossession
) {
    if (signatures.empty() || signatures.size() != proofsOfPossession.size()) {
        throw std::invalid_argument("BLS aggregate signature input is invalid.");
    }

    const std::string aggregateSigHex =
        aggregateSignatureHex(signatures, proofsOfPossession);
    const Signature& first = signatures.front();

    blst_p1 aggregatePubKeyPoint;
    bool initialized = false;
    for (const Signature& signature : signatures) {
        const std::vector<unsigned char> pubKeyBytes =
            requireHexBytes(signature.publicKey().keyMaterial(), BLS_PUBLIC_KEY_SIZE, "BLS public key");

        blst_p1_affine pubKeyAffine;
        if (blst_p1_uncompress(&pubKeyAffine, pubKeyBytes.data()) != BLST_SUCCESS ||
            !blst_p1_affine_in_g1(&pubKeyAffine) ||
            blst_p1_affine_is_inf(&pubKeyAffine)) {
            throw std::invalid_argument("BLS aggregate signature contains an invalid public key point.");
        }

        if (!initialized) {
            blst_p1_from_affine(&aggregatePubKeyPoint, &pubKeyAffine);
            initialized = true;
        } else {
            blst_p1_add_or_double_affine(&aggregatePubKeyPoint, &aggregatePubKeyPoint, &pubKeyAffine);
        }
    }

    if (blst_p1_is_inf(&aggregatePubKeyPoint)) {
        throw std::invalid_argument("BLS aggregate public key is the point at infinity.");
    }

    std::array<unsigned char, BLS_PUBLIC_KEY_SIZE> pubKeyOutput = {};
    blst_p1_compress(pubKeyOutput.data(), &aggregatePubKeyPoint);

    const PublicKey aggregatePublicKey(
        CryptoAlgorithm::BLS12_381,
        hexEncode(pubKeyOutput.data(), pubKeyOutput.size())
    );

    return Signature(
        first.suite(),
        first.domain(),
        CryptoAlgorithm::BLS12_381,
        aggregatePublicKey,
        aggregateSigHex
    );
}

SignatureVerificationResult Bls12381SignatureProvider::verifyAggregateSignature(
    const std::string& message,
    const std::vector<PublicKey>& publicKeys,
    const std::vector<std::string>& proofsOfPossession,
    const std::string& aggregateSignatureHex,
    SigningDomain domain
) {
    if (message.empty() || publicKeys.empty()) {
        return SignatureVerificationResult::invalid("BLS aggregate verification input is empty.");
    }

    std::vector<std::string> messages(publicKeys.size(), message);
    return verifyAggregateSignatureForMessages(
        messages,
        publicKeys,
        proofsOfPossession,
        aggregateSignatureHex,
        domain
    );
}

SignatureVerificationResult Bls12381SignatureProvider::verifyAggregateSignatureForMessages(
    const std::vector<std::string>& messages,
    const std::vector<PublicKey>& publicKeys,
    const std::vector<std::string>& proofsOfPossession,
    const std::string& aggregateSignatureHex,
    SigningDomain domain
) {
    if (messages.empty() ||
        messages.size() != publicKeys.size() ||
        publicKeys.size() != proofsOfPossession.size()) {
        return SignatureVerificationResult::invalid(
            "BLS aggregate verification input sizes are invalid."
        );
    }

    std::vector<VerifiedBlsPublicKey> verifiedSigners;
    verifiedSigners.reserve(publicKeys.size());
    for (std::size_t index = 0; index < publicKeys.size(); ++index) {
        auto verified = VerifiedBlsPublicKey::tryVerify(
            publicKeys[index],
            proofsOfPossession[index]
        );
        if (!verified.has_value()) {
            return SignatureVerificationResult::invalid(
                "BLS aggregate verification signer lacks valid proof of possession."
            );
        }
        verifiedSigners.push_back(std::move(*verified));
    }

    return verifyAggregateSignatureVerified(
        messages,
        verifiedSigners,
        aggregateSignatureHex,
        domain
    );
}

SignatureVerificationResult Bls12381SignatureProvider::verifyAggregateSignatureVerified(
    const std::vector<std::string>& messages,
    const std::vector<VerifiedBlsPublicKey>& verifiedSigners,
    const std::string& aggregateSignatureHex,
    SigningDomain domain
) {
    if (messages.empty() || messages.size() != verifiedSigners.size()) {
        return SignatureVerificationResult::invalid(
            "BLS aggregate verification input sizes are invalid."
        );
    }

    if (domain == SigningDomain::UNKNOWN) {
        return SignatureVerificationResult::invalid(
            "BLS aggregate verification domain cannot be UNKNOWN."
        );
    }

    if (!isValidSignatureMaterial(aggregateSignatureHex)) {
        return SignatureVerificationResult::invalid(
            "BLS aggregate signature material is invalid."
        );
    }

    try {
        const std::vector<unsigned char> sigBytes = hexDecode(aggregateSignatureHex);
        blst_p2_affine aggSigAffine;
        if (blst_p2_uncompress(&aggSigAffine, sigBytes.data()) != BLST_SUCCESS ||
            !blst_p2_affine_in_g2(&aggSigAffine) ||
            blst_p2_affine_is_inf(&aggSigAffine)) {
            return SignatureVerificationResult::invalid(
                "BLS aggregate signature point is invalid."
            );
        }

        std::set<std::string> seenKeys;
        std::map<std::string, blst_p1> groupedPublicKeys;

        for (std::size_t index = 0; index < messages.size(); ++index) {
            if (messages[index].empty()) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate verification message is empty."
                );
            }

            const PublicKey& publicKey = verifiedSigners[index].publicKey();
            if (publicKey.algorithm() != CryptoAlgorithm::BLS12_381 ||
                !hasHexByteSize(publicKey.keyMaterial(), BLS_PUBLIC_KEY_SIZE)) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate verification signer key is invalid."
                );
            }

            if (!seenKeys.insert(publicKey.keyMaterial()).second) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate verification repeats a signer key."
                );
            }

            const std::vector<unsigned char> pubKeyBytes =
                hexDecode(publicKey.keyMaterial());
            if (hexEncode(pubKeyBytes) != publicKey.keyMaterial()) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate verification public key hex is not canonical."
                );
            }

            blst_p1_affine pkAffine;
            if (blst_p1_uncompress(&pkAffine, pubKeyBytes.data()) != BLST_SUCCESS ||
                !blst_p1_affine_in_g1(&pkAffine) ||
                blst_p1_affine_is_inf(&pkAffine)) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate verification public key point is invalid."
                );
            }

            auto existingGroup = groupedPublicKeys.find(messages[index]);
            if (existingGroup == groupedPublicKeys.end()) {
                blst_p1 groupPoint;
                blst_p1_from_affine(&groupPoint, &pkAffine);
                groupedPublicKeys.emplace(messages[index], groupPoint);
            } else {
                blst_p1_add_or_double_affine(
                    &existingGroup->second,
                    &existingGroup->second,
                    &pkAffine
                );
            }
        }

        const std::string dst = blsDst(domain);

        if (groupedPublicKeys.size() == 1U) {
            const auto& [singleMessage, groupPk] = *groupedPublicKeys.begin();
            if (blst_p1_is_inf(&groupPk)) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate public key is the point at infinity."
                );
            }

            blst_p1_affine aggPkAffine;
            blst_p1_to_affine(&aggPkAffine, &groupPk);

            const std::string canonicalMessage = bindMessage(singleMessage, domain);
            const BLST_ERROR result = blst_core_verify_pk_in_g1(
                &aggPkAffine,
                &aggSigAffine,
                true,
                reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
                canonicalMessage.size(),
                reinterpret_cast<const unsigned char*>(dst.data()),
                dst.size(),
                nullptr,
                0
            );
            if (result != BLST_SUCCESS) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate signature mismatch."
                );
            }
            return SignatureVerificationResult::valid();
        }

        const std::size_t ctxWords =
            (blst_pairing_sizeof() + sizeof(std::uint64_t) - 1U) / sizeof(std::uint64_t);
        std::vector<std::uint64_t> ctxStorage(ctxWords, 0U);
        auto* ctx = reinterpret_cast<blst_pairing*>(ctxStorage.data());
        blst_pairing_init(
            ctx,
            true,
            reinterpret_cast<const unsigned char*>(dst.data()),
            dst.size()
        );

        for (const auto& [message, groupPk] : groupedPublicKeys) {
            if (blst_p1_is_inf(&groupPk)) {
                return SignatureVerificationResult::invalid(
                    "BLS grouped aggregate public key is the point at infinity."
                );
            }

            blst_p1_affine groupPkAffine;
            blst_p1_to_affine(&groupPkAffine, &groupPk);
            const std::string canonicalMessage = bindMessage(message, domain);
            const BLST_ERROR err = blst_pairing_chk_n_aggr_pk_in_g1(
                ctx,
                &groupPkAffine,
                true,
                nullptr,
                false,
                reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
                canonicalMessage.size(),
                nullptr,
                0
            );
            if (err != BLST_SUCCESS) {
                return SignatureVerificationResult::invalid(
                    "BLS aggregate pairing accumulation failed."
                );
            }
        }

        blst_pairing_commit(ctx);
        blst_fp12 gtSignature;
        blst_aggregated_in_g2(&gtSignature, &aggSigAffine);
        if (!blst_pairing_finalverify(ctx, &gtSignature)) {
            return SignatureVerificationResult::invalid(
                "BLS aggregate signature pairing verification failed."
            );
        }
    } catch (const std::exception& error) {
        return SignatureVerificationResult::invalid(error.what());
    }

    return SignatureVerificationResult::valid();
}

} // namespace nodo::crypto
