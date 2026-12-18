#include "crypto/Ed25519SignatureProvider.hpp"

#include "crypto/Hex.hpp"
#include "crypto/SigningDomain.hpp"
#include "crypto/SecureMemory.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::crypto {

namespace {

constexpr std::size_t ED25519_KEY_SIZE = 32;
constexpr std::size_t ED25519_SIGNATURE_SIZE = 64;
constexpr char ED25519_SEED_PREFIX[] = "NODO_ED25519_TEST_KEY_SEED_V1|";

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using MdContextPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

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

const SecureBuffer& requirePrivateKeyBytes(
    const PrivateKey& privateKey
) {
    const SecureBuffer& bytes = privateKey.keyBytesForSigningOnly();
    if (bytes.size() != ED25519_KEY_SIZE) {
        throw std::invalid_argument("Ed25519 private key has invalid size.");
    }
    return bytes;
}

// OpenSSL keeps its own copy of the key inside the EVP_PKEY and wipes it when
// the handle is freed.
PkeyPtr privateKeyHandle(
    const SecureBuffer& privateBytes
) {
    return PkeyPtr(
        EVP_PKEY_new_raw_private_key_ex(
            nullptr,
            "ED25519",
            nullptr,
            privateBytes.data(),
            privateBytes.size()
        ),
        EVP_PKEY_free
    );
}

std::string publicKeyFromPrivateKey(
    const SecureBuffer& privateBytes
) {
    const PkeyPtr key = privateKeyHandle(privateBytes);

    if (!key) {
        throw std::runtime_error("OpenSSL rejected Ed25519 private key material.");
    }

    std::array<unsigned char, ED25519_KEY_SIZE> publicBytes = {};
    std::size_t publicSize = publicBytes.size();

    if (EVP_PKEY_get_raw_public_key(
            key.get(),
            publicBytes.data(),
            &publicSize
        ) != 1 ||
        publicSize != publicBytes.size()) {
        throw std::runtime_error("OpenSSL failed to derive Ed25519 public key.");
    }

    return hexEncode(publicBytes.data(), publicBytes.size());
}

KeyPair keyPairFromPrivateBytes(
    SecureBuffer privateBytes
) {
    PublicKey publicKey(
        CryptoAlgorithm::CLASSIC_ED25519,
        publicKeyFromPrivateKey(privateBytes)
    );

    return KeyPair(
        std::move(publicKey),
        PrivateKey(
            CryptoAlgorithm::CLASSIC_ED25519,
            std::move(privateBytes)
        )
    );
}

} // namespace

CryptoAlgorithm Ed25519SignatureProvider::algorithm() const {
    return CryptoAlgorithm::CLASSIC_ED25519;
}

Signature Ed25519SignatureProvider::sign(
    const std::string& message,
    const PublicKey& publicKey,
    const PrivateKey& privateKey,
    SigningDomain domain
) const {
    if (message.empty()) {
        throw std::invalid_argument("Ed25519 signature message cannot be empty.");
    }

    if (domain == SigningDomain::UNKNOWN) {
        throw std::invalid_argument("Ed25519 signature domain cannot be UNKNOWN.");
    }

    if (publicKey.algorithm() != algorithm() ||
        privateKey.algorithm() != algorithm()) {
        throw std::invalid_argument("Ed25519 signature requires Ed25519 keys.");
    }

    const SecureBuffer& privateBytes =
        requirePrivateKeyBytes(privateKey);

    const PkeyPtr key = privateKeyHandle(privateBytes);

    if (!key) {
        throw std::runtime_error("OpenSSL rejected Ed25519 private key.");
    }

    if (publicKey.keyMaterial() != publicKeyFromPrivateKey(privateBytes)) {
        throw std::invalid_argument("Ed25519 public key does not match private key.");
    }

    const std::string canonicalMessage =
        bindMessage(message, domain);

    const MdContextPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);

    if (!context) {
        throw std::runtime_error("OpenSSL failed to allocate Ed25519 signing context.");
    }

    std::array<unsigned char, ED25519_SIGNATURE_SIZE> signatureBytes = {};
    std::size_t signatureSize = signatureBytes.size();

    const int ok =
        EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
        EVP_DigestSign(
            context.get(),
            signatureBytes.data(),
            &signatureSize,
            reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
            canonicalMessage.size()
        ) == 1 &&
        signatureSize == signatureBytes.size();

    if (!ok) {
        throw std::runtime_error("OpenSSL Ed25519 signing failed.");
    }

    return Signature(
        CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
        domain,
        algorithm(),
        publicKey,
        hexEncode(signatureBytes.data(), signatureBytes.size())
    );
}

SignatureVerificationResult Ed25519SignatureProvider::verify(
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
        return SignatureVerificationResult::invalid("Signature is not Ed25519.");
    }

    try {
        const std::vector<unsigned char> publicBytes =
            requireHexBytes(
                signature.publicKey().keyMaterial(),
                ED25519_KEY_SIZE,
                "Ed25519 public key"
            );
        if (hexEncode(publicBytes) != signature.publicKey().keyMaterial()) {
            return SignatureVerificationResult::invalid("Ed25519 public key hex is not canonical.");
        }

        const std::vector<unsigned char> signatureBytes =
            requireHexBytes(
                signature.signatureHex(),
                ED25519_SIGNATURE_SIZE,
                "Ed25519 signature"
            );
        if (hexEncode(signatureBytes) != signature.signatureHex()) {
            return SignatureVerificationResult::invalid("Ed25519 signature hex is not canonical.");
        }

        const std::string canonicalMessage =
            bindMessage(message, signature.domain());

        EVP_PKEY* key =
            EVP_PKEY_new_raw_public_key_ex(
                nullptr,
                "ED25519",
                nullptr,
                publicBytes.data(),
                publicBytes.size()
            );

        if (key == nullptr) {
            return SignatureVerificationResult::invalid("OpenSSL rejected Ed25519 public key.");
        }

        EVP_MD_CTX* context =
            EVP_MD_CTX_new();

        if (context == nullptr) {
            EVP_PKEY_free(key);
            return SignatureVerificationResult::invalid("OpenSSL failed to allocate verification context.");
        }

        const int verifyStatus =
            EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1
                ? EVP_DigestVerify(
                      context,
                      signatureBytes.data(),
                      signatureBytes.size(),
                      reinterpret_cast<const unsigned char*>(canonicalMessage.data()),
                      canonicalMessage.size()
                  )
                : 0;

        EVP_MD_CTX_free(context);
        EVP_PKEY_free(key);

        if (verifyStatus != 1) {
            return SignatureVerificationResult::invalid("Ed25519 signature mismatch.");
        }
    } catch (const std::exception& error) {
        return SignatureVerificationResult::invalid(error.what());
    }

    return SignatureVerificationResult::valid();
}

KeyPair Ed25519SignatureProvider::generateKeyPair() {
    SecureBuffer privateBytes(ED25519_KEY_SIZE);

    if (RAND_bytes(privateBytes.data(), static_cast<int>(privateBytes.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed for Ed25519 key generation.");
    }

    return keyPairFromPrivateBytes(std::move(privateBytes));
}

KeyPair Ed25519SignatureProvider::deriveKeyPairFromSeed(
    const std::string& seed
) {
    if (seed.empty()) {
        throw std::invalid_argument("Ed25519 deterministic seed cannot be empty.");
    }

    // SHA-256("NODO_ED25519_TEST_KEY_SEED_V1|" || seed) under the original
    // C-string semantics, hashed in parts straight into secure memory.
    return keyPairFromPrivateBytes(
        secureSha256({ED25519_SEED_PREFIX, cStringPrefix(seed)})
    );
}

bool Ed25519SignatureProvider::isValidPublicKeyMaterial(
    const std::string& keyMaterial
) {
    return hasHexByteSize(keyMaterial, ED25519_KEY_SIZE);
}

bool Ed25519SignatureProvider::isValidPrivateKeyMaterial(
    const PrivateKey& privateKey
) {
    return privateKey.algorithm() == CryptoAlgorithm::CLASSIC_ED25519 &&
           privateKey.keyBytesForSigningOnly().size() == ED25519_KEY_SIZE;
}

} // namespace nodo::crypto
