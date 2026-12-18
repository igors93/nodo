#ifndef NODO_CRYPTO_PRIVATE_KEY_HPP
#define NODO_CRYPTO_PRIVATE_KEY_HPP

#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/SecureMemory.hpp"

#include <string_view>

namespace nodo::crypto {

/*
 * PrivateKey holds raw private key bytes in a SecureBuffer (roadmap 2.9).
 *
 * - It cannot be copied. Moving transfers the secret and leaves the source
 *   empty and invalid.
 * - Its bytes are wiped (OPENSSL_cleanse) when it is destroyed, moved over or
 *   wipe()d.
 * - Key material must never be logged or transmitted: the type has no
 *   printable or serializable form, only the explicitly named accessors
 *   below.
 *
 * Code that needs one key in several places shares it through KeyPair, whose
 * copies share a single PrivateKey instead of duplicating the bytes.
 */
class PrivateKey {
public:
    PrivateKey() noexcept;

    PrivateKey(
        CryptoAlgorithm algorithm,
        SecureBuffer keyBytes
    ) noexcept;

    PrivateKey(const PrivateKey&) = delete;
    PrivateKey& operator=(const PrivateKey&) = delete;

    PrivateKey(PrivateKey&& other) noexcept;
    PrivateKey& operator=(PrivateKey&& other) noexcept;

    ~PrivateKey() = default;

    /*
     * Decodes hexadecimal key material (the key-file and key-envelope text
     * form) directly into secure memory. Malformed hex yields an empty,
     * invalid key; the input is never echoed.
     */
    static PrivateKey fromHex(
        CryptoAlgorithm algorithm,
        std::string_view hex
    );

    CryptoAlgorithm algorithm() const noexcept;

    bool isValid() const noexcept;

    /* Raw key bytes for signing implementations only. Never print or log them. */
    const SecureBuffer& keyBytesForSigningOnly() const noexcept;

    /*
     * Lowercase hex text of the key, in secure memory, for the key store's
     * on-disk and encrypted-envelope formats only.
     */
    SecureBuffer hexForKeyStorageOnly() const;

    /* Wipes the key bytes now; the key becomes invalid. */
    void wipe() noexcept;

private:
    CryptoAlgorithm m_algorithm;
    SecureBuffer m_keyBytes;
};

} // namespace nodo::crypto

#endif
