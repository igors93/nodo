#ifndef NODO_CRYPTO_PUBLIC_KEY_HPP
#define NODO_CRYPTO_PUBLIC_KEY_HPP

#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/Hash256.hpp"

#include <string>
#include <vector>

namespace nodo::crypto {

/* Public key material may be shared and used to verify signatures. */
class PublicKey {
public:
    PublicKey();

    PublicKey(
        CryptoAlgorithm algorithm,
        std::string keyMaterial
    );

    CryptoAlgorithm algorithm() const;
    const std::string& keyMaterial() const;

    bool isValid() const;

    /* H("KEY", encode()): a typed identifier of this exact key. */
    Hash256 fingerprint() const;

    /*
     * Raw key bytes. Development-only algorithms may carry arbitrary text,
     * whose characters are the bytes.
     */
    std::vector<unsigned char> materialBytes() const;
    static PublicKey fromMaterialBytes(
        CryptoAlgorithm algorithm,
        const std::vector<unsigned char>& bytes
    );

    /* Canonical bytes: algorithm tag || u32 length || raw key bytes. */
    std::string encode() const;

    bool operator==(const PublicKey&) const = default;

private:
    CryptoAlgorithm m_algorithm;
    std::string m_keyMaterial;
};

} // namespace nodo::crypto

#endif