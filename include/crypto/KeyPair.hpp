#ifndef NODO_CRYPTO_KEY_PAIR_HPP
#define NODO_CRYPTO_KEY_PAIR_HPP

#include "crypto/Address.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace nodo::crypto {

/*
 * KeyPair is the first key management boundary in Nodo.
 *
 * In simple terms:
 *
 *   PrivateKey + PublicKey -> KeyPair -> Address + signatures
 *
 * Secret handling (roadmap 2.9):
 * The private key lives in one immutable, non-copyable PrivateKey whose bytes
 * sit in wiped-on-release secure memory. Copies of a KeyPair share that single
 * PrivateKey rather than duplicating the secret, and it is wiped when the
 * last copy is destroyed. KeyPair is not a wallet and not production custody.
 */
class KeyPair {
public:
    KeyPair();

    KeyPair(
        PublicKey publicKey,
        PrivateKey privateKey
    );

    static KeyPair createEd25519KeyPair();

    static KeyPair createDeterministicEd25519KeyPair(
        const std::string& identitySeed
    );

    static KeyPair createBls12381KeyPair();

    static KeyPair createDeterministicBls12381KeyPair(
        const std::string& identitySeed
    );

    CryptoAlgorithm algorithm() const;

    const PublicKey& publicKey() const;

    /*
     * SECURITY WARNING:
     * This exposes the private key object only for signing/provider boundaries.
     * The reference stays valid while this KeyPair (or a copy of it) lives.
     */
    const PrivateKey& privateKeyForSigningOnly() const;

    Address address() const;

    bool isValid() const;

    /*
     * Checks whether this key pair can sign a provider challenge and verify it
     * through the same provider.
     */
    bool canSignAndVerify(
        const SignatureProvider& provider
    ) const;

    SignatureBundle sign(
        const std::string& message,
        const SignatureProvider& provider,
        SigningDomain domain
    ) const;

    /*
     * Public identity only.
     *
     * This intentionally does not include private key material.
     */
    std::string publicIdentity() const;

    /*
     * Deterministic public serialization only.
     *
     * This intentionally does not include private key material.
     */
    std::string serializePublic() const;

private:
    static std::string signingChallenge(
        const PublicKey& publicKey
    );

    PublicKey m_publicKey;
    std::shared_ptr<const PrivateKey> m_privateKey;
};

} // namespace nodo::crypto

#endif
