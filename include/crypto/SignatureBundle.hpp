#ifndef NODO_CRYPTO_SIGNATURE_BUNDLE_HPP
#define NODO_CRYPTO_SIGNATURE_BUNDLE_HPP

#include "crypto/CryptoPolicy.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/SigningDomain.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::crypto {

/*
 * SignatureBundle is a package of signatures.
 *
 * Today it usually carries one domain-separated signature. In future versions it can
 * carry:
 *
 * - one classic signature;
 * - one post-quantum signature;
 * - both at the same time.
 */
class SignatureBundle {
public:
    SignatureBundle();

    void addSignature(const Signature& signature);

    const std::vector<Signature>& signatures() const;

    bool empty() const;

    bool hasAlgorithm(CryptoAlgorithm algorithm) const;

    /*
     * Checks structure and network policy.
     *
     * This does not perform mathematical verification by itself. Use
     * verifyForPolicy(...) when the message and provider are available.
     */
    bool isValidForPolicy(
        const CryptoPolicy& policy,
        SecurityContext context
    ) const;

    /*
     * Checks structure, network policy, and provider verification for a
     * message.
     */
    bool verifyForPolicy(
        const std::string& message,
        const CryptoPolicy& policy,
        SecurityContext context,
        const SignatureProvider& provider
    ) const;

    /*
     * Canonical bytes: object prefix || u32 count || signatures. Every
     * signature carries the public key needed to verify it. decode() throws
     * std::invalid_argument or std::runtime_error for any other input.
     */
    std::string encode() const;
    static SignatureBundle decode(std::string_view bytes);

    bool operator==(const SignatureBundle&) const = default;

    /*
     * Creates a signature through a provider boundary.
     */
    static SignatureBundle createSignature(
        const std::string& message,
        const PublicKey& publicKey,
        const PrivateKey& privateKey,
        const SignatureProvider& provider,
        SigningDomain domain
    );

private:
    std::vector<Signature> m_signatures;
};

} // namespace nodo::crypto

#endif
