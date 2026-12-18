#include "crypto/SignatureBundle.hpp"

#include "crypto/SigningDomain.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <string>
#include <vector>

namespace nodo::crypto {

SignatureBundle::SignatureBundle() = default;

void SignatureBundle::addSignature(const Signature& signature) {
    if (!signature.isValid()) {
        throw std::invalid_argument("Invalid signature rejected by SignatureBundle.");
    }

    /*
     * Basic safety:
     * Do not allow two signatures with the same algorithm in the same bundle.
     * This can be revisited later for multisig.
     */
    for (const auto& existing : m_signatures) {
        if (existing.algorithm() == signature.algorithm()) {
            throw std::logic_error("Duplicated signature algorithm rejected.");
        }
    }

    m_signatures.push_back(signature);
}

const std::vector<Signature>& SignatureBundle::signatures() const {
    return m_signatures;
}

bool SignatureBundle::empty() const {
    return m_signatures.empty();
}

bool SignatureBundle::hasAlgorithm(CryptoAlgorithm algorithm) const {
    for (const auto& signature : m_signatures) {
        if (signature.algorithm() == algorithm) {
            return true;
        }
    }

    return false;
}

bool SignatureBundle::isValidForPolicy(
    const CryptoPolicy& policy,
    SecurityContext context
) const {
    if (m_signatures.empty()) {
        return false;
    }

    for (const auto& signature : m_signatures) {
        if (!signature.isValid()) {
            return false;
        }

        if (!policy.isAlgorithmAllowed(signature.algorithm(), context)) {
            return false;
        }

        if (!isSigningDomainAllowedForContext(signature.domain(), context)) {
            return false;
        }
    }

    return true;
}

bool SignatureBundle::verifyForPolicy(
    const std::string& message,
    const CryptoPolicy& policy,
    SecurityContext context,
    const SignatureProvider& provider
) const {
    if (!isValidForPolicy(policy, context)) {
        return false;
    }

    if (message.empty()) {
        return false;
    }

    for (const auto& signature : m_signatures) {
        if (signature.algorithm() != provider.algorithm()) {
            return false;
        }

        const SignatureVerificationResult result =
            provider.verify(
                message,
                signature
            );

        if (!result.success()) {
            return false;
        }
    }

    return true;
}

std::string SignatureBundle::encode() const {
    if (m_signatures.empty()) {
        throw std::invalid_argument("Cannot encode an empty signature bundle.");
    }
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::SIGNATURE_BUNDLE);
    writer.writeUInt32(static_cast<std::uint32_t>(m_signatures.size()));
    for (const Signature& signature : m_signatures) {
        serialization::writeSignature(writer, signature);
    }
    return writer.byteString();
}

SignatureBundle SignatureBundle::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::SIGNATURE_BUNDLE, bytes);
    // A signature is at least a domain, an algorithm and two lengths.
    const std::uint32_t count = reader.readCount(10);
    if (count == 0) {
        throw std::invalid_argument("Encoded signature bundle is empty.");
    }
    SignatureBundle bundle;
    for (std::uint32_t index = 0; index < count; ++index) {
        bundle.addSignature(serialization::readSignature(reader));
    }
    reader.requireFullyConsumed();
    return bundle;
}

SignatureBundle SignatureBundle::createSignature(
    const std::string& message,
    const PublicKey& publicKey,
    const PrivateKey& privateKey,
    const SignatureProvider& provider,
    SigningDomain domain
) {
    SignatureBundle bundle;

    bundle.addSignature(
        provider.sign(
            message,
            publicKey,
            privateKey,
            domain
        )
    );

    return bundle;
}

} // namespace nodo::crypto
