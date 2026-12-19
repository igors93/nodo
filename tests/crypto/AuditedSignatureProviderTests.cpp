#include "crypto/AuditedSignatureProvider.hpp"
#include "crypto/AuditedSignatureProviderProfile.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureVerificationResult.hpp"
#include "crypto/SigningDomain.hpp"
#include "crypto/Hash256.hpp"
#include "../common/RetainedTestKeys.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using nodo::crypto::AuditedSignatureProvider;
using nodo::crypto::AuditedSignatureProviderProfile;
using nodo::crypto::CryptoAlgorithm;
using nodo::crypto::CryptoSuiteId;
using nodo::crypto::KeyPair;
using nodo::crypto::PrivateKey;
using nodo::crypto::PublicKey;
using nodo::crypto::Signature;
using nodo::crypto::SignatureVerificationResult;
using nodo::crypto::SigningDomain;

constexpr std::int64_t kTestTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& failureMessage
) {
    if (!condition) {
        throw std::runtime_error(failureMessage);
    }
}

void testBlsDomainSeparationTags() {
    const char* suffixes[] = {
        "NODO_TX_V1", "NODO_VALIDATOR_VOTE_V1", "NODO_VALIDATOR_BLOCK_PROPOSAL_V1",
        "NODO_PEER_HANDSHAKE_V1", "NODO_QUORUM_CERTIFICATE_V1",
        "NODO_MINT_AUTHORIZATION_V1", "NODO_TREASURY_PROPOSAL_V1",
        "NODO_GOVERNANCE_VOTE_V1", "NODO_ARCHIVAL_PROOF_V1"
    };
    std::uint8_t tag = 1;
    for (const char* suffix : suffixes) {
        const auto domain = nodo::crypto::signingDomainFromTag(tag++);
        requireCondition(
            nodo::crypto::blsDomainSeparationTag(domain) ==
                std::string("NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_") + suffix,
            "BLS protocol domain changed."
        );
    }
    bool refused = false;
    try {
        (void)nodo::crypto::blsDomainSeparationTag(SigningDomain::UNKNOWN);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    requireCondition(refused, "An unknown signing domain must have no BLS DST.");
}

std::string testOnlySignatureHex(
    const std::string& message,
    const PublicKey& publicKey,
    SigningDomain domain
) {
    const std::string payload =
        "NODO_TEST_ONLY_AUDITED_PROVIDER_V1|" +
        nodo::crypto::signingDigest(domain, message).toBytes() +
        publicKey.encode();

    return nodo::crypto::sha256(payload).toHex();
}

/*
 * Test-only audited provider adapter.
 *
 * This class exists only inside tests. It proves that the audited provider
 * boundary can be implemented and registered. It is not production crypto.
 */
class TestOnlyAuditedEd25519Provider final : public AuditedSignatureProvider {
public:
    explicit TestOnlyAuditedEd25519Provider(
        bool productionReady
    )
        : m_productionReady(productionReady) {}

    CryptoAlgorithm algorithm() const override {
        return CryptoAlgorithm::CLASSIC_ED25519;
    }

    AuditedSignatureProviderProfile providerProfile() const override {
        return AuditedSignatureProviderProfile(
            CryptoAlgorithm::CLASSIC_ED25519,
            "test-only-ed25519-provider",
            "test-v1",
            m_productionReady ? "TEST-AUDIT-REFERENCE" : "UNVERIFIED",
            m_productionReady ? "TEST-IMPLEMENTATION-REFERENCE" : "UNVERIFIED",
            m_productionReady
        );
    }

    Signature sign(
        const std::string& message,
        const PublicKey& publicKey,
        const PrivateKey& privateKey,
        SigningDomain domain
    ) const override {
        if (message.empty()) {
            throw std::invalid_argument("Test provider message cannot be empty.");
        }

        if (domain == SigningDomain::UNKNOWN) {
            throw std::invalid_argument("Test provider signing domain must be known.");
        }

        if (publicKey.algorithm() != algorithm()) {
            throw std::invalid_argument("Test provider public key algorithm mismatch.");
        }

        if (privateKey.algorithm() != algorithm()) {
            throw std::invalid_argument("Test provider private key algorithm mismatch.");
        }

        if (!publicKey.isValid() || !privateKey.isValid()) {
            throw std::invalid_argument("Test provider received invalid keys.");
        }

        return Signature(
            CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
            domain,
            algorithm(),
            publicKey,
            testOnlySignatureHex(message, publicKey, domain)
        );
    }

    SignatureVerificationResult verify(
        const std::string& message,
        const Signature& signature
    ) const override {
        if (message.empty()) {
            return SignatureVerificationResult::invalid("Message is empty.");
        }

        if (!signature.isValid()) {
            return SignatureVerificationResult::invalid("Signature is structurally invalid.");
        }

        if (signature.algorithm() != algorithm()) {
            return SignatureVerificationResult::invalid("Algorithm mismatch.");
        }

        const std::string expected =
            testOnlySignatureHex(
                message,
                signature.publicKey(),
                signature.domain()
            );

        if (signature.signatureHex() != expected) {
            return SignatureVerificationResult::invalid("Signature mismatch.");
        }

        return SignatureVerificationResult::valid();
    }

private:
    bool m_productionReady;
};

PublicKey classicPublicKey() {
    return KeyPair::createDeterministicEd25519KeyPair("audited-test-key").publicKey();
}

const PrivateKey& classicPrivateKey() {
    return nodo::test::retainedPrivateKey(
        KeyPair::createDeterministicEd25519KeyPair("audited-test-key")
    );
}

void testAuditedProfileValidation() {
    const AuditedSignatureProviderProfile profile(
        CryptoAlgorithm::CLASSIC_ED25519,
        "ed25519-provider",
        "v1",
        "AUDIT-REFERENCE-001",
        "IMPLEMENTATION-REFERENCE-001",
        true
    );

    requireCondition(
        profile.isValid(),
        "Audited provider profile should be valid."
    );

    requireCondition(
        profile.allowsProductionUse(),
        "Audited provider profile should allow production use."
    );

    requireCondition(
        profile.serialize().find("CLASSIC_ED25519") != std::string::npos,
        "Audited provider profile serialization is missing algorithm."
    );
}

void testDevelopmentAlgorithmIsRejected() {
    const AuditedSignatureProviderProfile profile(
        CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE,
        "development-provider",
        "v1",
        "AUDIT-REFERENCE",
        "IMPLEMENTATION-REFERENCE",
        true
    );

    requireCondition(
        !profile.isValid(),
        "Development algorithm was accepted as audited provider."
    );

    requireCondition(
        !profile.allowsProductionUse(),
        "Development algorithm was allowed for production use."
    );
}

void testUnverifiedProfileIsNotProductionReady() {
    const AuditedSignatureProviderProfile profile(
        CryptoAlgorithm::CLASSIC_ED25519,
        "ed25519-provider",
        "v1",
        "UNVERIFIED",
        "UNVERIFIED",
        true
    );

    requireCondition(
        profile.isValid(),
        "Unverified placeholder profile should still be structurally valid."
    );

    requireCondition(
        !profile.allowsProductionUse(),
        "Unverified placeholder profile was allowed for production use."
    );
}

void testProviderSignsAndVerifies() {
    const TestOnlyAuditedEd25519Provider provider(true);

    const Signature signature =
        provider.sign(
            "nodo-audited-provider-message",
            classicPublicKey(),
            classicPrivateKey(),
            SigningDomain::USER_TRANSACTION
        );

    requireCondition(
        signature.isValid(),
        "Test-only audited provider produced invalid signature."
    );

    requireCondition(
        provider.verify(
            "nodo-audited-provider-message",
            signature
        ).success(),
        "Test-only audited provider failed to verify matching message."
    );

    requireCondition(
        !provider.verify(
            "nodo-audited-provider-message-tampered",
            signature
        ).success(),
        "Test-only audited provider accepted wrong message."
    );
}

void testProviderReadinessGate() {
    const TestOnlyAuditedEd25519Provider verifiedProvider(true);
    const TestOnlyAuditedEd25519Provider unverifiedProvider(false);

    requireCondition(
        verifiedProvider.isReadyForProductionUse(),
        "Verified test provider should pass readiness gate."
    );

    requireCondition(
        !unverifiedProvider.isReadyForProductionUse(),
        "Unverified test provider should fail readiness gate."
    );
}

} // namespace

int main() {
    try {
        testBlsDomainSeparationTags();
        testAuditedProfileValidation();
        testDevelopmentAlgorithmIsRejected();
        testUnverifiedProfileIsNotProductionReady();
        testProviderSignsAndVerifies();
        testProviderReadinessGate();

        std::cout << "Nodo audited signature provider tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo audited signature provider tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
