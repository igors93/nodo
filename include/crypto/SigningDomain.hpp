#ifndef NODO_CRYPTO_SIGNING_DOMAIN_HPP
#define NODO_CRYPTO_SIGNING_DOMAIN_HPP

#include "crypto/Hash256.hpp"
#include "crypto/CryptoPolicy.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nodo::crypto {

enum class SigningDomain {
    UNKNOWN,
    PEER_HANDSHAKE,
    USER_TRANSACTION,
    VALIDATOR_VOTE,
    QUORUM_CERTIFICATE,
    MINT_AUTHORIZATION,
    TREASURY_PROPOSAL,
    GOVERNANCE_VOTE,
    VALIDATOR_BLOCK_PROPOSAL,
    // Archive provider registrations and archival proofs (ADR 0014).
    ARCHIVAL_PROOF
};

std::string signingDomainToString(SigningDomain domain);
SigningDomain signingDomainFromString(const std::string& value);

// The historical BLS hash-to-curve domain separation tag is protocol data.
// It is independent of the diagnostic spelling returned by signingDomainToString.
std::string blsDomainSeparationTag(SigningDomain domain);

// Fixed one-byte wire tag. signingDomainFromTag throws for unknown tags.
std::uint8_t signingDomainTag(SigningDomain domain);
SigningDomain signingDomainFromTag(std::uint8_t tag);

/*
 * The 32 bytes a key signs: H(sign_domain, payload), the v1 signing rule.
 * `payload` is the canonical encoding of an object without its signature.
 * Throws std::invalid_argument for an unknown domain or an empty payload.
 */
Hash256 signingDigest(SigningDomain domain, std::string_view payload);

SigningDomain signingDomainForSecurityContext(SecurityContext context);

bool isSigningDomainAllowedForContext(
    SigningDomain domain,
    SecurityContext context
);

} // namespace nodo::crypto

#endif
