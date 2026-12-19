#include "crypto/SigningDomain.hpp"

#include <stdexcept>

namespace nodo::crypto {

std::string signingDomainToString(SigningDomain domain) {
    switch (domain) {
        case SigningDomain::PEER_HANDSHAKE:
            return "NODO_PEER_HANDSHAKE_V1";
        case SigningDomain::USER_TRANSACTION:
            return "NODO_TX_V1";
        case SigningDomain::VALIDATOR_VOTE:
            return "NODO_VALIDATOR_VOTE_V1";
        case SigningDomain::QUORUM_CERTIFICATE:
            return "NODO_QUORUM_CERTIFICATE_V1";
        case SigningDomain::MINT_AUTHORIZATION:
            return "NODO_MINT_AUTHORIZATION_V1";
        case SigningDomain::TREASURY_PROPOSAL:
            return "NODO_TREASURY_PROPOSAL_V1";
        case SigningDomain::GOVERNANCE_VOTE:
            return "NODO_GOVERNANCE_VOTE_V1";
        case SigningDomain::VALIDATOR_BLOCK_PROPOSAL:
            return "NODO_VALIDATOR_BLOCK_PROPOSAL_V1";
        case SigningDomain::ARCHIVAL_PROOF:
            return "NODO_ARCHIVAL_PROOF_V1";
        case SigningDomain::UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

SigningDomain signingDomainFromString(const std::string& value) {
    if (value == "NODO_PEER_HANDSHAKE_V1") {
        return SigningDomain::PEER_HANDSHAKE;
    }

    if (value == "NODO_TX_V1") {
        return SigningDomain::USER_TRANSACTION;
    }

    if (value == "NODO_VALIDATOR_VOTE_V1") {
        return SigningDomain::VALIDATOR_VOTE;
    }

    if (value == "NODO_QUORUM_CERTIFICATE_V1") {
        return SigningDomain::QUORUM_CERTIFICATE;
    }

    if (value == "NODO_MINT_AUTHORIZATION_V1") {
        return SigningDomain::MINT_AUTHORIZATION;
    }

    if (value == "NODO_TREASURY_PROPOSAL_V1") {
        return SigningDomain::TREASURY_PROPOSAL;
    }

    if (value == "NODO_GOVERNANCE_VOTE_V1") {
        return SigningDomain::GOVERNANCE_VOTE;
    }

    if (value == "NODO_VALIDATOR_BLOCK_PROPOSAL_V1") {
        return SigningDomain::VALIDATOR_BLOCK_PROPOSAL;
    }

    if (value == "NODO_ARCHIVAL_PROOF_V1") {
        return SigningDomain::ARCHIVAL_PROOF;
    }

    return SigningDomain::UNKNOWN;
}

SigningDomain signingDomainForSecurityContext(SecurityContext context) {
    switch (context) {
        case SecurityContext::PEER_AUTHENTICATION:
            return SigningDomain::PEER_HANDSHAKE;
        case SecurityContext::USER_TRANSACTION:
            return SigningDomain::USER_TRANSACTION;
        case SecurityContext::VALIDATOR_OPERATION:
            return SigningDomain::VALIDATOR_VOTE;
        case SecurityContext::TREASURY_OPERATION:
            return SigningDomain::TREASURY_PROPOSAL;
        case SecurityContext::MINT_OPERATION:
            return SigningDomain::MINT_AUTHORIZATION;
        case SecurityContext::DEVELOPMENT_ONLY:
        default:
            return SigningDomain::UNKNOWN;
    }
}

bool isSigningDomainAllowedForContext(
    SigningDomain domain,
    SecurityContext context
) {
    if (domain == SigningDomain::UNKNOWN) {
        return false;
    }

    if (context == SecurityContext::VALIDATOR_OPERATION) {
        return domain == SigningDomain::VALIDATOR_VOTE ||
               domain == SigningDomain::VALIDATOR_BLOCK_PROPOSAL ||
               domain == SigningDomain::QUORUM_CERTIFICATE;
    }

    return domain == signingDomainForSecurityContext(context);
}

namespace {

struct DomainEntry {
    SigningDomain domain;
    std::uint8_t tag;
    std::string_view hashDomain;
    std::string_view blsSuffix;
};

// The first four hash domains are the v1 names for the same purpose.
constexpr DomainEntry kDomains[] = {
    {SigningDomain::USER_TRANSACTION, 1, "SIGN/TX", "NODO_TX_V1"},
    {SigningDomain::VALIDATOR_VOTE, 2, "SIGN/VOTE", "NODO_VALIDATOR_VOTE_V1"},
    {SigningDomain::VALIDATOR_BLOCK_PROPOSAL, 3, "SIGN/PROPOSAL", "NODO_VALIDATOR_BLOCK_PROPOSAL_V1"},
    {SigningDomain::PEER_HANDSHAKE, 4, "SIGN/HANDSHAKE", "NODO_PEER_HANDSHAKE_V1"},
    {SigningDomain::QUORUM_CERTIFICATE, 5, "SIGN/QC", "NODO_QUORUM_CERTIFICATE_V1"},
    {SigningDomain::MINT_AUTHORIZATION, 6, "SIGN/MINT-AUTHORIZATION", "NODO_MINT_AUTHORIZATION_V1"},
    {SigningDomain::TREASURY_PROPOSAL, 7, "SIGN/TREASURY-PROPOSAL", "NODO_TREASURY_PROPOSAL_V1"},
    {SigningDomain::GOVERNANCE_VOTE, 8, "SIGN/GOVERNANCE-VOTE", "NODO_GOVERNANCE_VOTE_V1"},
    {SigningDomain::ARCHIVAL_PROOF, 9, "SIGN/ARCHIVE", "NODO_ARCHIVAL_PROOF_V1"},
};

const DomainEntry& entryFor(SigningDomain domain) {
    for (const DomainEntry& entry : kDomains) {
        if (entry.domain == domain) return entry;
    }
    throw std::invalid_argument("Unknown signing domain.");
}

} // namespace

std::string blsDomainSeparationTag(SigningDomain domain) {
    std::string tag = "NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_";
    tag += entryFor(domain).blsSuffix;
    return tag;
}

std::uint8_t signingDomainTag(SigningDomain domain) {
    return entryFor(domain).tag;
}

SigningDomain signingDomainFromTag(std::uint8_t tag) {
    for (const DomainEntry& entry : kDomains) {
        if (entry.tag == tag) return entry.domain;
    }
    throw std::invalid_argument("Unknown signing domain tag.");
}

Hash256 signingDigest(SigningDomain domain, std::string_view payload) {
    if (payload.empty()) {
        throw std::invalid_argument("Cannot sign an empty payload.");
    }
    return taggedHash(entryFor(domain).hashDomain, payload);
}

} // namespace nodo::crypto
