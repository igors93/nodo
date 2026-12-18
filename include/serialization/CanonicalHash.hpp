#ifndef NODO_SERIALIZATION_CANONICAL_HASH_HPP
#define NODO_SERIALIZATION_CANONICAL_HASH_HPP

#include "crypto/Hash256.hpp"
#include "crypto/SecureMemory.hpp"

#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::serialization {

/*
 * Domain-separated SHA-256 over a canonical binary preimage
 * (writeString(domain) || writeBytes(bytes)). The result is the raw 32-byte
 * digest; callers that need a textual identifier render it with toHex() at
 * their external boundary. Failure throws; it never yields an empty value.
 */
class CanonicalHash {
public:
    static crypto::Hash256 hashBytes(
        const std::vector<unsigned char>& bytes,
        const std::string& domain
    );

    static crypto::Hash256 hashString(
        const std::string& value,
        const std::string& domain
    );

    /*
     * hashString(concatenation of parts, domain), without materializing the
     * concatenation. Use it when a part is secret, so the secret is not
     * copied into a temporary string.
     */
    static crypto::Hash256 hashStringParts(
        std::initializer_list<std::string_view> parts,
        const std::string& domain
    );

    /* The same digest, written directly into secure memory, for secret digests. */
    static crypto::SecureBuffer hashStringPartsSecret(
        std::initializer_list<std::string_view> parts,
        const std::string& domain
    );
};

} // namespace nodo::serialization

#endif
