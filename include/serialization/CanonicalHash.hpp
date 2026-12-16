#ifndef NODO_SERIALIZATION_CANONICAL_HASH_HPP
#define NODO_SERIALIZATION_CANONICAL_HASH_HPP

#include "crypto/Hash256.hpp"

#include <string>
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
};

} // namespace nodo::serialization

#endif
