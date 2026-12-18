#ifndef NODO_SERIALIZATION_CANONICAL_HASH_HPP
#define NODO_SERIALIZATION_CANONICAL_HASH_HPP

#include "crypto/Hash256.hpp"
#include "crypto/SecureMemory.hpp"

#include <initializer_list>
#include <string>
#include <string_view>

namespace nodo::serialization {

/*
 * The protocol hash rule of ADR 0008 over fields that may be secret. Everything
 * public uses crypto::taggedHash() directly.
 */
class CanonicalHash {
public:
    // H(domain, str(field) || str(field) || str(field)) for session material.
    // The secret variant keeps the digest in secure memory.
    static crypto::Hash256 hashFields(
        std::initializer_list<std::string_view> fields,
        const std::string& domain
    );
    static crypto::SecureBuffer hashFieldsSecret(
        std::initializer_list<std::string_view> fields,
        const std::string& domain
    );
};

} // namespace nodo::serialization

#endif
