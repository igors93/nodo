#ifndef NODO_UTILS_HASH_STRING_HPP
#define NODO_UTILS_HASH_STRING_HPP

#include "crypto/Hash256.hpp"

#include <string>
#include <string_view>

namespace nodo::utils {

/*
 * Textual-identifier helpers.
 *
 * These return the canonical hex spelling of a SHA-256 digest and exist only
 * for identifiers that are themselves fields of the development text formats
 * (record IDs, evidence IDs, configuration IDs). Protocol hashes that are
 * compared, linked or combined (block IDs, parents, roots, Merkle nodes,
 * transaction IDs) must use crypto::sha256 and crypto::Hash256 directly.
 * Both helpers fail closed: a hashing failure throws instead of yielding an
 * empty identifier.
 */

// Preserve the existing C-string hash semantics for legacy protocol IDs: the
// preimage ends at the first NUL byte.
inline std::string hashCString(const std::string &value) {
  return crypto::sha256(std::string_view(value.c_str())).toHex();
}

inline std::string hashBytes(std::string_view value) {
  return crypto::sha256(value).toHex();
}

} // namespace nodo::utils

#endif
