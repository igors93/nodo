#ifndef NODO_CRYPTO_CHECKED_HASH_HPP
#define NODO_CRYPTO_CHECKED_HASH_HPP

#include "crypto/hash.h"

#include <stdexcept>
#include <string>

namespace nodo::crypto {

// Preserve the development text formats' C-string preimage semantics.
// A failed digest cannot become an empty or truncated identifier.
inline std::string checkedHashCString(const std::string &value) {
  char output[NODO_HASH_BUFFER_SIZE];
  if (nodo_hash_string(value.c_str(), output, sizeof(output)) != 1) {
    throw std::runtime_error("SHA-256 calculation failed.");
  }
  return std::string(output, NODO_HASH_HEX_SIZE);
}

} // namespace nodo::crypto

#endif
