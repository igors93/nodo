#ifndef NODO_TESTS_COMMON_RETAINED_TEST_KEYS_HPP
#define NODO_TESTS_COMMON_RETAINED_TEST_KEYS_HPP

#include "crypto/KeyPair.hpp"
#include "crypto/PrivateKey.hpp"

#include <map>
#include <string>

namespace nodo::test {

/*
 * PrivateKey is non-copyable (roadmap 2.9), so a helper cannot return one by
 * value from a temporary KeyPair. This keeps the KeyPair alive for the rest
 * of the test process and lends its key. The retained copy shares the same
 * PrivateKey (KeyPair copies never duplicate secret bytes).
 */
inline const crypto::PrivateKey& retainedPrivateKey(
    const crypto::KeyPair& keyPair
) {
    static std::map<std::string, crypto::KeyPair> retained;
    return retained
        .try_emplace(keyPair.publicKey().keyMaterial(), keyPair)
        .first->second.privateKeyForSigningOnly();
}

} // namespace nodo::test

#endif
