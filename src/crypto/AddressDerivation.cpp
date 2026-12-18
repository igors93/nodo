#include "crypto/AddressDerivation.hpp"

#include "crypto/Hash256.hpp"

#include <algorithm>

#include <stdexcept>

namespace nodo::crypto {

Address AddressDerivation::deriveFromPublicKey(
    const PublicKey& publicKey
) {
    if (!publicKey.isValid()) {
        throw std::invalid_argument("Cannot derive address from invalid public key.");
    }

    // Account ID rule: the first 20 bytes of H("ACCOUNT", public key).
    const Hash256 account = taggedHash("ACCOUNT", publicKey.encode());
    Address::Payload payload{};
    std::copy_n(account.data(), payload.size(), payload.begin());
    const Address address = Address::fromPayload(payload);

    if (!address.isValid()) {
        throw std::logic_error("Derived address is invalid.");
    }

    return address;
}

bool AddressDerivation::verifyAddressForPublicKey(
    const Address& address,
    const PublicKey& publicKey
) {
    if (!address.isValid()) {
        return false;
    }

    if (!publicKey.isValid()) {
        return false;
    }

    return address.value() == deriveFromPublicKey(publicKey).value();
}

} // namespace nodo::crypto
