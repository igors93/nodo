#include "crypto/PublicKey.hpp"
#include "crypto/Hex.hpp"
#include "crypto/CheckedHash.hpp"

#include <sstream>
#include <utility>

namespace nodo::crypto {

PublicKey::PublicKey()
    : m_algorithm(CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE),
      m_keyMaterial("") {}

PublicKey::PublicKey(
    CryptoAlgorithm algorithm,
    std::string keyMaterial
)
    : m_algorithm(algorithm),
      m_keyMaterial(std::move(keyMaterial)) {}

CryptoAlgorithm PublicKey::algorithm() const {
    return m_algorithm;
}

const std::string& PublicKey::keyMaterial() const {
    return m_keyMaterial;
}

bool isCanonicalLowerHexSize(const std::string& value, std::size_t byteSize) {
    if (!hasHexByteSize(value, byteSize)) {
        return false;
    }
    for (const char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool PublicKey::isValid() const {
    if (m_keyMaterial.empty()) {
        return false;
    }

    if (m_algorithm == CryptoAlgorithm::CLASSIC_ED25519) {
        return isCanonicalLowerHexSize(m_keyMaterial, 32);
    }

    if (m_algorithm == CryptoAlgorithm::BLS12_381) {
        return isCanonicalLowerHexSize(m_keyMaterial, 48);
    }

    return !m_keyMaterial.empty();
}

std::string PublicKey::fingerprint() const {
    const std::string data = serialize();
    return checkedHashCString(data);
}

std::string PublicKey::serialize() const {
    std::ostringstream oss;

    oss << "PublicKey{"
        << "algorithm=" << cryptoAlgorithmToString(m_algorithm)
        << ";keyMaterial=" << m_keyMaterial
        << "}";

    return oss.str();
}

} // namespace nodo::crypto
