#include "crypto/PublicKey.hpp"
#include "crypto/Hex.hpp"
#include "serialization/CanonicalWriter.hpp"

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

Hash256 PublicKey::fingerprint() const {
    return taggedHash("KEY", encode());
}

std::vector<unsigned char> PublicKey::materialBytes() const {
    if (m_algorithm == CryptoAlgorithm::CLASSIC_ED25519 ||
        m_algorithm == CryptoAlgorithm::BLS12_381) {
        return hexDecode(m_keyMaterial);
    }
    return std::vector<unsigned char>(m_keyMaterial.begin(), m_keyMaterial.end());
}

PublicKey PublicKey::fromMaterialBytes(
    CryptoAlgorithm algorithm,
    const std::vector<unsigned char>& bytes
) {
    if (algorithm == CryptoAlgorithm::CLASSIC_ED25519 ||
        algorithm == CryptoAlgorithm::BLS12_381) {
        return PublicKey(algorithm, hexEncode(bytes));
    }
    return PublicKey(algorithm, std::string(bytes.begin(), bytes.end()));
}

std::string PublicKey::encode() const {
    serialization::CanonicalWriter writer;
    writer.writeUInt8(cryptoAlgorithmTag(m_algorithm));
    writer.writeBytes(materialBytes());
    return writer.byteString();
}

} // namespace nodo::crypto
