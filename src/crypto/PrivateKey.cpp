#include "crypto/PrivateKey.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::crypto {

namespace {

constexpr std::size_t ED25519_PRIVATE_KEY_SIZE = 32;
constexpr std::size_t BLS12_381_PRIVATE_KEY_SIZE = 32;

} // namespace

PrivateKey::PrivateKey() noexcept
    : m_algorithm(CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE),
      m_keyBytes() {}

PrivateKey::PrivateKey(
    CryptoAlgorithm algorithm,
    SecureBuffer keyBytes
) noexcept
    : m_algorithm(algorithm),
      m_keyBytes(std::move(keyBytes)) {}

PrivateKey::PrivateKey(PrivateKey&& other) noexcept
    : m_algorithm(other.m_algorithm),
      m_keyBytes(std::move(other.m_keyBytes)) {
    other.m_algorithm = CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE;
}

PrivateKey& PrivateKey::operator=(PrivateKey&& other) noexcept {
    if (this != &other) {
        m_algorithm = other.m_algorithm;
        m_keyBytes = std::move(other.m_keyBytes);
        other.m_algorithm = CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE;
    }
    return *this;
}

PrivateKey PrivateKey::fromHex(
    CryptoAlgorithm algorithm,
    std::string_view hex
) {
    try {
        return PrivateKey(algorithm, SecureBuffer::fromHex(hex));
    } catch (const std::invalid_argument&) {
        return PrivateKey(algorithm, SecureBuffer());
    }
}

CryptoAlgorithm PrivateKey::algorithm() const noexcept {
    return m_algorithm;
}

bool PrivateKey::isValid() const noexcept {
    if (m_keyBytes.empty()) {
        return false;
    }

    if (m_algorithm == CryptoAlgorithm::CLASSIC_ED25519) {
        return m_keyBytes.size() == ED25519_PRIVATE_KEY_SIZE;
    }

    if (m_algorithm == CryptoAlgorithm::BLS12_381) {
        return m_keyBytes.size() == BLS12_381_PRIVATE_KEY_SIZE;
    }

    return true;
}

const SecureBuffer& PrivateKey::keyBytesForSigningOnly() const noexcept {
    return m_keyBytes;
}

SecureBuffer PrivateKey::hexForKeyStorageOnly() const {
    return SecureBuffer::hexOf(m_keyBytes.data(), m_keyBytes.size());
}

void PrivateKey::wipe() noexcept {
    m_keyBytes.wipe();
}

} // namespace nodo::crypto
