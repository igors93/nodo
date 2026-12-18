#include "crypto/KeyEncryptionService.hpp"

#include "crypto/Hex.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <climits>
#include <memory>
#include <vector>

namespace nodo::crypto {

namespace {

constexpr std::string_view ENVELOPE_PREFIX = "NODO_ENC_V1:";

using CipherContextPtr =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

// Decodes public envelope fields (salt, nonce, tag, ciphertext); none of
// them is secret. Accepts either hex case, as earlier envelopes may.
bool hexToBytes(
    std::string_view hex,
    std::vector<unsigned char>& out
) {
    if (hex.size() % 2 != 0) return false;
    const auto toNibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.resize(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int high = toNibble(hex[i * 2]);
        const int low = toNibble(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<unsigned char>((high << 4) | low);
    }
    return true;
}

// PBKDF2-HMAC-SHA256 straight into secure memory: the derived AES key is
// wiped when `key` is released, whichever path the caller leaves by.
bool deriveKey(
    std::string_view password,
    const unsigned char* salt,
    SecureBuffer& key
) {
    if (password.empty() ||
        password.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    key = SecureBuffer(KeyEncryptionService::KEY_BYTES);
    return PKCS5_PBKDF2_HMAC(
        password.data(),
        static_cast<int>(password.size()),
        salt,
        KeyEncryptionService::SALT_BYTES,
        KeyEncryptionService::PBKDF2_ITERS,
        EVP_sha256(),
        static_cast<int>(key.size()),
        key.data()
    ) == 1;
}

bool fitsOpenSslLength(std::size_t size) {
    return size <= static_cast<std::size_t>(INT_MAX - EVP_MAX_BLOCK_LENGTH);
}

} // namespace

std::string KeyEncryptionService::encrypt(
    const std::string& keyId,
    std::string_view plaintext,
    std::string_view password
) {
    if (plaintext.empty() || password.empty() || keyId.empty() ||
        !fitsOpenSslLength(plaintext.size()) ||
        !fitsOpenSslLength(keyId.size())) {
        return "";
    }

    std::array<unsigned char, SALT_BYTES> salt = {};
    std::array<unsigned char, NONCE_BYTES> nonce = {};
    if (RAND_bytes(salt.data(), SALT_BYTES) != 1 ||
        RAND_bytes(nonce.data(), NONCE_BYTES) != 1) {
        return "";
    }

    SecureBuffer key;
    if (!deriveKey(password, salt.data(), key)) {
        return "";
    }

    // Freeing the context also wipes the expanded AES key schedule.
    const CipherContextPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return "";

    std::vector<unsigned char> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    std::array<unsigned char, TAG_BYTES> tag = {};
    int outLen = 0;
    int totalLen = 0;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_BYTES, nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return "";
    }

    // AAD: bind ciphertext to keyId
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &outLen,
            reinterpret_cast<const unsigned char*>(keyId.data()),
            static_cast<int>(keyId.size())) != 1) {
        return "";
    }

    if (EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &outLen,
            reinterpret_cast<const unsigned char*>(plaintext.data()),
            static_cast<int>(plaintext.size())) != 1) {
        return "";
    }
    totalLen = outLen;

    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + totalLen, &outLen) != 1) {
        return "";
    }
    totalLen += outLen;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_BYTES, tag.data()) != 1) {
        return "";
    }

    // Encode: prefix + hex(salt) + hex(nonce) + hex(tag) + hex(ciphertext)
    return std::string(ENVELOPE_PREFIX)
        + hexEncode(salt.data(), salt.size())
        + hexEncode(nonce.data(), nonce.size())
        + hexEncode(tag.data(), tag.size())
        + hexEncode(ciphertext.data(), static_cast<std::size_t>(totalLen));
}

SecureBuffer KeyEncryptionService::decrypt(
    const std::string& keyId,
    const std::string& envelope,
    std::string_view password
) {
    if (!isEncryptedEnvelope(envelope)) return {};
    if (password.empty() || keyId.empty() || !fitsOpenSslLength(keyId.size())) {
        return {};
    }

    const std::string_view hex =
        std::string_view(envelope).substr(ENVELOPE_PREFIX.size());

    // Minimum hex chars: salt(64) + nonce(24) + tag(32)
    const std::size_t minHexLen = SALT_BYTES * 2 + NONCE_BYTES * 2 + TAG_BYTES * 2;
    if (hex.size() < minHexLen) return {};

    std::size_t pos = 0;
    std::vector<unsigned char> salt, nonce, tag, ciphertext;
    if (!hexToBytes(hex.substr(pos, SALT_BYTES * 2), salt)) return {};
    pos += SALT_BYTES * 2;
    if (!hexToBytes(hex.substr(pos, NONCE_BYTES * 2), nonce)) return {};
    pos += NONCE_BYTES * 2;
    if (!hexToBytes(hex.substr(pos, TAG_BYTES * 2), tag)) return {};
    pos += TAG_BYTES * 2;
    if (!hexToBytes(hex.substr(pos), ciphertext)) return {};
    if (!fitsOpenSslLength(ciphertext.size())) return {};

    SecureBuffer key;
    if (!deriveKey(password, salt.data(), key)) return {};

    const CipherContextPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return {};

    // GCM writes plaintext before the tag is checked. Keeping the output in
    // secure memory means even unauthenticated plaintext is wiped on failure.
    SecureBuffer plaintext(ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int outLen = 0;
    int totalLen = 0;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_BYTES, nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return {};
    }

    // AAD
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &outLen,
            reinterpret_cast<const unsigned char*>(keyId.data()),
            static_cast<int>(keyId.size())) != 1) {
        return {};
    }

    if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &outLen,
            ciphertext.data(),
            static_cast<int>(ciphertext.size())) != 1) {
        return {};
    }
    totalLen = outLen;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_BYTES,
            tag.data()) != 1) {
        return {};
    }

    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + totalLen, &outLen) != 1) {
        return {};
    }
    totalLen += outLen;

    plaintext.resize(static_cast<std::size_t>(totalLen));
    return plaintext;
}

bool KeyEncryptionService::verify(
    const std::string& keyId,
    const std::string& envelope,
    std::string_view password
) {
    return !decrypt(keyId, envelope, password).empty();
}

bool KeyEncryptionService::isEncryptedEnvelope(std::string_view value) {
    return value.substr(0, ENVELOPE_PREFIX.size()) == ENVELOPE_PREFIX;
}

} // namespace nodo::crypto
