#ifndef NODO_CRYPTO_KEY_ENCRYPTION_SERVICE_HPP
#define NODO_CRYPTO_KEY_ENCRYPTION_SERVICE_HPP

#include "crypto/SecureMemory.hpp"

#include <string>
#include <string_view>

namespace nodo::crypto {

/*
 * KeyEncryptionService implements symmetric encryption for key material at
 * rest using AES-256-GCM with a password-derived key.
 *
 * Key derivation: PBKDF2-HMAC-SHA256, 200 000 iterations, 32-byte output.
 * Encryption:     AES-256-GCM, 12-byte random nonce, 16-byte authentication tag.
 * Wire format:    "NODO_ENC_V1:" || hex( salt(32) || nonce(12) || tag(16) || ciphertext )
 *
 * Security principles:
 * - Salt and nonce are randomly generated per encryption call.
 * - The GCM authentication tag covers both ciphertext and the keyId AAD,
 *   so swapping an encrypted blob to a different keyId is detected.
 * - Private key material never appears in the returned envelope string.
 * - An incorrect password returns a rejection, not partial data.
 * - Secrets are wiped on every path, including failures (roadmap 2.9): the
 *   derived AES key and the decryption output live in SecureBuffer, so the
 *   unauthenticated plaintext GCM writes before its tag check fails is wiped
 *   too. Password and plaintext are borrowed as string_view, never copied.
 */
class KeyEncryptionService {
public:
    static constexpr int SALT_BYTES   = 32;
    static constexpr int NONCE_BYTES  = 12;
    static constexpr int TAG_BYTES    = 16;
    static constexpr int KEY_BYTES    = 32;
    static constexpr int PBKDF2_ITERS = 200000;

    /*
     * Encrypt plaintext private key material.
     *
     * @param keyId      Used as AAD to bind ciphertext to this specific key.
     * @param plaintext  Private key material (the key store's hex text form).
     * @param password   User-supplied passphrase (UTF-8).
     * @returns          Encrypted envelope, or empty on error.
     */
    static std::string encrypt(
        const std::string& keyId,
        std::string_view plaintext,
        std::string_view password
    );

    /*
     * Decrypt an envelope produced by encrypt().
     *
     * @returns  Recovered plaintext in secure memory, or an empty buffer on
     *           any failure (malformed envelope, wrong password, tampering).
     */
    static SecureBuffer decrypt(
        const std::string& keyId,
        const std::string& envelope,
        std::string_view password
    );

    /*
     * Returns true if the envelope has the correct structure and the
     * password authenticates correctly. The recovered plaintext is wiped
     * before returning.
     */
    static bool verify(
        const std::string& keyId,
        const std::string& envelope,
        std::string_view password
    );

    static bool isEncryptedEnvelope(std::string_view value);
};

} // namespace nodo::crypto

#endif
