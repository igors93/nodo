#ifndef NODO_CRYPTO_KEY_ENCRYPTION_SERVICE_HPP
#define NODO_CRYPTO_KEY_ENCRYPTION_SERVICE_HPP

#include "crypto/SecureMemory.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::crypto {

/*
 * Versioned Argon2id (RFC 9106, version 0x13 = 19) key-derivation parameters
 * serialized in NODO_ENC_V2 envelopes and authenticated via AES-256-GCM AAD.
 */
struct Argon2idParameters {
    std::uint32_t version = 19U;
    std::uint32_t memoryKiB = 65536U; // 64 MiB
    std::uint32_t iterations = 3U;
    std::uint32_t parallelism = 1U;

    bool isValid() const noexcept;
    bool meetsMinimum(const Argon2idParameters& minimum) const noexcept;
    bool operator==(const Argon2idParameters&) const noexcept = default;
};

enum class KeyEncryptionFormat {
    UNKNOWN,
    LEGACY_PBKDF2_V1,
    ARGON2ID_V2
};

/*
 * KeyEncryptionService implements symmetric encryption for key material at
 * rest using AES-256-GCM with a password-derived key.
 *
 * Current format (NODO_ENC_V2, roadmap 2.10 — exclusive for all new files):
 *   Key derivation: Argon2id v1.3 (RFC 9106), versioned parameters
 *                   (default: 64 MiB memory, 3 iterations, parallelism 1),
 *                   32-byte CSPRNG salt, 32-byte derived key.
 *   Encryption:     AES-256-GCM, 12-byte CSPRNG nonce, 16-byte tag.
 *   AAD:            length-prefixed versioned header + keyId so neither the
 *                   key binding nor the KDF parameters can be modified.
 *   Wire format:    "NODO_ENC_V2:argon2id;v=19;m=<KiB>;t=<iters>;p=<lanes>:"
 *                   || lower_hex( salt(32) || nonce(12) || tag(16) || ciphertext )
 *
 * Legacy format (NODO_ENC_V1 — read-only for compatibility and migration):
 *   Key derivation: PBKDF2-HMAC-SHA256, 200 000 iterations, 32-byte salt.
 *   Wire format:    "NODO_ENC_V1:" || hex( salt(32) || nonce(12) || tag(16) || ciphertext )
 *   AAD:            keyId
 *
 * Security principles:
 * - New encryptions use Argon2id exclusively; PBKDF2 is never used to write
 *   new envelopes.
 * - Strict minimum and maximum bounds on memory, iterations, parallelism, and
 *   envelope size block both weak parameter downgrades and DoS/OOM attacks
 *   from maliciously crafted key files.
 * - Salt and nonce are randomly generated per encryption call via CSPRNG.
 * - Secrets (derived keys, KDF buffers, decrypted plaintext) live in
 *   SecureBuffer and are wiped via OPENSSL_cleanse on every path (roadmap 2.9).
 */
class KeyEncryptionService {
public:
    static constexpr int SALT_BYTES   = 32;
    static constexpr int NONCE_BYTES  = 12;
    static constexpr int TAG_BYTES    = 16;
    static constexpr int KEY_BYTES    = 32;

    // Read-only legacy PBKDF2-HMAC-SHA256 iteration count (NODO_ENC_V1).
    static constexpr int LEGACY_PBKDF2_ITERS = 200000;

    // Versioned Argon2id parameters and resource-safety bounds (NODO_ENC_V2).
    static constexpr std::uint32_t ARGON2_VERSION             = 19U;     // 0x13
    static constexpr std::uint32_t DEFAULT_ARGON2_MEMORY_KIB  = 65536U;  // 64 MiB
    static constexpr std::uint32_t DEFAULT_ARGON2_ITERATIONS  = 3U;
    static constexpr std::uint32_t DEFAULT_ARGON2_PARALLELISM = 1U;

    static constexpr std::uint32_t MIN_ARGON2_MEMORY_KIB      = 19456U;  // 19 MiB (OWASP floor)
    static constexpr std::uint32_t MAX_ARGON2_MEMORY_KIB      = 262144U; // 256 MiB DoS cap
    static constexpr std::uint32_t MIN_ARGON2_ITERATIONS      = 2U;
    static constexpr std::uint32_t MAX_ARGON2_ITERATIONS      = 16U;
    static constexpr std::uint32_t MIN_ARGON2_PARALLELISM     = 1U;
    static constexpr std::uint32_t MAX_ARGON2_PARALLELISM     = 8U;

    static constexpr std::size_t MAX_ENVELOPE_BYTES = 16384U;

    static Argon2idParameters defaultParameters() noexcept;

    /*
     * Encrypt plaintext private key material exclusively with Argon2id
     * (NODO_ENC_V2) using defaultParameters().
     */
    static std::string encrypt(
        const std::string& keyId,
        std::string_view plaintext,
        std::string_view password
    );

    /*
     * Encrypt plaintext private key material exclusively with Argon2id
     * (NODO_ENC_V2) using explicit validated parameters. Returns empty string
     * if parameters violate security or resource bounds.
     */
    static std::string encrypt(
        const std::string& keyId,
        std::string_view plaintext,
        std::string_view password,
        const Argon2idParameters& parameters
    );

    /*
     * Decrypt a NODO_ENC_V2 (Argon2id) or legacy NODO_ENC_V1 (PBKDF2) envelope.
     *
     * @returns  Recovered plaintext in secure memory, or an empty buffer on
     *           any failure (malformed envelope, out-of-bounds parameters,
     *           wrong password, tampering).
     */
    static SecureBuffer decrypt(
        const std::string& keyId,
        const std::string& envelope,
        std::string_view password
    );

    /*
     * Returns true if the envelope has valid structure and parameters and the
     * password authenticates correctly. Recovered plaintext is wiped before
     * returning.
     */
    static bool verify(
        const std::string& keyId,
        const std::string& envelope,
        std::string_view password
    );

    /*
     * Decrypt an existing envelope (legacy NODO_ENC_V1 or older NODO_ENC_V2)
     * and re-encrypt the exact recovered plaintext as NODO_ENC_V2 using
     * targetParameters (fresh CSPRNG salt and nonce). Returns empty string on
     * any error without leaking plaintext.
     */
    static std::string migrateEnvelope(
        const std::string& keyId,
        const std::string& envelope,
        std::string_view password,
        const Argon2idParameters& targetParameters = defaultParameters()
    );

    static KeyEncryptionFormat detectFormat(std::string_view value) noexcept;
    static bool isEncryptedEnvelope(std::string_view value) noexcept;
    static bool isLegacyEnvelope(std::string_view value) noexcept;

    /*
     * True if `value` is a legacy NODO_ENC_V1 envelope or a NODO_ENC_V2
     * envelope whose parameters are weaker than `targetParameters`.
     */
    static bool needsMigration(
        std::string_view value,
        const Argon2idParameters& targetParameters = defaultParameters()
    ) noexcept;

    /*
     * Parses and validates the versioned Argon2id parameters of a NODO_ENC_V2
     * envelope without running key derivation. Returns std::nullopt for
     * non-V2 inputs, malformed headers, or out-of-bounds parameters.
     */
    static std::optional<Argon2idParameters> inspectArgon2idParameters(
        std::string_view envelope
    ) noexcept;

    /*
     * Structural and parameter-bounds validation for V1 and V2 envelopes
     * without running the KDF. Used to reject malformed or maliciously
     * parameterized key files fail-closed before allocating KDF memory.
     */
    static bool isWellFormedEnvelope(std::string_view envelope) noexcept;
};

namespace testing {

/*
 * Test-only access to the raw RFC 9106 Argon2id primitive (both OpenSSL 3.2+
 * EVP_KDF and the portable RFC 9106 implementation) for official test-vector
 * verification. Production code never calls this directly.
 */
bool deriveArgon2idPortableForTest(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen = KeyEncryptionService::KEY_BYTES
);

bool deriveArgon2idActiveBackendForTest(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen = KeyEncryptionService::KEY_BYTES
);

} // namespace testing

} // namespace nodo::crypto

#endif
