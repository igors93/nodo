#ifndef NODO_CRYPTO_KEY_STORE_HPP
#define NODO_CRYPTO_KEY_STORE_HPP

#include "crypto/CryptoSuiteId.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/LocalIdentity.hpp"
#include "crypto/KeyEncryptionPolicy.hpp"
#include "crypto/SecureMemory.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::crypto {

enum class KeyStoreKeyType {
    USER,
    VALIDATOR
};

std::string keyStoreKeyTypeToString(
    KeyStoreKeyType keyType
);

KeyStoreKeyType keyStoreKeyTypeFromString(
    const std::string& value
);

class StoredKeyMetadata {
public:
    StoredKeyMetadata();

    StoredKeyMetadata(
        std::string keyId,
        CryptoAlgorithm algorithm,
        CryptoSuiteId suite,
        KeyStoreKeyType keyType,
        std::string provider,
        PublicKey publicKey,
        std::string address,
        std::int64_t createdAt,
        std::string networkProfile = "localnet",
        KeyEncryptionLevel encryptionLevel = KeyEncryptionLevel::PLAINTEXT
    );

    const std::string& keyId() const;
    CryptoAlgorithm algorithm() const;
    CryptoSuiteId suite() const;
    KeyStoreKeyType keyType() const;
    const std::string& provider() const;
    const PublicKey& publicKey() const;
    const std::string& address() const;
    std::int64_t createdAt() const;
    const std::string& networkProfile() const;
    KeyEncryptionLevel encryptionLevel() const;

    bool isLocalnetOnly() const;
    bool isValid() const;
    std::string serializePublic() const;

private:
    std::string m_keyId;
    CryptoAlgorithm m_algorithm;
    CryptoSuiteId m_suite;
    KeyStoreKeyType m_keyType;
    std::string m_provider;
    PublicKey m_publicKey;
    std::string m_address;
    std::int64_t m_createdAt;
    std::string m_networkProfile;
    KeyEncryptionLevel m_encryptionLevel;
};

enum class KeyStoreStatus {
    OK,
    ALREADY_EXISTS,
    NOT_FOUND,
    INVALID_INPUT,
    IO_ERROR
};

std::string keyStoreStatusToString(
    KeyStoreStatus status
);

class KeyStoreCreateResult {
public:
    KeyStoreCreateResult();

    static KeyStoreCreateResult created(
        StoredKeyMetadata metadata,
        std::filesystem::path path
    );

    static KeyStoreCreateResult rejected(
        KeyStoreStatus status,
        std::string reason
    );

    KeyStoreStatus status() const;
    const std::string& reason() const;
    const StoredKeyMetadata& metadata() const;
    const std::filesystem::path& path() const;
    bool success() const;

private:
    KeyStoreStatus m_status;
    std::string m_reason;
    StoredKeyMetadata m_metadata;
    std::filesystem::path m_path;
};

class KeyStoreLoadResult {
public:
    KeyStoreLoadResult();

    static KeyStoreLoadResult loaded(
        std::string keyId,
        KeyPair keyPair,
        StoredKeyMetadata metadata
    );

    static KeyStoreLoadResult rejected(
        KeyStoreStatus status,
        std::string reason
    );

    KeyStoreStatus status() const;
    const std::string& reason() const;
    const std::string& keyId() const;
    const KeyPair& keyPair() const;
    const StoredKeyMetadata& metadata() const;
    bool loaded() const;

private:
    KeyStoreStatus m_status;
    std::string m_reason;
    std::string m_keyId;
    KeyPair m_keyPair;
    StoredKeyMetadata m_metadata;
};

class KeyStoreListResult {
public:
    KeyStoreListResult();

    static KeyStoreListResult loaded(
        std::vector<StoredKeyMetadata> keys
    );

    static KeyStoreListResult rejected(
        KeyStoreStatus status,
        std::string reason
    );

    KeyStoreStatus status() const;
    const std::string& reason() const;
    const std::vector<StoredKeyMetadata>& keys() const;
    bool loaded() const;

private:
    KeyStoreStatus m_status;
    std::string m_reason;
    std::vector<StoredKeyMetadata> m_keys;
};

class KeyStoreMigrateResult {
public:
    KeyStoreMigrateResult();

    static KeyStoreMigrateResult migratedKey(
        StoredKeyMetadata metadata,
        std::filesystem::path path
    );

    static KeyStoreMigrateResult unchanged(
        StoredKeyMetadata metadata,
        std::filesystem::path path,
        std::string reason
    );

    static KeyStoreMigrateResult rejected(
        KeyStoreStatus status,
        std::string reason
    );

    KeyStoreStatus status() const;
    const std::string& reason() const;
    const StoredKeyMetadata& metadata() const;
    const std::filesystem::path& path() const;
    bool migrated() const;
    bool success() const;

private:
    KeyStoreStatus m_status;
    std::string m_reason;
    StoredKeyMetadata m_metadata;
    std::filesystem::path m_path;
    bool m_migrated;
};

class KeyStore {
public:
    static constexpr const char* USER_PROVIDER =
        "OPENSSL_ED25519_PROVIDER_V1";

    static constexpr const char* VALIDATOR_PROVIDER =
        "BLST_BLS12_381_PROVIDER_V1";

    static constexpr const char* LOCAL_NETWORK_PROFILE =
        "localnet";

    static KeyStoreCreateResult createLocalKey(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        const std::string& seed,
        std::int64_t createdAt,
        std::string_view password = {},
        const std::string& networkProfile = LOCAL_NETWORK_PROFILE
    );

    static KeyStoreCreateResult createLocalKey(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        KeyStoreKeyType keyType,
        const std::string& seed,
        std::int64_t createdAt,
        std::string_view password = {},
        const std::string& networkProfile = LOCAL_NETWORK_PROFILE
    );

    // Creates a key from the operating system CSPRNG. Official networks must
    // use this: a seed-derived key is only as secret as its seed, and the
    // seeds createLocalKey() receives are derivable from public data.
    static KeyStoreCreateResult createRandomKey(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        KeyStoreKeyType keyType,
        std::int64_t createdAt,
        std::string_view password = {},
        const std::string& networkProfile = LOCAL_NETWORK_PROFILE
    );

    static KeyStoreLoadResult loadKey(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        std::string_view password = {},
        bool metadataOnly = false
    );

    static KeyStoreListResult listKeys(
        const std::filesystem::path& keysDirectory
    );

    /*
     * Returns true if the stored key file uses an encrypted envelope that
     * should be migrated (legacy PBKDF2 NODO_ENC_V1 or NODO_ENC_V2 with
     * parameters weaker than targetParameters). Does not require the password.
     */
    static bool keyNeedsEncryptionMigration(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        const Argon2idParameters& targetParameters =
            KeyEncryptionService::defaultParameters()
    );

    /*
     * Safely migrates an encrypted key file (e.g. legacy PBKDF2 NODO_ENC_V1 or
     * weaker NODO_ENC_V2 parameters) in place to Argon2id NODO_ENC_V2 with
     * targetParameters. Preserves the exact private key and metadata, verifies
     * round-trip decryption before writing, and replaces the file atomically.
     */
    static KeyStoreMigrateResult migrateKeyEncryption(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        std::string_view password,
        const Argon2idParameters& targetParameters =
            KeyEncryptionService::defaultParameters()
    );

    static std::filesystem::path keyFilePath(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId
    );

    static std::filesystem::path indexFilePath(
        const std::filesystem::path& keysDirectory
    );

    static bool isSafeKeyId(
        const std::string& keyId
    );

private:
    static KeyStoreCreateResult storeNewKey(
        const std::filesystem::path& keysDirectory,
        const std::string& keyId,
        KeyStoreKeyType keyType,
        const std::function<KeyPair()>& generateKeyPair,
        std::int64_t createdAt,
        std::string_view password,
        const std::string& networkProfile
    );

    // The serialized key file, assembled in secure memory: for a plaintext
    // key it contains the private key.
    static SecureBuffer keyFileContents(
        const std::string& keyId,
        KeyStoreKeyType keyType,
        const KeyPair& keyPair,
        std::int64_t createdAt,
        std::string_view password = {},
        const std::string& networkProfile = LOCAL_NETWORK_PROFILE,
        const Argon2idParameters& encryptionParameters =
            KeyEncryptionService::defaultParameters()
    );

    static KeyStoreLoadResult decodeKeyFile(
        const std::string& keyId,
        std::string_view contents,
        std::string_view password = {},
        bool metadataOnly = false
    );

    static std::string indexFileContents(
        const std::vector<StoredKeyMetadata>& keys
    );

    static void writeIndex(
        const std::filesystem::path& keysDirectory
    );
};

} // namespace nodo::crypto

#endif
