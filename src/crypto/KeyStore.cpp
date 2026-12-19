#include "utils/SafeScalar.hpp"
#include "crypto/KeyStore.hpp"

#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/AddressDerivation.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <utility>


#if defined(__unix__) || defined(__APPLE__)
#include <sys/stat.h>
#endif

namespace nodo::crypto {

namespace {

// V4: the address is derived with the domain-separated hash of ADR 0016. An
// older file names another address for the same key and is refused.
constexpr const char* KEY_FILE_VERSION_V4 =
    "NODO_KEY_FILE_V4";

constexpr const char* KEY_INDEX_VERSION =
    "NODO_KEY_INDEX_V1";

bool isSafeScalar(
    const std::string& value
) {
  return utils::isSafeIdentifier(value, std::string::npos, "_-.:#");
}

// The returned views borrow the caller's secure buffer. Keep it alive until
// every field has been consumed, including during a metadata-only read.
serialization::KeyValueFileView parseKeyFileDocument(
    std::string_view contents
) {
    serialization::KeyValueFileView document =
        serialization::KeyValueFileCodec::parseView(
            contents,
            KEY_FILE_VERSION_V4
        );

    document.requireOnlyFields(
        {
            "keyId",
            "algorithm",
            "suite",
            "keyType",
            "provider",
            "networkProfile",
            "publicKeyMaterial",
            "privateKeyMaterial",
            "address",
            "createdAt"
        }
    );

    return document;
}

} // namespace

std::string keyStoreKeyTypeToString(
    KeyStoreKeyType keyType
) {
    switch (keyType) {
        case KeyStoreKeyType::USER:
            return "user";
        case KeyStoreKeyType::VALIDATOR:
            return "validator";
        default:
            return "user";
    }
}

KeyStoreKeyType keyStoreKeyTypeFromString(
    const std::string& value
) {
    if (value == "validator") {
        return KeyStoreKeyType::VALIDATOR;
    }

    return KeyStoreKeyType::USER;
}

StoredKeyMetadata::StoredKeyMetadata()
    : m_keyId(""),
      m_algorithm(CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE),
      m_suite(CryptoSuiteId::UNKNOWN),
      m_keyType(KeyStoreKeyType::USER),
      m_provider(""),
      m_publicKey(),
      m_address(""),
      m_createdAt(0),
      m_networkProfile(""),
      m_encryptionLevel(KeyEncryptionLevel::PLAINTEXT) {}

StoredKeyMetadata::StoredKeyMetadata(
    std::string keyId,
    CryptoAlgorithm algorithm,
    CryptoSuiteId suite,
    KeyStoreKeyType keyType,
    std::string provider,
    PublicKey publicKey,
    std::string address,
    std::int64_t createdAt,
    std::string networkProfile,
    KeyEncryptionLevel encryptionLevel
)
    : m_keyId(std::move(keyId)),
      m_algorithm(algorithm),
      m_suite(suite),
      m_keyType(keyType),
      m_provider(std::move(provider)),
      m_publicKey(std::move(publicKey)),
      m_address(std::move(address)),
      m_createdAt(createdAt),
      m_networkProfile(std::move(networkProfile)),
      m_encryptionLevel(encryptionLevel) {}

const std::string& StoredKeyMetadata::keyId() const {
    return m_keyId;
}

CryptoAlgorithm StoredKeyMetadata::algorithm() const {
    return m_algorithm;
}

CryptoSuiteId StoredKeyMetadata::suite() const {
    return m_suite;
}

KeyStoreKeyType StoredKeyMetadata::keyType() const {
    return m_keyType;
}

const std::string& StoredKeyMetadata::provider() const {
    return m_provider;
}

const PublicKey& StoredKeyMetadata::publicKey() const {
    return m_publicKey;
}

const std::string& StoredKeyMetadata::address() const {
    return m_address;
}

std::int64_t StoredKeyMetadata::createdAt() const {
    return m_createdAt;
}

const std::string& StoredKeyMetadata::networkProfile() const {
    return m_networkProfile;
}

KeyEncryptionLevel StoredKeyMetadata::encryptionLevel() const {
    return m_encryptionLevel;
}

bool StoredKeyMetadata::isLocalnetOnly() const {
    return m_networkProfile == KeyStore::LOCAL_NETWORK_PROFILE ||
           m_networkProfile == "localnet-soak";
}

bool StoredKeyMetadata::isValid() const {
    if (!KeyStore::isSafeKeyId(m_keyId)) { return false; }
    if (!isSafeScalar(m_provider)) { return false; }
    if (!isSafeScalar(m_networkProfile)) { return false; }
    if (!isSupportedCryptoSuite(m_suite)) { return false; }
    if (!m_publicKey.isValid()) { return false; }
    if (!isSafeScalar(m_publicKey.keyMaterial())) { return false; }
    if (!isSafeScalar(m_address)) { return false; }
    if (m_createdAt <= 0) { return false; }

    if (m_publicKey.algorithm() != m_algorithm) {
        return false;
    }

    if (m_keyType == KeyStoreKeyType::USER &&
        (m_algorithm != CryptoAlgorithm::CLASSIC_ED25519 ||
         m_provider != KeyStore::USER_PROVIDER)) {
        return false;
    }

    if (m_keyType == KeyStoreKeyType::VALIDATOR &&
        (m_algorithm != CryptoAlgorithm::BLS12_381 ||
         m_provider != KeyStore::VALIDATOR_PROVIDER)) {
        return false;
    }

    if (isDevelopmentOnlyAlgorithm(m_algorithm)) {
        return false;
    }

    if (!isLocalnetOnly()) {
        if (m_encryptionLevel == KeyEncryptionLevel::PLAINTEXT) {
            return false;
        }
        if (!KeyEncryptionPolicy::isAcceptable(m_encryptionLevel, m_networkProfile)) {
            return false;
        }
    }

    return LocalNodeKeyIdentity(
        m_keyId,
        m_publicKey,
        m_address
    ).isValid();
}

std::string StoredKeyMetadata::serializePublic() const {
    std::ostringstream oss;

    oss << "StoredKeyMetadata{"
        << "keyId=" << m_keyId
        << ";keyType=" << keyStoreKeyTypeToString(m_keyType)
        << ";suite=" << cryptoSuiteIdToString(m_suite)
        << ";algorithm=" << cryptoAlgorithmToString(m_algorithm)
        << ";provider=" << m_provider
        << ";networkProfile=" << m_networkProfile
        << ";encryptionLevel=" << keyEncryptionLevelToString(m_encryptionLevel)
        << ";publicKeyFingerprint=" << m_publicKey.fingerprint().toHex()
        << ";address=" << m_address
        << ";createdAt=" << m_createdAt
        << "}";

    return oss.str();
}

std::string keyStoreStatusToString(
    KeyStoreStatus status
) {
    switch (status) {
        case KeyStoreStatus::OK:
            return "OK";
        case KeyStoreStatus::ALREADY_EXISTS:
            return "ALREADY_EXISTS";
        case KeyStoreStatus::NOT_FOUND:
            return "NOT_FOUND";
        case KeyStoreStatus::INVALID_INPUT:
            return "INVALID_INPUT";
        case KeyStoreStatus::IO_ERROR:
            return "IO_ERROR";
        default:
            return "IO_ERROR";
    }
}

KeyStoreCreateResult::KeyStoreCreateResult()
    : m_status(KeyStoreStatus::IO_ERROR),
      m_reason("Uninitialized key store create result."),
      m_metadata(),
      m_path() {}

KeyStoreCreateResult KeyStoreCreateResult::created(
    StoredKeyMetadata metadata,
    std::filesystem::path path
) {
    KeyStoreCreateResult result;
    result.m_status = KeyStoreStatus::OK;
    result.m_reason = "";
    result.m_metadata = std::move(metadata);
    result.m_path = std::move(path);
    return result;
}

KeyStoreCreateResult KeyStoreCreateResult::rejected(
    KeyStoreStatus status,
    std::string reason
) {
    KeyStoreCreateResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

KeyStoreStatus KeyStoreCreateResult::status() const {
    return m_status;
}

const std::string& KeyStoreCreateResult::reason() const {
    return m_reason;
}

const StoredKeyMetadata& KeyStoreCreateResult::metadata() const {
    return m_metadata;
}

const std::filesystem::path& KeyStoreCreateResult::path() const {
    return m_path;
}

bool KeyStoreCreateResult::success() const {
    return m_status == KeyStoreStatus::OK &&
           m_metadata.isValid();
}

KeyStoreLoadResult::KeyStoreLoadResult()
    : m_status(KeyStoreStatus::IO_ERROR),
      m_reason("Uninitialized key store load result."),
      m_keyId(""),
      m_keyPair(),
      m_metadata() {}

KeyStoreLoadResult KeyStoreLoadResult::loaded(
    std::string keyId,
    KeyPair keyPair,
    StoredKeyMetadata metadata
) {
    KeyStoreLoadResult result;
    result.m_status = KeyStoreStatus::OK;
    result.m_reason = "";
    result.m_keyId = std::move(keyId);
    result.m_keyPair = std::move(keyPair);
    result.m_metadata = std::move(metadata);
    return result;
}

KeyStoreLoadResult KeyStoreLoadResult::rejected(
    KeyStoreStatus status,
    std::string reason
) {
    KeyStoreLoadResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

KeyStoreStatus KeyStoreLoadResult::status() const {
    return m_status;
}

const std::string& KeyStoreLoadResult::reason() const {
    return m_reason;
}

const std::string& KeyStoreLoadResult::keyId() const {
    return m_keyId;
}

const KeyPair& KeyStoreLoadResult::keyPair() const {
    return m_keyPair;
}

const StoredKeyMetadata& KeyStoreLoadResult::metadata() const {
    return m_metadata;
}

bool KeyStoreLoadResult::loaded() const {
    return m_status == KeyStoreStatus::OK &&
           m_metadata.isValid();
}

KeyStoreListResult::KeyStoreListResult()
    : m_status(KeyStoreStatus::IO_ERROR),
      m_reason("Uninitialized key store list result."),
      m_keys() {}

KeyStoreListResult KeyStoreListResult::loaded(
    std::vector<StoredKeyMetadata> keys
) {
    KeyStoreListResult result;
    result.m_status = KeyStoreStatus::OK;
    result.m_reason = "";
    result.m_keys = std::move(keys);
    return result;
}

KeyStoreListResult KeyStoreListResult::rejected(
    KeyStoreStatus status,
    std::string reason
) {
    KeyStoreListResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

KeyStoreStatus KeyStoreListResult::status() const {
    return m_status;
}

const std::string& KeyStoreListResult::reason() const {
    return m_reason;
}

const std::vector<StoredKeyMetadata>& KeyStoreListResult::keys() const {
    return m_keys;
}

bool KeyStoreListResult::loaded() const {
    return m_status == KeyStoreStatus::OK;
}

KeyStoreMigrateResult::KeyStoreMigrateResult()
    : m_status(KeyStoreStatus::IO_ERROR),
      m_reason("Uninitialized key store migrate result."),
      m_metadata(),
      m_path(),
      m_migrated(false) {}

KeyStoreMigrateResult KeyStoreMigrateResult::migratedKey(
    StoredKeyMetadata metadata,
    std::filesystem::path path
) {
    KeyStoreMigrateResult result;
    result.m_status = KeyStoreStatus::OK;
    result.m_reason = "";
    result.m_metadata = std::move(metadata);
    result.m_path = std::move(path);
    result.m_migrated = true;
    return result;
}

KeyStoreMigrateResult KeyStoreMigrateResult::unchanged(
    StoredKeyMetadata metadata,
    std::filesystem::path path,
    std::string reason
) {
    KeyStoreMigrateResult result;
    result.m_status = KeyStoreStatus::OK;
    result.m_reason = std::move(reason);
    result.m_metadata = std::move(metadata);
    result.m_path = std::move(path);
    result.m_migrated = false;
    return result;
}

KeyStoreMigrateResult KeyStoreMigrateResult::rejected(
    KeyStoreStatus status,
    std::string reason
) {
    KeyStoreMigrateResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    result.m_migrated = false;
    return result;
}

KeyStoreStatus KeyStoreMigrateResult::status() const {
    return m_status;
}

const std::string& KeyStoreMigrateResult::reason() const {
    return m_reason;
}

const StoredKeyMetadata& KeyStoreMigrateResult::metadata() const {
    return m_metadata;
}

const std::filesystem::path& KeyStoreMigrateResult::path() const {
    return m_path;
}

bool KeyStoreMigrateResult::migrated() const {
    return m_migrated;
}

bool KeyStoreMigrateResult::success() const {
    return m_status == KeyStoreStatus::OK &&
           m_metadata.isValid();
}

KeyStoreCreateResult KeyStore::createLocalKey(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    const std::string& seed,
    std::int64_t createdAt,
    std::string_view password,
    const std::string& networkProfile
) {
    return createLocalKey(
        keysDirectory,
        keyId,
        KeyStoreKeyType::USER,
        seed,
        createdAt,
        password,
        networkProfile
    );
}

KeyStoreCreateResult KeyStore::createLocalKey(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    KeyStoreKeyType keyType,
    const std::string& seed,
    std::int64_t createdAt,
    std::string_view password,
    const std::string& networkProfile
) {
    if (seed.empty()) {
        return KeyStoreCreateResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key creation input is invalid."
        );
    }

    return storeNewKey(
        keysDirectory,
        keyId,
        keyType,
        [&]() {
            return keyType == KeyStoreKeyType::VALIDATOR
                ? KeyPair::createDeterministicBls12381KeyPair(seed)
                : KeyPair::createDeterministicEd25519KeyPair(seed);
        },
        createdAt,
        password,
        networkProfile
    );
}

KeyStoreCreateResult KeyStore::createRandomKey(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    KeyStoreKeyType keyType,
    std::int64_t createdAt,
    std::string_view password,
    const std::string& networkProfile
) {
    return storeNewKey(
        keysDirectory,
        keyId,
        keyType,
        [&]() {
            return keyType == KeyStoreKeyType::VALIDATOR
                ? KeyPair::createBls12381KeyPair()
                : KeyPair::createEd25519KeyPair();
        },
        createdAt,
        password,
        networkProfile
    );
}

KeyStoreCreateResult KeyStore::storeNewKey(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    KeyStoreKeyType keyType,
    const std::function<KeyPair()>& generateKeyPair,
    std::int64_t createdAt,
    std::string_view password,
    const std::string& networkProfile
) {
    if (!isSafeKeyId(keyId) ||
        createdAt <= 0) {
        return KeyStoreCreateResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key creation input is invalid."
        );
    }

    try {
        std::filesystem::create_directories(keysDirectory);

        const std::filesystem::path path =
            keyFilePath(keysDirectory, keyId);

        if (std::filesystem::exists(path)) {
            return KeyStoreCreateResult::rejected(
                KeyStoreStatus::ALREADY_EXISTS,
                "Key already exists."
            );
        }

        const KeyPair keyPair = generateKeyPair();

        const std::string provider =
            keyType == KeyStoreKeyType::VALIDATOR
                ? VALIDATOR_PROVIDER
                : USER_PROVIDER;

        const KeyEncryptionLevel level = password.empty()
            ? KeyEncryptionLevel::PLAINTEXT
            : KeyEncryptionLevel::TESTNET_SAFE;

        const StoredKeyMetadata metadata(
            keyId,
            keyPair.algorithm(),
            CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
            keyType,
            provider,
            keyPair.publicKey(),
            keyPair.address().value(),
            createdAt,
            networkProfile,
            level
        );

        if (!metadata.isValid()) {
            return KeyStoreCreateResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Generated key metadata is invalid."
            );
        }

        const SecureBuffer contents =
            keyFileContents(
                keyId,
                keyType,
                keyPair,
                createdAt,
                password,
                networkProfile
            );

        storage::AtomicFile::writeTextFile(
            path,
            contents.view()
        );

#if defined(__unix__) || defined(__APPLE__)
        if (::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
            const int permissionError = errno;
            std::error_code cleanupError;
            std::filesystem::remove(path, cleanupError);
            throw std::system_error(
                permissionError,
                std::generic_category(),
                "Unable to secure key file permissions"
            );
        }
#endif

        writeIndex(keysDirectory);

        return KeyStoreCreateResult::created(
            metadata,
            path
        );
    } catch (const std::exception& error) {
        return KeyStoreCreateResult::rejected(
            KeyStoreStatus::IO_ERROR,
            error.what()
        );
    }
}

KeyStoreLoadResult KeyStore::loadKey(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    std::string_view password,
    bool metadataOnly
) {
    if (!isSafeKeyId(keyId)) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key id is invalid."
        );
    }

    const std::filesystem::path path =
        keyFilePath(keysDirectory, keyId);

    if (!std::filesystem::exists(path)) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::NOT_FOUND,
            "Key was not found."
        );
    }

    try {
#if defined(__unix__) || defined(__APPLE__)
        // Even metadata queries read the entire file, which may hold a
        // plaintext key. Check the file type and permissions before opening it.
        {
            struct ::stat info{};
            if (::lstat(path.c_str(), &info) != 0) {
                return KeyStoreLoadResult::rejected(
                    KeyStoreStatus::IO_ERROR,
                    "Unable to inspect key file permissions."
                );
            }
            if (!S_ISREG(info.st_mode)) {
                return KeyStoreLoadResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Key file path is not a regular file."
                );
            }
            const mode_t publicBits = info.st_mode & (S_IRWXG | S_IRWXO);
            if (publicBits != 0) {
                return KeyStoreLoadResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Key file has unsafe permissions (group/other access detected). "
                    "This key store is localnet-only — it is not production custody. "
                    "Fix permissions with: chmod 600 " + path.string()
                );
            }
        }
#endif

        const SecureBuffer contents =
            storage::AtomicFile::readSensitiveFile(path);

        const KeyStoreLoadResult loaded =
            decodeKeyFile(
                keyId,
                contents.view(),
                password,
                metadataOnly
            );

        if (!loaded.loaded()) {
            return KeyStoreLoadResult::rejected(
                loaded.status(),
                "Invalid key file "
                + path.string()
                + ": "
                + loaded.reason()
            );
        }

        return loaded;
    } catch (const std::exception& error) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::IO_ERROR,
            "Invalid key file "
            + path.string()
            + ": "
            + error.what()
        );
    }
}

KeyStoreListResult KeyStore::listKeys(
    const std::filesystem::path& keysDirectory
) {
    std::vector<StoredKeyMetadata> keys;

    if (!std::filesystem::exists(keysDirectory)) {
        return KeyStoreListResult::loaded(keys);
    }

    try {
        for (const auto& entry : std::filesystem::directory_iterator(keysDirectory)) {
            if (!entry.is_regular_file() ||
                entry.path().filename() == "index.nodo" ||
                entry.path().extension() != ".nodo") {
                continue;
            }

            const std::string filename =
                entry.path().filename().string();

            if (filename.rfind("key_", 0) != 0) {
                continue;
            }

            const std::string keyId =
                filename.substr(
                    4,
                    filename.size() - 4 - std::string(".nodo").size()
                );

            const KeyStoreLoadResult loaded =
                loadKey(
                    keysDirectory,
                    keyId,
                    "",
                    true
                );

            if (!loaded.loaded()) {
                return KeyStoreListResult::rejected(
                    loaded.status(),
                    loaded.reason()
                );
            }

            keys.push_back(loaded.metadata());
        }

        std::sort(
            keys.begin(),
            keys.end(),
            [](const StoredKeyMetadata& left, const StoredKeyMetadata& right) {
                return left.keyId() < right.keyId();
            }
        );

        return KeyStoreListResult::loaded(keys);
    } catch (const std::exception& error) {
        return KeyStoreListResult::rejected(
            KeyStoreStatus::IO_ERROR,
            error.what()
        );
    }
}

bool KeyStore::keyNeedsEncryptionMigration(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    const Argon2idParameters& targetParameters
) {
    if (!isSafeKeyId(keyId) || !targetParameters.isValid()) {
        return false;
    }

    const std::filesystem::path path = keyFilePath(keysDirectory, keyId);
    if (!std::filesystem::exists(path)) {
        return false;
    }

    try {
        const SecureBuffer contents = storage::AtomicFile::readSensitiveFile(path);
        const serialization::KeyValueFileView document =
            parseKeyFileDocument(contents.view());
        if (document.requireField("keyId") != keyId) {
            return false;
        }
        const std::string_view rawPrivateKeyMaterial =
            document.requireField("privateKeyMaterial");
        return KeyEncryptionService::isWellFormedEnvelope(rawPrivateKeyMaterial) &&
               KeyEncryptionService::needsMigration(rawPrivateKeyMaterial, targetParameters);
    } catch (const std::exception&) {
        return false;
    }
}

KeyStoreMigrateResult KeyStore::migrateKeyEncryption(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId,
    std::string_view password,
    const Argon2idParameters& targetParameters
) {
    if (!isSafeKeyId(keyId) || password.empty() || !targetParameters.isValid()) {
        return KeyStoreMigrateResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key encryption migration input is invalid."
        );
    }

    const std::filesystem::path path = keyFilePath(keysDirectory, keyId);
    if (!std::filesystem::exists(path)) {
        return KeyStoreMigrateResult::rejected(
            KeyStoreStatus::NOT_FOUND,
            "Key was not found."
        );
    }

    try {
#if defined(__unix__) || defined(__APPLE__)
        {
            struct ::stat info{};
            if (::lstat(path.c_str(), &info) != 0) {
                return KeyStoreMigrateResult::rejected(
                    KeyStoreStatus::IO_ERROR,
                    "Unable to inspect key file permissions."
                );
            }
            if (!S_ISREG(info.st_mode)) {
                return KeyStoreMigrateResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Key file path is not a regular file."
                );
            }
            if ((info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
                return KeyStoreMigrateResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Key file has unsafe permissions (group/other access detected)."
                );
            }
        }
#endif

        const SecureBuffer originalContents =
            storage::AtomicFile::readSensitiveFile(path);
        const serialization::KeyValueFileView document =
            parseKeyFileDocument(originalContents.view());
        const std::string_view rawPrivateKeyMaterial =
            document.requireField("privateKeyMaterial");

        if (!KeyEncryptionService::isEncryptedEnvelope(rawPrivateKeyMaterial)) {
            return KeyStoreMigrateResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Plaintext key files cannot be migrated with encrypted KDF migration."
            );
        }

        if (!KeyEncryptionService::isWellFormedEnvelope(rawPrivateKeyMaterial)) {
            return KeyStoreMigrateResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Key file contains a malformed or out-of-bounds encrypted envelope."
            );
        }

        const KeyStoreLoadResult loaded =
            decodeKeyFile(keyId, originalContents.view(), password, false);
        if (!loaded.loaded()) {
            return KeyStoreMigrateResult::rejected(
                loaded.status(),
                "Cannot migrate key " + path.string() + ": " + loaded.reason()
            );
        }

        if (!KeyEncryptionService::needsMigration(rawPrivateKeyMaterial, targetParameters)) {
            return KeyStoreMigrateResult::unchanged(
                loaded.metadata(),
                path,
                "Key already uses current Argon2id encryption parameters."
            );
        }

        const SecureBuffer originalPrivateHex =
            loaded.keyPair().privateKeyForSigningOnly().hexForKeyStorageOnly();

        const SecureBuffer migratedContents = keyFileContents(
            keyId,
            loaded.metadata().keyType(),
            loaded.keyPair(),
            loaded.metadata().createdAt(),
            password,
            loaded.metadata().networkProfile(),
            targetParameters
        );

        // Compare the decrypted key bytes, public key and address before
        // replacing the original. Fresh salts and nonces change the envelope.
        const KeyStoreLoadResult verified =
            decodeKeyFile(keyId, migratedContents.view(), password, false);
        if (!verified.loaded()) {
            return KeyStoreMigrateResult::rejected(
                KeyStoreStatus::IO_ERROR,
                "Migrated key file failed pre-commit verification: " + verified.reason()
            );
        }

        const SecureBuffer verifiedPrivateHex =
            verified.keyPair().privateKeyForSigningOnly().hexForKeyStorageOnly();
        if (!originalPrivateHex.constantTimeEquals(verifiedPrivateHex) ||
            verified.metadata().publicKey().keyMaterial() !=
                loaded.metadata().publicKey().keyMaterial() ||
            verified.metadata().address() != loaded.metadata().address()) {
            return KeyStoreMigrateResult::rejected(
                KeyStoreStatus::IO_ERROR,
                "Migrated key material verification mismatch."
            );
        }

        storage::AtomicFile::writeTextFile(path, migratedContents.view());

#if defined(__unix__) || defined(__APPLE__)
        if (::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
            return KeyStoreMigrateResult::rejected(
                KeyStoreStatus::IO_ERROR,
                "Unable to secure migrated key file permissions."
            );
        }
#endif

        return KeyStoreMigrateResult::migratedKey(verified.metadata(), path);
    } catch (const std::exception& error) {
        return KeyStoreMigrateResult::rejected(
            KeyStoreStatus::IO_ERROR,
            "Failed to migrate key file " + path.string() + ": " + error.what()
        );
    }
}

std::filesystem::path KeyStore::keyFilePath(
    const std::filesystem::path& keysDirectory,
    const std::string& keyId
) {
    if (!isSafeKeyId(keyId)) {
        throw std::invalid_argument("Unsafe key id for key file path.");
    }

    return keysDirectory / ("key_" + keyId + ".nodo");
}

std::filesystem::path KeyStore::indexFilePath(
    const std::filesystem::path& keysDirectory
) {
    return keysDirectory / "index.nodo";
}

bool KeyStore::isSafeKeyId(
    const std::string& keyId
) {
    if (keyId.empty() || keyId.size() > 80) {
        return false;
    }

    for (const char character : keyId) {
        const bool allowed =
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_' ||
            character == '-' ||
            character == '.';

        if (!allowed) {
            return false;
        }
    }

    return true;
}

SecureBuffer KeyStore::keyFileContents(
    const std::string& keyId,
    KeyStoreKeyType keyType,
    const KeyPair& keyPair,
    std::int64_t createdAt,
    std::string_view password,
    const std::string& networkProfile,
    const Argon2idParameters& encryptionParameters
) {
    const std::string provider =
        keyType == KeyStoreKeyType::VALIDATOR
            ? VALIDATOR_PROVIDER
            : USER_PROVIDER;

    const SecureBuffer privateKeyHex =
        keyPair.privateKeyForSigningOnly().hexForKeyStorageOnly();

    // The envelope is ciphertext, not a secret.
    std::string envelope;
    std::string_view privateKeyField = privateKeyHex.view();
    if (!password.empty()) {
        envelope = KeyEncryptionService::encrypt(
            keyId, privateKeyHex.view(), password, encryptionParameters);
        if (envelope.empty()) {
            throw std::runtime_error("Failed to encrypt private key material with Argon2id.");
        }
        privateKeyField = envelope;
    }

    const std::string algorithm = cryptoAlgorithmToString(keyPair.algorithm());
    const std::string suite = cryptoSuiteIdToString(CryptoSuiteId::NODO_CRYPTO_SUITE_V1);
    const std::string keyTypeText = keyStoreKeyTypeToString(keyType);
    const std::string address = keyPair.address().value();
    const std::string createdAtText = std::to_string(createdAt);

    SecureBuffer contents;
    serialization::KeyValueFileCodec::serializeTo(
        KEY_FILE_VERSION_V4,
        {
            {"keyId", keyId},
            {"algorithm", algorithm},
            {"suite", suite},
            {"keyType", keyTypeText},
            {"provider", provider},
            {"networkProfile", networkProfile},
            {"publicKeyMaterial", keyPair.publicKey().keyMaterial()},
            {"privateKeyMaterial", privateKeyField},
            {"address", address},
            {"createdAt", createdAtText}
        },
        [&contents](std::string_view piece) { contents.append(piece); }
    );
    return contents;
}

KeyStoreLoadResult KeyStore::decodeKeyFile(
    const std::string& keyId,
    std::string_view contents,
    std::string_view password,
    bool metadataOnly
) {
    const serialization::KeyValueFileView document =
        parseKeyFileDocument(contents);

    if (document.requireField("keyId") != keyId) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key file id does not match requested key id."
        );
    }

    const auto timestamp = document.requireField("createdAt");
    std::int64_t createdAt = 0;
    const auto end = timestamp.data() + timestamp.size();
    const auto parsed = std::from_chars(timestamp.data(), end, createdAt);
    if (parsed.ec != std::errc{} || parsed.ptr != end || createdAt <= 0 ||
        timestamp.front() == '0') {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key creation time must be a canonical positive decimal integer."
        );
    }

    const std::string algorithmText(document.requireField("algorithm"));
    const CryptoAlgorithm algorithm =
        cryptoAlgorithmFromString(algorithmText);

    if (cryptoAlgorithmToString(algorithm) != algorithmText) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Unknown key algorithm."
        );
    }

    const CryptoSuiteId suite =
        cryptoSuiteIdFromString(
            std::string(document.requireField("suite"))
        );

    if (!isSupportedCryptoSuite(suite)) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Unknown key crypto suite."
        );
    }

    const std::string keyTypeText(document.requireField("keyType"));
    const KeyStoreKeyType keyType =
        keyStoreKeyTypeFromString(keyTypeText);

    if (keyStoreKeyTypeToString(keyType) != keyTypeText) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Unknown key type."
        );
    }

    // Borrow the field until its format is known. Only encrypted envelopes
    // go through the string-based decryption interface.
    const std::string_view rawPrivateKeyMaterial = document.requireField("privateKeyMaterial");
    const bool isEncrypted = KeyEncryptionService::isEncryptedEnvelope(rawPrivateKeyMaterial);
    const KeyEncryptionLevel level = isEncrypted
        ? KeyEncryptionLevel::TESTNET_SAFE
        : KeyEncryptionLevel::PLAINTEXT;

    PrivateKey privateKey;
    if (isEncrypted) {
        if (!KeyEncryptionService::isWellFormedEnvelope(rawPrivateKeyMaterial)) {
            return KeyStoreLoadResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Encrypted key envelope is malformed or uses out-of-bounds KDF parameters."
            );
        }
        // Listing metadata does not need the private key.
        if (!metadataOnly) {
            if (password.empty()) {
                return KeyStoreLoadResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Password required to load encrypted key."
                );
            }
            const SecureBuffer decryptedPrivateKeyHex =
                KeyEncryptionService::decrypt(
                    keyId, std::string(rawPrivateKeyMaterial), password);
            if (decryptedPrivateKeyHex.empty()) {
                return KeyStoreLoadResult::rejected(
                    KeyStoreStatus::INVALID_INPUT,
                    "Decryption failed (possibly wrong password)."
                );
            }
            privateKey = PrivateKey::fromHex(algorithm, decryptedPrivateKeyHex.view());
        }
    } else {
        // Plaintext keys are decoded even for metadata: the canonical-form
        // check below re-serializes the whole file.
        privateKey = PrivateKey::fromHex(algorithm, rawPrivateKeyMaterial);
        if (!privateKey.isValid()) {
            return KeyStoreLoadResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Parsed key file is invalid."
            );
        }
    }

    const KeyPair keyPair(
        PublicKey(
            algorithm,
            std::string(document.requireField("publicKeyMaterial"))
        ),
        std::move(privateKey)
    );

    const StoredKeyMetadata metadata(
        keyId,
        algorithm,
        suite,
        keyType,
        std::string(document.requireField("provider")),
        keyPair.publicKey(),
        std::string(document.requireField("address")),
        createdAt,
        std::string(document.requireField("networkProfile")),
        level
    );

    if ((!metadataOnly && !keyPair.isValid()) || !metadata.isValid()) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Parsed key file is invalid."
        );
    }

    if (metadata.address() != AddressDerivation::deriveFromPublicKey(keyPair.publicKey()).value()) {
        return KeyStoreLoadResult::rejected(
            KeyStoreStatus::INVALID_INPUT,
            "Key file address does not match public key."
        );
    }

    if (level == KeyEncryptionLevel::PLAINTEXT) {
        const SecureBuffer canonical =
            keyFileContents(
                keyId,
                metadata.keyType(),
                keyPair,
                metadata.createdAt(),
                {},
                metadata.networkProfile()
            );
        if (!canonical.constantTimeEquals(contents)) {
            return KeyStoreLoadResult::rejected(
                KeyStoreStatus::INVALID_INPUT,
                "Key file is not canonical."
            );
        }
    }

    return KeyStoreLoadResult::loaded(
        keyId,
        keyPair,
        metadata
    );
}

std::string KeyStore::indexFileContents(
    const std::vector<StoredKeyMetadata>& keys
) {
    std::vector<std::pair<std::string, std::string>> fields = {
        {"keyCount", std::to_string(keys.size())}
    };

    for (std::size_t index = 0; index < keys.size(); ++index) {
        fields.emplace_back(
            "key." + std::to_string(index),
            keys[index].keyId()
        );
    }

    return serialization::KeyValueFileCodec::serialize(
        KEY_INDEX_VERSION,
        fields
    );
}

void KeyStore::writeIndex(
    const std::filesystem::path& keysDirectory
) {
    const KeyStoreListResult listed =
        listKeys(keysDirectory);

    if (!listed.loaded()) {
        throw std::runtime_error("Cannot rebuild key index: " + listed.reason());
    }

    storage::AtomicFile::writeTextFile(
        indexFilePath(keysDirectory),
        indexFileContents(listed.keys())
    );
}

} // namespace nodo::crypto
