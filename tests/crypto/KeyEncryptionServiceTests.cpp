#include "../common/TestFramework.hpp"

#include "app/CommandLineInterface.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/KeyStore.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SigningDomain.hpp"
#include "storage/AtomicFile.hpp"
#include "../common/HashTestSupport.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
using nodo::crypto::Argon2idParameters;
using nodo::crypto::KeyEncryptionFormat;
using nodo::crypto::KeyEncryptionService;
using nodo::crypto::KeyPair;
using nodo::crypto::KeyStore;
using nodo::crypto::KeyStoreKeyType;
using nodo::crypto::KeyStoreStatus;
using nodo::crypto::SecureBuffer;
using nodo::test::require;

constexpr std::int64_t kTimestamp = 1906000000;

// Test-only legacy NODO_ENC_V1 (PBKDF2-HMAC-SHA256, 200 000 iterations)
// envelope constructor so tests can verify backwards compatibility and
// migration without keeping any PBKDF2 encryption path in production code.
std::string createLegacyPbkdf2V1EnvelopeForTest(
    const std::string& keyId,
    std::string_view plaintext,
    std::string_view password
) {
    std::array<unsigned char, KeyEncryptionService::SALT_BYTES> salt = {};
    std::array<unsigned char, KeyEncryptionService::NONCE_BYTES> nonce = {};
    require(RAND_bytes(salt.data(), static_cast<int>(salt.size())) == 1 &&
                RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) == 1,
            "CSPRNG failed when building legacy V1 fixture.");

    SecureBuffer key(KeyEncryptionService::KEY_BYTES);
    require(PKCS5_PBKDF2_HMAC(
                password.data(), static_cast<int>(password.size()),
                salt.data(), static_cast<int>(salt.size()),
                KeyEncryptionService::LEGACY_PBKDF2_ITERS,
                EVP_sha256(), static_cast<int>(key.size()), key.data()) == 1,
            "Legacy PBKDF2 fixture derivation failed.");

    using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    const CtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    require(ctx != nullptr, "EVP_CIPHER_CTX_new failed.");

    std::vector<unsigned char> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    std::array<unsigned char, KeyEncryptionService::TAG_BYTES> tag = {};
    int outLen = 0;
    int totalLen = 0;

    require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                                    KeyEncryptionService::NONCE_BYTES, nullptr) == 1 &&
                EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1 &&
                EVP_EncryptUpdate(ctx.get(), nullptr, &outLen,
                                  reinterpret_cast<const unsigned char*>(keyId.data()),
                                  static_cast<int>(keyId.size())) == 1 &&
                EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &outLen,
                                  reinterpret_cast<const unsigned char*>(plaintext.data()),
                                  static_cast<int>(plaintext.size())) == 1,
            "Legacy V1 AES-GCM encrypt failed.");
    totalLen = outLen;
    require(EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + totalLen, &outLen) == 1,
            "Legacy V1 AES-GCM final failed.");
    totalLen += outLen;
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                                KeyEncryptionService::TAG_BYTES, tag.data()) == 1,
            "Legacy V1 AES-GCM tag failed.");

    return "NODO_ENC_V1:" +
           crypto::hexEncode(salt.data(), salt.size()) +
           crypto::hexEncode(nonce.data(), nonce.size()) +
           crypto::hexEncode(tag.data(), tag.size()) +
           crypto::hexEncode(ciphertext.data(), static_cast<std::size_t>(totalLen));
}

// Match the permissions applied by KeyStore so a failure during migration
// reflects the envelope being tested, independently of the runner's umask.
void writeKeyFixture(const std::filesystem::path& path, std::string_view contents) {
#if defined(__unix__) || defined(__APPLE__)
    using std::filesystem::perms;
    // Keep even the temporary file inaccessible to other accounts.
    std::filesystem::permissions(path.parent_path(), perms::owner_all,
                                 std::filesystem::perm_options::replace);
#endif
    storage::AtomicFile::writeTextFile(path, contents);
#if defined(__unix__) || defined(__APPLE__)
    std::filesystem::permissions(path, perms::owner_read | perms::owner_write,
                                 std::filesystem::perm_options::replace);
#endif
}

void writeLegacyKeyFileForTest(
    const std::filesystem::path& keysDir,
    const std::string& keyId,
    KeyStoreKeyType keyType,
    const KeyPair& keyPair,
    std::string_view password,
    const std::string& networkProfile
) {
    std::filesystem::create_directories(keysDir);
    const SecureBuffer privateHex =
        keyPair.privateKeyForSigningOnly().hexForKeyStorageOnly();
    const std::string legacyEnvelope =
        createLegacyPbkdf2V1EnvelopeForTest(keyId, privateHex.view(), password);
    const std::string provider =
        keyType == KeyStoreKeyType::VALIDATOR
            ? KeyStore::VALIDATOR_PROVIDER
            : KeyStore::USER_PROVIDER;

    std::ostringstream oss;
    oss << "NODO_KEY_FILE_V4\n"
        << "keyId=" << keyId << "\n"
        << "algorithm=" << crypto::cryptoAlgorithmToString(keyPair.algorithm()) << "\n"
        << "suite=NODO_CRYPTO_SUITE_V1\n"
        << "keyType=" << crypto::keyStoreKeyTypeToString(keyType) << "\n"
        << "provider=" << provider << "\n"
        << "networkProfile=" << networkProfile << "\n"
        << "publicKeyMaterial=" << keyPair.publicKey().keyMaterial() << "\n"
        << "privateKeyMaterial=" << legacyEnvelope << "\n"
        << "address=" << keyPair.address().value() << "\n"
        << "createdAt=" << kTimestamp << "\n";

    writeKeyFixture(KeyStore::keyFilePath(keysDir, keyId), oss.str());
}

void setTestEnvVar(const char* name, const char* value) {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
}

void unsetTestEnvVar(const char* name) {
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

std::filesystem::path tempDir(const std::string& suffix) {
    return std::filesystem::temp_directory_path() / ("nodo-kdf-argon2id-" + suffix);
}

void cleanDir(const std::filesystem::path& path) {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

void testArgon2idPortableMatchesOpenSslAndReferenceVectors() {
    // 1. Cross-verify portable RFC 9106 Argon2id against active OpenSSL 3.2+
    // backend across single-lane, multi-lane, multi-pass, and minimum-memory
    // configurations.
    const std::vector<unsigned char> salt16(16, 0x02);
    const std::string password32(32, '\x01');

    struct Case {
        std::uint32_t m;
        std::uint32_t t;
        std::uint32_t p;
    };
    for (const Case& c : std::vector<Case>{
             {32U, 3U, 4U},
             {64U, 2U, 1U},
             {128U, 4U, 2U},
             {KeyEncryptionService::MIN_ARGON2_MEMORY_KIB, 2U, 2U}}) {
        SecureBuffer portableOut;
        SecureBuffer activeOut;
        require(crypto::testing::deriveArgon2idPortableForTest(
                    password32, salt16.data(), salt16.size(), c.m, c.t, c.p,
                    portableOut, 32U),
                "Portable RFC 9106 Argon2id derivation must succeed.");
        require(crypto::testing::deriveArgon2idActiveBackendForTest(
                    password32, salt16.data(), salt16.size(), c.m, c.t, c.p,
                    activeOut, 32U),
                "Active Argon2id backend derivation must succeed.");
        require(portableOut.constantTimeEquals(activeOut),
                "Portable RFC 9106 Argon2id and OpenSSL EVP_KDF ARGON2ID must "
                "produce bit-for-bit identical keys.");
    }

    // 2. Known PHC/RFC 9106 Argon2id v1.3 reference vector:
    //    password="password", salt="somesalt" (8 bytes), m=65536 KiB, t=2, p=1, T=32
    //    Expected hex (verified by reference Argon2id v1.3):
    //    09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7
    const std::string refSaltStr = "somesalt";
    SecureBuffer refKey;
    require(crypto::testing::deriveArgon2idActiveBackendForTest(
                "password",
                reinterpret_cast<const unsigned char*>(refSaltStr.data()),
                refSaltStr.size(), 65536U, 2U, 1U, refKey, 32U),
            "Reference Argon2id derivation must succeed.");
    const std::string refHex = crypto::hexEncode(refKey.data(), refKey.size());
    require(refHex == "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7",
            "Argon2id output must match the standard RFC 9106 v1.3 reference vector (got " +
                refHex + ").");
}

void testExclusiveArgon2idV2EncryptionAndRandomSalts() {
    const std::string keyId = "validator-argon2-key";
    const std::string secret(64, 'a');
    const std::string password = "correct-horse-battery-staple";

    const std::string env1 = KeyEncryptionService::encrypt(keyId, secret, password);
    const std::string env2 = KeyEncryptionService::encrypt(keyId, secret, password);

    require(!env1.empty() && !env2.empty(), "Argon2id encryption must succeed.");
    require(env1 != env2, "Fresh CSPRNG salt and nonce must make envelopes unique.");
    require(KeyEncryptionService::detectFormat(env1) == KeyEncryptionFormat::ARGON2ID_V2,
            "New envelopes must use ARGON2ID_V2 exclusively.");
    require(!KeyEncryptionService::isLegacyEnvelope(env1),
            "New envelopes must never use legacy PBKDF2.");
    require(env1.rfind("NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:", 0) == 0,
            "New envelopes must serialize default versioned Argon2id parameters.");
    require(!KeyEncryptionService::needsMigration(env1),
            "Fresh default Argon2id V2 envelope must not need migration.");
    require(env1.find(secret) == std::string::npos,
            "Encrypted envelope must never expose plaintext key material.");

    const auto params = KeyEncryptionService::inspectArgon2idParameters(env1);
    require(params.has_value() && *params == KeyEncryptionService::defaultParameters(),
            "inspectArgon2idParameters must parse exact versioned parameters.");

    // Verify salts (first 64 hex chars after second ':') differ between calls.
    const std::size_t colon1 = env1.find(':', 12U);
    const std::size_t colon2 = env2.find(':', 12U);
    require(env1.substr(colon1 + 1U, 64U) != env2.substr(colon2 + 1U, 64U),
            "Per-encryption 32-byte salts must be distinct.");

    const SecureBuffer dec1 = KeyEncryptionService::decrypt(keyId, env1, password);
    const SecureBuffer dec2 = KeyEncryptionService::decrypt(keyId, env2, password);
    require(dec1.constantTimeEquals(secret) && dec2.constantTimeEquals(secret),
            "Both Argon2id V2 envelopes must decrypt to exact plaintext.");
    require(KeyEncryptionService::verify(keyId, env1, password),
            "verify() must accept valid Argon2id V2 envelope and password.");
}

void testWrongPasswordTamperingAndCorruption() {
    const std::string keyId = "tamper-test-key";
    const std::string secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string password = "my-strong-passphrase";

    // Use minimum valid OWASP parameters (19 MiB, t=2, p=1) for fast tamper matrix.
    const Argon2idParameters minParams{
        KeyEncryptionService::ARGON2_VERSION,
        KeyEncryptionService::MIN_ARGON2_MEMORY_KIB,
        KeyEncryptionService::MIN_ARGON2_ITERATIONS,
        KeyEncryptionService::MIN_ARGON2_PARALLELISM
    };
    const std::string env = KeyEncryptionService::encrypt(keyId, secret, password, minParams);
    require(!env.empty(), "Valid minimum-tier Argon2id encryption must succeed.");
    require(KeyEncryptionService::needsMigration(env),
            "Lower-than-default V2 parameters should be flagged for upgrade migration.");

    // Wrong password & empty password.
    require(KeyEncryptionService::decrypt(keyId, env, "wrong-passphrase").empty(),
            "Wrong password must fail decryption.");
    require(!KeyEncryptionService::verify(keyId, env, "wrong-passphrase"),
            "Wrong password must fail verify().");
    require(KeyEncryptionService::decrypt(keyId, env, "").empty(),
            "Empty password must fail decryption.");

    // Wrong keyId (GCM AAD binding).
    require(KeyEncryptionService::decrypt("other-key-id", env, password).empty(),
            "Swapped keyId must fail GCM AAD authentication.");

    // Tamper header parameter (downgrade/change p=1 -> p=2 or t=2 -> t=3).
    std::string tamperedHeader = env;
    const std::size_t pPos = tamperedHeader.find(";p=1:");
    require(pPos != std::string::npos, "Expected ;p=1: in header.");
    tamperedHeader.replace(pPos, 5U, ";p=2:");
    require(KeyEncryptionService::decrypt(keyId, tamperedHeader, password).empty(),
            "Tampered KDF header parameter must fail decryption and AAD check.");

    // Tamper salt, nonce, tag, and ciphertext bytes individually.
    const std::size_t payloadPos = env.find(':', 12U) + 1U;
    for (const std::size_t offset : {std::size_t(0), std::size_t(64),
                                     std::size_t(88), std::size_t(120)}) {
        std::string flipped = env;
        flipped[payloadPos + offset] = (flipped[payloadPos + offset] == '0') ? '1' : '0';
        require(KeyEncryptionService::decrypt(keyId, flipped, password).empty(),
                "Bit flip at payload hex offset " + std::to_string(offset) +
                    " must fail authentication.");
    }

    // Uppercase hex in V2 must fail closed.
    std::string upperHex = env;
    for (std::size_t i = payloadPos; i < upperHex.size(); ++i) {
        if (upperHex[i] >= 'a' && upperHex[i] <= 'f') {
            upperHex[i] = static_cast<char>(upperHex[i] - ('a' - 'A'));
            break;
        }
    }
    require(!KeyEncryptionService::isWellFormedEnvelope(upperHex) &&
                KeyEncryptionService::decrypt(keyId, upperHex, password).empty(),
            "Uppercase hex in NODO_ENC_V2 must be rejected.");

    // Truncated envelope / empty ciphertext.
    require(!KeyEncryptionService::isWellFormedEnvelope(env.substr(0, payloadPos + 120U)) &&
                KeyEncryptionService::decrypt(keyId, env.substr(0, payloadPos + 120U), password)
                    .empty(),
            "Envelope with zero-byte ciphertext must be rejected.");
    require(!KeyEncryptionService::isWellFormedEnvelope(env.substr(0, env.size() - 1U)) &&
                KeyEncryptionService::decrypt(keyId, env.substr(0, env.size() - 1U), password)
                    .empty(),
            "Odd-length truncated envelope must be rejected.");
}

void testMaliciousParametersRejectedFastWithoutResourceAbuse() {
    const std::string keyId = "dos-guard-key";
    const std::string password = "password123";
    const std::string dummyPayload(140, 'a');

    // 1. Direct encrypt() must reject invalid/weak/excessive Argon2idParameters.
    const std::vector<Argon2idParameters> invalidParams = {
        {16U, 65536U, 3U, 1U},          // legacy Argon2 v1.0
        {20U, 65536U, 3U, 1U},          // unknown version
        {19U, 0U, 3U, 1U},              // zero memory
        {19U, 19455U, 3U, 1U},          // below OWASP minimum
        {19U, 262145U, 3U, 1U},         // above 256 MiB DoS cap
        {19U, 4194304U, 3U, 1U},        // 4 GiB OOM DoS
        {19U, 65536U, 0U, 1U},          // zero iterations
        {19U, 65536U, 1U, 1U},          // below min iterations
        {19U, 65536U, 17U, 1U},         // above max iterations
        {19U, 65536U, 3U, 0U},          // zero parallelism
        {19U, 65536U, 3U, 9U},          // above max parallelism
    };
    for (const auto& bad : invalidParams) {
        require(!bad.isValid(), "Out-of-bounds Argon2idParameters must be invalid.");
        require(KeyEncryptionService::encrypt(keyId, "secret", password, bad).empty(),
                "encrypt() must fail closed on out-of-bounds Argon2idParameters.");
    }

    // 2. Malicious V2 envelopes crafted to cause OOM/CPU DoS or parser confusion
    //    must ALL be rejected instantaneously (< 100 ms total for the whole batch!).
    const std::vector<std::string> maliciousEnvelopes = {
        "NODO_ENC_V2:argon2id;v=19;m=4194304;t=3;p=1:" + dummyPayload,       // 4 GiB OOM
        "NODO_ENC_V2:argon2id;v=19;m=4294967295;t=3;p=1:" + dummyPayload,    // UINT32_MAX
        "NODO_ENC_V2:argon2id;v=19;m=999999999999999;t=3;p=1:" + dummyPayload, // overflow
        "NODO_ENC_V2:argon2id;v=19;m=262145;t=3;p=1:" + dummyPayload,        // 1 KiB over cap
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=1000000;p=1:" + dummyPayload,   // CPU DoS
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=17;p=1:" + dummyPayload,        // 1 over iter cap
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1024:" + dummyPayload,      // thread/lane DoS
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=9:" + dummyPayload,         // 1 over lane cap
        "NODO_ENC_V2:argon2id;v=19;m=32;t=3;p=1:" + dummyPayload,            // downgrade m=32
        "NODO_ENC_V2:argon2id;v=19;m=19455;t=2;p=1:" + dummyPayload,         // below min mem
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=1;p=1:" + dummyPayload,         // below min iter
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=0:" + dummyPayload,         // zero lanes
        "NODO_ENC_V2:argon2id;v=16;m=65536;t=3;p=1:" + dummyPayload,         // old version 16
        "NODO_ENC_V2:argon2i;v=19;m=65536;t=3;p=1:" + dummyPayload,          // wrong variant
        "NODO_ENC_V2:argon2d;v=19;m=65536;t=3;p=1:" + dummyPayload,          // wrong variant
        "NODO_ENC_V2:pbkdf2;v=19;m=65536;t=3;p=1:" + dummyPayload,           // wrong kdf
        "NODO_ENC_V2:argon2id;v=19;m=065536;t=3;p=1:" + dummyPayload,        // leading zero
        "NODO_ENC_V2:argon2id;v=19;m=+65536;t=3;p=1:" + dummyPayload,        // plus sign
        "NODO_ENC_V2:argon2id;v=19;m=-65536;t=3;p=1:" + dummyPayload,        // negative sign
        "NODO_ENC_V2:argon2id;v=19;t=3;m=65536;p=1:" + dummyPayload,         // reordered fields
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1;x=1:" + dummyPayload,     // extra field
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:" + dummyPayload + ":aa", // extra colon
        "NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:" +
            std::string(KeyEncryptionService::MAX_ENVELOPE_BYTES + 2U, 'a')  // oversized
    };

    const auto started = std::chrono::steady_clock::now();
    for (const std::string& bad : maliciousEnvelopes) {
        require(!KeyEncryptionService::isWellFormedEnvelope(bad),
                "Malicious envelope must fail isWellFormedEnvelope(): " +
                    bad.substr(0, 80));
        require(!KeyEncryptionService::inspectArgon2idParameters(bad).has_value(),
                "Malicious envelope must fail inspectArgon2idParameters(): " +
                    bad.substr(0, 80));
        require(KeyEncryptionService::decrypt(keyId, bad, password).empty(),
                "Malicious envelope must fail decrypt(): " + bad.substr(0, 80));
    }
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - started)
                               .count();
    require(elapsedMs < 200,
            "All malicious DoS envelopes must be rejected before KDF allocation (took " +
                std::to_string(elapsedMs) + " ms).");

    // 3. KeyStore must reject a maliciously parameterized key file even on metadataOnly load.
    const auto dir = tempDir("malicious-file");
    cleanDir(dir);
    const KeyPair kp = KeyPair::createDeterministicEd25519KeyPair("malicious-ks-seed");
    std::filesystem::create_directories(dir);
    {
        std::ostringstream oss;
        oss << "NODO_KEY_FILE_V4\n"
            << "keyId=bad-dos-key\n"
            << "algorithm=CLASSIC_ED25519\n"
            << "suite=NODO_CRYPTO_SUITE_V1\n"
            << "keyType=user\n"
            << "provider=" << KeyStore::USER_PROVIDER << "\n"
            << "networkProfile=testnet-candidate\n"
            << "publicKeyMaterial=" << kp.publicKey().keyMaterial() << "\n"
            << "privateKeyMaterial=NODO_ENC_V2:argon2id;v=19;m=4194304;t=99;p=1:"
            << dummyPayload << "\n"
            << "address=" << kp.address().value() << "\n"
            << "createdAt=" << kTimestamp << "\n";
        writeKeyFixture(KeyStore::keyFilePath(dir, "bad-dos-key"), oss.str());
    }
    const auto metaLoad = KeyStore::loadKey(dir, "bad-dos-key", "", true);
    require(!metaLoad.loaded() && metaLoad.status() == KeyStoreStatus::INVALID_INPUT &&
                metaLoad.reason().find("out-of-bounds KDF") != std::string::npos,
            "KeyStore metadataOnly load must reject malicious out-of-bounds KDF parameters.");
    const auto fullLoad = KeyStore::loadKey(dir, "bad-dos-key", password, false);
    require(!fullLoad.loaded() && fullLoad.status() == KeyStoreStatus::INVALID_INPUT &&
                fullLoad.reason().find("out-of-bounds KDF") != std::string::npos,
            "KeyStore full load must reject malicious out-of-bounds KDF parameters.");
    const auto migFail = KeyStore::migrateKeyEncryption(dir, "bad-dos-key", password);
    require(!migFail.success() && migFail.status() == KeyStoreStatus::INVALID_INPUT &&
                migFail.reason().find("out-of-bounds encrypted envelope") != std::string::npos,
            "KeyStore migration must reject malicious out-of-bounds KDF parameters.");
    cleanDir(dir);
}

void testLegacyPbkdf2CompatibilityAndSafeKeyStoreMigration() {
    const auto dir = tempDir("legacy-migration");
    cleanDir(dir);

    const std::string password = "legacy-migration-passphrase!";
    const std::string network = "testnet-candidate";

    struct KeySpec {
        std::string keyId;
        KeyStoreKeyType keyType;
        KeyPair keyPair;
    };
    const std::vector<KeySpec> specs = {
        {"legacy-user", KeyStoreKeyType::USER,
         KeyPair::createDeterministicEd25519KeyPair("legacy-user-seed")},
        {"legacy-validator", KeyStoreKeyType::VALIDATOR,
         KeyPair::createDeterministicBls12381KeyPair("legacy-validator-seed")}
    };

    const crypto::Ed25519SignatureProvider edProvider;
    const crypto::Bls12381SignatureProvider blsProvider;

    for (const KeySpec& spec : specs) {
        writeLegacyKeyFileForTest(dir, spec.keyId, spec.keyType, spec.keyPair,
                                  password, network);
        const auto filePath = KeyStore::keyFilePath(dir, spec.keyId);
        const std::string originalDiskText = storage::AtomicFile::readTextFile(filePath);
        require(originalDiskText.find("privateKeyMaterial=NODO_ENC_V1:") != std::string::npos,
                "Fixture file must start as legacy NODO_ENC_V1 PBKDF2.");
        require(KeyStore::keyNeedsEncryptionMigration(dir, spec.keyId),
                "Legacy PBKDF2 key file must be flagged as needing migration.");

#if defined(__unix__) || defined(__APPLE__)
        // Deliberately expose each POSIX access class inside the private
        // fixture directory. Even metadata reads must reject a public key file.
        using std::filesystem::perms;
        constexpr auto privateMode = perms::owner_read | perms::owner_write;
        require(std::filesystem::status(filePath).permissions() == privateMode,
                "Legacy key fixture must have mode 0600.");
        for (const auto access : {perms::group_read, perms::others_read}) {
            std::filesystem::permissions(filePath, privateMode | access);
            for (const bool metadataOnly : {false, true}) {
                const auto denied = KeyStore::loadKey(dir, spec.keyId, password, metadataOnly);
                require(!denied.loaded() && denied.status() == KeyStoreStatus::INVALID_INPUT &&
                            denied.reason().find("unsafe permissions") != std::string::npos,
                        "Legacy key load must reject group or other access.");
            }
            const auto denied = KeyStore::migrateKeyEncryption(dir, spec.keyId, password);
            require(!denied.success() && denied.status() == KeyStoreStatus::INVALID_INPUT &&
                        denied.reason().find("unsafe permissions") != std::string::npos,
                    "Migration must reject legacy key files with unsafe permissions.");
            require(storage::AtomicFile::readTextFile(filePath) == originalDiskText &&
                        std::filesystem::status(filePath).permissions() == (privateMode | access),
                    "Refused migration must not rewrite the file or its permissions.");
        }
        std::filesystem::permissions(filePath, privateMode);
#endif

        // 1. Legacy file remains readable & usable before migration.
        const auto loadedBefore = KeyStore::loadKey(dir, spec.keyId, password);
        require(loadedBefore.loaded() &&
                    loadedBefore.metadata().address() == spec.keyPair.address().value() &&
                    loadedBefore.metadata().publicKey().keyMaterial() ==
                        spec.keyPair.publicKey().keyMaterial(),
                "Legacy PBKDF2 key file must load cleanly for compatibility.");

        const std::string sigBefore =
            (spec.keyType == KeyStoreKeyType::USER)
                ? loadedBefore.keyPair()
                      .sign("migration-proof-msg", edProvider,
                            crypto::SigningDomain::USER_TRANSACTION)
                      .encode()
                : loadedBefore.keyPair()
                      .sign("migration-proof-msg", blsProvider,
                            crypto::SigningDomain::VALIDATOR_VOTE)
                      .encode();

        // 2. Migration with wrong password must fail closed and leave file untouched.
        const auto wrongMig = KeyStore::migrateKeyEncryption(
            dir, spec.keyId, "wrong-password");
        require(!wrongMig.success(),
                "Migration with wrong password must fail closed.");
        require(storage::AtomicFile::readTextFile(filePath) == originalDiskText,
                "Failed migration must never alter or corrupt the legacy key file.");

        // 3. Migration with correct password upgrades to Argon2id V2 atomically.
        const auto mig = KeyStore::migrateKeyEncryption(dir, spec.keyId, password);
        require(mig.success() && mig.migrated(),
                "Legacy PBKDF2 key migration must succeed: " + mig.reason());
#if defined(__unix__) || defined(__APPLE__)
        require(std::filesystem::status(filePath).permissions() == privateMode,
                "Migrated key file must have mode 0600.");
#endif
        require(!KeyStore::keyNeedsEncryptionMigration(dir, spec.keyId),
                "Migrated key must no longer need migration.");

        const std::string migratedDiskText = storage::AtomicFile::readTextFile(filePath);
        require(migratedDiskText.find("privateKeyMaterial=NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:") !=
                    std::string::npos &&
                migratedDiskText.find("NODO_ENC_V1:") == std::string::npos,
                "Migrated file on disk must exclusively contain Argon2id V2 envelope.");

        // 4. Reload migrated key and verify exact private key & signature preservation.
        const auto loadedAfter = KeyStore::loadKey(dir, spec.keyId, password);
        require(loadedAfter.loaded(),
                "Migrated Argon2id key must load with the same password.");
        require(loadedAfter.metadata().address() == spec.keyPair.address().value() &&
                    loadedAfter.metadata().publicKey().keyMaterial() ==
                        spec.keyPair.publicKey().keyMaterial() &&
                    loadedAfter.metadata().createdAt() == kTimestamp &&
                    loadedAfter.metadata().networkProfile() == network,
                "Migration must preserve all key metadata identically.");

        const SecureBuffer origHex =
            spec.keyPair.privateKeyForSigningOnly().hexForKeyStorageOnly();
        const SecureBuffer migratedHex =
            loadedAfter.keyPair().privateKeyForSigningOnly().hexForKeyStorageOnly();
        require(origHex.constantTimeEquals(migratedHex),
                "Migration must preserve the exact private key bytes.");

        const std::string sigAfter =
            (spec.keyType == KeyStoreKeyType::USER)
                ? loadedAfter.keyPair()
                      .sign("migration-proof-msg", edProvider,
                            crypto::SigningDomain::USER_TRANSACTION)
                      .encode()
                : loadedAfter.keyPair()
                      .sign("migration-proof-msg", blsProvider,
                            crypto::SigningDomain::VALIDATOR_VOTE)
                      .encode();
        require(sigBefore == sigAfter,
                "Signatures before and after KDF migration must be identical.");

        // 5. Re-running migration is idempotent and leaves file untouched.
        const auto secondMig = KeyStore::migrateKeyEncryption(dir, spec.keyId, password);
        require(secondMig.success() && !secondMig.migrated(),
                "Re-migrating an up-to-date Argon2id key must report unchanged.");
        require(storage::AtomicFile::readTextFile(filePath) == migratedDiskText,
                "Idempotent migration must not unnecessarily rewrite the file.");
    }

    // 6. Plaintext localnet key must be rejected by migrateKeyEncryption without altering disk.
    const auto plainCreated = KeyStore::createLocalKey(
        dir, "plain-local", KeyStoreKeyType::USER, "plain-seed", kTimestamp);
    require(plainCreated.success(), "Plaintext localnet key creation must succeed.");
    const std::string plainDiskBefore =
        storage::AtomicFile::readTextFile(KeyStore::keyFilePath(dir, "plain-local"));
    const auto plainMig = KeyStore::migrateKeyEncryption(dir, "plain-local", password);
    require(!plainMig.success() && plainMig.status() == KeyStoreStatus::INVALID_INPUT,
            "Plaintext key must not be silently migrated by KDF migration.");
    require(storage::AtomicFile::readTextFile(KeyStore::keyFilePath(dir, "plain-local")) ==
                plainDiskBefore,
            "Rejected plaintext migration must leave file untouched.");

    // 7. New encrypted keys created via KeyStore exclusively use Argon2id V2.
    const auto newCreated = KeyStore::createRandomKey(
        dir, "fresh-argon2", KeyStoreKeyType::VALIDATOR, kTimestamp, password, network);
    require(newCreated.success(), "Fresh encrypted key creation must succeed.");
    const std::string freshDisk =
        storage::AtomicFile::readTextFile(KeyStore::keyFilePath(dir, "fresh-argon2"));
    require(freshDisk.find("privateKeyMaterial=NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:") !=
                std::string::npos,
            "New KeyStore encrypted keys must use Argon2id V2 exclusively.");
    require(!KeyStore::keyNeedsEncryptionMigration(dir, "fresh-argon2"),
            "Fresh KeyStore key must not require migration.");

    cleanDir(dir);
}

void testCliKeysMigrateCommand() {
    const auto dataDir = tempDir("cli-migrate");
    cleanDir(dataDir);

    const std::string password = "cli-migration-password-42";
    const KeyPair kp = KeyPair::createDeterministicEd25519KeyPair("cli-mig-seed");
    writeLegacyKeyFileForTest(dataDir / "keys", "cli-legacy-key",
                              KeyStoreKeyType::USER, kp, password,
                              "testnet-candidate");

    setTestEnvVar("NODO_KEY_PASSWORD", password.c_str());
    const auto res = app::CommandLineInterface::execute({
        "keys", "migrate",
        "--data-dir", dataDir.string(),
        "--key-id", "cli-legacy-key"
    });
    unsetTestEnvVar("NODO_KEY_PASSWORD");

    require(res.success(),
            "CLI 'keys migrate' must succeed on legacy PBKDF2 key: " + res.message());
    require(res.message().find("Status: MIGRATED") != std::string::npos &&
                res.message().find("argon2id") != std::string::npos,
            "CLI 'keys migrate' output should report MIGRATED and argon2id.");
    require(!KeyStore::keyNeedsEncryptionMigration(dataDir / "keys", "cli-legacy-key"),
            "CLI migration must upgrade key file on disk to Argon2id V2.");

    // Second CLI run reports ALREADY_UP_TO_DATE.
    setTestEnvVar("NODO_KEY_PASSWORD", password.c_str());
    const auto res2 = app::CommandLineInterface::execute({
        "keys", "migrate",
        "--data-dir", dataDir.string(),
        "--key-id", "cli-legacy-key"
    });
    unsetTestEnvVar("NODO_KEY_PASSWORD");
    require(res2.success() &&
                res2.message().find("Status: ALREADY_UP_TO_DATE") != std::string::npos,
            "Second CLI 'keys migrate' must report ALREADY_UP_TO_DATE.");

    const auto keys = dataDir / "keys";
    const auto path = KeyStore::keyFilePath(keys, "cli-legacy-key");
    const auto original = storage::AtomicFile::readTextFile(path);
    const std::string field = "createdAt=" + std::to_string(kTimestamp);
    const auto offset = original.find(field);
    require(offset != std::string::npos, "Fixture must have a creation time.");
    for (const char* value : {"1900000000oops", "01900000000", "+1900000000",
                              " 1900000000", "1900000000 ", "0", "-1",
                              "9223372036854775808", ""}) {
        auto changed = original;
        changed.replace(offset, field.size(), std::string("createdAt=") + value);
        writeKeyFixture(path, changed);
        require(!KeyStore::loadKey(keys, "cli-legacy-key", password).loaded(),
                "Reading must reject a noncanonical creation time.");
        require(!KeyStore::migrateKeyEncryption(keys, "cli-legacy-key", password).success(),
                "Migration must reject a noncanonical creation time.");
        require(storage::AtomicFile::readTextFile(path) == changed,
                "Invalid metadata must leave the entire file unchanged.");
    }

    cleanDir(dataDir);
}

std::atomic<std::size_t> g_observedReleases{0};
std::atomic<bool> g_sawNonZeroRelease{false};

void secureReleaseCheck(const unsigned char* data, std::size_t size) noexcept {
    g_observedReleases.fetch_add(1U, std::memory_order_relaxed);
    for (std::size_t i = 0; i < size; ++i) {
        if (data[i] != 0U) {
            g_sawNonZeroRelease.store(true, std::memory_order_relaxed);
            break;
        }
    }
}

void testSecretBuffersAreWipedOnArgon2idPaths() {
    g_observedReleases.store(0U);
    g_sawNonZeroRelease.store(false);
    crypto::testing::setSecureReleaseObserver(&secureReleaseCheck);

    {
        const Argon2idParameters minParams{
            KeyEncryptionService::ARGON2_VERSION,
            KeyEncryptionService::MIN_ARGON2_MEMORY_KIB,
            KeyEncryptionService::MIN_ARGON2_ITERATIONS,
            KeyEncryptionService::MIN_ARGON2_PARALLELISM
        };
        const std::string env = KeyEncryptionService::encrypt(
            "wipe-key", "secret-private-key-material-64-chars-xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "wipe-password", minParams);
        require(!env.empty(), "Encrypt for wipe check must succeed.");
        const SecureBuffer ok = KeyEncryptionService::decrypt("wipe-key", env, "wipe-password");
        require(!ok.empty(), "Decrypt for wipe check must succeed.");
        const SecureBuffer bad = KeyEncryptionService::decrypt("wipe-key", env, "wrong-password");
        require(bad.empty(), "Wrong-password decrypt for wipe check must fail.");
    }

    crypto::testing::setSecureReleaseObserver(nullptr);
    require(g_observedReleases.load() > 0U,
            "Argon2id paths must allocate and release SecureBuffers.");
    require(!g_sawNonZeroRelease.load(),
            "Every SecureBuffer released by Argon2id paths must be zero-wiped.");
}

} // namespace

int main() {
    try {
        testArgon2idPortableMatchesOpenSslAndReferenceVectors();
        testExclusiveArgon2idV2EncryptionAndRandomSalts();
        testWrongPasswordTamperingAndCorruption();
        testMaliciousParametersRejectedFastWithoutResourceAbuse();
        testLegacyPbkdf2CompatibilityAndSafeKeyStoreMigration();
        testCliKeysMigrateCommand();
        testSecretBuffersAreWipedOnArgon2idPaths();

        std::cout << "Key encryption service (Argon2id) tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Key encryption service (Argon2id) tests failed: "
                  << error.what() << "\n";
        return 1;
    }
}
