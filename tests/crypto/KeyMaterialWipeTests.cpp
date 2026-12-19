#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/KeyStore.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/SecureMemory.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include "../common/TestFramework.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

using nodo::crypto::KeyEncryptionService;
using nodo::crypto::KeyPair;
using nodo::crypto::KeyStore;
using nodo::crypto::KeyStoreKeyType;
using nodo::crypto::SecureBuffer;
using nodo::test::require;

namespace {

// Captured from the implementation before roadmap 2.9.
constexpr std::string_view kGoldenEd25519Private =
    "575910d6babd3a27ef8b016b5b48a8c35e970d9b3d6cfa4e87784e2d0718f447";
constexpr std::string_view kGoldenEnvelope =
    "NODO_ENC_V1:44b41dbbab2159277e350a25f0481f7b952ed9b7503c10aadb49a0e4b574fa66"
    "13aec164ea2da6410fd1225f81689a4e540db89d1e7d76f8af70e06209a38065aeebee0a1fb7"
    "da18191f1e342963738a65a2030105447ea4a5d13bdb95b70320147a81ddfaa4280b5ee2e4d1"
    "fa1d1e379c5a064cdb68deab0a642d40";
constexpr std::string_view kGoldenKeyFile =
    "NODO_KEY_FILE_V4\n"
    "keyId=golden-user\n"
    "algorithm=CLASSIC_ED25519\n"
    "suite=NODO_CRYPTO_SUITE_V1\n"
    "keyType=user\n"
    "provider=OPENSSL_ED25519_PROVIDER_V1\n"
    "networkProfile=localnet\n"
    "publicKeyMaterial=8806359aeee8be2f93e3ae1aa88547c048d7cd48543a3a1cb331b9d9bd00332a\n"
    "privateKeyMaterial=575910d6babd3a27ef8b016b5b48a8c35e970d9b3d6cfa4e87784e2d0718f447\n"
    "address=nodo180300f780beb0cd689e954edd988f9e03161cf80800943e7\n"
    "createdAt=1900000000\n";

struct Release {
    std::size_t size;
    bool wiped;
};

std::vector<Release>& releases() {
    static std::vector<Release> log;
    return log;
}

void recordRelease(const unsigned char* data, std::size_t size) noexcept {
    releases().push_back(Release{
        size,
        std::all_of(data, data + size, [](unsigned char byte) { return byte == 0; })});
}

class ObservedReleases {
public:
    ObservedReleases() {
        releases().clear();
        releases().reserve(1024);
        nodo::crypto::testing::setSecureReleaseObserver(&recordRelease);
    }
    ~ObservedReleases() {
        nodo::crypto::testing::setSecureReleaseObserver(nullptr);
    }
    ObservedReleases(const ObservedReleases&) = delete;
    ObservedReleases& operator=(const ObservedReleases&) = delete;
};

bool sawWipedReleaseOfSize(std::size_t size) {
    return std::any_of(releases().begin(), releases().end(),
                       [size](const Release& release) {
                           return release.size == size && release.wiped;
                       });
}

std::filesystem::path freshDirectory(const std::string& name) {
    const auto stamp =
        std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        ("nodo-key-material-wipe-" + name + "-" + std::to_string(stamp));
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
    return path;
}

void removeDirectory(const std::filesystem::path& path) {
    std::error_code ignored;
    std::filesystem::remove_all(path, ignored);
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input), {});
}

void writeFile(const std::filesystem::path& path, std::string_view contents) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(contents.data(), static_cast<std::streamsize>(contents.size()));
}

void testEnvelopeRoundTripReturnsSecureMemory() {
    const SecureBuffer password = SecureBuffer::copyOf("correct horse battery");
    const std::string envelope = KeyEncryptionService::encrypt(
        "wipe-key", kGoldenEd25519Private, password.view());
    require(KeyEncryptionService::isEncryptedEnvelope(envelope),
            "Encryption did not produce an envelope.");
    require(envelope.find(kGoldenEd25519Private) == std::string::npos,
            "The envelope contains the plaintext key.");

    const SecureBuffer recovered =
        KeyEncryptionService::decrypt("wipe-key", envelope, password.view());
    require(recovered.view() == kGoldenEd25519Private,
            "Decryption did not recover the plaintext.");
    require(KeyEncryptionService::verify("wipe-key", envelope, password.view()),
            "verify() rejected the right password.");
    require(!KeyEncryptionService::verify("wipe-key", envelope, "wrong password"),
            "verify() accepted a wrong password.");
    require(KeyEncryptionService::decrypt("other-key", envelope, password.view()).empty(),
            "The envelope was accepted for another key id.");
}

void testLegacyEnvelopeStillDecrypts() {
    const SecureBuffer recovered = KeyEncryptionService::decrypt(
        "golden-key", std::string(kGoldenEnvelope), "golden-password");
    require(recovered.view() == kGoldenEd25519Private,
            "An envelope written before roadmap 2.9 no longer decrypts.");
}

void testFailedDecryptionWipesKeyAndUnauthenticatedPlaintext() {
    std::string tampered(kGoldenEnvelope);
    // Flip one hex digit of the GCM tag: AES-CTR still decrypts the real key
    // into the output buffer before the tag check fails.
    const std::size_t tagStart = std::string_view("NODO_ENC_V1:").size() + 64 + 24;
    tampered[tagStart] = tampered[tagStart] == '0' ? '1' : '0';

    const ObservedReleases observed;
    const SecureBuffer recovered =
        KeyEncryptionService::decrypt("golden-key", tampered, "golden-password");
    require(recovered.empty(), "A tampered envelope decrypted.");

    // 32-byte derived AES key, and the plaintext scratch buffer sized
    // ciphertext (64) + EVP_MAX_BLOCK_LENGTH (32).
    require(sawWipedReleaseOfSize(32),
            "The derived AES key was not wiped after a failed decryption.");
    require(sawWipedReleaseOfSize(64 + 32),
            "Unauthenticated plaintext was not wiped after a failed decryption.");

    releases().clear();
    require(KeyEncryptionService::decrypt(
                "golden-key", std::string(kGoldenEnvelope), "wrong-password").empty(),
            "A wrong password decrypted the envelope.");
    require(sawWipedReleaseOfSize(32) && sawWipedReleaseOfSize(64 + 32),
            "Secrets were not wiped after a wrong password.");
}

void testKeyFileFormatIsUnchanged() {
    const std::filesystem::path directory = freshDirectory("golden");
    const auto created = KeyStore::createLocalKey(
        directory, "golden-user", KeyStoreKeyType::USER, "nodo-2.9-golden-seed",
        1900000000);
    require(created.success(), "Golden key creation failed: " + created.reason());
    require(readFile(created.path()) == kGoldenKeyFile,
            "The plaintext key file format changed.");

    const auto loaded = KeyStore::loadKey(directory, "golden-user");
    require(loaded.loaded(), "Golden key file did not load: " + loaded.reason());
    require(loaded.keyPair().privateKeyForSigningOnly().hexForKeyStorageOnly().view() ==
                kGoldenEd25519Private,
            "The loaded key differs from the stored key.");

    // A non-canonical spelling of the private key is rejected.
    std::string upper(kGoldenKeyFile);
    const std::size_t field = upper.find("privateKeyMaterial=") +
                              std::string_view("privateKeyMaterial=").size();
    std::transform(upper.begin() + static_cast<std::ptrdiff_t>(field),
                   upper.begin() + static_cast<std::ptrdiff_t>(field + 64),
                   upper.begin() + static_cast<std::ptrdiff_t>(field),
                   [](char c) { return static_cast<char>(std::toupper(c)); });
    writeFile(created.path(), upper);
    require(!KeyStore::loadKey(directory, "golden-user").loaded(),
            "A non-canonical private key spelling was accepted.");

    std::string corrupt(kGoldenKeyFile);
    corrupt.replace(field, 4, "zzzz");
    writeFile(created.path(), corrupt);
    require(!KeyStore::loadKey(directory, "golden-user").loaded(),
            "A corrupt private key was accepted.");
    require(!KeyStore::loadKey(directory, "golden-user", {}, true).loaded(),
            "Metadata of a corrupt plaintext key file was accepted.");

    removeDirectory(directory);
}

void testEncryptedKeyFileRoundTrip() {
    const std::filesystem::path directory = freshDirectory("encrypted");
    const SecureBuffer password = SecureBuffer::copyOf("validator passphrase");
    const auto created = KeyStore::createLocalKey(
        directory, "validator", KeyStoreKeyType::VALIDATOR, "wipe-validator-seed",
        1900000000, password.view());
    require(created.success(), "Encrypted key creation failed: " + created.reason());

    const std::string contents = readFile(created.path());
    const KeyPair expected =
        KeyPair::createDeterministicBls12381KeyPair("wipe-validator-seed");
    const SecureBuffer expectedHex =
        expected.privateKeyForSigningOnly().hexForKeyStorageOnly();
    require(contents.find(expectedHex.view()) == std::string::npos,
            "The encrypted key file contains the plaintext key.");

    const auto loaded = KeyStore::loadKey(directory, "validator", password.view());
    require(loaded.loaded(), "Encrypted key did not load: " + loaded.reason());
    require(loaded.keyPair().privateKeyForSigningOnly().hexForKeyStorageOnly()
                .constantTimeEquals(expectedHex),
            "The decrypted key differs from the original.");

    require(!KeyStore::loadKey(directory, "validator", "wrong passphrase").loaded(),
            "A wrong password loaded the key.");
    require(!KeyStore::loadKey(directory, "validator").loaded(),
            "An encrypted key loaded without a password.");

    const auto metadata = KeyStore::loadKey(directory, "validator", {}, true);
    require(metadata.loaded(), "Metadata did not load without a password.");
    require(!metadata.keyPair().privateKeyForSigningOnly().isValid(),
            "Metadata-only loading decrypted the private key.");

    removeDirectory(directory);
}

void testOutOfProcessSignerKeepsKeyInSecureMemory() {
    const KeyPair validator =
        KeyPair::createDeterministicBls12381KeyPair("wipe-oop-signer");
    const std::string envelope = KeyEncryptionService::encrypt(
        "oop-key",
        validator.privateKeyForSigningOnly().hexForKeyStorageOnly().view(),
        "signer passphrase");

    const SecureBuffer password = SecureBuffer::copyOf("signer passphrase");
    nodo::crypto::OutofProcessSigner signer(
        "oop-key", envelope, password.view(), {}, true);
    require(signer.validatorPublicKey().keyMaterial() ==
                validator.publicKey().keyMaterial(),
            "The signer derived the wrong public key.");

    nodo::crypto::SignatureBundle signature;
    require(signer.signVote({1, nodo::crypto::sha256("block"),
                             nodo::crypto::sha256("parent"), 1,
                             nodo::consensus::ValidatorVoteDecision::PREVOTE,
                             1900000000}, signature) &&
                !signature.empty(),
            "The signer could not sign from secure memory.");

    bool rejected = false;
    try {
        nodo::crypto::OutofProcessSigner wrong(
            "oop-key", envelope, "wrong passphrase", {}, true);
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    require(rejected, "The signer accepted a wrong password.");
}

void testKeyValueViewsDoNotCopyValues() {
    const SecureBuffer contents = SecureBuffer::copyOf(kGoldenKeyFile);
    const auto view = nodo::serialization::KeyValueFileCodec::parseView(
        contents.view(), "NODO_KEY_FILE_V4");
    const std::string_view privateField = view.requireField("privateKeyMaterial");
    require(privateField == kGoldenEd25519Private, "parseView returned the wrong value.");

    const auto* begin = reinterpret_cast<const char*>(contents.data());
    require(privateField.data() >= begin &&
                privateField.data() + privateField.size() <= begin + contents.size(),
            "parseView copied the value instead of viewing the buffer.");

    const auto document = nodo::serialization::KeyValueFileCodec::parse(
        std::string(kGoldenKeyFile), "NODO_KEY_FILE_V4");
    require(document.fields().size() == view.fields().size() &&
                document.requireField("createdAt") == view.requireField("createdAt"),
            "parse and parseView disagree.");

    std::string serialized;
    nodo::serialization::KeyValueFileCodec::serializeTo(
        "VERSION", {{"a", "1"}, {"secret", "s3cr3t"}},
        [&serialized](std::string_view piece) { serialized.append(piece); });
    require(serialized == nodo::serialization::KeyValueFileCodec::serialize(
                              "VERSION", {{"a", "1"}, {"secret", "s3cr3t"}}),
            "serializeTo and serialize disagree.");

    std::string emitted;
    bool rejected = false;
    try {
        nodo::serialization::KeyValueFileCodec::serializeTo(
            "VERSION", {{"secret", "top-secret"}, {"bad", "zq9value\nzq9"}},
            [&emitted](std::string_view piece) { emitted.append(piece); });
    } catch (const std::invalid_argument& error) {
        rejected = true;
        require(std::string(error.what()).find("zq9") == std::string::npos,
                "A codec error echoed a field value.");
    }
    require(rejected, "A multiline value was serialized.");
    require(emitted.empty(), "A rejected document emitted partial output.");
}

void testSensitiveFileReadAndUnbufferedWrite() {
    const std::filesystem::path directory = freshDirectory("atomic");
    const std::filesystem::path path = directory / "secret.nodo";
    const SecureBuffer secret = SecureBuffer::copyOf(kGoldenKeyFile);
    nodo::storage::AtomicFile::writeTextFile(path, secret.view());

    const SecureBuffer read = nodo::storage::AtomicFile::readSensitiveFile(path);
    require(read.constantTimeEquals(secret), "Secure file read lost bytes.");

    nodo::storage::AtomicFile::writeTextFile(path, "");
    require(nodo::storage::AtomicFile::readSensitiveFile(path).empty(),
            "An empty file read back non-empty.");
    removeDirectory(directory);
}

} // namespace

int main() {
    try {
        testEnvelopeRoundTripReturnsSecureMemory();
        testLegacyEnvelopeStillDecrypts();
        testFailedDecryptionWipesKeyAndUnauthenticatedPlaintext();
        testKeyFileFormatIsUnchanged();
        testEncryptedKeyFileRoundTrip();
        testOutOfProcessSignerKeepsKeyInSecureMemory();
        testKeyValueViewsDoNotCopyValues();
        testSensitiveFileReadAndUnbufferedWrite();
    } catch (const std::exception& error) {
        std::cerr << "KeyMaterialWipeTests failed: " << error.what() << "\n";
        return 1;
    }

    std::cout << "KeyMaterialWipeTests passed\n";
    return 0;
}
