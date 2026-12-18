#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/SecureMemory.hpp"
#include "crypto/SigningDomain.hpp"

#include "../common/TestFramework.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using nodo::crypto::Bls12381SignatureProvider;
using nodo::crypto::CryptoAlgorithm;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::KeyPair;
using nodo::crypto::PrivateKey;
using nodo::crypto::SecureBuffer;
using nodo::crypto::SigningDomain;
using nodo::test::require;

static_assert(!std::is_copy_constructible_v<PrivateKey>,
              "PrivateKey must not be copyable.");
static_assert(!std::is_copy_assignable_v<PrivateKey>,
              "PrivateKey must not be copy-assignable.");
static_assert(std::is_nothrow_move_constructible_v<PrivateKey>,
              "PrivateKey must move without throwing.");
static_assert(std::is_nothrow_move_assignable_v<PrivateKey>,
              "PrivateKey must move-assign without throwing.");
static_assert(std::is_copy_constructible_v<KeyPair>,
              "KeyPair copies share one PrivateKey.");

namespace {

// Captured from the implementation before roadmap 2.9: moving key material
// into secure memory must not change any derived key.
constexpr std::string_view kGoldenSeed = "nodo-2.9-golden-seed";
constexpr std::string_view kGoldenEd25519Private =
    "575910d6babd3a27ef8b016b5b48a8c35e970d9b3d6cfa4e87784e2d0718f447";
constexpr std::string_view kGoldenEd25519Public =
    "8806359aeee8be2f93e3ae1aa88547c048d7cd48543a3a1cb331b9d9bd00332a";
constexpr std::string_view kGoldenBlsPrivate =
    "116fd9e61330becc30d8321e34fa110fbf4ce373f23d69d3ea378c5e37d7187a";
constexpr std::string_view kGoldenBlsPublic =
    "afe0cc7a447c6cb59759d71cc9b40035f2dac2593bfab5cba62788ae2689ac91"
    "c436689ef24ac174770288342b044b10";

struct Release {
    const unsigned char* data;
    bool wiped;
};

std::vector<Release>& releases() {
    static std::vector<Release> log;
    return log;
}

void recordRelease(const unsigned char* data, std::size_t size) noexcept {
    releases().push_back(Release{
        data,
        std::all_of(data, data + size, [](unsigned char byte) { return byte == 0; })});
}

class ObservedReleases {
public:
    ObservedReleases() {
        releases().clear();
        releases().reserve(512);
        nodo::crypto::testing::setSecureReleaseObserver(&recordRelease);
    }
    ~ObservedReleases() {
        nodo::crypto::testing::setSecureReleaseObserver(nullptr);
    }
    ObservedReleases(const ObservedReleases&) = delete;
    ObservedReleases& operator=(const ObservedReleases&) = delete;
};

// Addresses can be reused after a release, so the most recent match counts.
bool wasReleasedWiped(const unsigned char* data) {
    for (auto it = releases().rbegin(); it != releases().rend(); ++it) {
        if (it->data == data) {
            return it->wiped;
        }
    }
    return false;
}

bool wasReleased(const unsigned char* data) {
    for (auto it = releases().rbegin(); it != releases().rend(); ++it) {
        if (it->data == data) {
            return true;
        }
    }
    return false;
}

void testDeterministicDerivationIsUnchanged() {
    const KeyPair ed25519 =
        KeyPair::createDeterministicEd25519KeyPair(std::string(kGoldenSeed));
    require(ed25519.privateKeyForSigningOnly().hexForKeyStorageOnly().view() ==
                kGoldenEd25519Private,
            "Ed25519 seed derivation changed.");
    require(ed25519.publicKey().keyMaterial() == kGoldenEd25519Public,
            "Ed25519 public key derivation changed.");

    const KeyPair bls =
        KeyPair::createDeterministicBls12381KeyPair(std::string(kGoldenSeed));
    require(bls.privateKeyForSigningOnly().hexForKeyStorageOnly().view() ==
                kGoldenBlsPrivate,
            "BLS seed derivation changed.");
    require(bls.publicKey().keyMaterial() == kGoldenBlsPublic,
            "BLS public key derivation changed.");

    // The seed keeps its C-string semantics: bytes after a NUL are ignored.
    const KeyPair truncated = KeyPair::createDeterministicEd25519KeyPair(
        std::string(kGoldenSeed) + std::string("\0suffix", 7));
    require(truncated.publicKey().keyMaterial() == kGoldenEd25519Public,
            "Seed derivation stopped honouring C-string semantics.");
}

void testHexDecodingIntoSecureMemory() {
    const PrivateKey key =
        PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, kGoldenEd25519Private);
    require(key.isValid(), "Hex key was not accepted.");
    require(key.keyBytesForSigningOnly().size() == 32, "Key is not stored as raw bytes.");
    require(key.hexForKeyStorageOnly().view() == kGoldenEd25519Private,
            "Hex round trip changed the key.");

    std::string upper(kGoldenEd25519Private);
    std::transform(upper.begin(), upper.end(), upper.begin(),
                   [](char c) { return static_cast<char>(std::toupper(c)); });
    const PrivateKey fromUpper =
        PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, upper);
    require(fromUpper.hexForKeyStorageOnly().view() == kGoldenEd25519Private,
            "Key storage hex is not canonical lowercase.");

    require(!PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, "not-hex").isValid(),
            "Malformed hex produced a valid key.");
    require(!PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, "abcd").isValid(),
            "A short key was accepted.");
    require(!PrivateKey().isValid(), "A default key is valid.");
}

void testMoveTransfersTheSecretAndInvalidatesTheSource() {
    const ObservedReleases observed;

    PrivateKey first =
        PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, kGoldenBlsPrivate);
    const unsigned char* address = first.keyBytesForSigningOnly().data();

    releases().clear();
    PrivateKey second(std::move(first));
    require(!first.isValid() && first.keyBytesForSigningOnly().empty(),
            "Moved-from PrivateKey still holds key bytes.");
    require(first.algorithm() == CryptoAlgorithm::DEVELOPMENT_FAKE_SIGNATURE,
            "Moved-from PrivateKey kept its algorithm.");
    require(second.keyBytesForSigningOnly().data() == address,
            "Moving a PrivateKey copied its bytes.");
    require(!wasReleased(address), "Moving a PrivateKey released its bytes.");

    PrivateKey third =
        PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, kGoldenEd25519Private);
    const unsigned char* overwritten = third.keyBytesForSigningOnly().data();
    third = std::move(second);
    require(third.algorithm() == CryptoAlgorithm::BLS12_381 && third.isValid(),
            "Move assignment lost the key.");
    require(wasReleasedWiped(overwritten),
            "Move assignment did not wipe the overwritten key.");
}

void testWipeAndDestructionCleanseTheKey() {
    const ObservedReleases observed;

    PrivateKey key =
        PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, kGoldenEd25519Private);
    const unsigned char* wipedAddress = key.keyBytesForSigningOnly().data();
    key.wipe();
    require(!key.isValid(), "A wiped key is still valid.");
    require(wasReleasedWiped(wipedAddress), "wipe() did not cleanse the key bytes.");

    const unsigned char* destroyedAddress = nullptr;
    {
        const PrivateKey scoped =
            PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, kGoldenBlsPrivate);
        destroyedAddress = scoped.keyBytesForSigningOnly().data();
    }
    require(wasReleasedWiped(destroyedAddress),
            "Destroying a PrivateKey did not cleanse its bytes.");

    const unsigned char* hexAddress = nullptr;
    {
        const PrivateKey source =
            PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, kGoldenBlsPrivate);
        const SecureBuffer hex = source.hexForKeyStorageOnly();
        hexAddress = hex.data();
    }
    require(wasReleasedWiped(hexAddress),
            "The key-storage hex text was not cleansed.");
}

void testKeyPairCopiesShareOneSecret() {
    const ObservedReleases observed;

    std::optional<KeyPair> original =
        KeyPair::createDeterministicBls12381KeyPair("shared-secret-key-pair");
    std::optional<KeyPair> copy = *original;

    require(&original->privateKeyForSigningOnly() == &copy->privateKeyForSigningOnly(),
            "Copying a KeyPair duplicated its PrivateKey.");
    const unsigned char* address =
        copy->privateKeyForSigningOnly().keyBytesForSigningOnly().data();

    // Key generation released temporaries that may share the address.
    releases().clear();
    original.reset();
    require(!wasReleased(address),
            "The shared key was released while a copy still uses it.");
    require(copy->isValid(), "The surviving copy lost its key.");

    copy.reset();
    require(wasReleasedWiped(address),
            "The shared key was not cleansed when its last copy was destroyed.");

    const KeyPair empty;
    require(!empty.privateKeyForSigningOnly().isValid(),
            "A default KeyPair exposes a valid key.");
}

void testSigningUsesSecureKeyBytes() {
    const Ed25519SignatureProvider ed25519Provider;
    const KeyPair ed25519 =
        KeyPair::createDeterministicEd25519KeyPair(std::string(kGoldenSeed));
    const auto edBundle =
        ed25519.sign("secure-memory-message", ed25519Provider, SigningDomain::USER_TRANSACTION);
    require(ed25519Provider.verify("secure-memory-message", edBundle.signatures().front())
                .success(),
            "Ed25519 signing from secure memory failed.");

    const Bls12381SignatureProvider blsProvider;
    const KeyPair bls =
        KeyPair::createDeterministicBls12381KeyPair(std::string(kGoldenSeed));
    const auto blsBundle =
        bls.sign("secure-memory-vote", blsProvider, SigningDomain::VALIDATOR_VOTE);
    require(blsProvider.verify("secure-memory-vote", blsBundle.signatures().front())
                .success(),
            "BLS signing from secure memory failed.");

    const std::string proof = Bls12381SignatureProvider::createProofOfPossession(
        bls.publicKey(), bls.privateKeyForSigningOnly());
    require(Bls12381SignatureProvider::verifyProofOfPossession(bls.publicKey(), proof),
            "PoP from secure memory failed.");

    require(Bls12381SignatureProvider::publicKeyFromPrivateKey(
                bls.privateKeyForSigningOnly()).keyMaterial() == kGoldenBlsPublic,
            "BLS public key derivation from a PrivateKey is wrong.");

    const KeyPair randomEd = KeyPair::createEd25519KeyPair();
    const KeyPair randomBls = KeyPair::createBls12381KeyPair();
    require(randomEd.canSignAndVerify(ed25519Provider) &&
                randomBls.canSignAndVerify(blsProvider),
            "Randomly generated keys cannot sign.");
}

void testProvidersRejectMalformedKeyBytes() {
    const PrivateKey shortEd25519(CryptoAlgorithm::CLASSIC_ED25519, SecureBuffer(31));
    require(!Ed25519SignatureProvider::isValidPrivateKeyMaterial(shortEd25519),
            "A 31-byte Ed25519 key was accepted.");
    bool rejected = false;
    try {
        const Ed25519SignatureProvider provider;
        (void)provider.sign(
            "message",
            KeyPair::createDeterministicEd25519KeyPair("x").publicKey(),
            shortEd25519,
            SigningDomain::USER_TRANSACTION);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "Ed25519 signed with a malformed key.");

    // The zero scalar is not a valid BLS secret key.
    const PrivateKey zeroBls(CryptoAlgorithm::BLS12_381, SecureBuffer(32));
    require(!Bls12381SignatureProvider::isValidPrivateKeyMaterial(zeroBls),
            "The zero BLS scalar was accepted.");
    require(Bls12381SignatureProvider::isValidPrivateKeyMaterial(
                PrivateKey::fromHex(CryptoAlgorithm::BLS12_381, kGoldenBlsPrivate)),
            "A valid BLS key was rejected.");
    require(!Bls12381SignatureProvider::isValidPrivateKeyMaterial(
                PrivateKey::fromHex(CryptoAlgorithm::CLASSIC_ED25519, kGoldenBlsPrivate)),
            "A BLS check accepted a key of another algorithm.");
}

} // namespace

int main() {
    try {
        testDeterministicDerivationIsUnchanged();
        testHexDecodingIntoSecureMemory();
        testMoveTransfersTheSecretAndInvalidatesTheSource();
        testWipeAndDestructionCleanseTheKey();
        testKeyPairCopiesShareOneSecret();
        testSigningUsesSecureKeyBytes();
        testProvidersRejectMalformedKeyBytes();
    } catch (const std::exception& error) {
        std::cerr << "PrivateKeyMemoryTests failed: " << error.what() << "\n";
        return 1;
    }

    std::cout << "PrivateKeyMemoryTests passed\n";
    return 0;
}
