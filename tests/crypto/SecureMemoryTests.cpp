#include "crypto/Hash256.hpp"
#include "crypto/SecureMemory.hpp"

#include "../common/TestFramework.hpp"

#include <algorithm>
#include <cstddef>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using nodo::crypto::CleansingAllocator;
using nodo::crypto::ScopedWipe;
using nodo::crypto::SecureBuffer;
using nodo::test::require;

static_assert(!std::is_copy_constructible_v<SecureBuffer>,
              "SecureBuffer must not be copyable.");
static_assert(!std::is_copy_assignable_v<SecureBuffer>,
              "SecureBuffer must not be copy-assignable.");
static_assert(std::is_nothrow_move_constructible_v<SecureBuffer>,
              "SecureBuffer must move without throwing.");
static_assert(std::is_nothrow_move_assignable_v<SecureBuffer>,
              "SecureBuffer must move-assign without throwing.");
static_assert(!std::is_copy_constructible_v<ScopedWipe>,
              "ScopedWipe must not be copyable.");
static_assert(CleansingAllocator<unsigned char>::is_always_equal::value,
              "CleansingAllocator is stateless.");

namespace {

struct Release {
    const unsigned char* data;
    std::size_t size;
    bool wiped;
};

std::vector<Release>& releases() {
    static std::vector<Release> log;
    return log;
}

void recordRelease(const unsigned char* data, std::size_t size) noexcept {
    const bool wiped = std::all_of(data, data + size,
                                   [](unsigned char byte) { return byte == 0; });
    releases().push_back(Release{data, size, wiped});
}

class ObservedReleases {
public:
    ObservedReleases() {
        releases().clear();
        releases().reserve(256);
        nodo::crypto::testing::setSecureReleaseObserver(&recordRelease);
    }
    ~ObservedReleases() {
        nodo::crypto::testing::setSecureReleaseObserver(nullptr);
    }
    ObservedReleases(const ObservedReleases&) = delete;
    ObservedReleases& operator=(const ObservedReleases&) = delete;
};

// Addresses can be reused after a release, so the most recent match counts.
const Release* findRelease(const unsigned char* data) {
    for (auto it = releases().rbegin(); it != releases().rend(); ++it) {
        if (it->data == data) {
            return &*it;
        }
    }
    return nullptr;
}

bool allZero(const unsigned char* data, std::size_t size) {
    return std::all_of(data, data + size,
                       [](unsigned char byte) { return byte == 0; });
}

constexpr std::string_view kSecret = "top-secret-material-0123456789";

void testDestructionWipesTheWholeAllocation() {
    const ObservedReleases observed;
    const unsigned char* address = nullptr;
    std::size_t size = 0;
    {
        const SecureBuffer secret = SecureBuffer::copyOf(kSecret);
        require(secret.view() == kSecret, "SecureBuffer did not keep its bytes.");
        address = secret.data();
        size = secret.size();
    }

    const Release* release = findRelease(address);
    require(release != nullptr, "Destroying a SecureBuffer did not release its block.");
    require(release->size >= size, "Release did not cover the buffer.");
    require(release->wiped, "SecureBuffer memory was not wiped before release.");
}

void testMoveTransfersOwnershipWithoutCopying() {
    const ObservedReleases observed;

    SecureBuffer first = SecureBuffer::copyOf(kSecret);
    const unsigned char* address = first.data();

    SecureBuffer second(std::move(first));
    require(first.empty(), "Moved-from SecureBuffer still holds bytes.");
    require(second.data() == address, "Move construction copied the secret.");
    require(releases().empty(), "Move construction released memory.");

    SecureBuffer third = SecureBuffer::copyOf("previous-secret-value");
    const unsigned char* previous = third.data();
    third = std::move(second);
    require(second.empty(), "Move-assigned-from SecureBuffer still holds bytes.");
    require(third.data() == address, "Move assignment copied the secret.");
    require(third.view() == kSecret, "Move assignment lost the secret.");

    const Release* overwritten = findRelease(previous);
    require(overwritten != nullptr && overwritten->wiped,
            "Move assignment did not wipe the overwritten secret.");

    SecureBuffer& alias = third;
    third = std::move(alias);
    require(third.view() == kSecret, "Self-move-assignment lost the secret.");
}

void testGrowthWipesTheBlockItLeaves() {
    const ObservedReleases observed;

    SecureBuffer buffer;
    buffer.reserve(4);
    buffer.append("abcd");
    const unsigned char* original = buffer.data();

    buffer.append(std::string(4096, 'x'));
    require(buffer.data() != original, "Growth was expected to reallocate.");
    require(buffer.view().substr(0, 4) == "abcd", "Growth lost the prefix.");

    const Release* left = findRelease(original);
    require(left != nullptr && left->wiped,
            "The block left behind by growth was not wiped.");
}

void testShrinkingResizeWipesTheTail() {
    SecureBuffer buffer = SecureBuffer::copyOf("ABCDEFGH");
    const unsigned char* raw = buffer.data();

    buffer.resize(3);
    require(buffer.data() == raw, "Shrinking unexpectedly reallocated.");
    require(buffer.view() == "ABC", "Shrinking corrupted the kept bytes.");
    // Still inside the allocation: the dropped bytes must be zero.
    require(allZero(raw + 3, 5), "Shrinking left the dropped bytes in memory.");

    buffer.resize(6);
    require(buffer.view() == std::string_view("ABC\0\0\0", 6),
            "Growing did not zero-fill.");
}

void testWipeReleasesImmediately() {
    const ObservedReleases observed;

    SecureBuffer buffer = SecureBuffer::copyOf(kSecret);
    const unsigned char* address = buffer.data();
    buffer.wipe();

    require(buffer.empty(), "wipe() left bytes in the buffer.");
    const Release* release = findRelease(address);
    require(release != nullptr && release->wiped, "wipe() did not wipe and release.");

    buffer.wipe();
    require(buffer.empty(), "Repeated wipe() failed.");
}

void testHexDecodingAndEncoding() {
    const SecureBuffer decoded = SecureBuffer::fromHex("00ff10Ab");
    require(decoded.size() == 4 &&
                decoded.data()[0] == 0x00 && decoded.data()[1] == 0xff &&
                decoded.data()[2] == 0x10 && decoded.data()[3] == 0xab,
            "Hex decoding produced the wrong bytes.");

    const SecureBuffer encoded = SecureBuffer::hexOf(decoded.data(), decoded.size());
    require(encoded.view() == "00ff10ab", "Hex encoding is not canonical lowercase.");

    for (const std::string_view bad : {std::string_view(""), std::string_view("abc"),
                                       std::string_view("deadbeefXY")}) {
        bool rejected = false;
        try {
            (void)SecureBuffer::fromHex(bad);
        } catch (const std::invalid_argument& error) {
            rejected = true;
            const std::string message = error.what();
            require(message.find("deadbeef") == std::string::npos,
                    "Hex error message echoed the secret input.");
        }
        require(rejected, "Malformed hex was accepted.");
    }
}

void testConstantTimeComparison() {
    const SecureBuffer left = SecureBuffer::copyOf("same-secret");
    const SecureBuffer right = SecureBuffer::copyOf("same-secret");
    const SecureBuffer other = SecureBuffer::copyOf("same-secreT");
    const SecureBuffer shorter = SecureBuffer::copyOf("same");

    require(left.constantTimeEquals(right), "Equal buffers compared unequal.");
    require(!left.constantTimeEquals(other), "Different buffers compared equal.");
    require(!left.constantTimeEquals(shorter), "Different lengths compared equal.");
    require(left.constantTimeEquals(std::string_view("same-secret")),
            "Buffer did not equal its text.");
    require(SecureBuffer().constantTimeEquals(SecureBuffer()),
            "Empty buffers compared unequal.");
}

void testSecureWipeOfStdStringCoversCapacity() {
    std::string heap(200, 's');
    heap.resize(10);
    const char* heapData = heap.data();
    const std::size_t heapCapacity = heap.capacity();
    nodo::crypto::secureWipe(heap);
    require(heap.empty(), "Wiped string is not empty.");
    require(heap.data() == heapData && heap.capacity() == heapCapacity,
            "Wiping reallocated instead of overwriting.");
    require(allZero(reinterpret_cast<const unsigned char*>(heapData), heapCapacity),
            "secureWipe left bytes in the string's spare capacity.");

    std::string inlineSecret = "pw";
    const char* inlineData = inlineSecret.data();
    const std::size_t inlineCapacity = inlineSecret.capacity();
    nodo::crypto::secureWipe(inlineSecret);
    require(allZero(reinterpret_cast<const unsigned char*>(inlineData), inlineCapacity),
            "secureWipe left bytes in the small-string buffer.");

    std::vector<unsigned char> bytes(64, 0x5a);
    // Leave secret bytes in spare capacity without taking resize's growth path.
    bytes.erase(bytes.begin() + 8, bytes.end());
    const unsigned char* bytesData = bytes.data();
    const std::size_t bytesCapacity = bytes.capacity();
    nodo::crypto::secureWipe(bytes);
    require(bytes.empty() && allZero(bytesData, bytesCapacity),
            "secureWipe left bytes in the vector's capacity.");
}

void testScopedWipeRunsOnExceptions() {
    struct StackSecret {
        unsigned char bytes[32];
    } secret{};
    std::fill(std::begin(secret.bytes), std::end(secret.bytes), 0xaa);

    try {
        const ScopedWipe guard(secret);
        throw std::runtime_error("failure while the secret is live");
    } catch (const std::runtime_error&) {
    }

    require(allZero(secret.bytes, sizeof(secret.bytes)),
            "ScopedWipe did not wipe on the exception path.");

    unsigned char range[16];
    std::fill(std::begin(range), std::end(range), 0x77);
    {
        const ScopedWipe guard(range, sizeof(range));
    }
    require(allZero(range, sizeof(range)), "ScopedWipe did not wipe a raw range.");
}

void testSecureDigestMatchesTheConcatenation() {
    const SecureBuffer digest = nodo::crypto::secureSha256({"NODO|", "", "abc", "def"});
    const nodo::crypto::Hash256 expected = nodo::crypto::sha256("NODO|abcdef");
    require(digest.size() == expected.size() &&
                std::equal(digest.data(), digest.data() + digest.size(), expected.data()),
            "secureSha256 differs from SHA-256 of the concatenation.");

    const std::string withNul("seed\0ignored", 12);
    require(nodo::crypto::cStringPrefix(withNul) == "seed",
            "cStringPrefix did not stop at the first NUL.");
    require(nodo::crypto::cStringPrefix("plain") == "plain",
            "cStringPrefix changed a string without NUL.");
}

void testCleansingAllocatorWipesStandardContainers() {
    const ObservedReleases observed;
    const unsigned char* address = nullptr;
    {
        std::vector<unsigned char, CleansingAllocator<unsigned char>> bytes(48, 0x42);
        address = bytes.data();
    }
    const Release* release = findRelease(address);
    require(release != nullptr && release->wiped && release->size >= 48,
            "CleansingAllocator did not wipe on deallocation.");
}

} // namespace

int main() {
    try {
        testDestructionWipesTheWholeAllocation();
        testMoveTransfersOwnershipWithoutCopying();
        testGrowthWipesTheBlockItLeaves();
        testShrinkingResizeWipesTheTail();
        testWipeReleasesImmediately();
        testHexDecodingAndEncoding();
        testConstantTimeComparison();
        testSecureWipeOfStdStringCoversCapacity();
        testScopedWipeRunsOnExceptions();
        testSecureDigestMatchesTheConcatenation();
        testCleansingAllocatorWipesStandardContainers();
    } catch (const std::exception& error) {
        std::cerr << "SecureMemoryTests failed: " << error.what() << "\n";
        return 1;
    }

    std::cout << "SecureMemoryTests passed\n";
    return 0;
}
