#include "crypto/SecureMemory.hpp"

#include "crypto/hash.h"

#include <openssl/crypto.h>

#include <array>
#include <atomic>
#include <cstring>
#include <stdexcept>
#include <utility>

namespace nodo::crypto {

namespace {

std::atomic<testing::SecureReleaseObserver> g_releaseObserver{nullptr};

int hexNibble(char value) noexcept {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

} // namespace

void secureWipe(void* data, std::size_t size) noexcept {
    if (data != nullptr && size != 0U) {
        OPENSSL_cleanse(data, size);
    }
}

void secureWipe(std::string& value) noexcept {
    // Growing to the capacity never reallocates; it makes every byte of the
    // allocation (or of the inline buffer) addressable so all of it is wiped.
    value.resize(value.capacity());
    secureWipe(value.data(), value.size());
    value.clear();
}

void secureWipe(std::vector<unsigned char>& value) noexcept {
    value.resize(value.capacity());
    secureWipe(value.data(), value.size());
    value.clear();
}

bool constantTimeEquals(
    const void* left,
    const void* right,
    std::size_t size
) noexcept {
    if (size == 0U) {
        return true;
    }
    return CRYPTO_memcmp(left, right, size) == 0;
}

namespace detail {

void* secureAllocate(std::size_t bytes) {
    return ::operator new(bytes);
}

void secureDeallocate(void* data, std::size_t bytes) noexcept {
    if (data == nullptr) {
        return;
    }
    secureWipe(data, bytes);
    if (const testing::SecureReleaseObserver observer =
            g_releaseObserver.load(std::memory_order_acquire)) {
        observer(static_cast<const unsigned char*>(data), bytes);
    }
    ::operator delete(data);
}

} // namespace detail

SecureBuffer::SecureBuffer(std::size_t size)
    : m_bytes(size, 0U) {}

SecureBuffer::SecureBuffer(SecureBuffer&& other) noexcept
    : m_bytes(std::move(other.m_bytes)) {
    // A moved-from std::vector is guaranteed empty after move construction.
}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
        wipe();
        m_bytes.swap(other.m_bytes);
    }
    return *this;
}

SecureBuffer SecureBuffer::copyOf(const void* data, std::size_t size) {
    SecureBuffer buffer;
    buffer.append(data, size);
    return buffer;
}

SecureBuffer SecureBuffer::copyOf(std::string_view text) {
    return copyOf(text.data(), text.size());
}

SecureBuffer SecureBuffer::fromHex(std::string_view hex) {
    if (hex.empty() || hex.size() % 2U != 0U) {
        throw std::invalid_argument("Secret hex value has invalid length.");
    }

    SecureBuffer buffer(hex.size() / 2U);
    for (std::size_t index = 0; index < buffer.size(); ++index) {
        const int high = hexNibble(hex[index * 2U]);
        const int low = hexNibble(hex[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            // `buffer` is wiped as it unwinds.
            throw std::invalid_argument("Secret hex value contains a non-hex character.");
        }
        buffer.m_bytes[index] = static_cast<unsigned char>((high << 4) | low);
    }
    return buffer;
}

SecureBuffer SecureBuffer::hexOf(const unsigned char* data, std::size_t size) {
    static constexpr char kHex[] = "0123456789abcdef";
    if (size > std::numeric_limits<std::size_t>::max() / 2U) {
        throw std::length_error("Secret value is too large to hex-encode.");
    }

    SecureBuffer buffer(size * 2U);
    for (std::size_t index = 0; index < size; ++index) {
        buffer.m_bytes[index * 2U] =
            static_cast<unsigned char>(kHex[data[index] >> 4U]);
        buffer.m_bytes[index * 2U + 1U] =
            static_cast<unsigned char>(kHex[data[index] & 0x0fU]);
    }
    return buffer;
}

void SecureBuffer::append(const void* data, std::size_t size) {
    if (size == 0U) {
        return;
    }
    const auto* bytes = static_cast<const unsigned char*>(data);
    // Growth reallocates through the cleansing allocator, which wipes the
    // block it leaves behind.
    m_bytes.insert(m_bytes.end(), bytes, bytes + size);
}

void SecureBuffer::append(std::string_view text) {
    append(text.data(), text.size());
}

void SecureBuffer::push_back(unsigned char value) {
    m_bytes.push_back(value);
}

void SecureBuffer::reserve(std::size_t capacity) {
    m_bytes.reserve(capacity);
}

void SecureBuffer::resize(std::size_t size) {
    if (size < m_bytes.size()) {
        secureWipe(m_bytes.data() + size, m_bytes.size() - size);
    }
    m_bytes.resize(size, 0U);
}

void SecureBuffer::wipe() noexcept {
    // Releasing the allocation wipes all of it, capacity included.
    std::vector<unsigned char, CleansingAllocator<unsigned char>> released;
    released.swap(m_bytes);
}

bool SecureBuffer::constantTimeEquals(const SecureBuffer& other) const noexcept {
    return m_bytes.size() == other.m_bytes.size() &&
           crypto::constantTimeEquals(
               m_bytes.data(), other.m_bytes.data(), m_bytes.size());
}

bool SecureBuffer::constantTimeEquals(std::string_view other) const noexcept {
    return m_bytes.size() == other.size() &&
           crypto::constantTimeEquals(
               m_bytes.data(), other.data(), m_bytes.size());
}

SecureBuffer secureSha256(std::initializer_list<std::string_view> parts) {
    constexpr std::size_t kMaxParts = 16;
    if (parts.size() > kMaxParts) {
        throw std::invalid_argument("Too many parts for a secret digest.");
    }

    std::array<const unsigned char*, kMaxParts> pointers = {};
    std::array<unsigned long long, kMaxParts> sizes = {};
    std::size_t count = 0;
    for (const std::string_view part : parts) {
        pointers[count] = reinterpret_cast<const unsigned char*>(part.data());
        sizes[count] = static_cast<unsigned long long>(part.size());
        ++count;
    }

    SecureBuffer digest(NODO_HASH_DIGEST_SIZE);
    if (nodo_hash_digest_parts(
            pointers.data(),
            sizes.data(),
            static_cast<unsigned int>(count),
            digest.data(),
            static_cast<unsigned int>(digest.size())) != 1) {
        throw std::runtime_error("SHA-256 calculation failed.");
    }
    return digest;
}

std::string_view cStringPrefix(std::string_view value) noexcept {
    const std::size_t terminator = value.find('\0');
    return terminator == std::string_view::npos
        ? value
        : value.substr(0, terminator);
}

namespace testing {

void setSecureReleaseObserver(SecureReleaseObserver observer) noexcept {
    g_releaseObserver.store(observer, std::memory_order_release);
}

} // namespace testing

} // namespace nodo::crypto
