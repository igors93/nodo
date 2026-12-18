#ifndef NODO_CRYPTO_SECURE_MEMORY_HPP
#define NODO_CRYPTO_SECURE_MEMORY_HPP

#include <cstddef>
#include <initializer_list>
#include <limits>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace nodo::crypto {

/*
 * Secret-memory primitives (roadmap 2.9).
 *
 * Every wipe goes through OPENSSL_cleanse, which the compiler cannot remove
 * as a dead store, unlike a memset just before a buffer is freed or leaves
 * scope.
 */

/* Overwrites `size` bytes at `data` with zeros. A null or empty range is a no-op. */
void secureWipe(void* data, std::size_t size) noexcept;

/*
 * Overwrites the whole allocation of `value` (its capacity, including an
 * inline small-string buffer) and leaves it empty. Use it on unavoidable
 * std::string or std::vector temporaries that held secret bytes.
 */
void secureWipe(std::string& value) noexcept;
void secureWipe(std::vector<unsigned char>& value) noexcept;

/* Compares two equally long ranges in time independent of their contents. */
bool constantTimeEquals(
    const void* left,
    const void* right,
    std::size_t size
) noexcept;

namespace detail {

void* secureAllocate(std::size_t bytes);

/* Wipes `bytes` bytes at `data`, then releases them. */
void secureDeallocate(void* data, std::size_t bytes) noexcept;

} // namespace detail

/*
 * Allocator whose deallocate() wipes the whole block before releasing it.
 * Containers that use it wipe every block they give up: on destruction, on
 * growth (the old block) and on shrink_to_fit.
 */
template <class T>
class CleansingAllocator {
public:
    static_assert(std::is_trivially_copyable_v<T>,
                  "CleansingAllocator only holds trivially copyable bytes.");

    using value_type = T;
    using is_always_equal = std::true_type;
    using propagate_on_container_move_assignment = std::true_type;

    CleansingAllocator() noexcept = default;

    template <class U>
    CleansingAllocator(const CleansingAllocator<U>&) noexcept {}

    T* allocate(std::size_t count) {
        if (count > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_array_new_length();
        }
        return static_cast<T*>(detail::secureAllocate(count * sizeof(T)));
    }

    void deallocate(T* data, std::size_t count) noexcept {
        detail::secureDeallocate(data, count * sizeof(T));
    }
};

template <class T, class U>
bool operator==(
    const CleansingAllocator<T>&,
    const CleansingAllocator<U>&
) noexcept {
    return true;
}

/*
 * SecureBuffer owns secret bytes: private keys, derived symmetric keys,
 * shared secrets, decrypted key material and passwords.
 *
 * - It cannot be copied, so a secret is never duplicated by accident. Moving
 *   it transfers the allocation and leaves the source empty.
 * - Its memory is wiped whenever it is released: on destruction, on
 *   reallocation, on a shrinking resize and on wipe().
 * - It never prints its contents. Exceptions it throws never contain them.
 *
 * view() lends the bytes as text to APIs that take std::string_view, such as
 * a password or a hex key, without copying them into a std::string.
 */
class SecureBuffer {
public:
    SecureBuffer() noexcept = default;

    /* Zero-filled buffer of `size` bytes. */
    explicit SecureBuffer(std::size_t size);

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept;
    SecureBuffer& operator=(SecureBuffer&& other) noexcept;

    ~SecureBuffer() = default;

    static SecureBuffer copyOf(const void* data, std::size_t size);
    static SecureBuffer copyOf(std::string_view text);

    /*
     * Decodes hexadecimal text (either case) straight into secure memory.
     * Throws std::invalid_argument, without echoing the input, if the text is
     * empty, has odd length or contains a non-hex character.
     */
    static SecureBuffer fromHex(std::string_view hex);

    /* Lowercase hexadecimal text of `size` bytes, held in secure memory. */
    static SecureBuffer hexOf(const unsigned char* data, std::size_t size);

    unsigned char* data() noexcept { return m_bytes.data(); }
    const unsigned char* data() const noexcept { return m_bytes.data(); }
    std::size_t size() const noexcept { return m_bytes.size(); }
    bool empty() const noexcept { return m_bytes.empty(); }

    std::span<const unsigned char> bytes() const noexcept {
        return {m_bytes.data(), m_bytes.size()};
    }

    std::string_view view() const noexcept {
        return {reinterpret_cast<const char*>(m_bytes.data()), m_bytes.size()};
    }

    void append(const void* data, std::size_t size);
    void append(std::string_view text);
    void push_back(unsigned char value);
    void reserve(std::size_t capacity);

    /* Shrinking wipes the bytes past the new size; growing zero-fills. */
    void resize(std::size_t size);

    /* Wipes and releases the contents now, leaving the buffer empty. */
    void wipe() noexcept;

    /* Equal size and equal bytes; the bytes are compared in constant time. */
    bool constantTimeEquals(const SecureBuffer& other) const noexcept;
    bool constantTimeEquals(std::string_view other) const noexcept;

private:
    std::vector<unsigned char, CleansingAllocator<unsigned char>> m_bytes;
};

/*
 * RAII guard that wipes a caller-owned object or range when the scope ends,
 * by return or by exception. It is meant for secrets that third-party APIs
 * require on the stack, such as a blst_scalar.
 */
class ScopedWipe {
public:
    ScopedWipe(void* data, std::size_t size) noexcept
        : m_data(data), m_size(size) {}

    template <class T>
    explicit ScopedWipe(T& object) noexcept
        : ScopedWipe(static_cast<void*>(&object), sizeof(T)) {
        static_assert(std::is_trivially_copyable_v<T>,
                      "ScopedWipe only guards trivially copyable objects.");
    }

    ScopedWipe(const ScopedWipe&) = delete;
    ScopedWipe& operator=(const ScopedWipe&) = delete;

    ~ScopedWipe() { secureWipe(m_data, m_size); }

private:
    void* m_data;
    std::size_t m_size;
};

/*
 * SHA-256 of the concatenated parts, written directly into secure memory.
 * Use it when the preimage or the digest is secret: the concatenation is
 * never materialized. Throws std::runtime_error on provider failure.
 */
SecureBuffer secureSha256(std::initializer_list<std::string_view> parts);

/*
 * The prefix of `value` before its first NUL character: the bytes the
 * development key-derivation formats hash under their C-string semantics.
 */
std::string_view cStringPrefix(std::string_view value) noexcept;

namespace testing {

/*
 * Test hook: called for every block the secure allocator releases, after the
 * block has been wiped and before it is freed. Production code never
 * installs one. Pass nullptr to remove it.
 */
using SecureReleaseObserver = void (*)(const unsigned char* data,
                                       std::size_t size) noexcept;

void setSecureReleaseObserver(SecureReleaseObserver observer) noexcept;

} // namespace testing

} // namespace nodo::crypto

#endif
