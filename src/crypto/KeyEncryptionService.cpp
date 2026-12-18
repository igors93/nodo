#include "crypto/KeyEncryptionService.hpp"

#include "crypto/Hex.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <vector>

namespace nodo::crypto {

namespace {

constexpr std::string_view LEGACY_ENVELOPE_PREFIX = "NODO_ENC_V1:";
constexpr std::string_view V2_ENVELOPE_PREFIX = "NODO_ENC_V2:";
constexpr std::string_view V2_KDF_ALGORITHM = "argon2id";
constexpr std::uint32_t ARGON2_TYPE_ID = 2U;
constexpr std::size_t ARGON2_BLOCK_WORDS = 128U;
constexpr std::size_t ARGON2_BLOCK_BYTES = 1024U;
constexpr std::size_t ARGON2_SYNC_POINTS = 4U;

using CipherContextPtr =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

// Decodes public envelope fields (salt, nonce, tag, ciphertext); none of
// them is secret. `requireLowercase` is true for NODO_ENC_V2 (strict canonical
// hex) and false for legacy NODO_ENC_V1 read compatibility.
bool hexToBytes(
    std::string_view hex,
    bool requireLowercase,
    std::vector<unsigned char>& out
) {
    if (hex.empty() || (hex.size() % 2U) != 0U) {
        return false;
    }

    const auto toNibble = [requireLowercase](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (!requireLowercase && c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };

    out.resize(hex.size() / 2U);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int high = toNibble(hex[i * 2U]);
        const int low = toNibble(hex[i * 2U + 1U]);
        if (high < 0 || low < 0) {
            out.clear();
            return false;
        }
        out[i] = static_cast<unsigned char>((high << 4) | low);
    }
    return true;
}

bool fitsOpenSslLength(std::size_t size) noexcept {
    return size <= static_cast<std::size_t>(INT_MAX - EVP_MAX_BLOCK_LENGTH);
}

bool parseCanonicalU32(std::string_view text, std::uint32_t& out) noexcept {
    if (text.empty() || text.size() > 10U) {
        return false;
    }
    // Reject leading zeros (e.g. "01", "00"), signs, whitespace, and non-digits.
    if (text.size() > 1U && text.front() == '0') {
        return false;
    }
    std::uint64_t value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        value = value * 10U + static_cast<std::uint64_t>(ch - '0');
        if (value > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
    }
    out = static_cast<std::uint32_t>(value);
    return true;
}

std::string formatV2Header(const Argon2idParameters& params) {
    std::ostringstream oss;
    oss << V2_ENVELOPE_PREFIX
        << V2_KDF_ALGORITHM
        << ";v=" << params.version
        << ";m=" << params.memoryKiB
        << ";t=" << params.iterations
        << ";p=" << params.parallelism;
    return oss.str();
}

// Length-prefixed AAD for NODO_ENC_V2 binds both the exact versioned KDF
// header and keyId unambiguously.
std::string buildV2Aad(std::string_view header, std::string_view keyId) {
    std::string aad;
    aad.reserve(32U + header.size() + keyId.size());
    aad.append("NODO_ENC_V2_AAD|");
    aad.append(std::to_string(header.size()));
    aad.push_back(':');
    aad.append(header);
    aad.push_back('|');
    aad.append(std::to_string(keyId.size()));
    aad.push_back(':');
    aad.append(keyId);
    return aad;
}

struct ParsedV2Envelope {
    std::string_view header;
    std::string_view payloadHex;
    Argon2idParameters params;
};

bool parseV2Envelope(std::string_view envelope, ParsedV2Envelope& out) noexcept {
    if (envelope.size() > KeyEncryptionService::MAX_ENVELOPE_BYTES) {
        return false;
    }
    if (envelope.size() <= V2_ENVELOPE_PREFIX.size() ||
        envelope.substr(0, V2_ENVELOPE_PREFIX.size()) != V2_ENVELOPE_PREFIX) {
        return false;
    }

    const std::size_t secondColon = envelope.find(':', V2_ENVELOPE_PREFIX.size());
    if (secondColon == std::string_view::npos ||
        secondColon + 1U >= envelope.size()) {
        return false;
    }
    // Payload hex must not contain extra colons.
    if (envelope.find(':', secondColon + 1U) != std::string_view::npos) {
        return false;
    }

    const std::string_view header = envelope.substr(0, secondColon);
    const std::string_view kdfSpec =
        envelope.substr(V2_ENVELOPE_PREFIX.size(),
                        secondColon - V2_ENVELOPE_PREFIX.size());
    const std::string_view payloadHex = envelope.substr(secondColon + 1U);

    // Split exact 5 ';' parts: argon2id ; v=<v> ; m=<m> ; t=<t> ; p=<p>
    std::array<std::string_view, 5> parts = {};
    std::size_t start = 0;
    for (std::size_t idx = 0; idx < parts.size(); ++idx) {
        const std::size_t sep = kdfSpec.find(';', start);
        if (idx + 1U < parts.size()) {
            if (sep == std::string_view::npos) {
                return false;
            }
            parts[idx] = kdfSpec.substr(start, sep - start);
            start = sep + 1U;
        } else {
            if (sep != std::string_view::npos) {
                return false;
            }
            parts[idx] = kdfSpec.substr(start);
        }
    }

    if (parts[0] != V2_KDF_ALGORITHM) {
        return false;
    }
    if (parts[1].size() <= 2U || parts[1].substr(0, 2U) != "v=" ||
        parts[2].size() <= 2U || parts[2].substr(0, 2U) != "m=" ||
        parts[3].size() <= 2U || parts[3].substr(0, 2U) != "t=" ||
        parts[4].size() <= 2U || parts[4].substr(0, 2U) != "p=") {
        return false;
    }

    Argon2idParameters params;
    if (!parseCanonicalU32(parts[1].substr(2U), params.version) ||
        !parseCanonicalU32(parts[2].substr(2U), params.memoryKiB) ||
        !parseCanonicalU32(parts[3].substr(2U), params.iterations) ||
        !parseCanonicalU32(parts[4].substr(2U), params.parallelism)) {
        return false;
    }

    if (!params.isValid()) {
        return false;
    }

    // Require canonical header round-trip.
    if (formatV2Header(params) != header) {
        return false;
    }

    // Minimum hex length: salt(32) + nonce(12) + tag(16) + ciphertext(>=1) = 61 bytes = 122 hex chars.
    constexpr std::size_t minV2HexLen =
        static_cast<std::size_t>(
            KeyEncryptionService::SALT_BYTES +
            KeyEncryptionService::NONCE_BYTES +
            KeyEncryptionService::TAG_BYTES + 1) * 2U;
    if (payloadHex.size() < minV2HexLen || (payloadHex.size() % 2U) != 0U) {
        return false;
    }

    out.header = header;
    out.payloadHex = payloadHex;
    out.params = params;
    return true;
}

// ---------------------------------------------------------------------------
// Portable RFC 7693 BLAKE2b (1..64 byte digest) + RFC 9106 Argon2id v1.3.
// Used when OpenSSL < 3.2 (e.g., Ubuntu 24.04 OpenSSL 3.0) lacks EVP_KDF
// ARGON2ID, and cross-verified bit-for-bit against OpenSSL 3.2+ in tests.
// Every secret intermediate lives in SecureBuffer or ScopedWipe storage.
// ---------------------------------------------------------------------------

inline std::uint64_t rotr64(std::uint64_t x, unsigned int n) noexcept {
    return (x >> n) | (x << (64U - n));
}

inline std::uint64_t loadLe64(const unsigned char* p) noexcept {
    return static_cast<std::uint64_t>(p[0]) |
           (static_cast<std::uint64_t>(p[1]) << 8U) |
           (static_cast<std::uint64_t>(p[2]) << 16U) |
           (static_cast<std::uint64_t>(p[3]) << 24U) |
           (static_cast<std::uint64_t>(p[4]) << 32U) |
           (static_cast<std::uint64_t>(p[5]) << 40U) |
           (static_cast<std::uint64_t>(p[6]) << 48U) |
           (static_cast<std::uint64_t>(p[7]) << 56U);
}

inline void storeLe64(unsigned char* p, std::uint64_t v) noexcept {
    p[0] = static_cast<unsigned char>(v & 0xFFU);
    p[1] = static_cast<unsigned char>((v >> 8U) & 0xFFU);
    p[2] = static_cast<unsigned char>((v >> 16U) & 0xFFU);
    p[3] = static_cast<unsigned char>((v >> 24U) & 0xFFU);
    p[4] = static_cast<unsigned char>((v >> 32U) & 0xFFU);
    p[5] = static_cast<unsigned char>((v >> 40U) & 0xFFU);
    p[6] = static_cast<unsigned char>((v >> 48U) & 0xFFU);
    p[7] = static_cast<unsigned char>((v >> 56U) & 0xFFU);
}

inline void storeLe32(unsigned char* p, std::uint32_t v) noexcept {
    p[0] = static_cast<unsigned char>(v & 0xFFU);
    p[1] = static_cast<unsigned char>((v >> 8U) & 0xFFU);
    p[2] = static_cast<unsigned char>((v >> 16U) & 0xFFU);
    p[3] = static_cast<unsigned char>((v >> 24U) & 0xFFU);
}

class Blake2bState {
public:
    static constexpr std::array<std::uint64_t, 8> kIv = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };

    explicit Blake2bState(std::size_t outLen) noexcept : m_outLen(outLen) {
        m_h = kIv;
        m_h[0] ^= 0x01010000ULL ^ static_cast<std::uint64_t>(outLen);
    }

    ~Blake2bState() {
        secureWipe(m_h.data(), sizeof(m_h));
        secureWipe(m_buf.data(), sizeof(m_buf));
        secureWipe(m_t.data(), sizeof(m_t));
    }

    void update(const unsigned char* data, std::size_t len) noexcept {
        for (std::size_t i = 0; i < len; ++i) {
            if (m_bufLen == 128U) {
                incrementCounter(128U);
                compress(false);
                m_bufLen = 0;
            }
            m_buf[m_bufLen++] = data[i];
        }
    }

    void updateLe32(std::uint32_t value) noexcept {
        unsigned char bytes[4] = {};
        storeLe32(bytes, value);
        update(bytes, sizeof(bytes));
    }

    void final(unsigned char* out) noexcept {
        incrementCounter(m_bufLen);
        while (m_bufLen < 128U) {
            m_buf[m_bufLen++] = 0;
        }
        compress(true);
        unsigned char full[64] = {};
        const ScopedWipe wipeFull(full);
        for (std::size_t i = 0; i < 8U; ++i) {
            storeLe64(full + i * 8U, m_h[i]);
        }
        std::memcpy(out, full, m_outLen);
    }

private:
    void incrementCounter(std::size_t inc) noexcept {
        m_t[0] += inc;
        if (m_t[0] < inc) {
            ++m_t[1];
        }
    }

    void compress(bool last) noexcept {
        static constexpr std::uint8_t kSigma[12][16] = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
            {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
            {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
            {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
            {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
            {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
            {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
            {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
            {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}
        };

        std::array<std::uint64_t, 16> v = {};
        std::array<std::uint64_t, 16> m = {};
        const ScopedWipe wipeV(v);
        const ScopedWipe wipeM(m);

        for (std::size_t i = 0; i < 8U; ++i) {
            v[i] = m_h[i];
            v[i + 8U] = kIv[i];
        }
        v[12] ^= m_t[0];
        v[13] ^= m_t[1];
        if (last) {
            v[14] = ~v[14];
        }
        for (std::size_t i = 0; i < 16U; ++i) {
            m[i] = loadLe64(m_buf.data() + i * 8U);
        }

        const auto mix = [&](std::size_t a, std::size_t b, std::size_t c,
                             std::size_t d, std::uint64_t x, std::uint64_t y) {
            v[a] = v[a] + v[b] + x;
            v[d] = rotr64(v[d] ^ v[a], 32U);
            v[c] = v[c] + v[d];
            v[b] = rotr64(v[b] ^ v[c], 24U);
            v[a] = v[a] + v[b] + y;
            v[d] = rotr64(v[d] ^ v[a], 16U);
            v[c] = v[c] + v[d];
            v[b] = rotr64(v[b] ^ v[c], 63U);
        };

        for (std::size_t r = 0; r < 12U; ++r) {
            const auto& s = kSigma[r];
            mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for (std::size_t i = 0; i < 8U; ++i) {
            m_h[i] ^= v[i] ^ v[i + 8U];
        }
    }

    std::size_t m_outLen;
    std::array<std::uint64_t, 8> m_h = {};
    std::array<std::uint64_t, 2> m_t = {};
    std::array<unsigned char, 128> m_buf = {};
    std::size_t m_bufLen = 0;
};

// RFC 9106 variable-length hash H'(T, X).
void blake2bLong(unsigned char* out, std::size_t outLen,
                 const unsigned char* in, std::size_t inLen) noexcept {
    if (outLen <= 64U) {
        Blake2bState st(outLen);
        st.updateLe32(static_cast<std::uint32_t>(outLen));
        st.update(in, inLen);
        st.final(out);
        return;
    }

    std::array<unsigned char, 64> v = {};
    const ScopedWipe wipeV(v);
    {
        Blake2bState st(64U);
        st.updateLe32(static_cast<std::uint32_t>(outLen));
        st.update(in, inLen);
        st.final(v.data());
    }
    std::memcpy(out, v.data(), 32U);
    out += 32U;
    std::size_t remaining = outLen - 32U;

    while (remaining > 64U) {
        Blake2bState st(64U);
        st.update(v.data(), 64U);
        st.final(v.data());
        std::memcpy(out, v.data(), 32U);
        out += 32U;
        remaining -= 32U;
    }

    Blake2bState st(remaining);
    st.update(v.data(), 64U);
    st.final(out);
}

using Argon2Block = std::array<std::uint64_t, ARGON2_BLOCK_WORDS>;

inline void blake2bRoundG(std::uint64_t& a, std::uint64_t& b,
                          std::uint64_t& c, std::uint64_t& d) noexcept {
    const auto fBlaMka = [](std::uint64_t x, std::uint64_t y) noexcept {
        const std::uint64_t xLo = x & 0xFFFFFFFFULL;
        const std::uint64_t yLo = y & 0xFFFFFFFFULL;
        return x + y + 2ULL * xLo * yLo;
    };
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 32U);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 24U);
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 16U);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 63U);
}

inline void argon2PermutationP(
    std::uint64_t& v0, std::uint64_t& v1, std::uint64_t& v2, std::uint64_t& v3,
    std::uint64_t& v4, std::uint64_t& v5, std::uint64_t& v6, std::uint64_t& v7,
    std::uint64_t& v8, std::uint64_t& v9, std::uint64_t& v10, std::uint64_t& v11,
    std::uint64_t& v12, std::uint64_t& v13, std::uint64_t& v14, std::uint64_t& v15
) noexcept {
    blake2bRoundG(v0, v4, v8, v12);
    blake2bRoundG(v1, v5, v9, v13);
    blake2bRoundG(v2, v6, v10, v14);
    blake2bRoundG(v3, v7, v11, v15);
    blake2bRoundG(v0, v5, v10, v15);
    blake2bRoundG(v1, v6, v11, v12);
    blake2bRoundG(v2, v7, v8, v13);
    blake2bRoundG(v3, v4, v9, v14);
}

void argon2FillBlock(const Argon2Block& prevBlock,
                     const Argon2Block& refBlock,
                     Argon2Block& nextBlock,
                     bool withXor) noexcept {
    Argon2Block blockR = {};
    Argon2Block blockTmp = {};
    const ScopedWipe wipeR(blockR);
    const ScopedWipe wipeTmp(blockTmp);

    for (std::size_t i = 0; i < ARGON2_BLOCK_WORDS; ++i) {
        blockR[i] = prevBlock[i] ^ refBlock[i];
        blockTmp[i] = blockR[i];
    }
    if (withXor) {
        for (std::size_t i = 0; i < ARGON2_BLOCK_WORDS; ++i) {
            blockTmp[i] ^= nextBlock[i];
        }
    }

    // Apply P row-wise (8 rows of 16 words).
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::size_t b = 16U * i;
        argon2PermutationP(
            blockR[b + 0], blockR[b + 1], blockR[b + 2], blockR[b + 3],
            blockR[b + 4], blockR[b + 5], blockR[b + 6], blockR[b + 7],
            blockR[b + 8], blockR[b + 9], blockR[b + 10], blockR[b + 11],
            blockR[b + 12], blockR[b + 13], blockR[b + 14], blockR[b + 15]);
    }

    // Apply P column-wise (8 columns of 16 words).
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::size_t b = 2U * i;
        argon2PermutationP(
            blockR[b + 0], blockR[b + 1], blockR[b + 16], blockR[b + 17],
            blockR[b + 32], blockR[b + 33], blockR[b + 48], blockR[b + 49],
            blockR[b + 64], blockR[b + 65], blockR[b + 80], blockR[b + 81],
            blockR[b + 96], blockR[b + 97], blockR[b + 112], blockR[b + 113]);
    }

    for (std::size_t i = 0; i < ARGON2_BLOCK_WORDS; ++i) {
        nextBlock[i] = blockTmp[i] ^ blockR[i];
    }
}

std::uint32_t argon2IndexAlpha(
    std::uint32_t pass,
    std::uint32_t slice,
    std::uint32_t index,
    std::uint32_t segmentLength,
    std::uint32_t laneLength,
    std::uint32_t pseudoRand,
    bool sameLane
) noexcept {
    std::uint32_t referenceAreaSize = 0;
    if (pass == 0U) {
        if (slice == 0U) {
            referenceAreaSize = index - 1U;
        } else if (sameLane) {
            referenceAreaSize = slice * segmentLength + index - 1U;
        } else {
            referenceAreaSize =
                slice * segmentLength + ((index == 0U) ? static_cast<std::uint32_t>(-1) : 0U);
        }
    } else if (sameLane) {
        referenceAreaSize = laneLength - segmentLength + index - 1U;
    } else {
        referenceAreaSize =
            laneLength - segmentLength + ((index == 0U) ? static_cast<std::uint32_t>(-1) : 0U);
    }

    std::uint64_t relativePosition = pseudoRand;
    relativePosition = (relativePosition * relativePosition) >> 32U;
    relativePosition =
        referenceAreaSize - 1U - ((referenceAreaSize * relativePosition) >> 32U);

    std::uint32_t startPosition = 0;
    if (pass != 0U) {
        startPosition = (slice == ARGON2_SYNC_POINTS - 1U)
                            ? 0U
                            : (slice + 1U) * segmentLength;
    }
    return static_cast<std::uint32_t>((startPosition + relativePosition) % laneLength);
}

bool deriveKeyArgon2idPortable(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen
) {
    if (salt == nullptr || saltLen < 8U || outLen < 4U ||
        parallelism == 0U || iterations == 0U ||
        memoryKiB < 8U * parallelism ||
        password.size() > std::numeric_limits<std::uint32_t>::max() ||
        saltLen > std::numeric_limits<std::uint32_t>::max() ||
        outLen > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }

    const std::uint32_t segmentLength = memoryKiB / (ARGON2_SYNC_POINTS * parallelism);
    const std::uint32_t laneLength = segmentLength * ARGON2_SYNC_POINTS;
    const std::uint32_t memoryBlocks = laneLength * parallelism;
    if (segmentLength < 2U || memoryBlocks == 0U) {
        return false;
    }

    // H_0 (64 bytes)
    std::array<unsigned char, 64> h0 = {};
    const ScopedWipe wipeH0(h0);
    {
        Blake2bState st(64U);
        st.updateLe32(parallelism);
        st.updateLe32(static_cast<std::uint32_t>(outLen));
        st.updateLe32(memoryKiB);
        st.updateLe32(iterations);
        st.updateLe32(KeyEncryptionService::ARGON2_VERSION);
        st.updateLe32(ARGON2_TYPE_ID);
        st.updateLe32(static_cast<std::uint32_t>(password.size()));
        if (!password.empty()) {
            st.update(reinterpret_cast<const unsigned char*>(password.data()),
                      password.size());
        }
        st.updateLe32(static_cast<std::uint32_t>(saltLen));
        st.update(salt, saltLen);
        st.updateLe32(0U); // secret length = 0
        st.updateLe32(0U); // associated data length = 0
        st.final(h0.data());
    }

    // Allocate the entire Argon2 memory matrix in SecureBuffer so every KiB of
    // password-derived working memory is cleansed via OPENSSL_cleanse on exit.
    SecureBuffer memoryBytes(static_cast<std::size_t>(memoryBlocks) * ARGON2_BLOCK_BYTES);
    auto* blocks = reinterpret_cast<Argon2Block*>(memoryBytes.data());
    const auto blockAt = [&](std::uint32_t lane, std::uint32_t idx) -> Argon2Block& {
        return blocks[static_cast<std::size_t>(lane) * laneLength + idx];
    };

    // Initialize blocks 0 and 1 for every lane.
    std::array<unsigned char, 72> seedInput = {};
    std::array<unsigned char, ARGON2_BLOCK_BYTES> rawBlock = {};
    const ScopedWipe wipeSeed(seedInput);
    const ScopedWipe wipeRaw(rawBlock);
    std::memcpy(seedInput.data(), h0.data(), 64U);

    for (std::uint32_t lane = 0; lane < parallelism; ++lane) {
        for (std::uint32_t idx = 0; idx < 2U; ++idx) {
            storeLe32(seedInput.data() + 64U, idx);
            storeLe32(seedInput.data() + 68U, lane);
            blake2bLong(rawBlock.data(), ARGON2_BLOCK_BYTES,
                        seedInput.data(), seedInput.size());
            Argon2Block& dst = blockAt(lane, idx);
            for (std::size_t w = 0; w < ARGON2_BLOCK_WORDS; ++w) {
                dst[w] = loadLe64(rawBlock.data() + w * 8U);
            }
        }
    }

    Argon2Block zeroBlock = {};
    Argon2Block inputBlock = {};
    Argon2Block addressBlock = {};
    Argon2Block tmpAddressBlock = {};
    const ScopedWipe wipeInput(inputBlock);
    const ScopedWipe wipeAddr(addressBlock);
    const ScopedWipe wipeTmpAddr(tmpAddressBlock);

    for (std::uint32_t pass = 0; pass < iterations; ++pass) {
        for (std::uint32_t slice = 0; slice < ARGON2_SYNC_POINTS; ++slice) {
            const bool dataIndependent = (pass == 0U && slice < 2U);
            for (std::uint32_t lane = 0; lane < parallelism; ++lane) {
                if (dataIndependent) {
                    inputBlock.fill(0ULL);
                    inputBlock[0] = pass;
                    inputBlock[1] = lane;
                    inputBlock[2] = slice;
                    inputBlock[3] = memoryBlocks;
                    inputBlock[4] = iterations;
                    inputBlock[5] = ARGON2_TYPE_ID;
                    inputBlock[6] = 0ULL;
                }

                const std::uint32_t startIdx = (pass == 0U && slice == 0U) ? 2U : 0U;
                if (dataIndependent && startIdx == 2U) {
                    // Pre-generate first address block (counter = 1) for slice 0.
                    inputBlock[6] = 1ULL;
                    argon2FillBlock(zeroBlock, inputBlock, tmpAddressBlock, false);
                    argon2FillBlock(zeroBlock, tmpAddressBlock, addressBlock, false);
                }

                for (std::uint32_t i = startIdx; i < segmentLength; ++i) {
                    const std::uint32_t currIdx = slice * segmentLength + i;
                    const std::uint32_t prevIdx =
                        (currIdx == 0U) ? (laneLength - 1U) : (currIdx - 1U);

                    std::uint64_t pseudoRand = 0;
                    if (dataIndependent) {
                        const std::size_t addrPos = i % ARGON2_BLOCK_WORDS;
                        if (addrPos == 0U) {
                            ++inputBlock[6];
                            argon2FillBlock(zeroBlock, inputBlock, tmpAddressBlock, false);
                            argon2FillBlock(zeroBlock, tmpAddressBlock, addressBlock, false);
                        }
                        pseudoRand = addressBlock[addrPos];
                    } else {
                        pseudoRand = blockAt(lane, prevIdx)[0];
                    }

                    const std::uint32_t j1 = static_cast<std::uint32_t>(pseudoRand & 0xFFFFFFFFULL);
                    const std::uint32_t j2 = static_cast<std::uint32_t>(pseudoRand >> 32U);
                    const std::uint32_t refLane =
                        (pass == 0U && slice == 0U) ? lane : (j2 % parallelism);
                    const std::uint32_t refIdx = argon2IndexAlpha(
                        pass, slice, i, segmentLength, laneLength, j1,
                        refLane == lane);

                    argon2FillBlock(blockAt(lane, prevIdx),
                                    blockAt(refLane, refIdx),
                                    blockAt(lane, currIdx),
                                    pass != 0U);
                }
            }
        }
    }

    // Finalize: XOR last block of every lane, serialize little-endian, run H'.
    Argon2Block finalBlock = blockAt(0U, laneLength - 1U);
    const ScopedWipe wipeFinal(finalBlock);
    for (std::uint32_t lane = 1U; lane < parallelism; ++lane) {
        const Argon2Block& last = blockAt(lane, laneLength - 1U);
        for (std::size_t w = 0; w < ARGON2_BLOCK_WORDS; ++w) {
            finalBlock[w] ^= last[w];
        }
    }
    for (std::size_t w = 0; w < ARGON2_BLOCK_WORDS; ++w) {
        storeLe64(rawBlock.data() + w * 8U, finalBlock[w]);
    }

    outKey = SecureBuffer(outLen);
    blake2bLong(outKey.data(), outLen, rawBlock.data(), ARGON2_BLOCK_BYTES);
    return true;
}

bool deriveKeyArgon2idRaw(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen
) {
    if (salt == nullptr || saltLen < 8U || outLen < 4U) {
        return false;
    }

#if defined(OSSL_KDF_PARAM_ARGON2_MEMCOST) && defined(OSSL_KDF_PARAM_ARGON2_LANES)
    using KdfPtr = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
    using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

    const KdfPtr kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
    if (kdf) {
        const KdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
        if (!kctx) {
            return false;
        }

        // Copy password into writable SecureBuffer for OSSL_PARAM; wiped on exit.
        SecureBuffer passwordCopy = SecureBuffer::copyOf(password);
        std::vector<unsigned char> saltCopy(salt, salt + saltLen);
        std::uint32_t version = KeyEncryptionService::ARGON2_VERSION;
        std::uint32_t memcost = memoryKiB;
        std::uint32_t iter = iterations;
        std::uint32_t lanes = parallelism;
        // threads=1 executes deterministically without requiring OSSL_set_max_threads
        // while still computing the exact RFC 9106 multi-lane Argon2id output.
        std::uint32_t threads = 1U;
        std::uint32_t earlyClean = 1U;

        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PASSWORD,
                passwordCopy.empty() ? nullptr : passwordCopy.data(),
                passwordCopy.size()),
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_SALT,
                saltCopy.data(),
                saltCopy.size()),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_EARLY_CLEAN, &earlyClean),
            OSSL_PARAM_construct_end()
        };

        outKey = SecureBuffer(outLen);
        if (EVP_KDF_derive(kctx.get(), outKey.data(), outKey.size(), params) != 1) {
            outKey.wipe();
            return false;
        }
        return true;
    }
#endif

    return deriveKeyArgon2idPortable(
        password, salt, saltLen, memoryKiB, iterations, parallelism, outKey, outLen);
}

bool deriveKeyArgon2id(
    std::string_view password,
    const unsigned char* salt,
    const Argon2idParameters& parameters,
    SecureBuffer& key
) {
    if (password.empty() || !parameters.isValid()) {
        return false;
    }
    return deriveKeyArgon2idRaw(
        password,
        salt,
        static_cast<std::size_t>(KeyEncryptionService::SALT_BYTES),
        parameters.memoryKiB,
        parameters.iterations,
        parameters.parallelism,
        key,
        static_cast<std::size_t>(KeyEncryptionService::KEY_BYTES)
    );
}

// Read-only legacy PBKDF2-HMAC-SHA256 derivation for NODO_ENC_V1 decryption
// and migration. Never used to encrypt new envelopes.
bool deriveLegacyPbkdf2Key(
    std::string_view password,
    const unsigned char* salt,
    SecureBuffer& key
) {
    if (password.empty() ||
        password.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    key = SecureBuffer(KeyEncryptionService::KEY_BYTES);
    if (PKCS5_PBKDF2_HMAC(
            password.data(),
            static_cast<int>(password.size()),
            salt,
            KeyEncryptionService::SALT_BYTES,
            KeyEncryptionService::LEGACY_PBKDF2_ITERS,
            EVP_sha256(),
            static_cast<int>(key.size()),
            key.data()) != 1) {
        key.wipe();
        return false;
    }
    return true;
}

SecureBuffer decryptAes256Gcm(
    const SecureBuffer& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& tag,
    const std::vector<unsigned char>& ciphertext,
    std::string_view aad
) {
    if (key.size() != static_cast<std::size_t>(KeyEncryptionService::KEY_BYTES) ||
        nonce.size() != static_cast<std::size_t>(KeyEncryptionService::NONCE_BYTES) ||
        tag.size() != static_cast<std::size_t>(KeyEncryptionService::TAG_BYTES) ||
        ciphertext.empty() ||
        !fitsOpenSslLength(ciphertext.size()) ||
        !fitsOpenSslLength(aad.size())) {
        return {};
    }

    const CipherContextPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        return {};
    }

    // GCM writes plaintext before the tag is checked. Keeping the output in
    // secure memory means even unauthenticated plaintext is wiped on failure.
    SecureBuffer plaintext(ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int outLen = 0;
    int totalLen = 0;

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            KeyEncryptionService::NONCE_BYTES, nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return {};
    }

    if (EVP_DecryptUpdate(ctx.get(), nullptr, &outLen,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return {};
    }

    if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &outLen,
                          ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        return {};
    }
    totalLen = outLen;

    std::array<unsigned char, KeyEncryptionService::TAG_BYTES> mutableTag = {};
    std::memcpy(mutableTag.data(), tag.data(), mutableTag.size());
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                            KeyEncryptionService::TAG_BYTES,
                            mutableTag.data()) != 1) {
        return {};
    }

    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + totalLen, &outLen) != 1) {
        return {};
    }
    totalLen += outLen;

    plaintext.resize(static_cast<std::size_t>(totalLen));
    return plaintext;
}

} // namespace

bool Argon2idParameters::isValid() const noexcept {
    return version == KeyEncryptionService::ARGON2_VERSION &&
           memoryKiB >= KeyEncryptionService::MIN_ARGON2_MEMORY_KIB &&
           memoryKiB <= KeyEncryptionService::MAX_ARGON2_MEMORY_KIB &&
           iterations >= KeyEncryptionService::MIN_ARGON2_ITERATIONS &&
           iterations <= KeyEncryptionService::MAX_ARGON2_ITERATIONS &&
           parallelism >= KeyEncryptionService::MIN_ARGON2_PARALLELISM &&
           parallelism <= KeyEncryptionService::MAX_ARGON2_PARALLELISM &&
           memoryKiB >= 8U * parallelism;
}

bool Argon2idParameters::meetsMinimum(
    const Argon2idParameters& minimum
) const noexcept {
    return isValid() &&
           minimum.isValid() &&
           version == minimum.version &&
           memoryKiB >= minimum.memoryKiB &&
           iterations >= minimum.iterations &&
           parallelism >= minimum.parallelism;
}

Argon2idParameters KeyEncryptionService::defaultParameters() noexcept {
    return Argon2idParameters{
        ARGON2_VERSION,
        DEFAULT_ARGON2_MEMORY_KIB,
        DEFAULT_ARGON2_ITERATIONS,
        DEFAULT_ARGON2_PARALLELISM
    };
}

std::string KeyEncryptionService::encrypt(
    const std::string& keyId,
    std::string_view plaintext,
    std::string_view password
) {
    return encrypt(keyId, plaintext, password, defaultParameters());
}

std::string KeyEncryptionService::encrypt(
    const std::string& keyId,
    std::string_view plaintext,
    std::string_view password,
    const Argon2idParameters& parameters
) {
    if (plaintext.empty() || password.empty() || keyId.empty() ||
        !parameters.isValid() ||
        !fitsOpenSslLength(plaintext.size()) ||
        !fitsOpenSslLength(keyId.size())) {
        return "";
    }

    const std::string header = formatV2Header(parameters);
    const std::string aad = buildV2Aad(header, keyId);
    if (!fitsOpenSslLength(aad.size())) {
        return "";
    }

    const std::size_t expectedEncodedSize =
        header.size() + 1U +
        (static_cast<std::size_t>(SALT_BYTES + NONCE_BYTES + TAG_BYTES) +
         plaintext.size()) * 2U;
    if (expectedEncodedSize > MAX_ENVELOPE_BYTES) {
        return "";
    }

    std::array<unsigned char, SALT_BYTES> salt = {};
    std::array<unsigned char, NONCE_BYTES> nonce = {};
    if (RAND_bytes(salt.data(), SALT_BYTES) != 1 ||
        RAND_bytes(nonce.data(), NONCE_BYTES) != 1) {
        return "";
    }

    SecureBuffer key;
    if (!deriveKeyArgon2id(password, salt.data(), parameters, key)) {
        return "";
    }

    // Freeing the context also wipes the expanded AES key schedule.
    const CipherContextPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        return "";
    }

    std::vector<unsigned char> ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    std::array<unsigned char, TAG_BYTES> tag = {};
    int outLen = 0;
    int totalLen = 0;

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_BYTES, nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return "";
    }

    if (EVP_EncryptUpdate(ctx.get(), nullptr, &outLen,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return "";
    }

    if (EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &outLen,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        return "";
    }
    totalLen = outLen;

    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + totalLen, &outLen) != 1) {
        return "";
    }
    totalLen += outLen;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_BYTES, tag.data()) != 1) {
        return "";
    }

    return header + ":" +
           hexEncode(salt.data(), salt.size()) +
           hexEncode(nonce.data(), nonce.size()) +
           hexEncode(tag.data(), tag.size()) +
           hexEncode(ciphertext.data(), static_cast<std::size_t>(totalLen));
}

SecureBuffer KeyEncryptionService::decrypt(
    const std::string& keyId,
    const std::string& envelope,
    std::string_view password
) {
    if (password.empty() || keyId.empty() ||
        envelope.size() > MAX_ENVELOPE_BYTES ||
        !fitsOpenSslLength(keyId.size())) {
        return {};
    }

    const KeyEncryptionFormat format = detectFormat(envelope);
    if (format == KeyEncryptionFormat::ARGON2ID_V2) {
        ParsedV2Envelope parsed;
        if (!parseV2Envelope(envelope, parsed)) {
            return {};
        }

        const std::string_view hex = parsed.payloadHex;
        std::size_t pos = 0;
        std::vector<unsigned char> salt, nonce, tag, ciphertext;
        if (!hexToBytes(hex.substr(pos, SALT_BYTES * 2), true, salt)) return {};
        pos += SALT_BYTES * 2;
        if (!hexToBytes(hex.substr(pos, NONCE_BYTES * 2), true, nonce)) return {};
        pos += NONCE_BYTES * 2;
        if (!hexToBytes(hex.substr(pos, TAG_BYTES * 2), true, tag)) return {};
        pos += TAG_BYTES * 2;
        if (!hexToBytes(hex.substr(pos), true, ciphertext)) return {};

        SecureBuffer key;
        if (!deriveKeyArgon2id(password, salt.data(), parsed.params, key)) {
            return {};
        }

        const std::string aad = buildV2Aad(parsed.header, keyId);
        return decryptAes256Gcm(key, nonce, tag, ciphertext, aad);
    }

    if (format == KeyEncryptionFormat::LEGACY_PBKDF2_V1) {
        const std::string_view hex =
            std::string_view(envelope).substr(LEGACY_ENVELOPE_PREFIX.size());

        constexpr std::size_t minHexLen =
            static_cast<std::size_t>(SALT_BYTES + NONCE_BYTES + TAG_BYTES + 1) * 2U;
        if (hex.size() < minHexLen || (hex.size() % 2U) != 0U) {
            return {};
        }

        std::size_t pos = 0;
        std::vector<unsigned char> salt, nonce, tag, ciphertext;
        if (!hexToBytes(hex.substr(pos, SALT_BYTES * 2), false, salt)) return {};
        pos += SALT_BYTES * 2;
        if (!hexToBytes(hex.substr(pos, NONCE_BYTES * 2), false, nonce)) return {};
        pos += NONCE_BYTES * 2;
        if (!hexToBytes(hex.substr(pos, TAG_BYTES * 2), false, tag)) return {};
        pos += TAG_BYTES * 2;
        if (!hexToBytes(hex.substr(pos), false, ciphertext)) return {};

        SecureBuffer key;
        if (!deriveLegacyPbkdf2Key(password, salt.data(), key)) {
            return {};
        }

        return decryptAes256Gcm(key, nonce, tag, ciphertext, keyId);
    }

    return {};
}

bool KeyEncryptionService::verify(
    const std::string& keyId,
    const std::string& envelope,
    std::string_view password
) {
    return !decrypt(keyId, envelope, password).empty();
}

std::string KeyEncryptionService::migrateEnvelope(
    const std::string& keyId,
    const std::string& envelope,
    std::string_view password,
    const Argon2idParameters& targetParameters
) {
    if (!targetParameters.isValid()) {
        return "";
    }
    const SecureBuffer plaintext = decrypt(keyId, envelope, password);
    if (plaintext.empty()) {
        return "";
    }
    return encrypt(keyId, plaintext.view(), password, targetParameters);
}

KeyEncryptionFormat KeyEncryptionService::detectFormat(
    std::string_view value
) noexcept {
    if (value.size() >= V2_ENVELOPE_PREFIX.size() &&
        value.substr(0, V2_ENVELOPE_PREFIX.size()) == V2_ENVELOPE_PREFIX) {
        return KeyEncryptionFormat::ARGON2ID_V2;
    }
    if (value.size() >= LEGACY_ENVELOPE_PREFIX.size() &&
        value.substr(0, LEGACY_ENVELOPE_PREFIX.size()) == LEGACY_ENVELOPE_PREFIX) {
        return KeyEncryptionFormat::LEGACY_PBKDF2_V1;
    }
    return KeyEncryptionFormat::UNKNOWN;
}

bool KeyEncryptionService::isEncryptedEnvelope(std::string_view value) noexcept {
    return detectFormat(value) != KeyEncryptionFormat::UNKNOWN;
}

bool KeyEncryptionService::isLegacyEnvelope(std::string_view value) noexcept {
    return detectFormat(value) == KeyEncryptionFormat::LEGACY_PBKDF2_V1;
}

bool KeyEncryptionService::needsMigration(
    std::string_view value,
    const Argon2idParameters& targetParameters
) noexcept {
    const KeyEncryptionFormat format = detectFormat(value);
    if (format == KeyEncryptionFormat::LEGACY_PBKDF2_V1) {
        return true;
    }
    if (format == KeyEncryptionFormat::ARGON2ID_V2) {
        const auto params = inspectArgon2idParameters(value);
        if (!params.has_value()) {
            return false;
        }
        return !params->meetsMinimum(targetParameters);
    }
    return false;
}

std::optional<Argon2idParameters> KeyEncryptionService::inspectArgon2idParameters(
    std::string_view envelope
) noexcept {
    ParsedV2Envelope parsed;
    if (!parseV2Envelope(envelope, parsed)) {
        return std::nullopt;
    }
    return parsed.params;
}

bool KeyEncryptionService::isWellFormedEnvelope(std::string_view envelope) noexcept {
    if (envelope.size() > MAX_ENVELOPE_BYTES) {
        return false;
    }

    const KeyEncryptionFormat format = detectFormat(envelope);
    if (format == KeyEncryptionFormat::ARGON2ID_V2) {
        ParsedV2Envelope parsed;
        if (!parseV2Envelope(envelope, parsed)) {
            return false;
        }
        for (const char ch : parsed.payloadHex) {
            const bool valid =
                (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    if (format == KeyEncryptionFormat::LEGACY_PBKDF2_V1) {
        const std::string_view hex =
            envelope.substr(LEGACY_ENVELOPE_PREFIX.size());
        constexpr std::size_t minHexLen =
            static_cast<std::size_t>(SALT_BYTES + NONCE_BYTES + TAG_BYTES + 1) * 2U;
        if (hex.size() < minHexLen || (hex.size() % 2U) != 0U) {
            return false;
        }
        for (const char ch : hex) {
            const bool valid =
                (ch >= '0' && ch <= '9') ||
                (ch >= 'a' && ch <= 'f') ||
                (ch >= 'A' && ch <= 'F');
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    return false;
}

namespace testing {

bool deriveArgon2idPortableForTest(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen
) {
    return deriveKeyArgon2idPortable(
        password, salt, saltLen, memoryKiB, iterations, parallelism, outKey, outLen);
}

bool deriveArgon2idActiveBackendForTest(
    std::string_view password,
    const unsigned char* salt,
    std::size_t saltLen,
    std::uint32_t memoryKiB,
    std::uint32_t iterations,
    std::uint32_t parallelism,
    SecureBuffer& outKey,
    std::size_t outLen
) {
    return deriveKeyArgon2idRaw(
        password, salt, saltLen, memoryKiB, iterations, parallelism, outKey, outLen);
}

} // namespace testing

} // namespace nodo::crypto
