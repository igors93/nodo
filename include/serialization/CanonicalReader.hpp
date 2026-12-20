#ifndef NODO_SERIALIZATION_CANONICAL_READER_HPP
#define NODO_SERIALIZATION_CANONICAL_READER_HPP

#include "crypto/Hash256.hpp"
#include "serialization/CodecLimits.hpp"
#include "utils/Amount.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::serialization {

/*
 * CanonicalReader is intentionally strict. Any truncated field, oversized field
 * or boolean outside {0,1} throws. Call requireFullyConsumed() at codec
 * boundaries so trailing bytes cannot be ignored.
 */
class CanonicalReader {
public:
    explicit CanonicalReader(
        std::vector<unsigned char> bytes,
        std::size_t maxFieldBytes = kMaxObjectBytes
    );

    explicit CanonicalReader(
        const std::string& bytes,
        std::size_t maxFieldBytes = kMaxObjectBytes
    );

    std::uint8_t readUInt8();
    bool readBool();
    std::uint16_t readUInt16();
    std::uint32_t readUInt32();
    std::uint64_t readUInt64();
    std::int64_t readInt64();
    utils::Amount readAmount();
    std::string readString();
    std::string readRaw(std::size_t count);
    std::vector<unsigned char> readBytes();
    // Fixed-width field written by CanonicalWriter::writeHash.
    crypto::Hash256 readHash();
    // Element count of a list. A count is untrusted: it is refused unless that
    // many elements of at least minElementBytes each still fit in the input, so
    // callers may reserve memory for it.
    std::uint32_t readCount(std::size_t minElementBytes);

    std::size_t position() const;
    std::size_t remaining() const;
    bool fullyConsumed() const;
    void requireFullyConsumed() const;

private:
    std::vector<unsigned char> m_bytes;
    std::size_t m_position;
    std::size_t m_maxFieldBytes;

    void requireAvailable(std::size_t count) const;
    void requireAllowedFieldSize(std::size_t count) const;
};

} // namespace nodo::serialization

#endif
