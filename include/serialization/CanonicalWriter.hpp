#ifndef NODO_SERIALIZATION_CANONICAL_WRITER_HPP
#define NODO_SERIALIZATION_CANONICAL_WRITER_HPP

#include "crypto/Hash256.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::serialization {

/*
 * CanonicalWriter is the byte-level boundary for protocol data that must be
 * identical on every node. It writes fixed-endian integers and length-prefixed
 * byte/string fields. No locale, streams or text formatting are involved.
 */
class CanonicalWriter {
public:
    CanonicalWriter();

    void writeUInt8(std::uint8_t value);
    void writeBool(bool value);
    void writeUInt16(std::uint16_t value);
    void writeUInt32(std::uint32_t value);
    void writeUInt64(std::uint64_t value);
    void writeInt64(std::int64_t value);
    void writeAmount(utils::Amount value);
    void writeString(std::string_view value);
    void writeBytes(const std::vector<unsigned char>& value);
    // Fixed-width field: the 32 raw digest bytes, without a length prefix.
    void writeHash(const crypto::Hash256& value);
    // Bytes of a fixed-size or already framed field, without a length prefix.
    void writeRaw(std::string_view value);

    const std::vector<unsigned char>& bytes() const;
    std::string byteString() const;
    std::string hex() const;
    bool empty() const;
    std::size_t size() const;

private:
    std::vector<unsigned char> m_bytes;
};

} // namespace nodo::serialization

#endif
