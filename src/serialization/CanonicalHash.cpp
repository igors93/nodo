#include "serialization/CanonicalHash.hpp"

#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <limits>
#include <stdexcept>

namespace nodo::serialization {

crypto::Hash256 CanonicalHash::hashBytes(
    const std::vector<unsigned char>& bytes,
    const std::string& domain
) {
    CanonicalWriter writer;
    writer.writeString(domain);
    writer.writeBytes(bytes);

    return crypto::sha256(writer.bytes());
}

crypto::Hash256 CanonicalHash::hashString(
    const std::string& value,
    const std::string& domain
) {
    return hashBytes(
        std::vector<unsigned char>(value.begin(), value.end()),
        domain
    );
}

crypto::SecureBuffer CanonicalHash::hashStringPartsSecret(
    std::initializer_list<std::string_view> parts,
    const std::string& domain
) {
    constexpr std::size_t kMaxParts = 8;
    if (parts.size() > kMaxParts) {
        throw std::invalid_argument("Too many canonical hash parts.");
    }

    std::size_t valueSize = 0;
    for (const std::string_view part : parts) {
        valueSize += part.size();
    }
    if (valueSize > std::numeric_limits<std::uint32_t>::max()) {
        throw std::length_error("Canonical bytes field is too large.");
    }

    // writeString(domain) || u32(len(value)): the same prefix hashBytes()
    // writes before the value bytes.
    CanonicalWriter prefix;
    prefix.writeString(domain);
    prefix.writeUInt32(static_cast<std::uint32_t>(valueSize));
    const std::string_view prefixView(
        reinterpret_cast<const char*>(prefix.bytes().data()),
        prefix.bytes().size());

    std::string_view part[kMaxParts] = {};
    std::size_t count = 0;
    for (const std::string_view value : parts) {
        part[count++] = value;
    }

    return crypto::secureSha256({
        prefixView, part[0], part[1], part[2], part[3],
        part[4], part[5], part[6], part[7]
    });
}

crypto::Hash256 CanonicalHash::hashStringParts(
    std::initializer_list<std::string_view> parts,
    const std::string& domain
) {
    const crypto::SecureBuffer digest =
        hashStringPartsSecret(parts, domain);
    const std::optional<crypto::Hash256> hash =
        crypto::Hash256::fromBytes(digest.bytes());
    if (!hash.has_value()) {
        throw std::runtime_error("SHA-256 calculation failed.");
    }
    return *hash;
}

} // namespace nodo::serialization
