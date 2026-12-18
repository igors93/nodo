#include "serialization/CanonicalHash.hpp"

#include "serialization/CanonicalWriter.hpp"

#include <cstdint>
#include <limits>
#include <stdexcept>

namespace nodo::serialization {

crypto::SecureBuffer CanonicalHash::hashFieldsSecret(
    std::initializer_list<std::string_view> fields,
    const std::string& domain
) {
    constexpr std::size_t kMaxFields = 3;
    if (fields.size() != kMaxFields) {
        throw std::invalid_argument("Canonical secret hash needs three fields.");
    }
    // H(domain, ...) with every field behind its u32 length. Only the lengths
    // are copied: the fields themselves may be secret.
    const std::string prefix = "NODO/V1/" + domain + '\0';
    std::string length[kMaxFields];
    std::string_view field[kMaxFields];
    std::size_t index = 0;
    for (const std::string_view value : fields) {
        if (value.size() > std::numeric_limits<std::uint32_t>::max()) {
            throw std::length_error("Canonical bytes field is too large.");
        }
        CanonicalWriter writer;
        writer.writeUInt32(static_cast<std::uint32_t>(value.size()));
        length[index] = writer.byteString();
        field[index] = value;
        ++index;
    }
    return crypto::secureSha256({prefix, length[0], field[0], length[1],
                                 field[1], length[2], field[2]});
}

crypto::Hash256 CanonicalHash::hashFields(
    std::initializer_list<std::string_view> fields,
    const std::string& domain
) {
    const crypto::SecureBuffer digest = hashFieldsSecret(fields, domain);
    const std::optional<crypto::Hash256> hash =
        crypto::Hash256::fromBytes(digest.bytes());
    if (!hash.has_value()) {
        throw std::runtime_error("SHA-256 calculation failed.");
    }
    return *hash;
}

} // namespace nodo::serialization
