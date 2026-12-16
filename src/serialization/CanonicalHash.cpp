#include "serialization/CanonicalHash.hpp"

#include "serialization/CanonicalWriter.hpp"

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

} // namespace nodo::serialization
