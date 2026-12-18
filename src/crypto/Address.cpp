#include "crypto/Address.hpp"

#include "crypto/Hash256.hpp"
#include "crypto/Hex.hpp"

#include <algorithm>
#include <sstream>
#include <utility>
#include <vector>

namespace nodo::crypto {

Address::Address()
    : m_value("") {}

Address::Address(
    std::string value
)
    : m_value(std::move(value)) {}

Address Address::fromString(
    const std::string& value
) {
    return Address(value);
}

std::string Address::networkPrefix() {
    return "nodo1";
}

std::size_t Address::payloadHexSize() {
    return 40U;
}

std::size_t Address::checksumHexSize() {
    return 8U;
}

std::size_t Address::totalSize() {
    return networkPrefix().size() +
           payloadHexSize() +
           checksumHexSize();
}

const std::string& Address::value() const {
    return m_value;
}

bool Address::isValid() const {
    return payload().has_value();
}

std::string Address::serialize() const {
    std::ostringstream oss;

    oss << "Address{"
        << "value=" << m_value
        << "}";

    return oss.str();
}

bool Address::hasOnlyLowercaseHexAfterPrefix(
    const std::string& value
) {
    if (value.rfind(networkPrefix(), 0) != 0) {
        return false;
    }

    for (std::size_t i = networkPrefix().size(); i < value.size(); ++i) {
        const char current = value[i];

        const bool isDigit = current >= '0' && current <= '9';
        const bool isLowerHex = current >= 'a' && current <= 'f';

        if (!isDigit && !isLowerHex) {
            return false;
        }
    }

    return true;
}

Address Address::fromPayload(const Payload& payload) {
    // The checksum covers the network prefix and the raw account bytes.
    std::string preimage = networkPrefix();
    preimage.append(payload.begin(), payload.end());
    const Hash256 digest = taggedHash("ADDRESS-CHECKSUM", preimage);
    return Address(
        networkPrefix() + hexEncode(payload.data(), payload.size()) +
        hexEncode(digest.data(), checksumHexSize() / 2U)
    );
}

std::optional<Address::Payload> Address::payload() const {
    if (m_value.size() != totalSize() ||
        !hasOnlyLowercaseHexAfterPrefix(m_value)) {
        return std::nullopt;
    }
    const std::vector<unsigned char> bytes =
        hexDecode(m_value.substr(networkPrefix().size(), payloadHexSize()));
    Payload payload{};
    std::copy(bytes.begin(), bytes.end(), payload.begin());
    if (fromPayload(payload).value() != m_value) {
        return std::nullopt;
    }
    return payload;
}

} // namespace nodo::crypto
