#include "node/ChainStatusGossipCodec.hpp"

#include "serialization/ProtocolMessageCodec.hpp"

#include <vector>

namespace nodo::node {

std::string ChainStatusGossipCodec::encode(
    const ChainStatusMessage& status
) {
    if (!status.isValid()) {
        return {};
    }
    try {
        const std::vector<unsigned char> bytes =
            serialization::ProtocolMessageCodec::encodeChainStatusMessage(
                status);
        return std::string(bytes.begin(), bytes.end());
    } catch (...) {
        return {};
    }
}

std::optional<ChainStatusMessage> ChainStatusGossipCodec::decode(
    const std::string& payload
) {
    try {
        ChainStatusMessage status =
            serialization::ProtocolMessageCodec::decodeChainStatusMessage(
                std::vector<unsigned char>(payload.begin(), payload.end()));
        return status.isValid() ? std::optional(status) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace nodo::node
