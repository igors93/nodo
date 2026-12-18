#include "p2p/NetworkEnvelope.hpp"

#include <cassert>
#include <string>

int main() {
    nodo::p2p::NetworkEnvelope envelope(
        "nodo-localnet",
        "nodo-localnet-1",
        "nodo/0.11",
        nodo::p2p::NetworkMessageType::PING,
        "node-A",
        1000,
        60,
        "hello"
    );

    assert(envelope.isStructurallyValid(1024));
    assert(envelope.payloadHashMatches());
    assert(!envelope.expiredAt(1010));
    assert(envelope.expiredAt(2000));
    assert(nodo::p2p::networkMessageTypeFromString("PING") == nodo::p2p::NetworkMessageType::PING);
    assert(nodo::p2p::networkMessageTypeFromString("PEER_CHALLENGE") ==
           nodo::p2p::NetworkMessageType::PEER_CHALLENGE);
    assert(
        nodo::p2p::networkMessageTypeFromString(
            "SLASHING_EVIDENCE_RESPONSE"
        ) == nodo::p2p::NetworkMessageType::SLASHING_EVIDENCE_RESPONSE
    );
    assert(
        nodo::p2p::networkMessageTypeToString(
            nodo::p2p::NetworkMessageType::SLASHING_EVIDENCE_RESPONSE
        ) == "SLASHING_EVIDENCE_RESPONSE"
    );
    assert(nodo::p2p::networkMessageTypeToString(envelope.messageType()) == "PING");
    assert(!envelope.messageId().isZero());
    const std::string encoded = envelope.encode();
    assert(encoded.size() > 8 && encoded.compare(0, 4, "NODO") == 0);
    assert(nodo::p2p::NetworkEnvelope::decode(encoded).messageId() == envelope.messageId());

    return 0;
}
