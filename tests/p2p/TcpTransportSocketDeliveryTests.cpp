#include "core/ProtocolLimits.hpp"
#include "p2p/TcpTransport.hpp"
#include "p2p/TcpTransportFrameCodec.hpp"

#include <asio.hpp>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <future>
#include <iostream>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace nodo;

std::optional<p2p::TransportMessage> waitForMessage(
    p2p::TcpTransport& transport,
    const std::string& localNodeId
) {
    for (int attempt = 0; attempt < 500; ++attempt) {
        auto received = transport.poll(localNodeId);
        if (received.has_value()) {
            return received;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    return std::nullopt;
}

bool waitForDisconnect(
    p2p::TcpTransport& transport,
    const std::string& localNodeId,
    const std::string& remoteNodeId
) {
    for (int attempt = 0; attempt < 500; ++attempt) {
        (void)transport.poll(localNodeId);
        if (!transport.connected(localNodeId, remoteNodeId)) {
            return true;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    return false;
}

p2p::TransportMessage messageFrom(const std::string& sender, std::string payload) {
    return p2p::TransportMessage(
        sender, "receiver",
        p2p::NetworkEnvelope("nodo-localnet", "localnet-chain", "1.0.0",
                             p2p::NetworkMessageType::BLOCK_PROPOSAL, sender,
                             1000, 30, std::move(payload)),
        1000);
}

void authenticateNext(p2p::TcpTransport& receiver, const std::string& sender) {
    const auto hello = waitForMessage(receiver, "receiver");
    assert(hello.has_value() && hello->fromNodeId() == sender);
    assert(receiver.authenticateConnection(hello->connectionId(), sender));
}

// The largest legal payload does not fit in a kernel receive buffer. It must
// arrive intact, and twice, over one authenticated connection.
void testDeliversMaximumPayload() {
    p2p::TcpTransport sender;
    p2p::TcpTransport receiver;
    assert(sender.bind("sender", "127.0.0.1", 0).success());
    assert(receiver.bind("receiver", "127.0.0.1", 0).success());
    sender.registerPeerEndpoint("receiver", receiver.localEndpoint());
    assert(sender.connect("sender", "receiver").success());
    assert(sender.send(messageFrom("sender", "hello")).success());
    authenticateNext(receiver, "sender");

    for (const char fill : {'a', 'b'}) {
        const std::string payload(
            core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES, fill);
        auto sent = std::async(std::launch::async, [&] {
            return sender.send(messageFrom("sender", payload)).success();
        });
        std::optional<p2p::TransportMessage> received;
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!received.has_value() &&
               std::chrono::steady_clock::now() < deadline) {
            received = receiver.poll("receiver");
        }
        assert(sent.get());
        assert(received.has_value() && received->envelope().payload() == payload);
    }
    assert(receiver.connected("receiver", "sender"));
}

// A peer that stops in the middle of a frame must not delay anyone else, and
// its frame must still complete when the remaining bytes arrive.
void testPartialFrameDoesNotBlockOtherPeers() {
    p2p::TcpTransport receiver;
    assert(receiver.bind("receiver", "127.0.0.1", 0).success());

    asio::io_context io;
    const asio::ip::tcp::endpoint endpoint(asio::ip::address_v4::loopback(),
                                           receiver.localPort());
    const auto wire = [](const p2p::TransportMessage& message) {
        const auto frame =
            p2p::TcpTransportFrameCodec::encodeTransportMessage(message);
        std::vector<unsigned char> bytes(4 + frame.size());
        for (std::size_t i = 0; i < 4; ++i) {
            bytes[i] = static_cast<unsigned char>(frame.size() >> (24 - 8 * i));
        }
        std::copy(frame.begin(), frame.end(), bytes.begin() + 4);
        return bytes;
    };
    const auto join = [&](asio::ip::tcp::socket& socket, const std::string& id) {
        socket.connect(endpoint);
        asio::write(socket, asio::buffer(wire(messageFrom(id, "hello"))));
        authenticateNext(receiver, id);
    };
    asio::ip::tcp::socket slow(io);
    asio::ip::tcp::socket fast(io);
    join(slow, "a-slow"); // polled before "fast"
    join(fast, "fast");

    const auto partial = wire(messageFrom("a-slow", std::string(200'000, 's')));
    // Cut both inside the length prefix and inside the body.
    std::size_t sent = 0;
    for (const std::size_t end : {std::size_t{2}, std::size_t{100'000}}) {
        asio::write(slow, asio::buffer(partial.data() + sent, end - sent));
        sent = end;
        asio::write(fast, asio::buffer(wire(messageFrom("fast", "vote"))));
        const auto received = waitForMessage(receiver, "receiver");
        assert(received.has_value() && received->fromNodeId() == "fast");
        assert(!receiver.poll("receiver").has_value());
    }
    asio::write(slow, asio::buffer(partial.data() + sent, partial.size() - sent));
    const auto completed = waitForMessage(receiver, "receiver");
    assert(completed.has_value() && completed->fromNodeId() == "a-slow" &&
           completed->envelope().payload() == std::string(200'000, 's'));

    // An illegal length closes only the connection that announced it.
    const std::vector<unsigned char> oversized(4, 0xff);
    asio::write(slow, asio::buffer(oversized));
    assert(waitForDisconnect(receiver, "receiver", "a-slow"));
    assert(receiver.connected("receiver", "fast"));
}

int main() {
    testDeliversMaximumPayload();
    testPartialFrameDoesNotBlockOtherPeers();

    p2p::TcpTransport nodeA;
    p2p::TcpTransport nodeB;

    assert(nodeA.bind("node-a", "127.0.0.1", 0).success());
    assert(nodeB.bind("node-b", "127.0.0.1", 0).success());

    assert(nodeA.listening());
    assert(nodeB.listening());
    assert(nodeA.localPort() != 0);
    assert(nodeB.localPort() != 0);

    nodeA.registerPeerEndpoint("node-b", nodeB.localEndpoint());
    nodeB.registerPeerEndpoint("node-a", nodeA.localEndpoint());

    assert(nodeA.connect("node-a", "node-b").success());

    p2p::NetworkEnvelope envelope(
        "nodo-localnet",
        "localnet-chain",
        "1.0.0",
        p2p::NetworkMessageType::PING,
        "node-a",
        1000,
        30,
        "hello-node-b"
    );

    p2p::TransportMessage message(
        "node-a",
        "node-b",
        envelope,
        1000
    );

    assert(nodeA.send(message).success());

    const auto received = waitForMessage(nodeB, "node-b");
    assert(received.has_value());
    assert(received->fromNodeId() == "node-a");
    assert(received->toNodeId() == "node-b");
    assert(received->envelope().payload() == "hello-node-b");
    assert(received->hasConnectionId());
    assert(nodeB.authenticateConnection(
        received->connectionId(), "node-a"));
    assert(nodeB.connected("node-b", "node-a"));
    assert(!nodeB.connected("wrong-local-node", "node-a"));

    p2p::NetworkEnvelope replyEnvelope(
        "nodo-localnet",
        "localnet-chain",
        "1.0.0",
        p2p::NetworkMessageType::PONG,
        "node-b",
        1001,
        30,
        "hello-node-a"
    );

    p2p::TransportMessage reply(
        "node-b",
        "node-a",
        replyEnvelope,
        1001
    );

    assert(nodeB.send(reply).success());

    const auto replyReceived = waitForMessage(nodeA, "node-a");
    assert(replyReceived.has_value());
    assert(replyReceived->fromNodeId() == "node-b");
    assert(replyReceived->toNodeId() == "node-a");
    assert(replyReceived->envelope().payload() == "hello-node-a");
    assert(replyReceived->hasConnectionId());
    assert(nodeA.authenticateConnection(
        replyReceived->connectionId(), "node-b"));

    nodeA.closeAll();
    assert(waitForDisconnect(nodeB, "node-b", "node-a"));

    std::cout << "tcp socket delivery tests passed\n";
    return 0;
}
