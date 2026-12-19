#include "p2p/TcpTransport.hpp"

#include <cassert>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace nodo::p2p;

// The server only sees the time that a test sets. Real time still passes while
// sockets connect, but it cannot end a backoff or refill a token.
class ManualClock {
public:
    TcpTransport::Clock source() const {
        return [now = m_now] { return *now; };
    }

    void advance(std::chrono::milliseconds elapsed) { *m_now += elapsed; }

private:
    std::shared_ptr<std::chrono::steady_clock::time_point> m_now =
        std::make_shared<std::chrono::steady_clock::time_point>(
            std::chrono::steady_clock::now());
};

std::unique_ptr<TcpTransport> connectClient(
    TcpTransport& server,
    int index
) {
    const auto handled = [&server] {
        return server.pendingCandidateCount() +
            server.temporalRateLimitedConnectionCount();
    };
    const std::size_t before = handled();
    auto client = std::make_unique<TcpTransport>();
    const std::string nodeId = "temporal-client-" + std::to_string(index);
    assert(client->bind(nodeId, "127.0.0.1", 0).success());
    client->registerPeerEndpoint("server", server.localEndpoint());
    assert(client->connect(nodeId, "server").success());

    // The kernel can queue the connection after connect() returns.
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    do {
        (void)server.poll("server");
    } while (handled() == before &&
             std::chrono::steady_clock::now() < deadline);
    assert(handled() == before + 1);
    return client;
}

void testPolicyValidation() {
    assert(!TcpIpRateLimitPolicy(
        0,
        1,
        std::chrono::milliseconds(100),
        std::chrono::milliseconds(10),
        std::chrono::milliseconds(20)
    ).isValid());
    assert(!TcpIpRateLimitPolicy(
        2,
        1,
        std::chrono::milliseconds(100),
        std::chrono::milliseconds(30),
        std::chrono::milliseconds(20)
    ).isValid());
}

void testBackoffGrowth() {
    const TcpIpRateLimitPolicy backoffPolicy(
        1,
        1,
        std::chrono::seconds(5),
        std::chrono::milliseconds(30),
        std::chrono::milliseconds(80)
    );
    ManualClock clock;
    TcpTransport server(TcpCandidatePolicy(
        8,
        8,
        std::chrono::milliseconds(2'000),
        backoffPolicy
    ), clock.source());
    assert(server.bind("server", "127.0.0.1", 0).success());

    std::vector<std::unique_ptr<TcpTransport>> clients;
    clients.push_back(connectClient(server, 0));
    assert(server.pendingCandidateCount() == 1);
    assert(server.temporalRateLimitedConnectionCount() == 0);

    clients.push_back(connectClient(server, 1));
    assert(server.temporalRateLimitedConnectionCount() == 1);
    assert(server.ipBackedOff("127.0.0.1"));
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 30);

    // A connection during the backoff is refused and does not extend it.
    clock.advance(std::chrono::milliseconds(10));
    clients.push_back(connectClient(server, 2));
    assert(server.temporalRateLimitedConnectionCount() == 2);
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 20);
    clock.advance(std::chrono::milliseconds(19));
    assert(server.ipBackedOff("127.0.0.1"));
    clock.advance(std::chrono::milliseconds(1));
    assert(!server.ipBackedOff("127.0.0.1"));
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 0);

    // The bucket is still empty, so each later hit doubles up to the maximum.
    clients.push_back(connectClient(server, 3));
    assert(server.temporalRateLimitedConnectionCount() == 3);
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 60);

    clock.advance(std::chrono::milliseconds(60));
    clients.push_back(connectClient(server, 4));
    assert(server.temporalRateLimitedConnectionCount() == 4);
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 80);

    clock.advance(std::chrono::milliseconds(80));
    clients.push_back(connectClient(server, 5));
    assert(server.temporalRateLimitedConnectionCount() == 5);
    assert(server.ipBackoffRemaining("127.0.0.1").count() == 80);
    assert(server.pendingCandidateCount() == 1);
    assert(server.ipAdmissionStateCount() == 1);
}

void testTokenRefill() {
    const TcpIpRateLimitPolicy refillPolicy(
        1,
        1,
        std::chrono::milliseconds(100),
        std::chrono::milliseconds(30),
        std::chrono::milliseconds(30)
    );
    ManualClock clock;
    TcpTransport server(TcpCandidatePolicy(
        8,
        8,
        std::chrono::milliseconds(2'000),
        refillPolicy
    ), clock.source());
    assert(server.bind("server", "127.0.0.1", 0).success());

    std::vector<std::unique_ptr<TcpTransport>> clients;
    clients.push_back(connectClient(server, 10));
    clients.push_back(connectClient(server, 11));
    assert(server.pendingCandidateCount() == 1);
    assert(server.temporalRateLimitedConnectionCount() == 1);

    // The backoff has ended, but the token returns only after its interval.
    clock.advance(std::chrono::milliseconds(99));
    clients.push_back(connectClient(server, 12));
    assert(server.pendingCandidateCount() == 1);
    assert(server.temporalRateLimitedConnectionCount() == 2);

    clock.advance(std::chrono::milliseconds(30));
    clients.push_back(connectClient(server, 13));
    assert(!server.ipBackedOff("127.0.0.1"));
    assert(server.pendingCandidateCount() == 2);
    assert(server.temporalRateLimitedConnectionCount() == 2);
    assert(server.ipAdmissionStateCount() == 1);
}

} // namespace

int main() {
    testPolicyValidation();
    testBackoffGrowth();
    testTokenRefill();
    return 0;
}
