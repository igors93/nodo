#include "p2p/DiscoveryService.hpp"
#include "crypto/Hash256.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/Time.hpp"

#include <algorithm>
#include <cstring>
#include <iostream>

namespace nodo::p2p {

namespace {

bool isSafeDiscoveryScalar(
    const std::string& value,
    std::size_t maxSize
) {
    if (value.empty() || value.size() > maxSize) {
        return false;
    }

    for (const char character : value) {
        const bool allowed =
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_' || character == '-' || character == '.' ||
            character == ':' || character == '/';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

} // namespace

// DiscoveryPeerInfo Implementation
bool DiscoveryPeerInfo::isValid() const {
    return isSafeDiscoveryScalar(peerId, 160) &&
           isSafeDiscoveryScalar(host, 255) &&
           tcpPort > 0 && udpPort > 0;
}

// DiscoveryDatagram Implementation

std::string DiscoveryDatagram::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::DISCOVERY_DATAGRAM);
    writer.writeUInt8(static_cast<std::uint8_t>(type));
    writer.writeString(senderId);
    writer.writeUInt16(senderUdpPort);
    writer.writeUInt16(senderTcpPort);
    if (type == Type::FIND_NODE) {
        writer.writeString(targetId);
    }
    if (type == Type::NEIGHBORS) {
        writer.writeUInt32(static_cast<std::uint32_t>(neighbors.size()));
        for (const DiscoveryPeerInfo& peer : neighbors) {
            writer.writeString(peer.peerId);
            writer.writeString(peer.host);
            writer.writeUInt16(peer.tcpPort);
            writer.writeUInt16(peer.udpPort);
        }
    }
    return writer.byteString();
}

std::optional<DiscoveryDatagram> DiscoveryDatagram::decode(
    std::string_view bytes
) {
    try {
        serialization::CanonicalReader reader = serialization::openObject(
            serialization::ObjectKind::DISCOVERY_DATAGRAM, bytes, 65536);
        DiscoveryDatagram datagram;
        datagram.type = serialization::readEnum(reader, Type::NEIGHBORS);
        datagram.senderId = reader.readString();
        datagram.senderUdpPort = reader.readUInt16();
        datagram.senderTcpPort = reader.readUInt16();
        if (!isSafeDiscoveryScalar(datagram.senderId, 160) ||
            datagram.senderUdpPort == 0 || datagram.senderTcpPort == 0) {
            return std::nullopt;
        }
        if (datagram.type == Type::FIND_NODE) {
            datagram.targetId = reader.readString();
            if (!isSafeDiscoveryScalar(datagram.targetId, 160)) {
                return std::nullopt;
            }
        }
        if (datagram.type == Type::NEIGHBORS) {
            const std::uint32_t count = reader.readCount(12);
            if (count > MAX_NEIGHBORS) {
                return std::nullopt;
            }
            for (std::uint32_t index = 0; index < count; ++index) {
                DiscoveryPeerInfo peer{};
                peer.peerId = reader.readString();
                peer.host = reader.readString();
                peer.tcpPort = reader.readUInt16();
                peer.udpPort = reader.readUInt16();
                if (!peer.isValid()) {
                    return std::nullopt;
                }
                datagram.neighbors.push_back(std::move(peer));
            }
        }
        reader.requireFullyConsumed();
        return datagram;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

// DiscoveryService Implementation
DiscoveryService::DiscoveryService(
    const std::string& localNodeId,
    std::uint16_t udpPort,
    std::uint16_t tcpPort
) : m_localNodeId(localNodeId),
    m_localUdpPort(udpPort),
    m_localTcpPort(tcpPort),
    m_localIdHash(idHash(localNodeId)) {}

DiscoveryService::~DiscoveryService() {
    stop();
}

void DiscoveryService::start() {
    // Initializes the UDP socket and starts the asynchronous receive loop on the IO thread.
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_socket) return;

    try {
        m_ioContext.restart();
        m_workGuard.emplace(asio::make_work_guard(m_ioContext));
        m_socket = std::make_unique<asio::ip::udp::socket>(
            m_ioContext,
            asio::ip::udp::endpoint(asio::ip::udp::v4(), m_localUdpPort)
        );

        // Learn actual bound port
        m_localUdpPort = m_socket->local_endpoint().port();

        startReceiveLocked();

        m_ioThread = std::thread([this]() {
            m_ioContext.run();
        });
    } catch (const std::exception& e) {
        m_socket.reset();
    }
}

void DiscoveryService::stop() {
    // Gracefully shuts down the UDP socket, cancels pending operations, and joins the IO thread.
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_socket) {
            asio::error_code ec;
            m_socket->close(ec);
        }
    }
    m_workGuard.reset();
    m_ioContext.stop();
    if (m_ioThread.joinable()) {
        m_ioThread.join();
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    m_socket.reset();
}

void DiscoveryService::addPeer(
    const std::string& peerId,
    const std::string& host,
    std::uint16_t tcpPort,
    std::uint16_t udpPort
) {
    // Inserts or updates a peer in the Kademlia routing table based on distance to the local node.
    const DiscoveryPeerInfo candidate{peerId, host, tcpPort, udpPort, 0};
    if (peerId == m_localNodeId || !candidate.isValid()) {
        return;
    }

    std::size_t bucketIndex = getBucketIndex(peerId);
    bool isNewPeer = false;
    std::function<void(const std::string&, const std::string&, std::uint16_t)>
        discoveredCallback;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& bucket = m_buckets[bucketIndex];
        auto it = std::find_if(bucket.begin(), bucket.end(), [&](const DiscoveryPeerInfo& p) {
            return p.peerId == peerId;
        });

        std::int64_t now = utils::currentUnixTimestamp();

        if (it != bucket.end()) {
            it->host = host;
            it->tcpPort = tcpPort;
            it->udpPort = udpPort;
            it->lastSeenAt = now;
            // Move to most recently seen (back)
            std::rotate(it, it + 1, bucket.end());
        } else {
            DiscoveryPeerInfo newPeer{peerId, host, tcpPort, udpPort, now};
            if (bucket.size() < BUCKET_SIZE) {
                bucket.push_back(newPeer);
                isNewPeer = true;
            } else {
                // If full, evict oldest if it's inactive (no ping for last 60 seconds)
                if (now - bucket.front().lastSeenAt > 60) {
                    bucket.erase(bucket.begin());
                    bucket.push_back(newPeer);
                    isNewPeer = true;
                }
            }
        }

        if (isNewPeer) {
            discoveredCallback = m_discoveredCallback;
        }
    }

    if (discoveredCallback) {
        discoveredCallback(peerId, host, tcpPort);
    }
}

std::vector<DiscoveryPeerInfo> DiscoveryService::findClosestPeers(
    const std::string& targetId,
    std::size_t count
) {
    // Searches the routing table buckets to find peers with IDs closest to the target hash.
    std::array<unsigned char, 32> targetHash = idHash(targetId);
    std::vector<std::pair<std::array<unsigned char, 32>, DiscoveryPeerInfo>> peersWithDistance;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& bucket : m_buckets) {
            for (const auto& peer : bucket) {
                std::array<unsigned char, 32> peerHash = idHash(peer.peerId);
                peersWithDistance.push_back({xorDist(peerHash, targetHash), peer});
            }
        }
    }

    std::sort(peersWithDistance.begin(), peersWithDistance.end(),
        [](const auto& a, const auto& b) {
            for (std::size_t i = 0; i < 32; ++i) {
                if (a.first[i] < b.first[i]) return true;
                if (a.first[i] > b.first[i]) return false;
            }
            return false;
        });

    std::vector<DiscoveryPeerInfo> results;
    for (std::size_t i = 0; i < std::min(count, peersWithDistance.size()); ++i) {
        results.push_back(peersWithDistance[i].second);
    }
    return results;
}

void DiscoveryService::bootstrap(
    const std::vector<std::pair<std::string, std::pair<std::string, std::uint16_t>>>& seedPeers
) {
    // Initiates discovery by sending initial PING and FIND_NODE requests to known seed peers.
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_socket || !m_socket->is_open()) return;
    }

    for (const auto& seed : seedPeers) {
        const std::string& seedHost = seed.second.first;
        std::uint16_t seedUdpPort = seed.second.second;

        try {
            asio::ip::udp::resolver resolver(m_ioContext);
            auto endpoints = resolver.resolve(seedHost, std::to_string(seedUdpPort));
            for (auto ep : endpoints) {
                sendPing(ep.endpoint());
                sendFindNode(ep.endpoint(), m_localNodeId);
                break; // Use the first resolved address
            }
        } catch (...) {
            // Ignore resolution/endpoint parsing exceptions during bootstrap
        }
    }
}

void DiscoveryService::registerPeerDiscoveredCallback(
    std::function<void(const std::string&, const std::string&, std::uint16_t)> callback
) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_discoveredCallback = std::move(callback);
}

std::uint16_t DiscoveryService::localUdpPort() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_localUdpPort;
}

void DiscoveryService::startReceive() {
    std::lock_guard<std::mutex> lock(m_mutex);
    startReceiveLocked();
}

void DiscoveryService::startReceiveLocked() {
    if (!m_socket || !m_socket->is_open()) {
        return;
    }
    m_socket->async_receive_from(
        asio::buffer(m_recvBuffer),
        m_recvEndpoint,
        [this](const asio::error_code& ec, std::size_t bytesTransferred) {
            handleReceive(ec, bytesTransferred);
        });
}

void DiscoveryService::handleReceive(const asio::error_code& ec, std::size_t bytesTransferred) {
    // Processes incoming UDP packets, updates the routing table, and responds to discovery requests.
    if (ec) {
        if (ec != asio::error::operation_aborted) {
            try {
                startReceive();
            } catch (...) {
                // A failed re-arm leaves discovery stopped but does not crash
                // the node's IO thread.
            }
        }
        return;
    }

    try {
        std::string message(m_recvBuffer.data(), bytesTransferred);

        const std::optional<DiscoveryDatagram> datagram =
            DiscoveryDatagram::decode(message);
        const std::string senderHost = m_recvEndpoint.address().to_string();
        if (datagram.has_value() && datagram->senderId != m_localNodeId &&
            isSafeDiscoveryScalar(senderHost, 255)) {
            // Promote only senders of fully validated, supported messages.
            addPeer(datagram->senderId, senderHost, datagram->senderTcpPort,
                    datagram->senderUdpPort);

            if (datagram->type == DiscoveryDatagram::Type::PING) {
                sendPong(m_recvEndpoint);
            } else if (datagram->type == DiscoveryDatagram::Type::FIND_NODE) {
                sendNeighbors(m_recvEndpoint,
                              findClosestPeers(datagram->targetId,
                                               DiscoveryDatagram::MAX_NEIGHBORS));
            }
            for (const DiscoveryPeerInfo& peer : datagram->neighbors) {
                addPeer(peer.peerId, peer.host, peer.tcpPort, peer.udpPort);
            }
        }
    } catch (...) {
        // Ignore malformed messages safely
    }

    try {
        startReceive();
    } catch (...) {
        // Keep malformed or transient socket state from terminating the IO thread.
    }
}

void DiscoveryService::send(
    const asio::ip::udp::endpoint& endpoint,
    DiscoveryDatagram datagram
) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_socket || !m_socket->is_open()) return;
    datagram.senderId = m_localNodeId;
    datagram.senderUdpPort = m_localUdpPort;
    datagram.senderTcpPort = m_localTcpPort;
    auto payload = std::make_shared<std::string>(datagram.encode());
    m_socket->async_send_to(asio::buffer(*payload), endpoint, [payload](const asio::error_code&, std::size_t) {});
}

void DiscoveryService::sendPing(const asio::ip::udp::endpoint& endpoint) {
    DiscoveryDatagram datagram;
    datagram.type = DiscoveryDatagram::Type::PING;
    send(endpoint, std::move(datagram));
}

void DiscoveryService::sendPong(const asio::ip::udp::endpoint& endpoint) {
    DiscoveryDatagram datagram;
    datagram.type = DiscoveryDatagram::Type::PONG;
    send(endpoint, std::move(datagram));
}

void DiscoveryService::sendFindNode(const asio::ip::udp::endpoint& endpoint, const std::string& targetId) {
    DiscoveryDatagram datagram;
    datagram.type = DiscoveryDatagram::Type::FIND_NODE;
    datagram.targetId = targetId;
    send(endpoint, std::move(datagram));
}

void DiscoveryService::sendNeighbors(const asio::ip::udp::endpoint& endpoint, const std::vector<DiscoveryPeerInfo>& neighbors) {
    DiscoveryDatagram datagram;
    datagram.type = DiscoveryDatagram::Type::NEIGHBORS;
    datagram.neighbors = neighbors;
    if (datagram.neighbors.size() > DiscoveryDatagram::MAX_NEIGHBORS) {
        datagram.neighbors.resize(DiscoveryDatagram::MAX_NEIGHBORS);
    }
    send(endpoint, std::move(datagram));
}

std::size_t DiscoveryService::getBucketIndex(const std::string& peerId) {
    std::array<unsigned char, 32> peerHash = idHash(peerId);
    std::array<unsigned char, 32> distance = xorDist(m_localIdHash, peerHash);
    std::size_t length = prefixLength(distance);
    return (length >= BUCKET_COUNT) ? BUCKET_COUNT - 1 : length;
}

std::array<unsigned char, 32> DiscoveryService::idHash(const std::string& id) {
    return crypto::taggedHash("DISCOVERY-ID", id).bytes();
}

std::array<unsigned char, 32> DiscoveryService::xorDist(
    const std::array<unsigned char, 32>& a,
    const std::array<unsigned char, 32>& b
) {
    std::array<unsigned char, 32> dist;
    for (std::size_t i = 0; i < 32; ++i) {
        dist[i] = a[i] ^ b[i];
    }
    return dist;
}

std::size_t DiscoveryService::prefixLength(const std::array<unsigned char, 32>& distance) {
    std::size_t bits = 0;
    for (unsigned char byte : distance) {
        if (byte == 0) {
            bits += 8;
        } else {
            for (int bit = 7; bit >= 0; --bit) {
                if ((byte & (1 << bit)) == 0) {
                    bits++;
                } else {
                    break;
                }
            }
            break;
        }
    }
    return bits;
}

} // namespace nodo::p2p
