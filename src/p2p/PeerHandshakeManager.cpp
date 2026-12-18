#include "p2p/PeerHandshakeManager.hpp"

#include "core/ProtocolLimits.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "p2p/PeerHandshakeReplayGuard.hpp"
#include "p2p/PeerSessionKeyAgreement.hpp"
#include "node/ChainStatusGossipCodec.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::p2p {

namespace {

bool isSafeNodeId(const std::string& value) {
    if (value.empty() || value.size() > 160) return false;
    for (const char character : value) {
        const bool allowed =
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_' || character == '-' || character == '.' ||
            character == ':' || character == '/';
        if (!allowed) return false;
    }
    return true;
}

// A hello whose bytes do not decode is no hello at all.
std::optional<PeerHelloMessage> decodeHello(const NetworkEnvelope& envelope) {
    if (envelope.messageType() != NetworkMessageType::PEER_HELLO) {
        return std::nullopt;
    }
    try {
        return PeerHelloMessage::decode(envelope.payload());
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

} // namespace

PeerChallengeMessage::PeerChallengeMessage()
    : m_challengerNodeId(""),
      m_challengedNodeId(""),
      m_nonce(""),
      m_ephemeralPublicKeyHex(""),
      m_createdAt(0),
      m_ttlSeconds(0) {}

PeerChallengeMessage::PeerChallengeMessage(
    std::string challengerNodeId,
    std::string challengedNodeId,
    std::string nonce,
    std::string ephemeralPublicKeyHex,
    std::int64_t createdAt,
    std::uint32_t ttlSeconds
) : m_challengerNodeId(std::move(challengerNodeId)),
    m_challengedNodeId(std::move(challengedNodeId)),
    m_nonce(std::move(nonce)),
    m_ephemeralPublicKeyHex(std::move(ephemeralPublicKeyHex)),
    m_createdAt(createdAt),
    m_ttlSeconds(ttlSeconds) {}

const std::string& PeerChallengeMessage::challengerNodeId() const {
    return m_challengerNodeId;
}

const std::string& PeerChallengeMessage::challengedNodeId() const {
    return m_challengedNodeId;
}

const std::string& PeerChallengeMessage::nonce() const {
    return m_nonce;
}

const std::string& PeerChallengeMessage::ephemeralPublicKeyHex() const {
    return m_ephemeralPublicKeyHex;
}

std::int64_t PeerChallengeMessage::createdAt() const {
    return m_createdAt;
}

std::uint32_t PeerChallengeMessage::ttlSeconds() const {
    return m_ttlSeconds;
}

std::int64_t PeerChallengeMessage::expiresAt() const {
    if (!isValid()) return 0;
    return m_createdAt + static_cast<std::int64_t>(m_ttlSeconds);
}

bool PeerChallengeMessage::isValid() const {
    return isSafeNodeId(m_challengerNodeId) &&
           isSafeNodeId(m_challengedNodeId) &&
           m_challengerNodeId != m_challengedNodeId &&
           PeerHandshakeReplayGuard::isValidNonce(m_nonce) &&
           PeerSessionKeyAgreement::isValidPublicKey(
               m_ephemeralPublicKeyHex) &&
           m_createdAt > 0 &&
           m_ttlSeconds > 0 &&
           m_createdAt <= std::numeric_limits<std::int64_t>::max() -
               m_ttlSeconds;
}

std::string PeerChallengeMessage::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::PEER_CHALLENGE);
    writer.writeString(m_challengerNodeId);
    writer.writeString(m_challengedNodeId);
    serialization::writeHexBytes(writer, m_nonce);
    serialization::writeHexBytes(writer, m_ephemeralPublicKeyHex);
    writer.writeInt64(m_createdAt);
    writer.writeUInt32(m_ttlSeconds);
    return writer.byteString();
}

PeerChallengeMessage PeerChallengeMessage::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::PEER_CHALLENGE, bytes, 4096);
    std::string challengerNodeId = reader.readString();
    std::string challengedNodeId = reader.readString();
    std::string nonce = serialization::readHexBytes(reader, 32);
    std::string ephemeralPublicKeyHex = serialization::readHexBytes(reader, 32);
    const std::int64_t createdAt = reader.readInt64();
    const std::uint32_t ttlSeconds = reader.readUInt32();
    reader.requireFullyConsumed();
    PeerChallengeMessage challenge(
        std::move(challengerNodeId), std::move(challengedNodeId),
        std::move(nonce), std::move(ephemeralPublicKeyHex), createdAt,
        ttlSeconds
    );
    if (!challenge.isValid()) {
        throw std::invalid_argument("Encoded peer challenge is invalid.");
    }
    return challenge;
}

PeerHelloMessage::PeerHelloMessage()
    : m_peer(),
      m_networkId(""),
      m_chainId(""),
      m_protocolVersion(""),
      m_genesisId(),
      m_chainStatus(),
      m_challengeIssuerNodeId(""),
      m_challengeNonce(""),
      m_challengeEphemeralPublicKeyHex(""),
      m_ephemeralPublicKeyHex(""),
      m_identityProof(),
      m_createdAt(0) {}

PeerHelloMessage::PeerHelloMessage(
    PeerMetadata peer,
    std::string networkId,
    std::string chainId,
    std::string protocolVersion,
    crypto::Hash256 genesisId,
    node::ChainStatusMessage chainStatus,
    std::string challengeIssuerNodeId,
    std::string challengeNonce,
    std::string challengeEphemeralPublicKeyHex,
    std::string ephemeralPublicKeyHex,
    crypto::SignatureBundle identityProof,
    std::int64_t createdAt
) : m_peer(std::move(peer)),
    m_networkId(std::move(networkId)),
    m_chainId(std::move(chainId)),
    m_protocolVersion(std::move(protocolVersion)),
    m_genesisId(genesisId),
    m_chainStatus(std::move(chainStatus)),
    m_challengeIssuerNodeId(std::move(challengeIssuerNodeId)),
    m_challengeNonce(std::move(challengeNonce)),
    m_challengeEphemeralPublicKeyHex(
        std::move(challengeEphemeralPublicKeyHex)),
    m_ephemeralPublicKeyHex(std::move(ephemeralPublicKeyHex)),
    m_identityProof(std::move(identityProof)),
    m_createdAt(createdAt) {}

const PeerMetadata& PeerHelloMessage::peer() const { return m_peer; }
const std::string& PeerHelloMessage::networkId() const { return m_networkId; }
const std::string& PeerHelloMessage::chainId() const { return m_chainId; }
const std::string& PeerHelloMessage::protocolVersion() const { return m_protocolVersion; }
const crypto::Hash256& PeerHelloMessage::genesisId() const { return m_genesisId; }
const node::ChainStatusMessage& PeerHelloMessage::chainStatus() const { return m_chainStatus; }
const std::string& PeerHelloMessage::challengeIssuerNodeId() const {
    return m_challengeIssuerNodeId;
}
const std::string& PeerHelloMessage::challengeNonce() const { return m_challengeNonce; }
const std::string& PeerHelloMessage::challengeEphemeralPublicKeyHex() const {
    return m_challengeEphemeralPublicKeyHex;
}
const std::string& PeerHelloMessage::ephemeralPublicKeyHex() const {
    return m_ephemeralPublicKeyHex;
}
const crypto::SignatureBundle& PeerHelloMessage::identityProof() const { return m_identityProof; }
std::int64_t PeerHelloMessage::createdAt() const { return m_createdAt; }

bool PeerHelloMessage::isValid() const {
    return m_peer.isValid() &&
           !m_networkId.empty() &&
           !m_chainId.empty() &&
           !m_protocolVersion.empty() &&
           !m_genesisId.isZero() &&
           m_chainStatus.isValid() &&
           m_networkId == m_chainStatus.networkId() &&
           m_chainId == m_chainStatus.chainId() &&
           m_protocolVersion == m_chainStatus.protocolVersion() &&
           isSafeNodeId(m_challengeIssuerNodeId) &&
           m_challengeIssuerNodeId != m_peer.nodeId() &&
           PeerHandshakeReplayGuard::isValidNonce(m_challengeNonce) &&
           PeerSessionKeyAgreement::isValidPublicKey(
               m_challengeEphemeralPublicKeyHex) &&
           PeerSessionKeyAgreement::isValidPublicKey(
               m_ephemeralPublicKeyHex) &&
           !m_identityProof.empty() &&
           m_createdAt > 0;
}

std::string PeerHelloMessage::signingPayload() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::PEER_HELLO);
    writer.writeString(m_peer.nodeId());
    writer.writeString(m_peer.endpoint().host());
    writer.writeUInt16(m_peer.endpoint().port());
    writer.writeHash(m_peer.publicKeyFingerprint());
    writer.writeInt64(m_peer.firstSeenAt());
    writer.writeInt64(m_peer.lastSeenAt());
    writer.writeString(m_networkId);
    writer.writeString(m_chainId);
    writer.writeString(m_protocolVersion);
    writer.writeHash(m_genesisId);
    writer.writeString(node::ChainStatusGossipCodec::encode(m_chainStatus));
    writer.writeString(m_challengeIssuerNodeId);
    serialization::writeHexBytes(writer, m_challengeNonce);
    serialization::writeHexBytes(writer, m_challengeEphemeralPublicKeyHex);
    serialization::writeHexBytes(writer, m_ephemeralPublicKeyHex);
    writer.writeInt64(m_createdAt);
    return writer.byteString();
}

std::string PeerHelloMessage::encode() const {
    serialization::CanonicalWriter writer;
    writer.writeRaw(signingPayload());
    writer.writeString(m_identityProof.encode());
    return writer.byteString();
}

PeerHelloMessage PeerHelloMessage::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::PEER_HELLO, bytes, 16384);
    std::string nodeId = reader.readString();
    std::string host = reader.readString();
    const std::uint16_t port = reader.readUInt16();
    const crypto::Hash256 fingerprint = reader.readHash();
    const std::int64_t firstSeenAt = reader.readInt64();
    const std::int64_t lastSeenAt = reader.readInt64();
    std::string networkId = reader.readString();
    std::string chainId = reader.readString();
    std::string protocolVersion = reader.readString();
    const crypto::Hash256 genesisId = reader.readHash();
    std::optional<node::ChainStatusMessage> chainStatus =
        node::ChainStatusGossipCodec::decode(reader.readString());
    std::string challengeIssuerNodeId = reader.readString();
    std::string challengeNonce = serialization::readHexBytes(reader, 32);
    std::string challengeKey = serialization::readHexBytes(reader, 32);
    std::string sessionKey = serialization::readHexBytes(reader, 32);
    const std::int64_t createdAt = reader.readInt64();
    crypto::SignatureBundle proof =
        crypto::SignatureBundle::decode(reader.readString());
    reader.requireFullyConsumed();
    if (!chainStatus.has_value()) {
        throw std::invalid_argument("Encoded peer hello has no chain status.");
    }
    PeerHelloMessage hello(
        PeerMetadata(
            std::move(nodeId), PeerEndpoint(std::move(host), port), fingerprint,
            firstSeenAt, lastSeenAt, 0, false
        ),
        std::move(networkId), std::move(chainId), std::move(protocolVersion),
        genesisId, std::move(*chainStatus), std::move(challengeIssuerNodeId),
        std::move(challengeNonce), std::move(challengeKey),
        std::move(sessionKey), std::move(proof), createdAt
    );
    if (!hello.isValid()) {
        throw std::invalid_argument("Encoded peer hello is invalid.");
    }
    return hello;
}

PeerHandshakeResult::PeerHandshakeResult()
    : m_status(PeerHandshakeStatus::REJECTED),
      m_reason("Uninitialized peer handshake result.") {}

PeerHandshakeResult::PeerHandshakeResult(PeerHandshakeStatus status, std::string reason)
    : m_status(status),
      m_reason(std::move(reason)) {}

PeerHandshakeStatus PeerHandshakeResult::status() const {
    return m_status;
}

const std::string& PeerHandshakeResult::reason() const {
    return m_reason;
}

bool PeerHandshakeResult::accepted() const {
    return m_status == PeerHandshakeStatus::ACCEPTED;
}

std::string PeerHandshakeResult::serialize() const {
    std::ostringstream output;
    output << "PeerHandshakeResult{status="
           << (accepted() ? "ACCEPTED" : "REJECTED")
           << ";reason=" << m_reason
           << "}";
    return output.str();
}

NetworkEnvelope PeerHandshakeManager::createChallengeEnvelope(
    const GossipMeshConfig& config,
    const std::string& challengedNodeId,
    const std::string& nonce,
    std::int64_t now
) {
    const auto keyPair = PeerSessionKeyAgreement::generateEphemeralKeyPair();
    if (!keyPair.has_value()) {
        throw std::runtime_error(
            "Could not generate peer handshake ephemeral key."
        );
    }
    return createChallengeEnvelope(
        config,
        challengedNodeId,
        nonce,
        keyPair->publicKeyHex,
        now
    );
}

NetworkEnvelope PeerHandshakeManager::createChallengeEnvelope(
    const GossipMeshConfig& config,
    const std::string& challengedNodeId,
    const std::string& nonce,
    const std::string& ephemeralPublicKeyHex,
    std::int64_t now
) {
    const PeerChallengeMessage challenge(
        config.localNodeId(),
        challengedNodeId,
        nonce,
        ephemeralPublicKeyHex,
        now,
        config.defaultTtlSeconds()
    );
    if (!config.isValid() || !challenge.isValid()) {
        throw std::invalid_argument(
            "Cannot create invalid peer handshake challenge."
        );
    }

    return NetworkEnvelope(
        config.networkId(),
        config.chainId(),
        config.protocolVersion(),
        NetworkMessageType::PEER_CHALLENGE,
        config.localNodeId(),
        now,
        config.defaultTtlSeconds(),
        challenge.encode()
    );
}

std::optional<PeerChallengeMessage> PeerHandshakeManager::challengeFromEnvelope(
    const GossipMeshConfig& config,
    const NetworkEnvelope& envelope,
    std::int64_t now
) {
    if (!config.isValid() || now <= 0 ||
        !envelope.isStructurallyValid(
            core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES) ||
        envelope.messageType() != NetworkMessageType::PEER_CHALLENGE ||
        envelope.networkId() != config.networkId() ||
        envelope.chainId() != config.chainId() ||
        envelope.protocolVersion() != config.protocolVersion() ||
        envelope.senderNodeId() == config.localNodeId() ||
        envelope.expiredAt(now)) {
        return std::nullopt;
    }

    PeerChallengeMessage challenge;
    try {
        challenge = PeerChallengeMessage::decode(envelope.payload());
    } catch (const std::exception&) {
        return std::nullopt;
    }

    if (challenge.challengerNodeId() != envelope.senderNodeId() ||
        challenge.challengedNodeId() != config.localNodeId() ||
        challenge.createdAt() != envelope.createdAt() ||
        challenge.ttlSeconds() != envelope.ttlSeconds() ||
        now > challenge.expiresAt()) {
        return std::nullopt;
    }
    return challenge;
}

NetworkEnvelope PeerHandshakeManager::createHelloEnvelope(
    const GossipMeshConfig& config,
    const PeerMetadata& localPeer,
    const node::ChainStatusMessage& chainStatus,
    const std::string& challengeIssuerNodeId,
    const std::string& challengeNonce,
    const crypto::KeyPair& nodeIdentityKey,
    std::int64_t now
) {
    const auto challengeKeyPair =
        PeerSessionKeyAgreement::generateEphemeralKeyPair();
    const auto responseKeyPair =
        PeerSessionKeyAgreement::generateEphemeralKeyPair();
    if (!challengeKeyPair.has_value() || !responseKeyPair.has_value()) {
        throw std::runtime_error(
            "Could not generate peer handshake response key."
        );
    }
    return createHelloEnvelope(
        config,
        localPeer,
        chainStatus,
        challengeIssuerNodeId,
        challengeNonce,
        challengeKeyPair->publicKeyHex,
        responseKeyPair->publicKeyHex,
        nodeIdentityKey,
        now
    );
}

NetworkEnvelope PeerHandshakeManager::createHelloEnvelope(
    const GossipMeshConfig& config,
    const PeerMetadata& localPeer,
    const node::ChainStatusMessage& chainStatus,
    const std::string& challengeIssuerNodeId,
    const std::string& challengeNonce,
    const std::string& challengeEphemeralPublicKeyHex,
    const std::string& ephemeralPublicKeyHex,
    const crypto::KeyPair& nodeIdentityKey,
    std::int64_t now
) {
    if (!config.isValid() || !localPeer.isValid() ||
        !chainStatus.isValid() ||
        !isSafeNodeId(challengeIssuerNodeId) ||
        challengeIssuerNodeId == config.localNodeId() ||
        !PeerHandshakeReplayGuard::isValidNonce(challengeNonce) ||
        !PeerSessionKeyAgreement::isValidPublicKey(
            challengeEphemeralPublicKeyHex) ||
        !PeerSessionKeyAgreement::isValidPublicKey(ephemeralPublicKeyHex) ||
        !nodeIdentityKey.isValid() || now <= 0 ||
        nodeIdentityKey.algorithm() !=
            crypto::CryptoAlgorithm::CLASSIC_ED25519 ||
        localPeer.nodeId() != config.localNodeId() ||
        chainStatus.networkId() != config.networkId() ||
        chainStatus.chainId() != config.chainId() ||
        chainStatus.protocolVersion() != config.protocolVersion() ||
        localPeer.publicKeyFingerprint() !=
            nodeIdentityKey.publicKey().fingerprint()) {
        throw std::invalid_argument(
            "Cannot create PEER_HELLO from mismatched node identity."
        );
    }

    const PeerMetadata handshakePeer(
        localPeer.nodeId(),
        localPeer.endpoint(),
        localPeer.publicKeyFingerprint(),
        localPeer.firstSeenAt(),
        localPeer.lastSeenAt(),
        0,
        false
    );
    const PeerHelloMessage unsignedHello(
        handshakePeer,
        config.networkId(),
        config.chainId(),
        config.protocolVersion(),
        config.genesisId(),
        chainStatus,
        challengeIssuerNodeId,
        challengeNonce,
        challengeEphemeralPublicKeyHex,
        ephemeralPublicKeyHex,
        crypto::SignatureBundle(),
        now
    );
    const crypto::Ed25519SignatureProvider provider;
    const crypto::SignatureBundle identityProof = nodeIdentityKey.sign(
        unsignedHello.signingPayload(),
        provider,
        crypto::SigningDomain::PEER_HANDSHAKE
    );
    const PeerHelloMessage hello(
        handshakePeer,
        config.networkId(),
        config.chainId(),
        config.protocolVersion(),
        config.genesisId(),
        chainStatus,
        challengeIssuerNodeId,
        challengeNonce,
        challengeEphemeralPublicKeyHex,
        ephemeralPublicKeyHex,
        identityProof,
        now
    );

    return NetworkEnvelope(
        config.networkId(),
        config.chainId(),
        config.protocolVersion(),
        NetworkMessageType::PEER_HELLO,
        config.localNodeId(),
        now,
        config.defaultTtlSeconds(),
        hello.encode()
    );
}

PeerHandshakeResult PeerHandshakeManager::validateHello(
    const GossipMeshConfig& config,
    const NetworkEnvelope& envelope,
    const std::string& expectedChallengeNonce,
    std::int64_t now
) {
    // Without an expectation of its own, the caller accepts the session key the
    // hello names; every other check still applies.
    const std::optional<PeerHelloMessage> hello = decodeHello(envelope);
    if (!hello.has_value()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello payload is not a valid PeerHelloMessage structure."
        );
    }
    return validateHello(
        config,
        envelope,
        expectedChallengeNonce,
        hello->challengeEphemeralPublicKeyHex(),
        now
    );
}

PeerHandshakeResult PeerHandshakeManager::validateHello(
    const GossipMeshConfig& config,
    const NetworkEnvelope& envelope,
    const std::string& expectedChallengeNonce,
    const std::string& expectedChallengeEphemeralPublicKeyHex,
    std::int64_t now
) {
    if (!config.isValid()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Local gossip mesh config is invalid."
        );
    }

    if (!PeerHandshakeReplayGuard::isValidNonce(expectedChallengeNonce)) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Expected peer handshake challenge nonce is invalid."
        );
    }

    if (!PeerSessionKeyAgreement::isValidPublicKey(
            expectedChallengeEphemeralPublicKeyHex)) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Expected peer handshake session public key is invalid."
        );
    }

    if (!envelope.isStructurallyValid(
            core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES)) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello envelope is structurally invalid."
        );
    }

    if (envelope.messageType() != NetworkMessageType::PEER_HELLO) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello envelope has wrong message type."
        );
    }

    if (envelope.networkId() != config.networkId() ||
        envelope.chainId() != config.chainId() ||
        envelope.protocolVersion() != config.protocolVersion()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello network, chain, or protocol does not match local node: "
            "expected network=" + config.networkId() +
            " chain=" + config.chainId() +
            " protocol=" + config.protocolVersion() + "."
        );
    }

    const std::optional<PeerHelloMessage> hello = decodeHello(envelope);
    if (!hello.has_value()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello payload is not a valid PeerHelloMessage structure."
        );
    }

    if (hello->genesisId() != config.genesisId()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello genesis id '" + hello->genesisId().toHex() +
            "' does not match local genesis '" + config.genesisId().toHex() +
            "'."
        );
    }

    if (hello->networkId() != envelope.networkId() ||
        hello->chainId() != envelope.chainId() ||
        hello->protocolVersion() != envelope.protocolVersion()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello payload identity does not match its envelope."
        );
    }

    if (hello->createdAt() != envelope.createdAt()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello timestamp does not match its envelope."
        );
    }

    if (envelope.senderNodeId() == config.localNodeId()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello came from the local node id."
        );
    }

    if (envelope.expiredAt(now)) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello envelope is expired."
        );
    }

    const std::optional<PeerMetadata> peer =
        peerMetadataFromHello(envelope, now);
    if (!peer.has_value()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello contains invalid peer identity metadata."
        );
    }

    if (peer->nodeId() != envelope.senderNodeId()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello node id does not match envelope sender identity."
        );
    }

    if (hello->challengeIssuerNodeId() != config.localNodeId()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello challenge issuer does not match the local node."
        );
    }

    if (hello->challengeNonce() != expectedChallengeNonce) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello does not answer the outstanding challenge nonce."
        );
    }

    if (hello->challengeEphemeralPublicKeyHex() !=
            expectedChallengeEphemeralPublicKeyHex) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello does not bind the issued session public key."
        );
    }

    const crypto::SignatureBundle& proof = hello->identityProof();
    if (proof.signatures().size() != 1) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello must contain exactly one identity signature."
        );
    }

    const crypto::Signature& signature = proof.signatures().front();
    if (signature.algorithm() != crypto::CryptoAlgorithm::CLASSIC_ED25519 ||
        signature.domain() != crypto::SigningDomain::PEER_HANDSHAKE ||
        signature.publicKey().fingerprint() != peer->publicKeyFingerprint()) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello identity signature does not match its fingerprint."
        );
    }

    const crypto::Ed25519SignatureProvider provider;
    if (!proof.verifyForPolicy(
            hello->signingPayload(),
            crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::PEER_AUTHENTICATION,
            provider)) {
        return PeerHandshakeResult(
            PeerHandshakeStatus::REJECTED,
            "Peer hello identity proof verification failed."
        );
    }

    return PeerHandshakeResult(
        PeerHandshakeStatus::ACCEPTED,
        "Peer hello accepted."
    );
}

std::optional<PeerMetadata> PeerHandshakeManager::peerMetadataFromHello(
    const NetworkEnvelope& envelope,
    std::int64_t now
) {
    const std::optional<PeerHelloMessage> hello = decodeHello(envelope);
    if (now <= 0 || !hello.has_value()) {
        return std::nullopt;
    }

    constexpr std::int64_t kTimestampToleranceSeconds = 300;
    const std::int64_t maximumTimestamp =
        now > std::numeric_limits<std::int64_t>::max() -
                kTimestampToleranceSeconds
            ? std::numeric_limits<std::int64_t>::max()
            : now + kTimestampToleranceSeconds;
    const PeerMetadata& peer = hello->peer();
    if (peer.firstSeenAt() > maximumTimestamp ||
        peer.lastSeenAt() > maximumTimestamp) {
        return std::nullopt;
    }
    return peer;
}

std::string PeerHandshakeManager::challengeNonceFromHello(
    const NetworkEnvelope& envelope
) {
    const std::optional<PeerHelloMessage> hello = decodeHello(envelope);
    return hello.has_value() ? hello->challengeNonce() : "";
}

std::string PeerHandshakeManager::ephemeralPublicKeyFromHello(
    const NetworkEnvelope& envelope
) {
    const std::optional<PeerHelloMessage> hello = decodeHello(envelope);
    return hello.has_value() ? hello->ephemeralPublicKeyHex() : "";
}

} // namespace nodo::p2p
