#ifndef NODO_P2P_PEER_SESSION_KEY_AGREEMENT_HPP
#define NODO_P2P_PEER_SESSION_KEY_AGREEMENT_HPP

#include "crypto/SecureMemory.hpp"

#include <optional>
#include <string>

namespace nodo::p2p {

// Move-only: the raw 32-byte X25519 private key lives in secure memory and is
// wiped when the key pair is destroyed (roadmap 2.9).
struct PeerEphemeralKeyPair {
    std::string publicKeyHex;
    crypto::SecureBuffer privateKey;

    bool isValid() const;
};

struct PeerSessionContext {
    std::string networkId;
    std::string chainId;
    std::string protocolVersion;
    std::string challengerNodeId;
    std::string challengedNodeId;
    std::string challengeNonce;
    std::string challengerEphemeralPublicKeyHex;
    std::string challengedEphemeralPublicKeyHex;

    bool isValid() const;
    std::string canonicalTranscript() const;
};

class PeerSessionKeyAgreement {
public:
    static constexpr std::size_t KEY_BYTES = 32;

    static std::optional<PeerEphemeralKeyPair> generateEphemeralKeyPair();

    /*
     * X25519 + HKDF-SHA256 over the session transcript. The session secret's
     * protocol form is its 64-character lowercase hex text, which
     * EncryptedPeerSession hashes into the session id and key; it is
     * returned in secure memory. The ECDH output and the binary HKDF output
     * are wiped before return.
     */
    static std::optional<crypto::SecureBuffer> deriveSessionSecret(
        const crypto::SecureBuffer& localPrivateKey,
        const std::string& remotePublicKeyHex,
        const PeerSessionContext& context
    );

    static bool isValidPublicKey(const std::string& publicKeyHex);
    static bool isValidPrivateKey(const crypto::SecureBuffer& privateKey);
};

} // namespace nodo::p2p

#endif
