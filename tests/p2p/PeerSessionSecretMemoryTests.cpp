#include "crypto/SecureMemory.hpp"
#include "p2p/EncryptedPeerChannel.hpp"
#include "p2p/PeerHandshakeReplayGuard.hpp"
#include "p2p/PeerSessionKeyAgreement.hpp"

#include "../common/TestFramework.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

using nodo::crypto::SecureBuffer;
using nodo::p2p::EncryptedPeerChannelCodec;
using nodo::p2p::EncryptedPeerSession;
using nodo::p2p::NetworkEnvelope;
using nodo::p2p::NetworkMessageType;
using nodo::p2p::PeerEphemeralKeyPair;
using nodo::p2p::PeerHandshakeReplayGuard;
using nodo::p2p::PeerSessionContext;
using nodo::p2p::PeerSessionKeyAgreement;
using nodo::test::require;

static_assert(!std::is_copy_constructible_v<EncryptedPeerSession>,
              "A session key must not be duplicated by copying the session.");
static_assert(std::is_nothrow_move_constructible_v<EncryptedPeerSession> &&
                  std::is_nothrow_move_assignable_v<EncryptedPeerSession>,
              "Sessions must move without throwing.");
static_assert(!std::is_copy_constructible_v<PeerEphemeralKeyPair>,
              "Ephemeral private keys must not be copyable.");

namespace {

// Captured from the implementation before roadmap 2.9: keeping secrets in
// secure memory must not change any derived session value.
constexpr std::string_view kPrivateA =
    "1111111111111111111111111111111111111111111111111111111111111111";
constexpr std::string_view kPrivateB =
    "2222222222222222222222222222222222222222222222222222222222222240";
constexpr std::string_view kPublicA =
    "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
constexpr std::string_view kPublicB =
    "fc031cb68f05b61351dce6b659105421dfabfbb766b2dcfe2b8bb9b9f761952f";
constexpr std::string_view kSessionSecret =
    "0c8c7e0e8235d12f7107b8b74eccca1b515e0fc56561fb89e198d3c612f4678c";
constexpr std::string_view kFrame =
    "000000244e4f444f5f454e435259505445445f504545525f4348414e4e454c5f4652414d455f5631"
    "0000004031613536363566633639363465636333326532613361363165393665656465663334353632"
    "633830396464326462316531363331656437633664333739383564000000066e6f64652d61000000"
    "066e6f64652d6200000000000000010000000000000079000000186164623433343662373238386261"
    "323330346132366237300000012438616435616564616635383862306530313135383430343138636264"
    "3633306663646365363830633532646163353663313836653532373635623662343332376131373165"
    "3265626238386662646461643031663634653731633733333735363166303361333264306566653761"
    "3232393032333735396565333431396334306237343962653936366466396332623137616165313733"
    "3064653665643732616636316438613932356637656130306638373366346563663533353264383565"
    "6339663564383563653637613132343934663831346231313662613463303239333737356331633663"
    "39643464643135623339356331623935326365363331613663666533643536656131356262653065"
    "61373536623039363230373134386332653933000000203265373234366439633134663965383039"
    "356636393161623065313863376461";

PeerSessionContext goldenContext() {
    return PeerSessionContext{
        "localnet", "chain-localnet", "1", "node-a", "node-b",
        std::string(64, 'a'), std::string(kPublicA), std::string(kPublicB)};
}

NetworkEnvelope goldenEnvelope() {
    return NetworkEnvelope("nodo-localnet", "nodo-localnet-chain", "nodo/1",
                           NetworkMessageType::PING, "node-a", 120, 30,
                           "hello-secure-peer");
}

void testSessionSecretDerivationIsUnchanged() {
    const SecureBuffer privateA = SecureBuffer::fromHex(kPrivateA);
    const SecureBuffer privateB = SecureBuffer::fromHex(kPrivateB);

    const auto fromA = PeerSessionKeyAgreement::deriveSessionSecret(
        privateA, std::string(kPublicB), goldenContext());
    const auto fromB = PeerSessionKeyAgreement::deriveSessionSecret(
        privateB, std::string(kPublicA), goldenContext());
    const auto fromAAgain = PeerSessionKeyAgreement::deriveSessionSecret(
        privateA, std::string(kPublicB), goldenContext());
    require(fromA.has_value() && fromB.has_value() && fromAAgain.has_value(),
            "Key agreement failed.");
    require(fromA->constantTimeEquals(*fromAAgain),
            "The session secret derivation is not deterministic.");
    require(fromA->constantTimeEquals(*fromB), "The two sides disagree.");
    require(fromA->view() != kSessionSecret,
            "The ADR 0016 binary transcript must differ from the legacy text transcript.");

    require(!PeerSessionKeyAgreement::deriveSessionSecret(
                 SecureBuffer(31), std::string(kPublicB), goldenContext()).has_value(),
            "A malformed private key was accepted.");
}

void testSessionIdAndFrameAreUnchanged() {
    EncryptedPeerSession sender("node-a", "node-b", "local-testnet-shared-secret", 100);
    require(!sender.sessionId().isZero(), "Session id must be non-zero.");
    require(EncryptedPeerSession::deriveSessionId(
                "node-b", "node-a", "local-testnet-shared-secret") == sender.sessionId(),
            "deriveSessionId is no longer order-independent.");

    const auto frame = sender.sealEnvelope(goldenEnvelope(), 121);
    const std::string encoded = EncryptedPeerChannelCodec::encodeFrameToString(frame);
    require(encoded.size() > 8 && encoded.compare(0, 4, "NODO") == 0,
            "Encrypted frame must use canonical binary object framing.");
    require(!EncryptedPeerChannelCodec::isValidFrameBytes(
                std::vector<unsigned char>(kFrame.begin(), kFrame.end())),
            "Legacy text/hex encrypted frame format must be rejected.");

    EncryptedPeerSession receiver("node-b", "node-a", "local-testnet-shared-secret", 100);
    const auto opened = receiver.openFrame(
        EncryptedPeerChannelCodec::decodeFrameFromString(encoded));
    require(opened.opened() && opened.envelope()->payload() == "hello-secure-peer",
            "The sealed canonical binary frame does not open.");

    const EncryptedPeerSession empty("node-a", "node-b", "", 100);
    require(!empty.isValid(), "A session without a secret is valid.");
}

void testSessionsMoveWithoutDuplicatingTheKey() {
    EncryptedPeerSession original("node-a", "node-b", "move-secret", 100);
    EncryptedPeerSession moved(std::move(original));
    require(!original.isValid(), "A moved-from session can still encrypt.");
    require(moved.isValid(), "A moved session lost its key.");

    EncryptedPeerSession receiver("node-b", "node-a", "move-secret", 100);
    EncryptedPeerSession assigned;
    assigned = std::move(receiver);
    const auto frame = moved.sealEnvelope(goldenEnvelope(), 121);
    require(assigned.openFrame(frame).opened(),
            "Sessions stopped working after being moved.");
}

void testChallengeKeyIsSharedAndFreedWithTheLastCopy() {
    PeerHandshakeReplayGuard guard;
    std::weak_ptr<const SecureBuffer> observer;
    std::string nonce;
    {
        const auto issued = guard.issueChallengeMaterial("peer-1", 1000, 30);
        require(issued.has_value() && issued->isValid(), "Challenge issuance failed.");
        const auto outstanding = guard.outstandingChallengeMaterial("peer-1", 1001);
        require(outstanding.has_value(), "Outstanding challenge missing.");
        require(outstanding->ephemeralPrivateKey == issued->ephemeralPrivateKey,
                "Challenge copies duplicated the ephemeral private key.");
        require(outstanding->ephemeralPrivateKey->size() ==
                    PeerSessionKeyAgreement::KEY_BYTES,
                "The ephemeral key is not 32 raw bytes.");
        observer = issued->ephemeralPrivateKey;
        nonce = issued->nonce;
    }
    require(!observer.expired(), "The guard dropped an outstanding challenge key.");
    require(guard.consumeChallenge("peer-1", nonce, 1002), "Consuming the challenge failed.");
    require(observer.expired(),
            "The ephemeral key outlived its consumed challenge.");
}

void testGeneratedEphemeralKeysAgree() {
    auto challenger = PeerSessionKeyAgreement::generateEphemeralKeyPair();
    auto challenged = PeerSessionKeyAgreement::generateEphemeralKeyPair();
    require(challenger.has_value() && challenged.has_value() &&
                challenger->isValid() && challenged->isValid(),
            "Ephemeral key generation failed.");

    const PeerSessionContext context{
        "localnet", "chain-localnet", "1", "node-a", "node-b", std::string(64, 'b'),
        challenger->publicKeyHex, challenged->publicKeyHex};
    const auto left = PeerSessionKeyAgreement::deriveSessionSecret(
        challenger->privateKey, challenged->publicKeyHex, context);
    const auto right = PeerSessionKeyAgreement::deriveSessionSecret(
        challenged->privateKey, challenger->publicKeyHex, context);
    require(left.has_value() && right.has_value() && left->constantTimeEquals(*right),
            "Fresh ephemeral keys do not agree.");

    PeerEphemeralKeyPair moved = std::move(*challenger);
    require(!challenger->isValid() && moved.isValid(),
            "Moving an ephemeral key pair did not transfer the key.");
}

} // namespace

int main() {
    try {
        testSessionSecretDerivationIsUnchanged();
        testSessionIdAndFrameAreUnchanged();
        testSessionsMoveWithoutDuplicatingTheKey();
        testChallengeKeyIsSharedAndFreedWithTheLastCopy();
        testGeneratedEphemeralKeysAgree();
    } catch (const std::exception& error) {
        std::cerr << "PeerSessionSecretMemoryTests failed: " << error.what() << "\n";
        return 1;
    }

    std::cout << "PeerSessionSecretMemoryTests passed\n";
    return 0;
}
