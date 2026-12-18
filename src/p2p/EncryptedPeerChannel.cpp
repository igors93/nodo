#include "utils/SafeScalar.hpp"
#include "p2p/EncryptedPeerChannel.hpp"

#include "serialization/CanonicalHash.hpp"
#include "serialization/ObjectCodec.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <iomanip>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::p2p {

namespace {

constexpr const char* SESSION_DOMAIN = "PEER-SESSION/ID";
constexpr const char* KEY_DOMAIN = "PEER-SESSION/KEY";
constexpr const char* NONCE_DOMAIN = "PEER-SESSION/NONCE";
constexpr std::size_t AES_KEY_BYTES = 32;
constexpr std::size_t GCM_NONCE_BYTES = 12;
constexpr std::size_t GCM_TAG_BYTES = 16;

bool isHex(const std::string& value) {
    if (value.empty() || (value.size() % 2) != 0) {
        return false;
    }

    for (const char character : value) {
        // Lowercase only: a frame has exactly one spelling.
        const bool hex =
            (character >= '0' && character <= '9') ||
            (character >= 'a' && character <= 'f');
        if (!hex) {
            return false;
        }
    }

    return true;
}

bool isSafeScalar(const std::string& value, std::size_t maxSize = 256) {
  return utils::isSafeIdentifier(value, maxSize, "_-.:/");
}

std::string hexEncode(const std::vector<unsigned char>& bytes) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (const unsigned char byte : bytes) {
        output << std::setw(2) << static_cast<unsigned int>(byte);
    }
    return output.str();
}

unsigned char hexValue(char character) {
    if (character >= '0' && character <= '9') {
        return static_cast<unsigned char>(character - '0');
    }
    if (character >= 'a' && character <= 'f') {
        return static_cast<unsigned char>(10 + character - 'a');
    }
    throw std::invalid_argument("Invalid hex character.");
}

std::vector<unsigned char> hexDecode(const std::string& hex) {
    if (!isHex(hex)) {
        throw std::invalid_argument("Malformed hexadecimal value.");
    }

    std::vector<unsigned char> bytes;
    bytes.reserve(hex.size() / 2);

    for (std::size_t index = 0; index < hex.size(); index += 2) {
        bytes.push_back(
            static_cast<unsigned char>(
                (hexValue(hex[index]) << 4) | hexValue(hex[index + 1])
            )
        );
    }

    return bytes;
}

// H("PEER-SESSION/NONCE", session || sender || recipient || sequence): one
// nonce per direction and sequence, never reused under a session key.
std::string frameNonceHex(
    const crypto::Hash256& sessionId,
    const std::string& fromNodeId,
    const std::string& toNodeId,
    std::uint64_t sequence
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(sessionId);
    writer.writeString(fromNodeId);
    writer.writeString(toNodeId);
    writer.writeUInt64(sequence);
    const crypto::Hash256 digest =
        crypto::taggedHash(NONCE_DOMAIN, writer.bytes());
    return hexEncode(std::vector<unsigned char>(
        digest.bytes().begin(), digest.bytes().begin() + GCM_NONCE_BYTES));
}

using CipherContextPtr =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

struct SealedBytes {
    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> tag;
};

std::optional<SealedBytes> aesGcmSeal(
    const std::vector<unsigned char>& plaintext,
    const crypto::SecureBuffer& key,
    const std::vector<unsigned char>& nonce,
    const std::string& aad
) {
    if (key.size() != AES_KEY_BYTES || nonce.size() != GCM_NONCE_BYTES) {
        return std::nullopt;
    }
    CipherContextPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                           nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr,
                           key.data(), nonce.data()) != 1) {
        return std::nullopt;
    }

    int length = 0;
    if (EVP_EncryptUpdate(
            context.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(aad.data()),
            static_cast<int>(aad.size())) != 1) {
        return std::nullopt;
    }
    SealedBytes sealed;
    sealed.ciphertext.resize(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int ciphertextSize = 0;
    if (EVP_EncryptUpdate(context.get(), sealed.ciphertext.data(), &length,
                          plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
        return std::nullopt;
    }
    ciphertextSize += length;
    if (EVP_EncryptFinal_ex(
            context.get(), sealed.ciphertext.data() + ciphertextSize,
            &length) != 1) {
        return std::nullopt;
    }
    ciphertextSize += length;
    sealed.ciphertext.resize(static_cast<std::size_t>(ciphertextSize));
    sealed.tag.resize(GCM_TAG_BYTES);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(sealed.tag.size()),
                            sealed.tag.data()) != 1) {
        return std::nullopt;
    }
    return sealed;
}

std::optional<std::vector<unsigned char>> aesGcmOpen(
    const std::vector<unsigned char>& ciphertext,
    const crypto::SecureBuffer& key,
    const std::vector<unsigned char>& nonce,
    const std::vector<unsigned char>& tag,
    const std::string& aad
) {
    if (key.size() != AES_KEY_BYTES || nonce.size() != GCM_NONCE_BYTES ||
        tag.size() != GCM_TAG_BYTES) {
        return std::nullopt;
    }
    CipherContextPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr,
                           nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr,
                           key.data(), nonce.data()) != 1) {
        return std::nullopt;
    }

    int length = 0;
    if (EVP_DecryptUpdate(
            context.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(aad.data()),
            static_cast<int>(aad.size())) != 1) {
        return std::nullopt;
    }
    std::vector<unsigned char> plaintext(
        ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int plaintextSize = 0;
    if (EVP_DecryptUpdate(context.get(), plaintext.data(), &length,
                          ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        return std::nullopt;
    }
    plaintextSize += length;
    std::vector<unsigned char> mutableTag = tag;
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(mutableTag.size()),
                            mutableTag.data()) != 1 ||
        EVP_DecryptFinal_ex(
            context.get(), plaintext.data() + plaintextSize, &length) != 1) {
        return std::nullopt;
    }
    plaintextSize += length;
    plaintext.resize(static_cast<std::size_t>(plaintextSize));
    return plaintext;
}

} // namespace

EncryptedPeerChannelFrame::EncryptedPeerChannelFrame()
    : m_sessionId(),
      m_fromNodeId(),
      m_toNodeId(),
      m_sequence(0),
      m_createdAt(0),
      m_nonceHex(),
      m_ciphertextHex(),
      m_authenticationTagHex() {}

EncryptedPeerChannelFrame::EncryptedPeerChannelFrame(
    crypto::Hash256 sessionId,
    std::string fromNodeId,
    std::string toNodeId,
    std::uint64_t sequence,
    std::int64_t createdAt,
    std::string nonceHex,
    std::string ciphertextHex,
    std::string authenticationTagHex
) : m_sessionId(sessionId),
    m_fromNodeId(std::move(fromNodeId)),
    m_toNodeId(std::move(toNodeId)),
    m_sequence(sequence),
    m_createdAt(createdAt),
    m_nonceHex(std::move(nonceHex)),
    m_ciphertextHex(std::move(ciphertextHex)),
    m_authenticationTagHex(std::move(authenticationTagHex)) {}

const crypto::Hash256& EncryptedPeerChannelFrame::sessionId() const { return m_sessionId; }
const std::string& EncryptedPeerChannelFrame::fromNodeId() const { return m_fromNodeId; }
const std::string& EncryptedPeerChannelFrame::toNodeId() const { return m_toNodeId; }
std::uint64_t EncryptedPeerChannelFrame::sequence() const { return m_sequence; }
std::int64_t EncryptedPeerChannelFrame::createdAt() const { return m_createdAt; }
const std::string& EncryptedPeerChannelFrame::nonceHex() const { return m_nonceHex; }
const std::string& EncryptedPeerChannelFrame::ciphertextHex() const { return m_ciphertextHex; }
const std::string& EncryptedPeerChannelFrame::authenticationTagHex() const { return m_authenticationTagHex; }

bool EncryptedPeerChannelFrame::isValid() const {
    return !m_sessionId.isZero() &&
           isSafeScalar(m_fromNodeId) &&
           isSafeScalar(m_toNodeId) &&
           m_fromNodeId != m_toNodeId &&
           m_sequence > 0 &&
           m_createdAt > 0 &&
           isHex(m_nonceHex) &&
           m_nonceHex.size() == GCM_NONCE_BYTES * 2 &&
           isHex(m_ciphertextHex) &&
           isHex(m_authenticationTagHex) &&
           m_authenticationTagHex.size() == GCM_TAG_BYTES * 2;
}

std::string EncryptedPeerChannelFrame::aadPayload() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::ENCRYPTED_FRAME);
    writer.writeHash(m_sessionId);
    writer.writeString(m_fromNodeId);
    writer.writeString(m_toNodeId);
    writer.writeUInt64(m_sequence);
    writer.writeInt64(m_createdAt);
    serialization::writeHexBytes(writer, m_nonceHex);
    return writer.byteString();
}

std::string EncryptedPeerChannelFrame::serialize() const {
    std::ostringstream output;
    output << "EncryptedPeerChannelFrame{"
           << "sessionId=" << m_sessionId.toHex()
           << ";fromNodeId=" << m_fromNodeId
           << ";toNodeId=" << m_toNodeId
           << ";sequence=" << m_sequence
           << ";createdAt=" << m_createdAt
           << ";nonceHex=" << m_nonceHex
           << ";ciphertextHex=" << m_ciphertextHex
           << ";authenticationTagHex=" << m_authenticationTagHex
           << "}";
    return output.str();
}

std::string encryptedPeerChannelStatusToString(
    EncryptedPeerChannelStatus status
) {
    switch (status) {
        case EncryptedPeerChannelStatus::OPENED: return "OPENED";
        case EncryptedPeerChannelStatus::REJECTED: return "REJECTED";
        case EncryptedPeerChannelStatus::INVALID_FRAME: return "INVALID_FRAME";
        case EncryptedPeerChannelStatus::WRONG_SESSION: return "WRONG_SESSION";
        case EncryptedPeerChannelStatus::AUTHENTICATION_FAILED: return "AUTHENTICATION_FAILED";
        case EncryptedPeerChannelStatus::REPLAY_DETECTED: return "REPLAY_DETECTED";
        default: return "REJECTED";
    }
}

EncryptedPeerOpenResult::EncryptedPeerOpenResult()
    : m_status(EncryptedPeerChannelStatus::REJECTED),
      m_reason("Uninitialized encrypted peer open result."),
      m_envelope(std::nullopt) {}

EncryptedPeerOpenResult::EncryptedPeerOpenResult(
    EncryptedPeerChannelStatus status,
    std::string reason,
    std::optional<NetworkEnvelope> envelope
) : m_status(status),
    m_reason(std::move(reason)),
    m_envelope(std::move(envelope)) {}

EncryptedPeerChannelStatus EncryptedPeerOpenResult::status() const { return m_status; }
const std::string& EncryptedPeerOpenResult::reason() const { return m_reason; }
bool EncryptedPeerOpenResult::opened() const { return m_status == EncryptedPeerChannelStatus::OPENED && m_envelope.has_value(); }
const std::optional<NetworkEnvelope>& EncryptedPeerOpenResult::envelope() const { return m_envelope; }

std::string EncryptedPeerOpenResult::serialize() const {
    std::ostringstream output;
    output << "EncryptedPeerOpenResult{status="
           << encryptedPeerChannelStatusToString(m_status)
           << ";reason=" << m_reason
           << ";hasEnvelope=" << (m_envelope.has_value() ? "true" : "false")
           << "}";
    return output.str();
}

EncryptedPeerSession::EncryptedPeerSession()
    : m_localNodeId(),
      m_remoteNodeId(),
      m_sessionId(),
      m_sessionKey(),
      m_nextOutboundSequence(1),
      m_lastInboundSequence(0),
      m_establishedAt(0) {}

EncryptedPeerSession::EncryptedPeerSession(
    std::string localNodeId,
    std::string remoteNodeId,
    std::string_view sharedSecret,
    std::int64_t establishedAt
) : m_localNodeId(std::move(localNodeId)),
    m_remoteNodeId(std::move(remoteNodeId)),
    m_sessionId(deriveSessionId(m_localNodeId, m_remoteNodeId, sharedSecret)),
    m_sessionKey(sharedSecret.empty()
                     ? crypto::SecureBuffer()
                     : deriveSessionKey(m_sessionId, sharedSecret)),
    m_nextOutboundSequence(1),
    m_lastInboundSequence(0),
    m_establishedAt(establishedAt) {}

const std::string& EncryptedPeerSession::localNodeId() const { return m_localNodeId; }
const std::string& EncryptedPeerSession::remoteNodeId() const { return m_remoteNodeId; }
const crypto::Hash256& EncryptedPeerSession::sessionId() const { return m_sessionId; }
std::uint64_t EncryptedPeerSession::nextOutboundSequence() const { return m_nextOutboundSequence; }
std::uint64_t EncryptedPeerSession::lastInboundSequence() const { return m_lastInboundSequence; }
std::int64_t EncryptedPeerSession::establishedAt() const { return m_establishedAt; }

bool EncryptedPeerSession::isValid() const {
    return isSafeScalar(m_localNodeId) &&
           isSafeScalar(m_remoteNodeId) &&
           m_localNodeId != m_remoteNodeId &&
           m_sessionKey.size() == AES_KEY_BYTES &&
           !m_sessionId.isZero() &&
           m_establishedAt > 0;
}

EncryptedPeerChannelFrame EncryptedPeerSession::sealEnvelope(
    const NetworkEnvelope& envelope,
    std::int64_t now
) {
    if (!isValid() || envelope.senderNodeId() != m_localNodeId || now <= 0) {
        return EncryptedPeerChannelFrame();
    }

    const std::uint64_t sequence = m_nextOutboundSequence++;
    const std::string nonceHex =
        frameNonceHex(m_sessionId, m_localNodeId, m_remoteNodeId, sequence);

    const std::vector<unsigned char> plaintext =
        serialization::ProtocolMessageCodec::encodeNetworkEnvelope(envelope);

    EncryptedPeerChannelFrame frameWithoutTag(
        m_sessionId,
        m_localNodeId,
        m_remoteNodeId,
        sequence,
        now,
        nonceHex,
        "00",
        std::string(GCM_TAG_BYTES * 2, '0')
    );
    const auto sealed = aesGcmSeal(
        plaintext,
        m_sessionKey,
        hexDecode(nonceHex),
        frameWithoutTag.aadPayload()
    );
    if (!sealed.has_value()) return EncryptedPeerChannelFrame();

    return EncryptedPeerChannelFrame(
        frameWithoutTag.sessionId(),
        frameWithoutTag.fromNodeId(),
        frameWithoutTag.toNodeId(),
        frameWithoutTag.sequence(),
        frameWithoutTag.createdAt(),
        frameWithoutTag.nonceHex(),
        hexEncode(sealed->ciphertext),
        hexEncode(sealed->tag)
    );
}

EncryptedPeerOpenResult EncryptedPeerSession::openFrame(
    const EncryptedPeerChannelFrame& frame
) {
    if (!isValid()) {
        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::REJECTED,
            "Encrypted peer session is invalid.",
            std::nullopt
        );
    }

    if (!frame.isValid()) {
        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::INVALID_FRAME,
            "Encrypted peer frame is invalid.",
            std::nullopt
        );
    }

    if (frame.sessionId() != m_sessionId ||
        frame.fromNodeId() != m_remoteNodeId ||
        frame.toNodeId() != m_localNodeId) {
        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::WRONG_SESSION,
            "Encrypted peer frame does not belong to this session direction.",
            std::nullopt
        );
    }

    if (frame.sequence() <= m_lastInboundSequence) {
        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::REPLAY_DETECTED,
            "Encrypted peer frame sequence was already processed.",
            std::nullopt
        );
    }

    const EncryptedPeerChannelFrame frameWithoutTag(
        frame.sessionId(),
        frame.fromNodeId(),
        frame.toNodeId(),
        frame.sequence(),
        frame.createdAt(),
        frame.nonceHex(),
        frame.ciphertextHex(),
        "00"
    );

    try {
        const std::vector<unsigned char> ciphertext = hexDecode(frame.ciphertextHex());
        const auto plaintext = aesGcmOpen(
            ciphertext,
            m_sessionKey,
            hexDecode(frame.nonceHex()),
            hexDecode(frame.authenticationTagHex()),
            frameWithoutTag.aadPayload()
        );
        if (!plaintext.has_value()) {
            return EncryptedPeerOpenResult(
                EncryptedPeerChannelStatus::AUTHENTICATION_FAILED,
                "Encrypted peer frame authentication failed.",
                std::nullopt
            );
        }
        NetworkEnvelope envelope =
            serialization::ProtocolMessageCodec::decodeNetworkEnvelope(*plaintext);

        if (envelope.senderNodeId() != m_remoteNodeId) {
            return EncryptedPeerOpenResult(
                EncryptedPeerChannelStatus::AUTHENTICATION_FAILED,
                "Decrypted envelope sender does not match secure peer session.",
                std::nullopt
            );
        }

        m_lastInboundSequence = frame.sequence();

        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::OPENED,
            "Encrypted peer frame opened successfully.",
            envelope
        );
    } catch (const std::exception& error) {
        return EncryptedPeerOpenResult(
            EncryptedPeerChannelStatus::AUTHENTICATION_FAILED,
            std::string("Encrypted peer frame could not be decoded: ") + error.what(),
            std::nullopt
        );
    }
}

std::string EncryptedPeerSession::serialize() const {
    std::ostringstream output;
    output << "EncryptedPeerSession{"
           << "localNodeId=" << m_localNodeId
           << ";remoteNodeId=" << m_remoteNodeId
           << ";sessionId=" << m_sessionId.toHex()
           << ";nextOutboundSequence=" << m_nextOutboundSequence
           << ";lastInboundSequence=" << m_lastInboundSequence
           << ";establishedAt=" << m_establishedAt
           << "}";
    return output.str();
}

crypto::Hash256 EncryptedPeerSession::deriveSessionId(
    const std::string& leftNodeId,
    const std::string& rightNodeId,
    std::string_view sharedSecret
) {
    const bool rightFirst = rightNodeId < leftNodeId;
    const std::string_view first = rightFirst ? std::string_view(rightNodeId)
                                              : std::string_view(leftNodeId);
    const std::string_view second = rightFirst ? std::string_view(leftNodeId)
                                               : std::string_view(rightNodeId);
    // Hashed in parts so the secret is never copied into a temporary buffer.
    // The ID itself is public.
    return serialization::CanonicalHash::hashFields(
        {first, second, sharedSecret}, SESSION_DOMAIN);
}

crypto::SecureBuffer EncryptedPeerSession::deriveSessionKey(
    const crypto::Hash256& sessionId,
    std::string_view sharedSecret
) {
    // The 32-byte digest is the AES-256 key; it goes straight into secure
    // memory.
    const std::string_view session(
        reinterpret_cast<const char*>(sessionId.data()),
        crypto::Hash256::SIZE);
    return serialization::CanonicalHash::hashFieldsSecret(
        {session, std::string_view(), sharedSecret}, KEY_DOMAIN);
}

std::vector<unsigned char> EncryptedPeerChannelCodec::encodeFrame(
    const EncryptedPeerChannelFrame& frame
) {
    serialization::CanonicalWriter writer;
    writer.writeRaw(frame.aadPayload());
    serialization::writeHexBytes(writer, frame.ciphertextHex());
    serialization::writeHexBytes(writer, frame.authenticationTagHex());
    return writer.bytes();
}

EncryptedPeerChannelFrame EncryptedPeerChannelCodec::decodeFrame(
    const std::vector<unsigned char>& bytes
) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::ENCRYPTED_FRAME,
        std::string_view(
            reinterpret_cast<const char*>(bytes.data()), bytes.size()),
        MAX_ENCRYPTED_FRAME_BYTES
    );
    const crypto::Hash256 sessionId = reader.readHash();
    std::string fromNodeId = reader.readString();
    std::string toNodeId = reader.readString();
    const std::uint64_t sequence = reader.readUInt64();
    const std::int64_t createdAt = reader.readInt64();
    std::string nonceHex =
        serialization::readHexBytes(reader, GCM_NONCE_BYTES);
    std::string ciphertextHex =
        serialization::readHexBytes(reader, MAX_ENCRYPTED_FRAME_BYTES);
    std::string authenticationTagHex =
        serialization::readHexBytes(reader, GCM_TAG_BYTES);
    reader.requireFullyConsumed();
    return EncryptedPeerChannelFrame(
        sessionId, std::move(fromNodeId), std::move(toNodeId), sequence,
        createdAt, std::move(nonceHex), std::move(ciphertextHex),
        std::move(authenticationTagHex)
    );
}

std::string EncryptedPeerChannelCodec::encodeFrameToString(
    const EncryptedPeerChannelFrame& frame
) {
    const std::vector<unsigned char> bytes = encodeFrame(frame);
    return std::string(bytes.begin(), bytes.end());
}

EncryptedPeerChannelFrame EncryptedPeerChannelCodec::decodeFrameFromString(
    const std::string& bytes
) {
    return decodeFrame(std::vector<unsigned char>(bytes.begin(), bytes.end()));
}

bool EncryptedPeerChannelCodec::isValidFrameBytes(
    const std::vector<unsigned char>& bytes
) {
    try {
        return decodeFrame(bytes).isValid();
    } catch (...) {
        return false;
    }
}

} // namespace nodo::p2p
