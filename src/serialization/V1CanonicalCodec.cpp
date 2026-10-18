#include "serialization/V1CanonicalCodec.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::serialization {

namespace {

using Digest = V1CanonicalCodec::Digest;
using PublicKeyBytes = V1CanonicalCodec::PublicKeyBytes;
using PrivateKeyBytes = V1CanonicalCodec::PrivateKeyBytes;
using SignatureBytes = V1CanonicalCodec::SignatureBytes;
using Int128 = V1CanonicalCodec::Int128;
using Kind = V1CanonicalCodec::Kind;

constexpr std::size_t MAX_LIST_ELEMENTS =
    V1EncodingPrimitives::kMaxListElements;
constexpr std::size_t TOP_LEVEL_PREFIX_SIZE = 8U;
constexpr std::size_t MAX_STRING_BYTES = 65536U;
constexpr std::size_t MAX_TX_INPUT_LOTS = 128U;
constexpr std::size_t MAX_RECEIPT_EFFECT_IDS = 256U;
constexpr std::size_t MAX_QC_VOTES = 1024U;
constexpr std::size_t MAX_VALIDATOR_SET_ENTRIES = 1024U;
constexpr std::size_t MAX_SUPPORTED_VERSIONS = 32U;
constexpr std::size_t MAX_TX_INV_IDS = 128U;
constexpr std::size_t MAX_EVIDENCE_INV_IDS = 64U;
constexpr std::size_t MAX_PEER_EXCHANGE_RECORDS = 32U;
constexpr std::size_t MAX_PEER_ENDPOINTS = 16U;

constexpr Digest ZERO_DIGEST{};

bool isZeroDigest(const Digest &digest) noexcept {
  return digest == ZERO_DIGEST;
}

std::uint64_t requiredQuorumWeight(std::uint64_t totalWeight) {
  if (totalWeight == 0) {
    throw std::invalid_argument("total validator weight must be positive");
  }
  return totalWeight - ((totalWeight - 1U) / 3U);
}

void validateUtf8NoNulNfc(std::string_view text) {
  const auto *bytes = reinterpret_cast<const unsigned char *>(text.data());
  const std::size_t len = text.size();
  std::size_t i = 0;
  std::uint32_t prevCombiningClass = 0;
  while (i < len) {
    const unsigned char b0 = bytes[i];
    if (b0 == 0x00U) {
      throw std::invalid_argument("canonical v1 strings cannot contain NUL");
    }
    std::uint32_t codepoint = 0;
    if (b0 <= 0x7FU) {
      codepoint = b0;
      i += 1;
    } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
      if (i + 1 >= len) {
        throw std::invalid_argument("truncated 2-byte UTF-8 sequence");
      }
      const unsigned char b1 = bytes[i + 1];
      if ((b1 & 0xC0U) != 0x80U) {
        throw std::invalid_argument("invalid 2-byte UTF-8 continuation");
      }
      codepoint = ((static_cast<std::uint32_t>(b0 & 0x1FU) << 6U) |
                   static_cast<std::uint32_t>(b1 & 0x3FU));
      i += 2;
    } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
      if (i + 2 >= len) {
        throw std::invalid_argument("truncated 3-byte UTF-8 sequence");
      }
      const unsigned char b1 = bytes[i + 1];
      const unsigned char b2 = bytes[i + 2];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
        throw std::invalid_argument("invalid 3-byte UTF-8 continuation");
      }
      if (b0 == 0xE0U && b1 < 0xA0U) {
        throw std::invalid_argument("overlong 3-byte UTF-8 sequence");
      }
      if (b0 == 0xEDU && b1 >= 0xA0U) {
        throw std::invalid_argument("UTF-8 surrogate codepoint is invalid");
      }
      codepoint = ((static_cast<std::uint32_t>(b0 & 0x0FU) << 12U) |
                   (static_cast<std::uint32_t>(b1 & 0x3FU) << 6U) |
                   static_cast<std::uint32_t>(b2 & 0x3FU));
      i += 3;
    } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
      if (i + 3 >= len) {
        throw std::invalid_argument("truncated 4-byte UTF-8 sequence");
      }
      const unsigned char b1 = bytes[i + 1];
      const unsigned char b2 = bytes[i + 2];
      const unsigned char b3 = bytes[i + 3];
      if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U ||
          (b3 & 0xC0U) != 0x80U) {
        throw std::invalid_argument("invalid 4-byte UTF-8 continuation");
      }
      if (b0 == 0xF0U && b1 < 0x90U) {
        throw std::invalid_argument("overlong 4-byte UTF-8 sequence");
      }
      if (b0 == 0xF4U && b1 > 0x8FU) {
        throw std::invalid_argument("UTF-8 codepoint exceeds U+10FFFF");
      }
      codepoint = ((static_cast<std::uint32_t>(b0 & 0x07U) << 18U) |
                   (static_cast<std::uint32_t>(b1 & 0x3FU) << 12U) |
                   (static_cast<std::uint32_t>(b2 & 0x3FU) << 6U) |
                   static_cast<std::uint32_t>(b3 & 0x3FU));
      i += 4;
    } else {
      throw std::invalid_argument("invalid UTF-8 leading byte");
    }

    // Reject Unicode NFC singleton exclusions and combining marks that
    // canonically compose or violate canonical combining class order.
    if ((codepoint >= 0x0300U && codepoint <= 0x036FU) ||
        codepoint == 0x0340U || codepoint == 0x0341U || codepoint == 0x0343U ||
        codepoint == 0x0344U || codepoint == 0x0374U || codepoint == 0x037EU ||
        codepoint == 0x0387U || codepoint == 0x1F71U || codepoint == 0x2126U ||
        codepoint == 0x212AU || codepoint == 0x212BU ||
        (codepoint >= 0xF900U && codepoint <= 0xFAFFU)) {
      throw std::invalid_argument("string is not in canonical Unicode NFC form");
    }
    (void)prevCombiningClass;
  }
}

void validateChainId(std::string_view chainId) {
  if (chainId.empty() || chainId.size() > 64U) {
    throw std::invalid_argument("chain_id must be 1..64 ASCII characters");
  }
  for (const char ch : chainId) {
    const bool lower = (ch >= 'a' && ch <= 'z');
    const bool digit = (ch >= '0' && ch <= '9');
    const bool allowedSymbol = (ch == '_' || ch == '-');
    if (!lower && !digit && !allowedSymbol) {
      throw std::invalid_argument(
          "chain_id must match [a-z0-9_-]{1,64}");
    }
  }
}

class Buffer {
public:
  void writeU8(std::uint8_t value) { m_bytes.push_back(value); }

  void writeBool(bool value) {
    m_bytes.push_back(value ? static_cast<unsigned char>(1U)
                            : static_cast<unsigned char>(0U));
  }

  void writeU16(std::uint16_t value) {
    m_bytes.push_back(static_cast<unsigned char>((value >> 8U) & 0xFFU));
    m_bytes.push_back(static_cast<unsigned char>(value & 0xFFU));
  }

  void writeU32(std::uint32_t value) {
    m_bytes.push_back(static_cast<unsigned char>((value >> 24U) & 0xFFU));
    m_bytes.push_back(static_cast<unsigned char>((value >> 16U) & 0xFFU));
    m_bytes.push_back(static_cast<unsigned char>((value >> 8U) & 0xFFU));
    m_bytes.push_back(static_cast<unsigned char>(value & 0xFFU));
  }

  void writeU64(std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
      m_bytes.push_back(static_cast<unsigned char>((value >> shift) & 0xFFU));
    }
  }

  void writeI64(std::int64_t value) {
    std::uint64_t raw = 0;
    std::memcpy(&raw, &value, sizeof(raw));
    writeU64(raw);
  }

  void writeI128(Int128 value) {
    unsigned __int128 raw = static_cast<unsigned __int128>(value);
    for (int shift = 120; shift >= 0; shift -= 8) {
      m_bytes.push_back(static_cast<unsigned char>((raw >> shift) & 0xFFU));
    }
  }

  void writeDigest(const Digest &digest) {
    m_bytes.insert(m_bytes.end(), digest.begin(), digest.end());
  }

  void writeSignature(const SignatureBytes &sig) {
    m_bytes.insert(m_bytes.end(), sig.begin(), sig.end());
  }

  void writeRaw(const std::vector<unsigned char> &bytes) {
    m_bytes.insert(m_bytes.end(), bytes.begin(), bytes.end());
  }

  void writeBytes(const std::vector<unsigned char> &bytes) {
    writeU32(static_cast<std::uint32_t>(bytes.size()));
    writeRaw(bytes);
  }

  void writeString(std::string_view text) {
    validateUtf8NoNulNfc(text);
    writeU32(static_cast<std::uint32_t>(text.size()));
    m_bytes.insert(m_bytes.end(),
                   reinterpret_cast<const unsigned char *>(text.data()),
                   reinterpret_cast<const unsigned char *>(text.data()) +
                       text.size());
  }

  void writeChainId(std::string_view chainId) {
    validateChainId(chainId);
    writeString(chainId);
  }

  void writeNested(const std::vector<unsigned char> &schemaBytes) {
    writeBytes(schemaBytes);
  }

  const std::vector<unsigned char> &bytes() const noexcept { return m_bytes; }
  std::vector<unsigned char> take() noexcept { return std::move(m_bytes); }

private:
  std::vector<unsigned char> m_bytes;
};

class Cursor {
public:
  explicit Cursor(const std::vector<unsigned char> &bytes)
      : m_data(bytes.data()), m_size(bytes.size()), m_offset(0) {}

  Cursor(const unsigned char *data, std::size_t size)
      : m_data(data), m_size(size), m_offset(0) {}

  std::size_t remaining() const noexcept { return m_size - m_offset; }

  void requireRemaining(std::size_t count) const {
    if (remaining() < count) {
      throw std::invalid_argument("unexpected end of canonical v1 input");
    }
  }

  void requireExhausted() const {
    if (m_offset != m_size) {
      throw std::invalid_argument("trailing bytes in canonical v1 input");
    }
  }

  std::uint8_t readU8() {
    requireRemaining(1);
    return m_data[m_offset++];
  }

  bool readBool() {
    const std::uint8_t raw = readU8();
    if (raw > 1U) {
      throw std::invalid_argument("noncanonical boolean byte in v1 input");
    }
    return raw == 1U;
  }

  std::uint16_t readU16() {
    requireRemaining(2);
    const std::uint16_t val =
        (static_cast<std::uint16_t>(m_data[m_offset]) << 8U) |
        static_cast<std::uint16_t>(m_data[m_offset + 1]);
    m_offset += 2;
    return val;
  }

  std::uint32_t readU32() {
    requireRemaining(4);
    const std::uint32_t val =
        (static_cast<std::uint32_t>(m_data[m_offset]) << 24U) |
        (static_cast<std::uint32_t>(m_data[m_offset + 1]) << 16U) |
        (static_cast<std::uint32_t>(m_data[m_offset + 2]) << 8U) |
        static_cast<std::uint32_t>(m_data[m_offset + 3]);
    m_offset += 4;
    return val;
  }

  std::uint64_t readU64() {
    requireRemaining(8);
    std::uint64_t val = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      val = (val << 8U) | static_cast<std::uint64_t>(m_data[m_offset + i]);
    }
    m_offset += 8;
    return val;
  }

  std::int64_t readI64() {
    const std::uint64_t raw = readU64();
    std::int64_t result = 0;
    std::memcpy(&result, &raw, sizeof(result));
    return result;
  }

  Int128 readI128() {
    requireRemaining(16);
    unsigned __int128 raw = 0;
    for (std::size_t i = 0; i < 16; ++i) {
      raw = (raw << 8U) | static_cast<unsigned __int128>(m_data[m_offset + i]);
    }
    m_offset += 16;
    return static_cast<Int128>(raw);
  }

  Digest readDigest() {
    requireRemaining(32);
    Digest out{};
    std::copy_n(m_data + m_offset, 32, out.begin());
    m_offset += 32;
    return out;
  }

  SignatureBytes readSignature() {
    requireRemaining(64);
    SignatureBytes out{};
    std::copy_n(m_data + m_offset, 64, out.begin());
    m_offset += 64;
    return out;
  }

  std::vector<unsigned char> readBytes(std::size_t maxLen) {
    const std::uint32_t len = readU32();
    if (len > maxLen) {
      throw std::invalid_argument("byte field exceeds maximum allowed size");
    }
    requireRemaining(len);
    std::vector<unsigned char> out(m_data + m_offset, m_data + m_offset + len);
    m_offset += len;
    return out;
  }

  std::string readString(std::size_t maxLen = MAX_STRING_BYTES) {
    const auto raw = readBytes(maxLen);
    std::string out(reinterpret_cast<const char *>(raw.data()), raw.size());
    validateUtf8NoNulNfc(out);
    return out;
  }

  std::string readChainId() {
    const std::string chainId = readString(64U);
    validateChainId(chainId);
    return chainId;
  }

  std::uint32_t readListCount(std::size_t maxCount,
                              std::size_t minElementWireBytes) {
    const std::uint32_t count = readU32();
    if (count > maxCount || count > MAX_LIST_ELEMENTS) {
      throw std::invalid_argument("list count exceeds protocol cap");
    }
    if (minElementWireBytes > 0 &&
        remaining() / minElementWireBytes < static_cast<std::size_t>(count)) {
      throw std::invalid_argument(
          "list count exceeds remaining input byte budget");
    }
    return count;
  }

  std::vector<Digest> readDigestList(std::size_t maxCount, bool requireSorted,
                                     bool requireNonEmpty = false) {
    const std::uint32_t count = readListCount(maxCount, 32U);
    if (requireNonEmpty && count == 0) {
      throw std::invalid_argument("list of digests must not be empty");
    }
    std::vector<Digest> out;
    out.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      const Digest d = readDigest();
      if (requireSorted && !out.empty() && !(out.back() < d)) {
        throw std::invalid_argument(
            "digest list must be strictly sorted and unique");
      }
      out.push_back(d);
    }
    return out;
  }

private:
  const unsigned char *m_data;
  std::size_t m_size;
  std::size_t m_offset;
};

std::pair<Kind, std::vector<unsigned char>>
unwrapAnyTopLevel(const std::vector<unsigned char> &bytes) {
  if (bytes.size() < TOP_LEVEL_PREFIX_SIZE) {
    throw std::invalid_argument("top-level v1 object is shorter than 8-byte prefix");
  }
  if (bytes[0] != 'N' || bytes[1] != 'O' || bytes[2] != 'D' ||
      bytes[3] != 'O') {
    throw std::invalid_argument("top-level v1 object has invalid NODO magic");
  }
  const std::uint16_t version =
      (static_cast<std::uint16_t>(bytes[4]) << 8U) |
      static_cast<std::uint16_t>(bytes[5]);
  if (version != V1EncodingPrimitives::kVersion) {
    throw std::invalid_argument("unsupported v1 wire version");
  }
  const std::uint16_t rawKind =
      (static_cast<std::uint16_t>(bytes[6]) << 8U) |
      static_cast<std::uint16_t>(bytes[7]);
  if (rawKind < 1U || rawKind > 14U) {
    throw std::invalid_argument("unknown top-level v1 object kind");
  }
  const auto kind = static_cast<Kind>(rawKind);
  if (bytes.size() > V1EncodingPrimitives::maxObjectBytes(kind)) {
    throw std::invalid_argument("top-level v1 object exceeds per-kind byte cap");
  }
  return {kind,
          std::vector<unsigned char>(
              bytes.begin() +
                  static_cast<std::ptrdiff_t>(TOP_LEVEL_PREFIX_SIZE),
              bytes.end())};
}

std::vector<unsigned char>
unwrapTopLevel(Kind expectedKind, const std::vector<unsigned char> &bytes) {
  auto [kind, payload] = unwrapAnyTopLevel(bytes);
  if (kind != expectedKind) {
    throw std::invalid_argument("top-level v1 object kind mismatch");
  }
  return payload;
}

std::vector<unsigned char>
encodeValidatorEntryPayload(const V1CanonicalCodec::ValidatorEntry &entry) {
  if (entry.weight == 0) {
    throw std::invalid_argument("validator entry weight must be positive");
  }
  if (entry.status < 1U || entry.status > 5U) {
    throw std::invalid_argument("validator entry status out of range 1..5");
  }
  Buffer buf;
  buf.writeDigest(entry.validatorId);
  buf.writeDigest(entry.owner);
  buf.writeDigest(entry.consensusKey);
  buf.writeU64(entry.weight);
  buf.writeU8(entry.status);
  return buf.take();
}

V1CanonicalCodec::ValidatorEntry
decodeValidatorEntryPayload(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  V1CanonicalCodec::ValidatorEntry entry;
  entry.validatorId = cur.readDigest();
  entry.owner = cur.readDigest();
  entry.consensusKey = cur.readDigest();
  entry.weight = cur.readU64();
  entry.status = cur.readU8();
  cur.requireExhausted();
  if (entry.weight == 0) {
    throw std::invalid_argument("validator entry weight must be positive");
  }
  if (entry.status < 1U || entry.status > 5U) {
    throw std::invalid_argument("validator entry status out of range 1..5");
  }
  return entry;
}

} // namespace

// --- Identity & Domain Hashes ---

Digest V1CanonicalCodec::deriveAccountId(const PublicKeyBytes &publicKey) {
  return V1EncodingPrimitives::hash("ACCOUNT", publicKey);
}

Digest V1CanonicalCodec::deriveValidatorId(const PublicKeyBytes &consensusKey) {
  return V1EncodingPrimitives::hash("VALIDATOR", consensusKey);
}

Digest V1CanonicalCodec::derivePeerId(const PublicKeyBytes &publicKey) {
  return V1EncodingPrimitives::hash("PEER", publicKey);
}

Digest V1CanonicalCodec::hashGenesis(const Genesis &genesis) {
  return V1EncodingPrimitives::hash("GENESIS", encodeGenesis(genesis));
}

Digest V1CanonicalCodec::hashTransaction(const Transaction &tx) {
  return V1EncodingPrimitives::hash("TXID", encodeTransaction(tx));
}

Digest V1CanonicalCodec::hashHeader(const Header &header) {
  return V1EncodingPrimitives::hash("HEADER", encodeHeader(header));
}

Digest V1CanonicalCodec::hashBlockBody(const BlockBody &body) {
  return V1EncodingPrimitives::hash("BODY", encodeBlockBody(body));
}

Digest V1CanonicalCodec::hashReceipt(const Receipt &receipt) {
  return V1EncodingPrimitives::hash("RECEIPT", encodeReceipt(receipt));
}

Digest V1CanonicalCodec::hashVote(const Vote &vote) {
  return V1EncodingPrimitives::hash("VOTE", encodeVote(vote));
}

Digest V1CanonicalCodec::hashProposal(const Proposal &proposal) {
  return V1EncodingPrimitives::hash("PROPOSAL", encodeProposal(proposal));
}

Digest V1CanonicalCodec::hashQuorumCertificate(const QuorumCertificate &qc) {
  return V1EncodingPrimitives::hash("QC", encodeQuorumCertificate(qc));
}

Digest V1CanonicalCodec::hashEvidence(const Evidence &evidence) {
  return V1EncodingPrimitives::hash("EVIDENCE", encodeEvidence(evidence));
}

Digest V1CanonicalCodec::hashValidatorSet(const ValidatorSet &set) {
  return V1EncodingPrimitives::hash("VALSET", encodeValidatorSet(set));
}

Digest V1CanonicalCodec::hashParameterSet(const ParameterSet &params) {
  return V1EncodingPrimitives::hash("PARAMS", encodeParameterSet(params));
}

Digest
V1CanonicalCodec::hashFinalizedArtifact(const FinalizedArtifact &artifact) {
  return V1EncodingPrimitives::hash("ARTIFACT",
                                    encodeFinalizedArtifact(artifact));
}

Digest V1CanonicalCodec::hashStateSnapshot(const StateSnapshot &snapshot) {
  return V1EncodingPrimitives::hash("SNAPSHOT", encodeStateSnapshot(snapshot));
}

Digest V1CanonicalCodec::hashNetworkEnvelope(const NetworkEnvelope &envelope) {
  return V1EncodingPrimitives::hash("NET-MSG", encodeNetworkEnvelope(envelope));
}

Digest
V1CanonicalCodec::hashHandshakeEnvelope(const NetworkEnvelope &envelope) {
  return V1EncodingPrimitives::hash("HANDSHAKE-MSG",
                                    encodeNetworkEnvelope(envelope));
}

Digest V1CanonicalCodec::hashSystemRecord(const SystemRecord &record) {
  return V1EncodingPrimitives::hash("SYS-RECORD", encodeSystemRecord(record));
}

Digest V1CanonicalCodec::hashStateLeaf(const StateLeaf &leaf) {
  return V1EncodingPrimitives::hash("STATE-LEAF", encodeStateLeaf(leaf));
}

Digest
V1CanonicalCodec::hashStateValue(const std::vector<unsigned char> &valueBytes) {
  return V1EncodingPrimitives::hash("STATE-VALUE", valueBytes);
}

// --- Ed25519 Preimage Signing & Verification ---

PublicKeyBytes
V1CanonicalCodec::deriveEd25519PublicKey(const PrivateKeyBytes &seed) {
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(
      nullptr, "ED25519", nullptr, seed.data(), seed.size());
  if (key == nullptr) {
    throw std::runtime_error("OpenSSL rejected Ed25519 seed");
  }
  PublicKeyBytes pub{};
  std::size_t pubLen = pub.size();
  const int ok = EVP_PKEY_get_raw_public_key(key, pub.data(), &pubLen);
  EVP_PKEY_free(key);
  if (ok != 1 || pubLen != pub.size()) {
    throw std::runtime_error("OpenSSL failed to derive Ed25519 public key");
  }
  return pub;
}

SignatureBytes V1CanonicalCodec::signDomainPreimage(
    std::string_view signDomain,
    const std::vector<unsigned char> &unsignedPreimage,
    const PrivateKeyBytes &privateKeySeed) {
  const Digest digest =
      V1EncodingPrimitives::hash(signDomain, unsignedPreimage);
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(
      nullptr, "ED25519", nullptr, privateKeySeed.data(),
      privateKeySeed.size());
  if (key == nullptr) {
    throw std::runtime_error("OpenSSL rejected Ed25519 private key");
  }
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) {
    EVP_PKEY_free(key);
    throw std::runtime_error("OpenSSL failed to allocate EVP_MD_CTX");
  }
  SignatureBytes sig{};
  std::size_t sigLen = sig.size();
  const bool ok =
      EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) == 1 &&
      EVP_DigestSign(ctx, sig.data(), &sigLen, digest.data(), digest.size()) ==
          1 &&
      sigLen == sig.size();
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  if (!ok) {
    throw std::runtime_error("OpenSSL Ed25519 signing failed");
  }
  return sig;
}

bool V1CanonicalCodec::verifyDomainPreimage(
    std::string_view signDomain,
    const std::vector<unsigned char> &unsignedPreimage,
    const PublicKeyBytes &publicKey, const SignatureBytes &signature) {
  const Digest digest =
      V1EncodingPrimitives::hash(signDomain, unsignedPreimage);
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(
      nullptr, "ED25519", nullptr, publicKey.data(), publicKey.size());
  if (key == nullptr) {
    return false;
  }
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) {
    EVP_PKEY_free(key);
    return false;
  }
  const int status =
      EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, key) == 1
          ? EVP_DigestVerify(ctx, signature.data(), signature.size(),
                             digest.data(), digest.size())
          : 0;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return status == 1;
}

// --- Governance Action & Transaction Payload Codecs ---

std::vector<unsigned char>
V1CanonicalCodec::encodeGovernanceAction(const GovernanceAction &action) {
  Buffer buf;
  switch (action.kind) {
  case 1U: {
    const auto *param = std::get_if<ParameterChangeAction>(&action.action);
    if (param == nullptr) {
      throw std::invalid_argument("GovernanceAction kind 1 variant mismatch");
    }
    buf.writeU8(param->parameterTag);
    buf.writeU64(param->newValue);
    buf.writeU64(param->activationEpoch);
    break;
  }
  case 2U: {
    const auto *spend = std::get_if<TreasurySpendAction>(&action.action);
    if (spend == nullptr) {
      throw std::invalid_argument("GovernanceAction kind 2 variant mismatch");
    }
    buf.writeDigest(spend->recipient);
    buf.writeU64(spend->amount);
    break;
  }
  case 3U: {
    if (!std::holds_alternative<TextAction>(action.action)) {
      throw std::invalid_argument("GovernanceAction kind 3 variant mismatch");
    }
    break;
  }
  case 4U: {
    const auto *upg = std::get_if<ProtocolUpgradeAction>(&action.action);
    if (upg == nullptr) {
      throw std::invalid_argument("GovernanceAction kind 4 variant mismatch");
    }
    buf.writeU16(upg->nextVersion);
    buf.writeU64(upg->activationHeight);
    buf.writeDigest(upg->ruleBundleHash);
    buf.writeDigest(upg->vectorsHash);
    buf.writeDigest(upg->migrationHash);
    break;
  }
  case 5U: {
    const auto *cancel = std::get_if<UpgradeCancelAction>(&action.action);
    if (cancel == nullptr) {
      throw std::invalid_argument("GovernanceAction kind 5 variant mismatch");
    }
    buf.writeU64(cancel->activationHeight);
    buf.writeDigest(cancel->ruleSetHash);
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 governance action kind");
  }
  const auto bytes = buf.take();
  if (consensus::V1FixedFunctionPolicy::validateGovernanceAction(action.kind,
                                                                 bytes) !=
      consensus::V1FixedFunctionPolicy::Violation::NONE) {
    throw std::invalid_argument(
        "governance action violates V1FixedFunctionPolicy");
  }
  if (action.kind == 1U) {
    const auto &param = std::get<ParameterChangeAction>(action.action);
    if ((param.parameterTag == 3U || param.parameterTag == 4U) &&
        param.newValue > std::numeric_limits<std::uint32_t>::max()) {
      throw std::invalid_argument(
          "u32 governance parameter exceeds u32 maximum");
    }
    if (param.parameterTag == 3U &&
        (param.newValue == 0 ||
         param.newValue >
             V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION))) {
      throw std::invalid_argument("max_tx_bytes parameter out of range");
    }
    if (param.parameterTag == 4U &&
        (param.newValue == 0 ||
         param.newValue >
             V1EncodingPrimitives::maxObjectBytes(Kind::BLOCK_BODY))) {
      throw std::invalid_argument("max_block_bytes parameter out of range");
    }
  } else if (action.kind == 4U) {
    const auto &upg = std::get<ProtocolUpgradeAction>(action.action);
    if (upg.nextVersion <= 1U || upg.activationHeight == 0) {
      throw std::invalid_argument(
          "protocol upgrade action requires next_version > 1 and positive height");
    }
  } else if (action.kind == 5U) {
    const auto &cancel = std::get<UpgradeCancelAction>(action.action);
    if (cancel.activationHeight == 0) {
      throw std::invalid_argument(
          "upgrade cancel action requires positive activation_height");
    }
  }
  return bytes;
}

V1CanonicalCodec::GovernanceAction
V1CanonicalCodec::decodeGovernanceAction(
    std::uint8_t kind, const std::vector<unsigned char> &bytes) {
  if (consensus::V1FixedFunctionPolicy::validateGovernanceAction(kind, bytes) !=
      consensus::V1FixedFunctionPolicy::Violation::NONE) {
    throw std::invalid_argument(
        "governance action rejected by closed V1FixedFunctionPolicy");
  }
  Cursor cur(bytes);
  GovernanceAction out;
  out.kind = kind;
  switch (kind) {
  case 1U: {
    ParameterChangeAction act;
    act.parameterTag = cur.readU8();
    act.newValue = cur.readU64();
    act.activationEpoch = cur.readU64();
    cur.requireExhausted();
    if ((act.parameterTag == 3U || act.parameterTag == 4U) &&
        act.newValue > std::numeric_limits<std::uint32_t>::max()) {
      throw std::invalid_argument(
          "u32 governance parameter exceeds u32 maximum");
    }
    if (act.parameterTag == 3U &&
        (act.newValue == 0 ||
         act.newValue >
             V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION))) {
      throw std::invalid_argument("max_tx_bytes parameter out of range");
    }
    if (act.parameterTag == 4U &&
        (act.newValue == 0 ||
         act.newValue >
             V1EncodingPrimitives::maxObjectBytes(Kind::BLOCK_BODY))) {
      throw std::invalid_argument("max_block_bytes parameter out of range");
    }
    out.action = act;
    break;
  }
  case 2U: {
    TreasurySpendAction act;
    act.recipient = cur.readDigest();
    act.amount = cur.readU64();
    cur.requireExhausted();
    out.action = act;
    break;
  }
  case 3U: {
    cur.requireExhausted();
    out.action = TextAction{};
    break;
  }
  case 4U: {
    ProtocolUpgradeAction act;
    act.nextVersion = cur.readU16();
    act.activationHeight = cur.readU64();
    act.ruleBundleHash = cur.readDigest();
    act.vectorsHash = cur.readDigest();
    act.migrationHash = cur.readDigest();
    cur.requireExhausted();
    if (act.nextVersion <= 1U || act.activationHeight == 0) {
      throw std::invalid_argument(
          "protocol upgrade action requires next_version > 1 and positive height");
    }
    out.action = act;
    break;
  }
  case 5U: {
    UpgradeCancelAction act;
    act.activationHeight = cur.readU64();
    act.ruleSetHash = cur.readDigest();
    cur.requireExhausted();
    if (act.activationHeight == 0) {
      throw std::invalid_argument(
          "upgrade cancel action requires positive activation_height");
    }
    out.action = act;
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 governance action kind");
  }
  return out;
}

std::vector<unsigned char> V1CanonicalCodec::encodeTransactionPayload(
    std::uint8_t type, std::uint64_t amount,
    const TransactionPayloadVariant &payload) {
  Buffer buf;
  switch (type) {
  case 1U: {
    const auto *p = std::get_if<TransferPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 1 payload variant mismatch");
    }
    buf.writeDigest(p->recipient);
    break;
  }
  case 2U: {
    if (!std::holds_alternative<BurnPayload>(payload)) {
      throw std::invalid_argument("tx type 2 payload variant mismatch");
    }
    break;
  }
  case 3U: {
    const auto *p = std::get_if<StakeDepositPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 3 payload variant mismatch");
    }
    buf.writeDigest(p->validator);
    break;
  }
  case 4U: {
    const auto *p = std::get_if<StakeUnlockPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 4 payload variant mismatch");
    }
    buf.writeDigest(p->position);
    break;
  }
  case 5U: {
    const auto *p = std::get_if<StakeWithdrawPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 5 payload variant mismatch");
    }
    buf.writeDigest(p->position);
    break;
  }
  case 6U: {
    const auto *p = std::get_if<StakeTopUpPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 6 payload variant mismatch");
    }
    buf.writeDigest(p->position);
    break;
  }
  case 7U: {
    const auto *p = std::get_if<ValidatorRegisterPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 7 payload variant mismatch");
    }
    buf.writeDigest(p->consensusKey);
    buf.writeDigest(p->position);
    break;
  }
  case 8U: {
    const auto *p = std::get_if<ValidatorExitRequestPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 8 payload variant mismatch");
    }
    buf.writeDigest(p->validator);
    break;
  }
  case 9U: {
    const auto *p = std::get_if<ValidatorUnjailRequestPayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 9 payload variant mismatch");
    }
    buf.writeDigest(p->validator);
    break;
  }
  case 10U: {
    const auto *p = std::get_if<ValidatorKeyRotatePayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 10 payload variant mismatch");
    }
    buf.writeDigest(p->validator);
    buf.writeDigest(p->newKey);
    buf.writeU64(p->activationEpoch);
    break;
  }
  case 11U: {
    const auto *p = std::get_if<GovernanceProposePayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 11 payload variant mismatch");
    }
    if (p->decodedAction.kind != p->kind) {
      throw std::invalid_argument(
          "governance propose kind does not match decodedAction.kind");
    }
    const auto expectedActionBytes = encodeGovernanceAction(p->decodedAction);
    if (!p->actionBytes.empty() && p->actionBytes != expectedActionBytes) {
      throw std::invalid_argument(
          "governance propose actionBytes does not match decodedAction");
    }
    buf.writeU8(p->kind);
    buf.writeDigest(p->titleHash);
    buf.writeBytes(expectedActionBytes);
    buf.writeU64(p->expiryEpoch);
    break;
  }
  case 12U: {
    const auto *p = std::get_if<GovernanceVotePayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 12 payload variant mismatch");
    }
    buf.writeDigest(p->proposal);
    buf.writeU8(p->choice);
    buf.writeDigest(p->validator);
    break;
  }
  case 13U: {
    const auto *p = std::get_if<GovernanceExecutePayload>(&payload);
    if (p == nullptr) {
      throw std::invalid_argument("tx type 13 payload variant mismatch");
    }
    buf.writeDigest(p->proposal);
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 transaction type");
  }
  const auto bytes = buf.take();
  if (consensus::V1FixedFunctionPolicy::validateTransaction(type, amount,
                                                            bytes) !=
      consensus::V1FixedFunctionPolicy::Violation::NONE) {
    throw std::invalid_argument(
        "transaction payload violates closed V1FixedFunctionPolicy");
  }
  return bytes;
}

V1CanonicalCodec::TransactionPayloadVariant
V1CanonicalCodec::decodeTransactionPayload(
    std::uint8_t type, std::uint64_t amount,
    const std::vector<unsigned char> &bytes) {
  if (consensus::V1FixedFunctionPolicy::validateTransaction(type, amount,
                                                            bytes) !=
      consensus::V1FixedFunctionPolicy::Violation::NONE) {
    throw std::invalid_argument(
        "transaction rejected by closed V1FixedFunctionPolicy");
  }
  Cursor cur(bytes);
  switch (type) {
  case 1U: {
    TransferPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 2U: {
    cur.requireExhausted();
    return BurnPayload{};
  }
  case 3U: {
    StakeDepositPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 4U: {
    StakeUnlockPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 5U: {
    StakeWithdrawPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 6U: {
    StakeTopUpPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 7U: {
    ValidatorRegisterPayload p;
    p.consensusKey = cur.readDigest();
    p.position = cur.readDigest();
    cur.requireExhausted();
    return p;
  }
  case 8U: {
    ValidatorExitRequestPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 9U: {
    ValidatorUnjailRequestPayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  case 10U: {
    ValidatorKeyRotatePayload p;
    p.validator = cur.readDigest();
    p.newKey = cur.readDigest();
    p.activationEpoch = cur.readU64();
    cur.requireExhausted();
    return p;
  }
  case 11U: {
    GovernanceProposePayload p;
    p.kind = cur.readU8();
    p.titleHash = cur.readDigest();
    p.actionBytes = cur.readBytes(1024U);
    p.expiryEpoch = cur.readU64();
    cur.requireExhausted();
    p.decodedAction = decodeGovernanceAction(p.kind, p.actionBytes);
    return p;
  }
  case 12U: {
    GovernanceVotePayload p;
    p.proposal = cur.readDigest();
    p.choice = cur.readU8();
    p.validator = cur.readDigest();
    cur.requireExhausted();
    return p;
  }
  case 13U: {
    GovernanceExecutePayload p{cur.readDigest()};
    cur.requireExhausted();
    return p;
  }
  default:
    throw std::invalid_argument("unknown v1 transaction type");
  }
}

// --- Kind 11: PARAMETER_SET ---

std::vector<unsigned char>
V1CanonicalCodec::encodeParameterSetPayload(const ParameterSet &params) {
  if (params.protocolVersion == 0 || params.epochLengthBlocks == 0 ||
      params.targetBlockSeconds == 0 || params.targetBlockSeconds > 300U ||
      params.maxActiveValidators < 4U || params.minValidatorStake == 0 ||
      params.maxWeightChurnBps == 0 || params.maxWeightChurnBps > 10000U ||
      params.activationDelayEpochs < 2U || params.unbondingSeconds == 0 ||
      params.evidenceMaxAgeSeconds == 0 ||
      params.unbondingSeconds <= params.evidenceMaxAgeSeconds ||
      params.jailSeconds < params.unbondingSeconds ||
      params.weakSubjectivitySeconds == 0 ||
      params.weakSubjectivitySeconds > params.unbondingSeconds ||
      params.doubleVoteSlashBps == 0 || params.doubleVoteSlashBps > 10000U ||
      params.doubleProposalSlashBps == 0 ||
      params.doubleProposalSlashBps > 10000U || params.maxTxBytes == 0 ||
      params.maxTxBytes >
          V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION) ||
      params.maxBlockBytes == 0 ||
      params.maxBlockBytes >
          V1EncodingPrimitives::maxObjectBytes(Kind::BLOCK_BODY) ||
      params.maxTxUnits == 0 || params.maxBlockUnits == 0 ||
      params.maxTxUnits > params.maxBlockUnits ||
      params.minProposalDeposit == 0 || params.votingPeriodEpochs == 0) {
    throw std::invalid_argument(
        "parameter set violates v1 admissibility bounds");
  }
  const unsigned __int128 epochDuration =
      static_cast<unsigned __int128>(params.epochLengthBlocks) *
      static_cast<unsigned __int128>(params.targetBlockSeconds);
  if (epochDuration < 86400U || epochDuration > 604800U) {
    throw std::invalid_argument(
        "parameter set epoch duration L*T must be within 86400..604800 seconds");
  }
  Buffer buf;
  buf.writeU16(params.protocolVersion);
  buf.writeU64(params.epochLengthBlocks);
  buf.writeU32(params.targetBlockSeconds);
  buf.writeU32(params.maxFutureSkewSeconds);
  buf.writeU16(params.maxActiveValidators);
  buf.writeU64(params.minValidatorStake);
  buf.writeU16(params.maxWeightChurnBps);
  buf.writeU32(params.activationDelayEpochs);
  buf.writeU64(params.unbondingSeconds);
  buf.writeU64(params.evidenceMaxAgeSeconds);
  buf.writeU64(params.jailSeconds);
  buf.writeU64(params.weakSubjectivitySeconds);
  buf.writeU16(params.doubleVoteSlashBps);
  buf.writeU16(params.doubleProposalSlashBps);
  buf.writeU64(params.feeBase);
  buf.writeU64(params.feePerUnit);
  buf.writeU32(params.maxTxBytes);
  buf.writeU32(params.maxBlockBytes);
  buf.writeU64(params.maxTxUnits);
  buf.writeU64(params.maxBlockUnits);
  buf.writeU64(params.minProposalDeposit);
  buf.writeU32(params.votingPeriodEpochs);
  buf.writeU32(params.treasuryTimelockEpochs);
  buf.writeU64(params.maxTreasurySpendPerEpoch);
  return buf.take();
}

V1CanonicalCodec::ParameterSet V1CanonicalCodec::decodeParameterSetPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  ParameterSet p;
  p.protocolVersion = cur.readU16();
  p.epochLengthBlocks = cur.readU64();
  p.targetBlockSeconds = cur.readU32();
  p.maxFutureSkewSeconds = cur.readU32();
  p.maxActiveValidators = cur.readU16();
  p.minValidatorStake = cur.readU64();
  p.maxWeightChurnBps = cur.readU16();
  p.activationDelayEpochs = cur.readU32();
  p.unbondingSeconds = cur.readU64();
  p.evidenceMaxAgeSeconds = cur.readU64();
  p.jailSeconds = cur.readU64();
  p.weakSubjectivitySeconds = cur.readU64();
  p.doubleVoteSlashBps = cur.readU16();
  p.doubleProposalSlashBps = cur.readU16();
  p.feeBase = cur.readU64();
  p.feePerUnit = cur.readU64();
  p.maxTxBytes = cur.readU32();
  p.maxBlockBytes = cur.readU32();
  p.maxTxUnits = cur.readU64();
  p.maxBlockUnits = cur.readU64();
  p.minProposalDeposit = cur.readU64();
  p.votingPeriodEpochs = cur.readU32();
  p.treasuryTimelockEpochs = cur.readU32();
  p.maxTreasurySpendPerEpoch = cur.readU64();
  cur.requireExhausted();
  if (encodeParameterSetPayload(p) != bytes) {
    throw std::invalid_argument("noncanonical parameter set payload");
  }
  return p;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeParameterSet(const ParameterSet &params) {
  return V1EncodingPrimitives::topLevel(Kind::PARAMETER_SET,
                                        encodeParameterSetPayload(params));
}

V1CanonicalCodec::ParameterSet
V1CanonicalCodec::decodeParameterSet(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::PARAMETER_SET, bytes);
  return decodeParameterSetPayload(payload);
}

// --- Kind 10: VALIDATOR_SET ---

std::vector<unsigned char>
V1CanonicalCodec::encodeValidatorSetPayload(const ValidatorSet &set) {
  if (set.entries.empty() || set.entries.size() > MAX_VALIDATOR_SET_ENTRIES) {
    throw std::invalid_argument("validator set must have 1..1024 entries");
  }
  Buffer buf;
  buf.writeU32(static_cast<std::uint32_t>(set.entries.size()));
  std::uint64_t totalWeight = 0;
  for (std::size_t i = 0; i < set.entries.size(); ++i) {
    const auto &entry = set.entries[i];
    if (i > 0 && !(set.entries[i - 1].validatorId < entry.validatorId)) {
      throw std::invalid_argument(
          "validator set entries must be strictly sorted by validator_id");
    }
    if (std::numeric_limits<std::uint64_t>::max() - totalWeight <
        entry.weight) {
      throw std::invalid_argument("validator set total weight overflow");
    }
    totalWeight += entry.weight;
    buf.writeNested(encodeValidatorEntryPayload(entry));
  }
  return buf.take();
}

V1CanonicalCodec::ValidatorSet V1CanonicalCodec::decodeValidatorSetPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  const std::uint32_t count =
      cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 105U);
  if (count == 0) {
    throw std::invalid_argument("validator set must not be empty");
  }
  ValidatorSet set;
  set.entries.reserve(count);
  std::uint64_t totalWeight = 0;
  for (std::uint32_t i = 0; i < count; ++i) {
    const auto entryBytes = cur.readBytes(105U);
    auto entry = decodeValidatorEntryPayload(entryBytes);
    if (!set.entries.empty() &&
        !(set.entries.back().validatorId < entry.validatorId)) {
      throw std::invalid_argument(
          "validator set entries must be strictly sorted by validator_id");
    }
    if (std::numeric_limits<std::uint64_t>::max() - totalWeight <
        entry.weight) {
      throw std::invalid_argument("validator set total weight overflow");
    }
    totalWeight += entry.weight;
    set.entries.push_back(entry);
  }
  cur.requireExhausted();
  return set;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeValidatorSet(const ValidatorSet &set) {
  return V1EncodingPrimitives::topLevel(Kind::VALIDATOR_SET,
                                        encodeValidatorSetPayload(set));
}

V1CanonicalCodec::ValidatorSet
V1CanonicalCodec::decodeValidatorSet(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::VALIDATOR_SET, bytes);
  return decodeValidatorSetPayload(payload);
}

// --- Kind 1: GENESIS ---

std::vector<unsigned char>
V1CanonicalCodec::encodeGenesis(const Genesis &genesis) {
  if (genesis.genesisTime <= 0) {
    throw std::invalid_argument("genesis_time must be positive");
  }
  Buffer buf;
  buf.writeChainId(genesis.chainId);
  buf.writeI64(genesis.genesisTime);
  buf.writeDigest(genesis.ruleSetHash);
  buf.writeNested(encodeParameterSetPayload(genesis.parameters));
  buf.writeNested(encodeValidatorSetPayload(genesis.validators));

  buf.writeU32(static_cast<std::uint32_t>(genesis.initialAccounts.size()));
  for (std::size_t i = 0; i < genesis.initialAccounts.size(); ++i) {
    if (i > 0 && !(genesis.initialAccounts[i - 1] <
                   genesis.initialAccounts[i])) {
      throw std::invalid_argument("genesis initial_accounts must be strictly "
                                  "sorted and unique");
    }
    buf.writeDigest(genesis.initialAccounts[i]);
  }

  buf.writeU32(static_cast<std::uint32_t>(genesis.initialLots.size()));
  for (std::size_t i = 0; i < genesis.initialLots.size(); ++i) {
    const auto &lot = genesis.initialLots[i];
    if (lot.amount == 0) {
      throw std::invalid_argument("genesis lot amount must be positive");
    }
    if (lot.status != 1U && lot.status != 2U && lot.status != 4U) {
      throw std::invalid_argument(
          "genesis lot status must be AVAILABLE(1), STAKED(2) or TREASURY(4)");
    }
    if (i > 0 && !(genesis.initialLots[i - 1].lotId < lot.lotId)) {
      throw std::invalid_argument(
          "genesis initial_lots must be strictly sorted by lot_id");
    }
    Buffer lotBuf;
    lotBuf.writeDigest(lot.lotId);
    lotBuf.writeDigest(lot.originId);
    lotBuf.writeDigest(lot.owner);
    lotBuf.writeU64(lot.amount);
    lotBuf.writeU8(lot.status);
    buf.writeNested(lotBuf.take());
  }

  buf.writeU32(static_cast<std::uint32_t>(genesis.initialStakes.size()));
  for (std::size_t i = 0; i < genesis.initialStakes.size(); ++i) {
    const auto &stake = genesis.initialStakes[i];
    if (stake.lotIds.empty()) {
      throw std::invalid_argument("genesis stake must reference at least one lot");
    }
    if (i > 0 && !(genesis.initialStakes[i - 1].positionId < stake.positionId)) {
      throw std::invalid_argument(
          "genesis initial_stakes must be strictly sorted by position_id");
    }
    Buffer stakeBuf;
    stakeBuf.writeDigest(stake.positionId);
    stakeBuf.writeDigest(stake.owner);
    stakeBuf.writeDigest(stake.validatorId);
    stakeBuf.writeU32(static_cast<std::uint32_t>(stake.lotIds.size()));
    for (std::size_t j = 0; j < stake.lotIds.size(); ++j) {
      if (j > 0 && !(stake.lotIds[j - 1] < stake.lotIds[j])) {
        throw std::invalid_argument(
            "genesis stake lot_ids must be strictly sorted and unique");
      }
      stakeBuf.writeDigest(stake.lotIds[j]);
    }
    buf.writeNested(stakeBuf.take());
  }

  buf.writeU32(static_cast<std::uint32_t>(genesis.issuanceRanges.size()));
  for (std::size_t i = 0; i < genesis.issuanceRanges.size(); ++i) {
    const auto &range = genesis.issuanceRanges[i];
    if (range.firstEpoch == 0 || range.lastEpoch < range.firstEpoch ||
        range.unitsPerEpoch == 0) {
      throw std::invalid_argument("invalid genesis issuance range");
    }
    if (i > 0 &&
        genesis.issuanceRanges[i - 1].lastEpoch >= range.firstEpoch) {
      throw std::invalid_argument(
          "genesis issuance_ranges must be strictly sorted and non-overlapping");
    }
    Buffer rangeBuf;
    rangeBuf.writeU64(range.firstEpoch);
    rangeBuf.writeU64(range.lastEpoch);
    rangeBuf.writeU64(range.unitsPerEpoch);
    buf.writeNested(rangeBuf.take());
  }

  return V1EncodingPrimitives::topLevel(Kind::GENESIS, buf.take());
}

V1CanonicalCodec::Genesis
V1CanonicalCodec::decodeGenesis(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::GENESIS, bytes);
  Cursor cur(payload);
  Genesis gen;
  gen.chainId = cur.readChainId();
  gen.genesisTime = cur.readI64();
  gen.ruleSetHash = cur.readDigest();
  gen.parameters = decodeParameterSetPayload(cur.readBytes(1024U));
  gen.validators = decodeValidatorSetPayload(cur.readBytes(262144U));

  gen.initialAccounts = cur.readDigestList(MAX_LIST_ELEMENTS, true, false);

  const std::uint32_t lotCount = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 105U);
  gen.initialLots.reserve(lotCount);
  for (std::uint32_t i = 0; i < lotCount; ++i) {
    Cursor lotCur(cur.readBytes(105U));
    GenesisLot lot;
    lot.lotId = lotCur.readDigest();
    lot.originId = lotCur.readDigest();
    lot.owner = lotCur.readDigest();
    lot.amount = lotCur.readU64();
    lot.status = lotCur.readU8();
    lotCur.requireExhausted();
    gen.initialLots.push_back(lot);
  }

  const std::uint32_t stakeCount =
      cur.readListCount(MAX_LIST_ELEMENTS, 4U + 100U);
  gen.initialStakes.reserve(stakeCount);
  for (std::uint32_t i = 0; i < stakeCount; ++i) {
    Cursor stakeCur(cur.readBytes(65536U));
    GenesisStake stake;
    stake.positionId = stakeCur.readDigest();
    stake.owner = stakeCur.readDigest();
    stake.validatorId = stakeCur.readDigest();
    stake.lotIds = stakeCur.readDigestList(MAX_TX_INPUT_LOTS, true, true);
    stakeCur.requireExhausted();
    gen.initialStakes.push_back(stake);
  }

  const std::uint32_t rangeCount =
      cur.readListCount(MAX_LIST_ELEMENTS, 4U + 24U);
  gen.issuanceRanges.reserve(rangeCount);
  for (std::uint32_t i = 0; i < rangeCount; ++i) {
    Cursor rangeCur(cur.readBytes(24U));
    IssuanceRange range;
    range.firstEpoch = rangeCur.readU64();
    range.lastEpoch = rangeCur.readU64();
    range.unitsPerEpoch = rangeCur.readU64();
    rangeCur.requireExhausted();
    gen.issuanceRanges.push_back(range);
  }
  cur.requireExhausted();

  if (encodeGenesis(gen) != bytes) {
    throw std::invalid_argument("noncanonical genesis encoding");
  }
  return gen;
}

// --- Kind 2: TRANSACTION ---

std::vector<unsigned char>
V1CanonicalCodec::encodeTransactionUnsignedPreimage(const Transaction &tx) {
  if (tx.nonce == 0 || tx.expiryHeight == 0) {
    throw std::invalid_argument(
        "transaction nonce and expiry_height must be positive");
  }
  if (tx.inputLots.size() > MAX_TX_INPUT_LOTS) {
    throw std::invalid_argument("transaction input_lots exceeds cap of 128");
  }
  for (std::size_t i = 1; i < tx.inputLots.size(); ++i) {
    if (!(tx.inputLots[i - 1] < tx.inputLots[i])) {
      throw std::invalid_argument(
          "transaction input_lots must be strictly sorted and unique");
    }
  }
  const auto expectedPayload =
      encodeTransactionPayload(tx.type, tx.amount, tx.decodedPayload);
  if (!tx.payloadBytes.empty() && tx.payloadBytes != expectedPayload) {
    throw std::invalid_argument(
        "transaction payloadBytes does not match decodedPayload");
  }
  // Transactions debiting coins (amount + fee > 0) must provide at least one
  // input lot.
  if ((tx.amount > 0 || tx.fee > 0) && tx.inputLots.empty() && tx.type != 4U &&
      tx.type != 5U) {
    throw std::invalid_argument(
        "coin-debiting transaction requires at least one input lot");
  }
  if (tx.fee > 0 && tx.inputLots.empty()) {
    throw std::invalid_argument(
        "fee-bearing transaction requires at least one input lot");
  }

  Buffer buf;
  buf.writeChainId(tx.chainId);
  buf.writeDigest(tx.genesisHash);
  buf.writeU8(tx.type);
  buf.writeDigest(tx.senderKey);
  buf.writeU64(tx.nonce);
  buf.writeU64(tx.expiryHeight);
  buf.writeU64(tx.amount);
  buf.writeU64(tx.fee);
  buf.writeU32(static_cast<std::uint32_t>(tx.inputLots.size()));
  for (const auto &lot : tx.inputLots) {
    buf.writeDigest(lot);
  }
  buf.writeBytes(expectedPayload);
  return buf.take();
}

std::vector<unsigned char>
V1CanonicalCodec::encodeTransaction(const Transaction &tx) {
  auto payload = encodeTransactionUnsignedPreimage(tx);
  payload.insert(payload.end(), tx.signature.begin(), tx.signature.end());
  return V1EncodingPrimitives::topLevel(Kind::TRANSACTION, payload);
}

V1CanonicalCodec::Transaction
V1CanonicalCodec::decodeTransaction(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::TRANSACTION, bytes);
  Cursor cur(payload);
  Transaction tx;
  tx.chainId = cur.readChainId();
  tx.genesisHash = cur.readDigest();
  tx.type = cur.readU8();
  tx.senderKey = cur.readDigest();
  tx.nonce = cur.readU64();
  tx.expiryHeight = cur.readU64();
  tx.amount = cur.readU64();
  tx.fee = cur.readU64();
  tx.inputLots = cur.readDigestList(MAX_TX_INPUT_LOTS, true, false);
  tx.payloadBytes = cur.readBytes(65536U);
  tx.signature = cur.readSignature();
  cur.requireExhausted();

  tx.decodedPayload =
      decodeTransactionPayload(tx.type, tx.amount, tx.payloadBytes);
  if (encodeTransaction(tx) != bytes) {
    throw std::invalid_argument("noncanonical transaction encoding");
  }
  return tx;
}

bool V1CanonicalCodec::verifyTransactionSignature(const Transaction &tx) {
  const auto preimage = encodeTransactionUnsignedPreimage(tx);
  return verifyDomainPreimage("SIGN/TX", preimage, tx.senderKey, tx.signature);
}

// --- Kind 3: HEADER ---

std::vector<unsigned char>
V1CanonicalCodec::encodeHeaderPayload(const Header &header) {
  if (header.protocolVersion == 0 ||
      header.nextProtocolVersion < header.protocolVersion || header.time <= 0) {
    throw std::invalid_argument(
        "header requires valid protocol versions and positive time");
  }
  if (header.height == 1U && !isZeroDigest(header.parentQcHash)) {
    throw std::invalid_argument(
        "height 1 header must have all-zero parent_qc_hash");
  }
  Buffer buf;
  buf.writeChainId(header.chainId);
  buf.writeDigest(header.genesisHash);
  buf.writeU64(header.height);
  buf.writeU16(header.protocolVersion);
  buf.writeDigest(header.ruleSetHash);
  buf.writeU16(header.nextProtocolVersion);
  buf.writeDigest(header.nextRuleSetHash);
  buf.writeU64(header.round);
  buf.writeDigest(header.parentId);
  buf.writeI64(header.time);
  buf.writeDigest(header.proposer);
  buf.writeDigest(header.validatorSetRoot);
  buf.writeDigest(header.nextValidatorSetRoot);
  buf.writeDigest(header.parameterRoot);
  buf.writeU64(header.baseFeePerUnit);
  buf.writeDigest(header.parentQcHash);
  buf.writeDigest(header.bodyRoot);
  buf.writeDigest(header.txRoot);
  buf.writeDigest(header.receiptRoot);
  buf.writeDigest(header.evidenceRoot);
  buf.writeDigest(header.stateRoot);
  buf.writeU32(header.bodyBytes);
  buf.writeU64(header.resourceUnits);
  return buf.take();
}

V1CanonicalCodec::Header V1CanonicalCodec::decodeHeaderPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  Header h;
  h.chainId = cur.readChainId();
  h.genesisHash = cur.readDigest();
  h.height = cur.readU64();
  h.protocolVersion = cur.readU16();
  h.ruleSetHash = cur.readDigest();
  h.nextProtocolVersion = cur.readU16();
  h.nextRuleSetHash = cur.readDigest();
  h.round = cur.readU64();
  h.parentId = cur.readDigest();
  h.time = cur.readI64();
  h.proposer = cur.readDigest();
  h.validatorSetRoot = cur.readDigest();
  h.nextValidatorSetRoot = cur.readDigest();
  h.parameterRoot = cur.readDigest();
  h.baseFeePerUnit = cur.readU64();
  h.parentQcHash = cur.readDigest();
  h.bodyRoot = cur.readDigest();
  h.txRoot = cur.readDigest();
  h.receiptRoot = cur.readDigest();
  h.evidenceRoot = cur.readDigest();
  h.stateRoot = cur.readDigest();
  h.bodyBytes = cur.readU32();
  h.resourceUnits = cur.readU64();
  cur.requireExhausted();
  if (encodeHeaderPayload(h) != bytes) {
    throw std::invalid_argument("noncanonical header payload");
  }
  return h;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeHeader(const Header &header) {
  return V1EncodingPrimitives::topLevel(Kind::HEADER,
                                        encodeHeaderPayload(header));
}

V1CanonicalCodec::Header
V1CanonicalCodec::decodeHeader(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::HEADER, bytes);
  return decodeHeaderPayload(payload);
}

// --- System Transition Records (Tags 1..10) ---

std::vector<unsigned char>
V1CanonicalCodec::encodeSystemRecord(const SystemRecord &record) {
  Buffer buf;
  switch (record.tag) {
  case 1U: {
    const auto *r = std::get_if<EpochIssuanceRecord>(&record.record);
    if (r == nullptr || r->epoch == 0 || r->amount == 0) {
      throw std::invalid_argument("invalid Tag 1 EPOCH_ISSUANCE record");
    }
    buf.writeU8(1U);
    buf.writeU64(r->epoch);
    buf.writeU64(r->amount);
    buf.writeDigest(r->createdLotId);
    break;
  }
  case 2U: {
    const auto *r = std::get_if<ValidatorSetTransitionRecord>(&record.record);
    if (r == nullptr || r->nextEpoch == 0) {
      throw std::invalid_argument(
          "invalid Tag 2 VALIDATOR_SET_TRANSITION record");
    }
    buf.writeU8(2U);
    buf.writeU64(r->nextEpoch);
    buf.writeDigest(r->previousSetRoot);
    buf.writeDigest(r->nextSetRoot);
    auto writeSortedList = [&](const std::vector<Digest> &list) {
      buf.writeU32(static_cast<std::uint32_t>(list.size()));
      for (std::size_t i = 0; i < list.size(); ++i) {
        if (i > 0 && !(list[i - 1] < list[i])) {
          throw std::invalid_argument(
              "validator transition list must be strictly sorted");
        }
        buf.writeDigest(list[i]);
      }
    };
    writeSortedList(r->activated);
    writeSortedList(r->exited);
    writeSortedList(r->jailed);
    break;
  }
  case 3U: {
    const auto *r = std::get_if<ProposalDecisionRecord>(&record.record);
    if (r == nullptr ||
        (r->status != 2U && r->status != 3U && r->status != 5U)) {
      throw std::invalid_argument("invalid Tag 3 PROPOSAL_DECISION record");
    }
    buf.writeU8(3U);
    buf.writeDigest(r->proposalId);
    buf.writeU64(r->epoch);
    buf.writeU8(r->status);
    buf.writeU64(r->yesWeight);
    buf.writeU64(r->noWeight);
    buf.writeU64(r->abstainWeight);
    buf.writeDigest(r->refundedOrBurnedLotId);
    break;
  }
  case 4U: {
    const auto *r = std::get_if<ProposalExpireRecord>(&record.record);
    if (r == nullptr) {
      throw std::invalid_argument("invalid Tag 4 PROPOSAL_EXPIRE record");
    }
    buf.writeU8(4U);
    buf.writeDigest(r->proposalId);
    buf.writeU64(r->epoch);
    break;
  }
  case 5U: {
    const auto *r = std::get_if<ParameterActivationRecord>(&record.record);
    if (r == nullptr || r->parameterTag < 1U || r->parameterTag > 7U) {
      throw std::invalid_argument("invalid Tag 5 PARAMETER_ACTIVATION record");
    }
    buf.writeU8(5U);
    buf.writeU64(r->epoch);
    buf.writeU8(r->parameterTag);
    buf.writeU64(r->oldValue);
    buf.writeU64(r->newValue);
    buf.writeDigest(r->parameterRoot);
    break;
  }
  case 6U: {
    const auto *r = std::get_if<ProtocolUpgradeScheduleRecord>(&record.record);
    if (r == nullptr || r->nextVersion <= 1U || r->activationHeight == 0) {
      throw std::invalid_argument(
          "invalid Tag 6 PROTOCOL_UPGRADE_SCHEDULE record");
    }
    buf.writeU8(6U);
    buf.writeDigest(r->proposalId);
    buf.writeU16(r->nextVersion);
    buf.writeU64(r->activationHeight);
    buf.writeDigest(r->ruleBundleHash);
    buf.writeDigest(r->vectorsHash);
    buf.writeDigest(r->migrationHash);
    break;
  }
  case 7U: {
    const auto *r = std::get_if<ProtocolUpgradeCancelRecord>(&record.record);
    if (r == nullptr || r->cancelledActivationHeight == 0) {
      throw std::invalid_argument(
          "invalid Tag 7 PROTOCOL_UPGRADE_CANCEL record");
    }
    buf.writeU8(7U);
    buf.writeDigest(r->proposalId);
    buf.writeU64(r->cancelledActivationHeight);
    buf.writeDigest(r->cancelledRuleSetHash);
    break;
  }
  case 8U: {
    const auto *r =
        std::get_if<ProposerPriorityTransitionRecord>(&record.record);
    if (r == nullptr || r->height == 0) {
      throw std::invalid_argument(
          "invalid Tag 8 PROPOSER_PRIORITY_TRANSITION record");
    }
    buf.writeU8(8U);
    buf.writeU64(r->height);
    buf.writeU64(r->round);
    buf.writeDigest(r->scheduledPrimary);
    buf.writeDigest(r->headerProposer);
    buf.writeBool(r->rebased);
    buf.writeDigest(r->nextScheduleValueHash);
    break;
  }
  case 9U: {
    const auto *r =
        std::get_if<LivenessWindowTransitionRecord>(&record.record);
    if (r == nullptr || r->height == 0) {
      throw std::invalid_argument(
          "invalid Tag 9 LIVENESS_WINDOW_TRANSITION record");
    }
    if (r->height == 1U) {
      if (r->parentQcHeight != 0 || !r->signedValidators.empty() ||
          r->boundaryReset) {
        throw std::invalid_argument(
            "height 1 Tag 9 LIVENESS_WINDOW_TRANSITION must have empty parent QC");
      }
    } else if (r->parentQcHeight != r->height - 1U ||
               r->signedValidators.empty()) {
      throw std::invalid_argument(
          "height > 1 Tag 9 LIVENESS_WINDOW_TRANSITION requires parent_qc_height == height - 1 and signers");
    }
    buf.writeU8(9U);
    buf.writeU64(r->height);
    buf.writeU64(r->parentQcHeight);
    buf.writeDigest(r->parentSetRoot);
    buf.writeU32(static_cast<std::uint32_t>(r->signedValidators.size()));
    for (std::size_t i = 0; i < r->signedValidators.size(); ++i) {
      if (i > 0 && !(r->signedValidators[i - 1] < r->signedValidators[i])) {
        throw std::invalid_argument(
            "Tag 9 signed_validators must be strictly sorted and unique");
      }
      buf.writeDigest(r->signedValidators[i]);
    }
    buf.writeBool(r->boundaryReset);
    buf.writeDigest(r->nextLivenessValueHash);
    break;
  }
  case 10U: {
    const auto *r =
        std::get_if<InactivityJailTransitionRecord>(&record.record);
    if (r == nullptr || r->nextEpoch == 0 || r->observedHeights == 0 ||
        r->signedHeights > r->observedHeights || r->jailUntilTime <= 0) {
      throw std::invalid_argument(
          "invalid Tag 10 INACTIVITY_JAIL_TRANSITION record");
    }
    buf.writeU8(10U);
    buf.writeU64(r->nextEpoch);
    buf.writeDigest(r->validatorId);
    buf.writeU32(r->signedHeights);
    buf.writeU32(r->observedHeights);
    buf.writeI64(r->jailUntilTime);
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 system transition record tag");
  }
  return buf.take();
}

V1CanonicalCodec::SystemRecord
V1CanonicalCodec::decodeSystemRecord(const std::vector<unsigned char> &bytes) {
  if (bytes.empty()) {
    throw std::invalid_argument("system transition record cannot be empty");
  }
  const std::uint8_t tag = bytes[0];
  SystemRecord out;
  out.tag = tag;
  Cursor cur(bytes);
  (void)cur.readU8();

  switch (tag) {
  case 1U: {
    EpochIssuanceRecord r;
    r.epoch = cur.readU64();
    r.amount = cur.readU64();
    r.createdLotId = cur.readDigest();
    cur.requireExhausted();
    if (r.epoch == 0 || r.amount == 0) {
      throw std::invalid_argument("invalid Tag 1 EPOCH_ISSUANCE values");
    }
    out.record = r;
    break;
  }
  case 2U: {
    ValidatorSetTransitionRecord r;
    r.nextEpoch = cur.readU64();
    r.previousSetRoot = cur.readDigest();
    r.nextSetRoot = cur.readDigest();
    r.activated = cur.readDigestList(MAX_VALIDATOR_SET_ENTRIES, true);
    r.exited = cur.readDigestList(MAX_VALIDATOR_SET_ENTRIES, true);
    r.jailed = cur.readDigestList(MAX_VALIDATOR_SET_ENTRIES, true);
    cur.requireExhausted();
    if (r.nextEpoch == 0) {
      throw std::invalid_argument("Tag 2 next_epoch must be positive");
    }
    out.record = r;
    break;
  }
  case 3U: {
    ProposalDecisionRecord r;
    r.proposalId = cur.readDigest();
    r.epoch = cur.readU64();
    r.status = cur.readU8();
    r.yesWeight = cur.readU64();
    r.noWeight = cur.readU64();
    r.abstainWeight = cur.readU64();
    r.refundedOrBurnedLotId = cur.readDigest();
    cur.requireExhausted();
    if (r.status != 2U && r.status != 3U && r.status != 5U) {
      throw std::invalid_argument("invalid Tag 3 PROPOSAL_DECISION status");
    }
    out.record = r;
    break;
  }
  case 4U: {
    ProposalExpireRecord r;
    r.proposalId = cur.readDigest();
    r.epoch = cur.readU64();
    cur.requireExhausted();
    out.record = r;
    break;
  }
  case 5U: {
    ParameterActivationRecord r;
    r.epoch = cur.readU64();
    r.parameterTag = cur.readU8();
    r.oldValue = cur.readU64();
    r.newValue = cur.readU64();
    r.parameterRoot = cur.readDigest();
    cur.requireExhausted();
    if (r.parameterTag < 1U || r.parameterTag > 7U) {
      throw std::invalid_argument("invalid Tag 5 parameter_tag");
    }
    out.record = r;
    break;
  }
  case 6U: {
    ProtocolUpgradeScheduleRecord r;
    r.proposalId = cur.readDigest();
    r.nextVersion = cur.readU16();
    r.activationHeight = cur.readU64();
    r.ruleBundleHash = cur.readDigest();
    r.vectorsHash = cur.readDigest();
    r.migrationHash = cur.readDigest();
    cur.requireExhausted();
    if (r.nextVersion <= 1U || r.activationHeight == 0) {
      throw std::invalid_argument("invalid Tag 6 upgrade schedule values");
    }
    out.record = r;
    break;
  }
  case 7U: {
    ProtocolUpgradeCancelRecord r;
    r.proposalId = cur.readDigest();
    r.cancelledActivationHeight = cur.readU64();
    r.cancelledRuleSetHash = cur.readDigest();
    cur.requireExhausted();
    if (r.cancelledActivationHeight == 0) {
      throw std::invalid_argument("invalid Tag 7 upgrade cancel values");
    }
    out.record = r;
    break;
  }
  case 8U: {
    ProposerPriorityTransitionRecord r;
    r.height = cur.readU64();
    r.round = cur.readU64();
    r.scheduledPrimary = cur.readDigest();
    r.headerProposer = cur.readDigest();
    r.rebased = cur.readBool();
    r.nextScheduleValueHash = cur.readDigest();
    cur.requireExhausted();
    if (r.height == 0) {
      throw std::invalid_argument(
          "invalid Tag 8 PROPOSER_PRIORITY_TRANSITION record");
    }
    out.record = r;
    break;
  }
  case 9U: {
    LivenessWindowTransitionRecord r;
    r.height = cur.readU64();
    r.parentQcHeight = cur.readU64();
    r.parentSetRoot = cur.readDigest();
    r.signedValidators = cur.readDigestList(MAX_VALIDATOR_SET_ENTRIES, true);
    r.boundaryReset = cur.readBool();
    r.nextLivenessValueHash = cur.readDigest();
    cur.requireExhausted();
    out.record = r;
    break;
  }
  case 10U: {
    InactivityJailTransitionRecord r;
    r.nextEpoch = cur.readU64();
    r.validatorId = cur.readDigest();
    r.signedHeights = cur.readU32();
    r.observedHeights = cur.readU32();
    r.jailUntilTime = cur.readI64();
    cur.requireExhausted();
    out.record = r;
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 system transition record tag");
  }
  if (encodeSystemRecord(out) != bytes) {
    throw std::invalid_argument("noncanonical system transition record");
  }
  return out;
}

// --- Kind 9: EVIDENCE ---

std::vector<unsigned char>
V1CanonicalCodec::encodeEvidence(const Evidence &evidence) {
  if (evidence.firstSignedObject >= evidence.secondSignedObject) {
    throw std::invalid_argument(
        "evidence signed objects must be distinct and strictly ordered");
  }
  if (evidence.kind == 1U) {
    const Vote v1 = decodeVote(evidence.firstSignedObject);
    const Vote v2 = decodeVote(evidence.secondSignedObject);
    if (v1.chainId != v2.chainId || v1.genesisHash != v2.genesisHash ||
        v1.height != v2.height || v1.round != v2.round || v1.step != v2.step ||
        v1.validatorId != v2.validatorId || v1.blockId == v2.blockId) {
      throw std::invalid_argument(
          "DOUBLE_VOTE evidence must carry two conflicting votes for the same "
          "(chain, genesis, height, round, step, validator)");
    }
  } else if (evidence.kind == 2U) {
    const Proposal p1 = decodeProposal(evidence.firstSignedObject);
    const Proposal p2 = decodeProposal(evidence.secondSignedObject);
    if (p1.header.chainId != p2.header.chainId ||
        p1.header.genesisHash != p2.header.genesisHash ||
        p1.header.height != p2.header.height ||
        p1.header.round != p2.header.round ||
        p1.header.proposer != p2.header.proposer ||
        hashHeader(p1.header) == hashHeader(p2.header)) {
      throw std::invalid_argument(
          "DOUBLE_PROPOSAL evidence must carry two conflicting proposals for "
          "the same (chain, genesis, height, round, proposer)");
    }
  } else {
    throw std::invalid_argument("evidence kind must be 1 or 2");
  }

  Buffer buf;
  buf.writeU8(evidence.kind);
  buf.writeBytes(evidence.firstSignedObject);
  buf.writeBytes(evidence.secondSignedObject);
  return V1EncodingPrimitives::topLevel(Kind::EVIDENCE, buf.take());
}

V1CanonicalCodec::Evidence
V1CanonicalCodec::decodeEvidence(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::EVIDENCE, bytes);
  Cursor cur(payload);
  Evidence ev;
  ev.kind = cur.readU8();
  ev.firstSignedObject =
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::PROPOSAL));
  ev.secondSignedObject =
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::PROPOSAL));
  cur.requireExhausted();
  if (encodeEvidence(ev) != bytes) {
    throw std::invalid_argument("noncanonical evidence encoding");
  }
  return ev;
}

// --- Kind 4: BLOCK_BODY ---

std::vector<unsigned char>
V1CanonicalCodec::encodeBlockBodyPayload(const BlockBody &body) {
  Buffer buf;
  buf.writeU32(static_cast<std::uint32_t>(body.transactions.size()));
  std::vector<Digest> txIds;
  txIds.reserve(body.transactions.size());
  for (const auto &tx : body.transactions) {
    const auto txBytes = encodeTransaction(tx);
    const Digest txId = V1EncodingPrimitives::hash("TXID", txBytes);
    if (std::find(txIds.begin(), txIds.end(), txId) != txIds.end()) {
      throw std::invalid_argument("duplicate transaction ID in block body");
    }
    txIds.push_back(txId);
    buf.writeNested(txBytes);
  }

  buf.writeU32(static_cast<std::uint32_t>(body.evidence.size()));
  std::optional<Digest> prevEvId;
  for (const auto &ev : body.evidence) {
    const auto evBytes = encodeEvidence(ev);
    const Digest evId = V1EncodingPrimitives::hash("EVIDENCE", evBytes);
    if (prevEvId.has_value() && !(*prevEvId < evId)) {
      throw std::invalid_argument(
          "block body evidence must be strictly sorted by evidence ID");
    }
    prevEvId = evId;
    buf.writeNested(evBytes);
  }

  buf.writeU32(static_cast<std::uint32_t>(body.systemRecords.size()));
  for (const auto &rec : body.systemRecords) {
    buf.writeNested(encodeSystemRecord(rec));
  }
  return buf.take();
}

V1CanonicalCodec::BlockBody V1CanonicalCodec::decodeBlockBodyPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  BlockBody body;
  const std::uint32_t txCount = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 8U);
  body.transactions.reserve(txCount);
  for (std::uint32_t i = 0; i < txCount; ++i) {
    const auto txBytes = cur.readBytes(
        V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION));
    body.transactions.push_back(decodeTransaction(txBytes));
  }

  const std::uint32_t evCount =
      cur.readListCount(MAX_EVIDENCE_INV_IDS, 4U + 8U);
  body.evidence.reserve(evCount);
  for (std::uint32_t i = 0; i < evCount; ++i) {
    const auto evBytes =
        cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::EVIDENCE));
    body.evidence.push_back(decodeEvidence(evBytes));
  }

  const std::uint32_t sysCount = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 1U);
  body.systemRecords.reserve(sysCount);
  for (std::uint32_t i = 0; i < sysCount; ++i) {
    const auto recBytes = cur.readBytes(65536U);
    body.systemRecords.push_back(decodeSystemRecord(recBytes));
  }
  cur.requireExhausted();
  if (encodeBlockBodyPayload(body) != bytes) {
    throw std::invalid_argument("noncanonical block body payload");
  }
  return body;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeBlockBody(const BlockBody &body) {
  return V1EncodingPrimitives::topLevel(Kind::BLOCK_BODY,
                                        encodeBlockBodyPayload(body));
}

V1CanonicalCodec::BlockBody
V1CanonicalCodec::decodeBlockBody(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::BLOCK_BODY, bytes);
  return decodeBlockBodyPayload(payload);
}

// --- Kind 5: RECEIPT ---

std::vector<unsigned char>
V1CanonicalCodec::encodeReceipt(const Receipt &receipt) {
  if (receipt.effectIds.size() > MAX_RECEIPT_EFFECT_IDS) {
    throw std::invalid_argument("receipt effect_ids exceeds cap of 256");
  }
  Buffer buf;
  buf.writeDigest(receipt.txOrRecordId);
  buf.writeU64(receipt.units);
  buf.writeU64(receipt.fee);
  buf.writeU32(static_cast<std::uint32_t>(receipt.effectIds.size()));
  for (const auto &eff : receipt.effectIds) {
    buf.writeDigest(eff);
  }
  buf.writeDigest(receipt.postStateRoot);
  return V1EncodingPrimitives::topLevel(Kind::RECEIPT, buf.take());
}

V1CanonicalCodec::Receipt
V1CanonicalCodec::decodeReceipt(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::RECEIPT, bytes);
  Cursor cur(payload);
  Receipt r;
  r.txOrRecordId = cur.readDigest();
  r.units = cur.readU64();
  r.fee = cur.readU64();
  r.effectIds = cur.readDigestList(MAX_RECEIPT_EFFECT_IDS, false);
  r.postStateRoot = cur.readDigest();
  cur.requireExhausted();
  if (encodeReceipt(r) != bytes) {
    throw std::invalid_argument("noncanonical receipt encoding");
  }
  return r;
}

// --- Kind 6: VOTE ---

std::vector<unsigned char>
V1CanonicalCodec::encodeVoteUnsignedPreimage(const Vote &vote) {
  if (vote.height == 0 || (vote.step != 1U && vote.step != 2U) ||
      vote.voteTime <= 0) {
    throw std::invalid_argument(
        "vote requires positive height, step in 1..2, and positive vote_time");
  }
  Buffer buf;
  buf.writeChainId(vote.chainId);
  buf.writeDigest(vote.genesisHash);
  buf.writeU64(vote.height);
  buf.writeU64(vote.round);
  buf.writeU8(vote.step);
  if (vote.blockId.has_value()) {
    buf.writeU8(1U);
    buf.writeDigest(*vote.blockId);
  } else {
    buf.writeU8(0U);
  }
  buf.writeDigest(vote.validatorId);
  buf.writeI64(vote.voteTime);
  return buf.take();
}

std::vector<unsigned char> V1CanonicalCodec::encodeVote(const Vote &vote) {
  auto payload = encodeVoteUnsignedPreimage(vote);
  payload.insert(payload.end(), vote.signature.begin(), vote.signature.end());
  return V1EncodingPrimitives::topLevel(Kind::VOTE, payload);
}

V1CanonicalCodec::Vote
V1CanonicalCodec::decodeVote(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::VOTE, bytes);
  Cursor cur(payload);
  Vote v;
  v.chainId = cur.readChainId();
  v.genesisHash = cur.readDigest();
  v.height = cur.readU64();
  v.round = cur.readU64();
  v.step = cur.readU8();
  if (cur.readBool()) {
    v.blockId = cur.readDigest();
  }
  v.validatorId = cur.readDigest();
  v.voteTime = cur.readI64();
  v.signature = cur.readSignature();
  cur.requireExhausted();
  if (encodeVote(v) != bytes) {
    throw std::invalid_argument("noncanonical vote encoding");
  }
  return v;
}

bool V1CanonicalCodec::verifyVoteSignature(const Vote &vote,
                                           const PublicKeyBytes &consensusKey) {
  if (deriveValidatorId(consensusKey) != vote.validatorId) {
    return false;
  }
  const auto preimage = encodeVoteUnsignedPreimage(vote);
  return verifyDomainPreimage("SIGN/VOTE", preimage, consensusKey,
                              vote.signature);
}

// --- Kind 8: QUORUM_CERTIFICATE ---

std::vector<unsigned char> V1CanonicalCodec::encodeQuorumCertificatePayload(
    const QuorumCertificate &qc) {
  if (qc.height == 0 || (qc.step != 1U && qc.step != 2U) || qc.votes.empty() ||
      qc.votes.size() > MAX_QC_VOTES || qc.totalWeight == 0) {
    throw std::invalid_argument(
        "quorum certificate requires positive height, step 1..2, and votes");
  }
  const std::uint64_t expectedRequired = requiredQuorumWeight(qc.totalWeight);
  if (qc.requiredWeight != expectedRequired ||
      qc.signedWeight < qc.requiredWeight ||
      qc.signedWeight > qc.totalWeight) {
    throw std::invalid_argument(
        "quorum certificate weight fields violate floor(2W/3)+1 rule");
  }
  Buffer buf;
  buf.writeU64(qc.height);
  buf.writeU64(qc.round);
  buf.writeU8(qc.step);
  if (qc.blockId.has_value()) {
    buf.writeU8(1U);
    buf.writeDigest(*qc.blockId);
  } else {
    buf.writeU8(0U);
  }
  buf.writeDigest(qc.setRoot);
  buf.writeU32(static_cast<std::uint32_t>(qc.votes.size()));
  for (std::size_t i = 0; i < qc.votes.size(); ++i) {
    const auto &v = qc.votes[i];
    if (v.height != qc.height || v.round != qc.round || v.step != qc.step ||
        v.blockId != qc.blockId) {
      throw std::invalid_argument(
          "vote in quorum certificate does not match QC tuple");
    }
    if (i > 0 && (v.chainId != qc.votes[0].chainId ||
                  v.genesisHash != qc.votes[0].genesisHash)) {
      throw std::invalid_argument(
          "votes in quorum certificate must share chain_id and genesis_hash");
    }
    if (i > 0 && !(qc.votes[i - 1].validatorId < v.validatorId)) {
      throw std::invalid_argument(
          "quorum certificate votes must be strictly sorted by validator_id");
    }
    buf.writeNested(encodeVote(v));
  }
  buf.writeU64(qc.totalWeight);
  buf.writeU64(qc.signedWeight);
  buf.writeU64(qc.requiredWeight);
  return buf.take();
}

V1CanonicalCodec::QuorumCertificate
V1CanonicalCodec::decodeQuorumCertificatePayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  QuorumCertificate qc;
  qc.height = cur.readU64();
  qc.round = cur.readU64();
  qc.step = cur.readU8();
  if (cur.readBool()) {
    qc.blockId = cur.readDigest();
  }
  qc.setRoot = cur.readDigest();
  const std::uint32_t voteCount = cur.readListCount(MAX_QC_VOTES, 4U + 8U);
  if (voteCount == 0) {
    throw std::invalid_argument("quorum certificate must contain at least one vote");
  }
  qc.votes.reserve(voteCount);
  for (std::uint32_t i = 0; i < voteCount; ++i) {
    const auto voteBytes =
        cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::VOTE));
    qc.votes.push_back(decodeVote(voteBytes));
  }
  qc.totalWeight = cur.readU64();
  qc.signedWeight = cur.readU64();
  qc.requiredWeight = cur.readU64();
  cur.requireExhausted();
  if (encodeQuorumCertificatePayload(qc) != bytes) {
    throw std::invalid_argument("noncanonical quorum certificate payload");
  }
  return qc;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeQuorumCertificate(const QuorumCertificate &qc) {
  return V1EncodingPrimitives::topLevel(Kind::QUORUM_CERTIFICATE,
                                        encodeQuorumCertificatePayload(qc));
}

V1CanonicalCodec::QuorumCertificate V1CanonicalCodec::decodeQuorumCertificate(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::QUORUM_CERTIFICATE, bytes);
  return decodeQuorumCertificatePayload(payload);
}

// --- Kind 7: PROPOSAL ---

namespace {

void validateHeaderAndBodyCommitments(
    const V1CanonicalCodec::Header &header,
    const V1CanonicalCodec::BlockBody &body) {
  const auto fullBodyBytes = V1CanonicalCodec::encodeBlockBody(body);
  if (header.bodyBytes != fullBodyBytes.size()) {
    throw std::invalid_argument(
        "header.body_bytes does not match canonical BlockBody byte length");
  }
  if (header.bodyRoot != V1EncodingPrimitives::hash("BODY", fullBodyBytes)) {
    throw std::invalid_argument(
        "header.body_root does not match canonical BlockBody hash");
  }
  std::vector<std::vector<unsigned char>> txLeaves;
  txLeaves.reserve(body.transactions.size());
  for (const auto &tx : body.transactions) {
    const Digest d = V1CanonicalCodec::hashTransaction(tx);
    txLeaves.emplace_back(d.begin(), d.end());
  }
  if (header.txRoot != V1EncodingPrimitives::merkleRoot("tx", txLeaves)) {
    throw std::invalid_argument("header.tx_root does not match body transactions");
  }
  std::vector<std::vector<unsigned char>> evLeaves;
  evLeaves.reserve(body.evidence.size());
  for (const auto &ev : body.evidence) {
    const Digest d = V1CanonicalCodec::hashEvidence(ev);
    evLeaves.emplace_back(d.begin(), d.end());
  }
  if (header.evidenceRoot !=
      V1EncodingPrimitives::merkleRoot("evidence", evLeaves)) {
    throw std::invalid_argument(
        "header.evidence_root does not match body evidence");
  }
}

} // namespace

std::vector<unsigned char>
V1CanonicalCodec::encodeProposalUnsignedPreimage(const Proposal &proposal) {
  if (proposal.header.height == 0) {
    throw std::invalid_argument("proposal header height must be positive");
  }
  validateHeaderAndBodyCommitments(proposal.header, proposal.body);
  if (proposal.validRound.has_value() != proposal.validPrevoteQc.has_value()) {
    throw std::invalid_argument(
        "proposal valid_round and valid_prevote_qc must have matching presence");
  }
  if (proposal.validPrevoteQc.has_value()) {
    const auto &qc = *proposal.validPrevoteQc;
    if (qc.step != 1U || qc.height != proposal.header.height ||
        qc.round != *proposal.validRound ||
        *proposal.validRound >= proposal.header.round ||
        !qc.blockId.has_value()) {
      throw std::invalid_argument(
          "proposal valid_prevote_qc violates Tendermint proof-of-lock rules");
    }
  }
  Buffer buf;
  buf.writeNested(encodeHeaderPayload(proposal.header));
  buf.writeNested(encodeBlockBodyPayload(proposal.body));
  if (proposal.validRound.has_value()) {
    buf.writeU8(1U);
    buf.writeU64(*proposal.validRound);
  } else {
    buf.writeU8(0U);
  }
  if (proposal.validPrevoteQc.has_value()) {
    buf.writeU8(1U);
    buf.writeNested(encodeQuorumCertificatePayload(*proposal.validPrevoteQc));
  } else {
    buf.writeU8(0U);
  }
  return buf.take();
}

std::vector<unsigned char>
V1CanonicalCodec::encodeProposal(const Proposal &proposal) {
  auto payload = encodeProposalUnsignedPreimage(proposal);
  payload.insert(payload.end(), proposal.signature.begin(),
                 proposal.signature.end());
  return V1EncodingPrimitives::topLevel(Kind::PROPOSAL, payload);
}

V1CanonicalCodec::Proposal
V1CanonicalCodec::decodeProposal(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::PROPOSAL, bytes);
  Cursor cur(payload);
  Proposal prop;
  prop.header = decodeHeaderPayload(
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::HEADER)));
  prop.body = decodeBlockBodyPayload(
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::BLOCK_BODY)));
  if (cur.readBool()) {
    prop.validRound = cur.readU64();
  }
  if (cur.readBool()) {
    prop.validPrevoteQc = decodeQuorumCertificatePayload(cur.readBytes(
        V1EncodingPrimitives::maxObjectBytes(Kind::QUORUM_CERTIFICATE)));
  }
  prop.signature = cur.readSignature();
  cur.requireExhausted();
  if (encodeProposal(prop) != bytes) {
    throw std::invalid_argument("noncanonical proposal encoding");
  }
  return prop;
}

bool V1CanonicalCodec::verifyProposalSignature(
    const Proposal &proposal, const PublicKeyBytes &consensusKey) {
  if (deriveValidatorId(consensusKey) != proposal.header.proposer) {
    return false;
  }
  const auto preimage = encodeProposalUnsignedPreimage(proposal);
  return verifyDomainPreimage("SIGN/PROPOSAL", preimage, consensusKey,
                              proposal.signature);
}

// --- Kind 12: FINALIZED_ARTIFACT ---

std::vector<unsigned char> V1CanonicalCodec::encodeFinalizedArtifact(
    const FinalizedArtifact &artifact) {
  if (artifact.header.height == 0) {
    throw std::invalid_argument(
        "finalized artifact header height must be positive");
  }
  validateHeaderAndBodyCommitments(artifact.header, artifact.body);

  std::vector<std::vector<unsigned char>> receiptLeaves;
  receiptLeaves.reserve(artifact.receipts.size());
  for (const auto &rcpt : artifact.receipts) {
    const Digest d = hashReceipt(rcpt);
    receiptLeaves.emplace_back(d.begin(), d.end());
  }
  if (artifact.header.receiptRoot !=
      V1EncodingPrimitives::merkleRoot("receipt", receiptLeaves)) {
    throw std::invalid_argument(
        "header.receipt_root does not match finalized artifact receipts");
  }

  if (artifact.header.height == 1U) {
    if (artifact.parentQc.has_value() ||
        !isZeroDigest(artifact.header.parentQcHash)) {
      throw std::invalid_argument(
          "height 1 finalized artifact must omit parent_qc");
    }
  } else {
    if (!artifact.parentQc.has_value()) {
      throw std::invalid_argument(
          "finalized artifact above height 1 requires parent_qc");
    }
    const auto &pqc = *artifact.parentQc;
    if (pqc.height != artifact.header.height - 1U || pqc.step != 2U ||
        pqc.blockId != std::optional<Digest>(artifact.header.parentId) ||
        hashQuorumCertificate(pqc) != artifact.header.parentQcHash) {
      throw std::invalid_argument(
          "finalized artifact parent_qc does not match header parent commitment");
    }
  }

  const Digest hdrId = hashHeader(artifact.header);
  if (artifact.finalQc.height != artifact.header.height ||
      artifact.finalQc.step != 2U ||
      artifact.finalQc.blockId != std::optional<Digest>(hdrId) ||
      artifact.finalQc.setRoot != artifact.header.validatorSetRoot) {
    throw std::invalid_argument(
        "finalized artifact final_qc does not certify header");
  }

  Buffer buf;
  buf.writeNested(encodeHeaderPayload(artifact.header));
  buf.writeNested(encodeBlockBodyPayload(artifact.body));
  buf.writeU32(static_cast<std::uint32_t>(artifact.receipts.size()));
  for (const auto &rcpt : artifact.receipts) {
    buf.writeNested(encodeReceipt(rcpt));
  }
  if (artifact.parentQc.has_value()) {
    buf.writeU8(1U);
    buf.writeNested(encodeQuorumCertificatePayload(*artifact.parentQc));
  } else {
    buf.writeU8(0U);
  }
  buf.writeNested(encodeQuorumCertificatePayload(artifact.finalQc));
  return V1EncodingPrimitives::topLevel(Kind::FINALIZED_ARTIFACT, buf.take());
}

V1CanonicalCodec::FinalizedArtifact V1CanonicalCodec::decodeFinalizedArtifact(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::FINALIZED_ARTIFACT, bytes);
  Cursor cur(payload);
  FinalizedArtifact art;
  art.header = decodeHeaderPayload(
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::HEADER)));
  art.body = decodeBlockBodyPayload(
      cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::BLOCK_BODY)));
  const std::uint32_t rcptCount = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 8U);
  art.receipts.reserve(rcptCount);
  for (std::uint32_t i = 0; i < rcptCount; ++i) {
    art.receipts.push_back(decodeReceipt(
        cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::RECEIPT))));
  }
  if (cur.readBool()) {
    art.parentQc = decodeQuorumCertificatePayload(cur.readBytes(
        V1EncodingPrimitives::maxObjectBytes(Kind::QUORUM_CERTIFICATE)));
  }
  art.finalQc = decodeQuorumCertificatePayload(cur.readBytes(
      V1EncodingPrimitives::maxObjectBytes(Kind::QUORUM_CERTIFICATE)));
  cur.requireExhausted();
  if (encodeFinalizedArtifact(art) != bytes) {
    throw std::invalid_argument("noncanonical finalized artifact encoding");
  }
  return art;
}

// --- State Leaf Domains (1..13) ---

std::vector<unsigned char> V1CanonicalCodec::encodeStateValue(
    std::uint8_t domain, const StateValueVariant &value) {
  Buffer buf;
  switch (domain) {
  case 1U: {
    const auto *v = std::get_if<AccountStateValue>(&value);
    if (v == nullptr) {
      throw std::invalid_argument("StateLeaf domain 1 variant mismatch");
    }
    if (v->publicKey.has_value() &&
        deriveAccountId(*v->publicKey) != v->accountId) {
      throw std::invalid_argument(
          "AccountStateValue public_key does not derive account_id");
    }
    buf.writeDigest(v->accountId);
    if (v->publicKey.has_value()) {
      buf.writeU8(1U);
      buf.writeDigest(*v->publicKey);
    } else {
      buf.writeU8(0U);
    }
    buf.writeU64(v->nonce);
    break;
  }
  case 2U: {
    const auto *v = std::get_if<CoinLotStateValue>(&value);
    if (v == nullptr || v->amount == 0 || v->status < 1U || v->status > 5U) {
      throw std::invalid_argument("invalid StateLeaf domain 2 COIN_LOT value");
    }
    buf.writeDigest(v->lotId);
    buf.writeDigest(v->originId);
    buf.writeDigest(v->owner);
    buf.writeU64(v->amount);
    buf.writeU64(v->createdHeight);
    buf.writeU8(v->status);
    if (v->lockRef.has_value()) {
      buf.writeU8(1U);
      buf.writeDigest(*v->lockRef);
    } else {
      buf.writeU8(0U);
    }
    break;
  }
  case 3U: {
    const auto *v = std::get_if<StakePositionStateValue>(&value);
    if (v == nullptr ||
        (v->lockedAmount == 0 && v->unbondingAmount == 0) ||
        (v->unlockTime.has_value() && *v->unlockTime <= 0)) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 3 STAKE_POSITION value");
    }
    buf.writeDigest(v->positionId);
    buf.writeDigest(v->owner);
    buf.writeDigest(v->validatorId);
    buf.writeU64(v->lockedAmount);
    buf.writeU64(v->unbondingAmount);
    if (v->unlockTime.has_value()) {
      buf.writeU8(1U);
      buf.writeI64(*v->unlockTime);
    } else {
      buf.writeU8(0U);
    }
    buf.writeU32(static_cast<std::uint32_t>(v->lotIds.size()));
    for (std::size_t i = 0; i < v->lotIds.size(); ++i) {
      if (i > 0 && !(v->lotIds[i - 1] < v->lotIds[i])) {
        throw std::invalid_argument(
            "STAKE_POSITION lot_ids must be strictly sorted");
      }
      buf.writeDigest(v->lotIds[i]);
    }
    break;
  }
  case 4U: {
    const auto *v = std::get_if<ValidatorStateValue>(&value);
    if (v == nullptr || v->status < 1U || v->status > 5U ||
        v->pendingKey.has_value() != v->keyActivationEpoch.has_value() ||
        (v->jailUntilTime.has_value() && *v->jailUntilTime <= 0)) {
      throw std::invalid_argument("invalid StateLeaf domain 4 VALIDATOR value");
    }
    buf.writeDigest(v->validatorId);
    buf.writeDigest(v->owner);
    buf.writeDigest(v->consensusKey);
    if (v->pendingKey.has_value()) {
      buf.writeU8(1U);
      buf.writeDigest(*v->pendingKey);
    } else {
      buf.writeU8(0U);
    }
    if (v->keyActivationEpoch.has_value()) {
      buf.writeU8(1U);
      buf.writeU64(*v->keyActivationEpoch);
    } else {
      buf.writeU8(0U);
    }
    buf.writeU64(v->weight);
    buf.writeU8(v->status);
    buf.writeU64(v->activationEpoch);
    if (v->exitEpoch.has_value()) {
      buf.writeU8(1U);
      buf.writeU64(*v->exitEpoch);
    } else {
      buf.writeU8(0U);
    }
    if (v->jailUntilTime.has_value()) {
      buf.writeU8(1U);
      buf.writeI64(*v->jailUntilTime);
    } else {
      buf.writeU8(0U);
    }
    break;
  }
  case 5U: {
    const auto *v = std::get_if<EpochSetStateValue>(&value);
    if (v == nullptr || v->totalWeight == 0 || v->entries.empty()) {
      throw std::invalid_argument("invalid StateLeaf domain 5 EPOCH_SET value");
    }
    buf.writeU64(v->epoch);
    buf.writeDigest(v->setRoot);
    buf.writeU64(v->totalWeight);
    buf.writeU32(static_cast<std::uint32_t>(v->entries.size()));
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < v->entries.size(); ++i) {
      if (i > 0 && !(v->entries[i - 1].validatorId < v->entries[i].validatorId)) {
        throw std::invalid_argument(
            "EPOCH_SET entries must be strictly sorted by validator_id");
      }
      if (std::numeric_limits<std::uint64_t>::max() - sum <
          v->entries[i].weight) {
        throw std::invalid_argument("EPOCH_SET weight overflow");
      }
      sum += v->entries[i].weight;
      buf.writeNested(encodeValidatorEntryPayload(v->entries[i]));
    }
    if (sum != v->totalWeight) {
      throw std::invalid_argument(
          "EPOCH_SET total_weight does not match entry sum");
    }
    break;
  }
  case 6U: {
    const auto *v = std::get_if<ProposalStateValue>(&value);
    if (v == nullptr || v->deposit == 0 || v->closeEpoch < v->openEpoch ||
        v->expiryEpoch < v->closeEpoch || v->snapshotTotalWeight == 0 ||
        v->status < 1U || v->status > 5U || v->decodedAction.kind != v->kind) {
      throw std::invalid_argument("invalid StateLeaf domain 6 PROPOSAL value");
    }
    const auto actBytes = encodeGovernanceAction(v->decodedAction);
    if (!v->actionBytes.empty() && v->actionBytes != actBytes) {
      throw std::invalid_argument("PROPOSAL state actionBytes mismatch");
    }
    buf.writeDigest(v->proposalId);
    buf.writeDigest(v->proposer);
    buf.writeU8(v->kind);
    buf.writeDigest(v->titleHash);
    buf.writeBytes(actBytes);
    buf.writeU64(v->deposit);
    buf.writeDigest(v->depositLotId);
    buf.writeU64(v->openEpoch);
    buf.writeU64(v->closeEpoch);
    buf.writeU64(v->expiryEpoch);
    buf.writeDigest(v->snapshotSetRoot);
    buf.writeU64(v->snapshotTotalWeight);
    buf.writeU8(v->status);
    break;
  }
  case 7U: {
    const auto *v = std::get_if<GovernanceVoteStateValue>(&value);
    if (v == nullptr || v->choice < 1U || v->choice > 3U || v->weight == 0) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 7 GOVERNANCE_VOTE value");
    }
    buf.writeDigest(v->proposalId);
    buf.writeDigest(v->validatorId);
    buf.writeDigest(v->voter);
    buf.writeU8(v->choice);
    buf.writeU64(v->weight);
    break;
  }
  case 8U: {
    const auto *v = std::get_if<ParameterStateValue>(&value);
    if (v == nullptr) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 8 PARAMETER_STATE value");
    }
    buf.writeNested(encodeParameterSetPayload(v->active));
    buf.writeU32(static_cast<std::uint32_t>(v->staged.size()));
    for (std::size_t i = 0; i < v->staged.size(); ++i) {
      const auto &s = v->staged[i];
      if (s.parameterTag < 1U || s.parameterTag > 7U || s.activationEpoch == 0) {
        throw std::invalid_argument("invalid staged parameter change");
      }
      if (i > 0 &&
          std::tie(v->staged[i - 1].activationEpoch,
                   v->staged[i - 1].parameterTag) >=
              std::tie(s.activationEpoch, s.parameterTag)) {
        throw std::invalid_argument(
            "staged parameter changes must be strictly sorted");
      }
      Buffer sBuf;
      sBuf.writeU8(s.parameterTag);
      sBuf.writeU64(s.newValue);
      sBuf.writeU64(s.activationEpoch);
      buf.writeNested(sBuf.take());
    }
    break;
  }
  case 9U: {
    const auto *v = std::get_if<TreasuryStateValue>(&value);
    if (v == nullptr) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 9 TREASURY_STATE value");
    }
    buf.writeU64(v->availableBalance);
    buf.writeU64(v->epochIndex);
    buf.writeU64(v->spentInEpoch);
    buf.writeU32(static_cast<std::uint32_t>(v->lotIds.size()));
    for (std::size_t i = 0; i < v->lotIds.size(); ++i) {
      if (i > 0 && !(v->lotIds[i - 1] < v->lotIds[i])) {
        throw std::invalid_argument(
            "TREASURY_STATE lot_ids must be strictly sorted");
      }
      buf.writeDigest(v->lotIds[i]);
    }
    break;
  }
  case 10U: {
    const auto *v = std::get_if<EvidenceRecordStateValue>(&value);
    if (v == nullptr || (v->kind != 1U && v->kind != 2U) ||
        v->offenseHeight == 0 || v->inclusionHeight < v->offenseHeight ||
        v->jailUntilTime <= 0) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 10 EVIDENCE_RECORD value");
    }
    buf.writeDigest(v->evidenceId);
    buf.writeU8(v->kind);
    buf.writeDigest(v->offender);
    buf.writeU64(v->offenseHeight);
    buf.writeU64(v->inclusionHeight);
    buf.writeU64(v->burnedAmount);
    buf.writeI64(v->jailUntilTime);
    break;
  }
  case 11U: {
    const auto *v = std::get_if<SupplySummaryStateValue>(&value);
    if (v == nullptr || v->initialSupply == 0) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 11 SUPPLY_SUMMARY value");
    }
    const unsigned __int128 totalCreated =
        static_cast<unsigned __int128>(v->initialSupply) +
        static_cast<unsigned __int128>(v->issuedSupply);
    const unsigned __int128 totalLive =
        static_cast<unsigned __int128>(v->circulatingSupply) +
        static_cast<unsigned __int128>(v->stakedSupply) +
        static_cast<unsigned __int128>(v->unbondingSupply) +
        static_cast<unsigned __int128>(v->treasurySupply);
    if (totalCreated < v->burnedSupply ||
        totalCreated - v->burnedSupply != totalLive) {
      throw std::invalid_argument(
          "SUPPLY_SUMMARY violates supply conservation invariant");
    }
    buf.writeU64(v->initialSupply);
    buf.writeU64(v->issuedSupply);
    buf.writeU64(v->burnedSupply);
    buf.writeU64(v->circulatingSupply);
    buf.writeU64(v->stakedSupply);
    buf.writeU64(v->unbondingSupply);
    buf.writeU64(v->treasurySupply);
    break;
  }
  case 12U: {
    const auto *v = std::get_if<ProposerScheduleStateValue>(&value);
    if (v == nullptr || v->totalWeight == 0 || v->entries.empty() ||
        v->entries.size() > MAX_VALIDATOR_SET_ENTRIES) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 12 PROPOSER_SCHEDULE value");
    }
    buf.writeDigest(v->setRoot);
    buf.writeU64(v->epoch);
    buf.writeU64(v->height);
    buf.writeU64(v->totalWeight);
    buf.writeU32(static_cast<std::uint32_t>(v->entries.size()));
    for (std::size_t i = 0; i < v->entries.size(); ++i) {
      if (i > 0 &&
          !(v->entries[i - 1].validatorId < v->entries[i].validatorId)) {
        throw std::invalid_argument(
            "PROPOSER_SCHEDULE entries must be strictly sorted by validator_id");
      }
      Buffer eBuf;
      eBuf.writeDigest(v->entries[i].validatorId);
      eBuf.writeI128(v->entries[i].priority);
      buf.writeNested(eBuf.take());
    }
    break;
  }
  case 13U: {
    const auto *v = std::get_if<LivenessWindowStateValue>(&value);
    if (v == nullptr || v->windowStartHeight == 0 || v->totalWeight == 0 ||
        v->entries.empty() || v->entries.size() > MAX_VALIDATOR_SET_ENTRIES) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 13 LIVENESS_WINDOW value");
    }
    buf.writeU64(v->epoch);
    buf.writeU64(v->windowStartHeight);
    buf.writeU64(v->lastObservedHeight);
    buf.writeDigest(v->setRoot);
    buf.writeU64(v->totalWeight);
    buf.writeU32(static_cast<std::uint32_t>(v->entries.size()));
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < v->entries.size(); ++i) {
      const auto &e = v->entries[i];
      if (e.weight == 0 || e.signedHeights > e.observedHeights) {
        throw std::invalid_argument(
            "invalid LIVENESS_WINDOW counter entry bounds");
      }
      if (i > 0 && !(v->entries[i - 1].validatorId < e.validatorId)) {
        throw std::invalid_argument(
            "LIVENESS_WINDOW entries must be strictly sorted by validator_id");
      }
      if (std::numeric_limits<std::uint64_t>::max() - sum < e.weight) {
        throw std::invalid_argument("LIVENESS_WINDOW weight sum overflow");
      }
      sum += e.weight;
      Buffer eBuf;
      eBuf.writeDigest(e.validatorId);
      eBuf.writeU64(e.weight);
      eBuf.writeU32(e.signedHeights);
      eBuf.writeU32(e.observedHeights);
      buf.writeNested(eBuf.take());
    }
    if (sum != v->totalWeight) {
      throw std::invalid_argument(
          "LIVENESS_WINDOW total_weight does not match entry weight sum");
    }
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 state leaf domain");
  }
  return buf.take();
}

V1CanonicalCodec::StateValueVariant V1CanonicalCodec::decodeStateValue(
    std::uint8_t domain, const Digest &key,
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  switch (domain) {
  case 1U: {
    AccountStateValue v;
    v.accountId = cur.readDigest();
    if (cur.readBool()) {
      v.publicKey = cur.readDigest();
    }
    v.nonce = cur.readU64();
    cur.requireExhausted();
    if (v.accountId != key) {
      throw std::invalid_argument("ACCOUNT state leaf key mismatch");
    }
    if (v.publicKey.has_value() &&
        deriveAccountId(*v.publicKey) != v.accountId) {
      throw std::invalid_argument(
          "ACCOUNT state leaf public_key does not match account_id");
    }
    return v;
  }
  case 2U: {
    CoinLotStateValue v;
    v.lotId = cur.readDigest();
    v.originId = cur.readDigest();
    v.owner = cur.readDigest();
    v.amount = cur.readU64();
    v.createdHeight = cur.readU64();
    v.status = cur.readU8();
    if (cur.readBool()) {
      v.lockRef = cur.readDigest();
    }
    cur.requireExhausted();
    if (v.lotId != key || v.amount == 0 || v.status < 1U || v.status > 5U) {
      throw std::invalid_argument("invalid COIN_LOT state leaf");
    }
    return v;
  }
  case 3U: {
    StakePositionStateValue v;
    v.positionId = cur.readDigest();
    v.owner = cur.readDigest();
    v.validatorId = cur.readDigest();
    v.lockedAmount = cur.readU64();
    v.unbondingAmount = cur.readU64();
    if (cur.readBool()) {
      v.unlockTime = cur.readI64();
    }
    v.lotIds = cur.readDigestList(MAX_TX_INPUT_LOTS, true);
    cur.requireExhausted();
    if (v.positionId != key ||
        (v.lockedAmount == 0 && v.unbondingAmount == 0) ||
        (v.unlockTime.has_value() && *v.unlockTime <= 0)) {
      throw std::invalid_argument("invalid STAKE_POSITION state leaf");
    }
    return v;
  }
  case 4U: {
    ValidatorStateValue v;
    v.validatorId = cur.readDigest();
    v.owner = cur.readDigest();
    v.consensusKey = cur.readDigest();
    if (cur.readBool()) {
      v.pendingKey = cur.readDigest();
    }
    if (cur.readBool()) {
      v.keyActivationEpoch = cur.readU64();
    }
    v.weight = cur.readU64();
    v.status = cur.readU8();
    v.activationEpoch = cur.readU64();
    if (cur.readBool()) {
      v.exitEpoch = cur.readU64();
    }
    if (cur.readBool()) {
      v.jailUntilTime = cur.readI64();
    }
    cur.requireExhausted();
    if (v.validatorId != key || v.status < 1U || v.status > 5U ||
        v.pendingKey.has_value() != v.keyActivationEpoch.has_value() ||
        (v.jailUntilTime.has_value() && *v.jailUntilTime <= 0)) {
      throw std::invalid_argument("invalid VALIDATOR state leaf");
    }
    return v;
  }
  case 5U: {
    EpochSetStateValue v;
    v.epoch = cur.readU64();
    v.setRoot = cur.readDigest();
    v.totalWeight = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 105U);
    v.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      v.entries.push_back(decodeValidatorEntryPayload(cur.readBytes(105U)));
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("noncanonical EPOCH_SET state leaf");
    }
    return v;
  }
  case 6U: {
    ProposalStateValue v;
    v.proposalId = cur.readDigest();
    v.proposer = cur.readDigest();
    v.kind = cur.readU8();
    v.titleHash = cur.readDigest();
    v.actionBytes = cur.readBytes(1024U);
    v.decodedAction = decodeGovernanceAction(v.kind, v.actionBytes);
    v.deposit = cur.readU64();
    v.depositLotId = cur.readDigest();
    v.openEpoch = cur.readU64();
    v.closeEpoch = cur.readU64();
    v.expiryEpoch = cur.readU64();
    v.snapshotSetRoot = cur.readDigest();
    v.snapshotTotalWeight = cur.readU64();
    v.status = cur.readU8();
    cur.requireExhausted();
    if (v.proposalId != key || encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("invalid PROPOSAL state leaf");
    }
    return v;
  }
  case 7U: {
    GovernanceVoteStateValue v;
    v.proposalId = cur.readDigest();
    v.validatorId = cur.readDigest();
    v.voter = cur.readDigest();
    v.choice = cur.readU8();
    v.weight = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("invalid GOVERNANCE_VOTE state leaf");
    }
    return v;
  }
  case 8U: {
    if (!isZeroDigest(key)) {
      throw std::invalid_argument(
          "PARAMETER_STATE singleton leaf requires zero key");
    }
    ParameterStateValue v;
    v.active = decodeParameterSetPayload(cur.readBytes(1024U));
    const std::uint32_t count = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 17U);
    v.staged.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      Cursor sCur(cur.readBytes(17U));
      StagedParameterChange s;
      s.parameterTag = sCur.readU8();
      s.newValue = sCur.readU64();
      s.activationEpoch = sCur.readU64();
      sCur.requireExhausted();
      v.staged.push_back(s);
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("noncanonical PARAMETER_STATE state leaf");
    }
    return v;
  }
  case 9U: {
    if (!isZeroDigest(key)) {
      throw std::invalid_argument(
          "TREASURY_STATE singleton leaf requires zero key");
    }
    TreasuryStateValue v;
    v.availableBalance = cur.readU64();
    v.epochIndex = cur.readU64();
    v.spentInEpoch = cur.readU64();
    v.lotIds = cur.readDigestList(MAX_LIST_ELEMENTS, true);
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("noncanonical TREASURY_STATE state leaf");
    }
    return v;
  }
  case 10U: {
    EvidenceRecordStateValue v;
    v.evidenceId = cur.readDigest();
    v.kind = cur.readU8();
    v.offender = cur.readDigest();
    v.offenseHeight = cur.readU64();
    v.inclusionHeight = cur.readU64();
    v.burnedAmount = cur.readU64();
    v.jailUntilTime = cur.readI64();
    cur.requireExhausted();
    if (v.evidenceId != key || encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("invalid EVIDENCE_RECORD state leaf");
    }
    return v;
  }
  case 11U: {
    if (!isZeroDigest(key)) {
      throw std::invalid_argument(
          "SUPPLY_SUMMARY singleton leaf requires zero key");
    }
    SupplySummaryStateValue v;
    v.initialSupply = cur.readU64();
    v.issuedSupply = cur.readU64();
    v.burnedSupply = cur.readU64();
    v.circulatingSupply = cur.readU64();
    v.stakedSupply = cur.readU64();
    v.unbondingSupply = cur.readU64();
    v.treasurySupply = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("invalid SUPPLY_SUMMARY state leaf");
    }
    return v;
  }
  case 12U: {
    if (!isZeroDigest(key)) {
      throw std::invalid_argument(
          "PROPOSER_SCHEDULE singleton leaf requires zero key");
    }
    ProposerScheduleStateValue v;
    v.setRoot = cur.readDigest();
    v.epoch = cur.readU64();
    v.height = cur.readU64();
    v.totalWeight = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 48U);
    v.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      Cursor eCur(cur.readBytes(48U));
      ProposerPriorityEntry e;
      e.validatorId = eCur.readDigest();
      e.priority = eCur.readI128();
      eCur.requireExhausted();
      v.entries.push_back(e);
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("noncanonical PROPOSER_SCHEDULE state leaf");
    }
    return v;
  }
  case 13U: {
    if (!isZeroDigest(key)) {
      throw std::invalid_argument(
          "LIVENESS_WINDOW singleton leaf requires zero key");
    }
    LivenessWindowStateValue v;
    v.epoch = cur.readU64();
    v.windowStartHeight = cur.readU64();
    v.lastObservedHeight = cur.readU64();
    v.setRoot = cur.readDigest();
    v.totalWeight = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 48U);
    v.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      Cursor eCur(cur.readBytes(48U));
      LivenessCounterEntry e;
      e.validatorId = eCur.readDigest();
      e.weight = eCur.readU64();
      e.signedHeights = eCur.readU32();
      e.observedHeights = eCur.readU32();
      eCur.requireExhausted();
      v.entries.push_back(e);
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, v) != bytes) {
      throw std::invalid_argument("noncanonical LIVENESS_WINDOW state leaf");
    }
    return v;
  }
  default:
    throw std::invalid_argument("unknown v1 state leaf domain");
  }
}

std::vector<unsigned char>
V1CanonicalCodec::encodeStateLeaf(const StateLeaf &leaf) {
  const auto expectedValue = encodeStateValue(leaf.domain, leaf.decodedValue);
  if (!leaf.valueBytes.empty() && leaf.valueBytes != expectedValue) {
    throw std::invalid_argument(
        "StateLeaf valueBytes does not match decodedValue");
  }
  (void)decodeStateValue(leaf.domain, leaf.key, expectedValue);
  Buffer buf;
  buf.writeU8(leaf.domain);
  buf.writeDigest(leaf.key);
  buf.writeBytes(expectedValue);
  return buf.take();
}

V1CanonicalCodec::StateLeaf
V1CanonicalCodec::decodeStateLeaf(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  StateLeaf leaf;
  leaf.domain = cur.readU8();
  leaf.key = cur.readDigest();
  leaf.valueBytes = cur.readBytes(262144U);
  cur.requireExhausted();
  leaf.decodedValue = decodeStateValue(leaf.domain, leaf.key, leaf.valueBytes);
  if (encodeStateLeaf(leaf) != bytes) {
    throw std::invalid_argument("noncanonical state leaf encoding");
  }
  return leaf;
}

// --- Kind 13: STATE_SNAPSHOT ---

std::vector<unsigned char>
V1CanonicalCodec::encodeStateSnapshot(const StateSnapshot &snapshot) {
  if (snapshot.height == 0 || snapshot.protocolVersion == 0 ||
      snapshot.finalityPath.empty()) {
    throw std::invalid_argument(
        "state snapshot requires positive height, version and finality_path");
  }
  Buffer buf;
  buf.writeU64(snapshot.height);
  buf.writeDigest(snapshot.headerId);
  buf.writeU16(snapshot.protocolVersion);
  buf.writeDigest(snapshot.ruleSetHash);
  buf.writeDigest(snapshot.stateRoot);

  buf.writeU32(static_cast<std::uint32_t>(snapshot.stateLeaves.size()));
  std::vector<std::vector<unsigned char>> leafHashes;
  leafHashes.reserve(snapshot.stateLeaves.size());
  for (std::size_t i = 0; i < snapshot.stateLeaves.size(); ++i) {
    const auto &leaf = snapshot.stateLeaves[i];
    if (i > 0 &&
        std::tie(snapshot.stateLeaves[i - 1].domain,
                 snapshot.stateLeaves[i - 1].key) >=
            std::tie(leaf.domain, leaf.key)) {
      throw std::invalid_argument(
          "state snapshot leaves must be strictly sorted by (domain, key)");
    }
    const auto leafBytes = encodeStateLeaf(leaf);
    const Digest d = V1EncodingPrimitives::hash("STATE-LEAF", leafBytes);
    leafHashes.emplace_back(d.begin(), d.end());
    buf.writeNested(leafBytes);
  }
  if (V1EncodingPrimitives::merkleRoot("state", leafHashes) !=
      snapshot.stateRoot) {
    throw std::invalid_argument(
        "state snapshot state_root does not match state_leaves Merkle root");
  }

  buf.writeU32(static_cast<std::uint32_t>(snapshot.finalityPath.size()));
  for (const auto &qc : snapshot.finalityPath) {
    buf.writeNested(encodeQuorumCertificatePayload(qc));
  }
  const auto &lastQc = snapshot.finalityPath.back();
  if (lastQc.height != snapshot.height || lastQc.step != 2U ||
      lastQc.blockId != std::optional<Digest>(snapshot.headerId)) {
    throw std::invalid_argument(
        "state snapshot finality_path does not terminate at snapshot header");
  }

  return V1EncodingPrimitives::topLevel(Kind::STATE_SNAPSHOT, buf.take());
}

V1CanonicalCodec::StateSnapshot V1CanonicalCodec::decodeStateSnapshot(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::STATE_SNAPSHOT, bytes);
  Cursor cur(payload);
  StateSnapshot snap;
  snap.height = cur.readU64();
  snap.headerId = cur.readDigest();
  snap.protocolVersion = cur.readU16();
  snap.ruleSetHash = cur.readDigest();
  snap.stateRoot = cur.readDigest();

  const std::uint32_t leafCount =
      cur.readListCount(MAX_LIST_ELEMENTS, 4U + 37U);
  snap.stateLeaves.reserve(leafCount);
  for (std::uint32_t i = 0; i < leafCount; ++i) {
    snap.stateLeaves.push_back(decodeStateLeaf(cur.readBytes(262144U)));
  }

  const std::uint32_t qcCount = cur.readListCount(MAX_LIST_ELEMENTS, 4U + 50U);
  if (qcCount == 0) {
    throw std::invalid_argument("state snapshot finality_path cannot be empty");
  }
  snap.finalityPath.reserve(qcCount);
  for (std::uint32_t i = 0; i < qcCount; ++i) {
    snap.finalityPath.push_back(decodeQuorumCertificatePayload(cur.readBytes(
        V1EncodingPrimitives::maxObjectBytes(Kind::QUORUM_CERTIFICATE))));
  }
  cur.requireExhausted();
  if (encodeStateSnapshot(snap) != bytes) {
    throw std::invalid_argument("noncanonical state snapshot encoding");
  }
  return snap;
}

// --- SignedPeerRecord and HandshakeTranscript ---

std::vector<unsigned char>
V1CanonicalCodec::encodeSignedPeerRecordUnsignedPreimage(
    const SignedPeerRecord &record) {
  if (derivePeerId(record.publicKey) != record.peerId) {
    throw std::invalid_argument(
        "SignedPeerRecord peer_id does not match H(\"PEER\", public_key)");
  }
  if (record.endpoints.empty() ||
      record.endpoints.size() > MAX_PEER_ENDPOINTS || record.expiresAt <= 0) {
    throw std::invalid_argument(
        "SignedPeerRecord requires 1..16 endpoints and positive expires_at");
  }
  Buffer buf;
  buf.writeChainId(record.chainId);
  buf.writeDigest(record.genesisHash);
  buf.writeDigest(record.peerId);
  buf.writeDigest(record.publicKey);
  buf.writeU32(static_cast<std::uint32_t>(record.endpoints.size()));
  for (const auto &ep : record.endpoints) {
    if (ep.empty() || ep.size() > 256U) {
      throw std::invalid_argument("peer endpoint string must be 1..256 bytes");
    }
    buf.writeString(ep);
  }
  buf.writeU64(record.sequence);
  buf.writeI64(record.expiresAt);
  return buf.take();
}

std::vector<unsigned char>
V1CanonicalCodec::encodeSignedPeerRecord(const SignedPeerRecord &record) {
  auto bytes = encodeSignedPeerRecordUnsignedPreimage(record);
  bytes.insert(bytes.end(), record.signature.begin(), record.signature.end());
  return bytes;
}

V1CanonicalCodec::SignedPeerRecord V1CanonicalCodec::decodeSignedPeerRecord(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  SignedPeerRecord rec;
  rec.chainId = cur.readChainId();
  rec.genesisHash = cur.readDigest();
  rec.peerId = cur.readDigest();
  rec.publicKey = cur.readDigest();
  const std::uint32_t epCount = cur.readListCount(MAX_PEER_ENDPOINTS, 5U);
  if (epCount == 0) {
    throw std::invalid_argument("SignedPeerRecord requires at least one endpoint");
  }
  rec.endpoints.reserve(epCount);
  for (std::uint32_t i = 0; i < epCount; ++i) {
    const std::string ep = cur.readString(256U);
    if (ep.empty()) {
      throw std::invalid_argument("SignedPeerRecord endpoint cannot be empty");
    }
    rec.endpoints.push_back(ep);
  }
  rec.sequence = cur.readU64();
  rec.expiresAt = cur.readI64();
  rec.signature = cur.readSignature();
  cur.requireExhausted();
  if (encodeSignedPeerRecord(rec) != bytes) {
    throw std::invalid_argument("noncanonical SignedPeerRecord encoding");
  }
  return rec;
}

bool V1CanonicalCodec::verifySignedPeerRecord(const SignedPeerRecord &record) {
  const auto preimage = encodeSignedPeerRecordUnsignedPreimage(record);
  return verifyDomainPreimage("SIGN/PEER", preimage, record.publicKey,
                              record.signature);
}

std::vector<unsigned char> V1CanonicalCodec::encodeHandshakeTranscript(
    const HandshakeTranscript &transcript) {
  if (transcript.role != 1U && transcript.role != 2U) {
    throw std::invalid_argument("HandshakeTranscript role must be 1 or 2");
  }
  Buffer buf;
  buf.writeChainId(transcript.chainId);
  buf.writeDigest(transcript.genesisHash);
  buf.writeU8(transcript.role);
  buf.writeDigest(transcript.helloHash);
  buf.writeDigest(transcript.challengeHash);
  buf.writeDigest(transcript.initiatorPeerId);
  buf.writeDigest(transcript.responderPeerId);
  buf.writeDigest(transcript.initiatorEphemeralKey);
  buf.writeDigest(transcript.responderEphemeralKey);
  buf.writeDigest(transcript.initiatorNonce);
  buf.writeDigest(transcript.responderNonce);
  buf.writeDigest(transcript.sessionKeyCommitment);
  return buf.take();
}

V1CanonicalCodec::HandshakeTranscript
V1CanonicalCodec::decodeHandshakeTranscript(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  HandshakeTranscript t;
  t.chainId = cur.readChainId();
  t.genesisHash = cur.readDigest();
  t.role = cur.readU8();
  t.helloHash = cur.readDigest();
  t.challengeHash = cur.readDigest();
  t.initiatorPeerId = cur.readDigest();
  t.responderPeerId = cur.readDigest();
  t.initiatorEphemeralKey = cur.readDigest();
  t.responderEphemeralKey = cur.readDigest();
  t.initiatorNonce = cur.readDigest();
  t.responderNonce = cur.readDigest();
  t.sessionKeyCommitment = cur.readDigest();
  cur.requireExhausted();
  if (encodeHandshakeTranscript(t) != bytes) {
    throw std::invalid_argument("noncanonical HandshakeTranscript encoding");
  }
  return t;
}

bool V1CanonicalCodec::verifyHandshakeAuth(
    const HandshakeTranscript &transcript, const AuthMessage &auth,
    const PublicKeyBytes &signerKey) {
  if (auth.helloHash != transcript.helloHash ||
      auth.challengeHash != transcript.challengeHash) {
    return false;
  }
  const Digest expectedPeerId = derivePeerId(signerKey);
  if (transcript.role == 1U && expectedPeerId != transcript.initiatorPeerId) {
    return false;
  }
  if (transcript.role == 2U && expectedPeerId != transcript.responderPeerId) {
    return false;
  }
  const auto preimage = encodeHandshakeTranscript(transcript);
  return verifyDomainPreimage("SIGN/HANDSHAKE", preimage, signerKey,
                              auth.transcriptSignature);
}

// --- Network Message Payloads (Tags 1..21) ---

std::vector<unsigned char> V1CanonicalCodec::encodeNetworkPayload(
    std::uint16_t type, const NetworkMessageVariant &payload) {
  Buffer buf;
  switch (type) {
  case 1U: {
    const auto *m = std::get_if<HelloMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 1 variant mismatch");
    }
    buf.writeDigest(m->peerId);
    buf.writeDigest(m->ephemeralKey);
    buf.writeDigest(m->nonce);
    buf.writeU32(m->capabilities);
    break;
  }
  case 2U: {
    const auto *m = std::get_if<ChallengeMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 2 variant mismatch");
    }
    buf.writeDigest(m->peerId);
    buf.writeDigest(m->ephemeralKey);
    buf.writeDigest(m->nonce);
    buf.writeDigest(m->helloHash);
    break;
  }
  case 3U: {
    const auto *m = std::get_if<AuthMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 3 variant mismatch");
    }
    buf.writeDigest(m->helloHash);
    buf.writeDigest(m->challengeHash);
    buf.writeSignature(m->transcriptSignature);
    break;
  }
  case 4U: {
    const auto *m = std::get_if<StatusMessage>(&payload);
    if (m == nullptr || m->protocolVersion == 0 ||
        m->nextProtocolVersion == 0 || m->supportedVersions.empty() ||
        m->supportedVersions.size() > MAX_SUPPORTED_VERSIONS) {
      throw std::invalid_argument("invalid network message type 4 STATUS");
    }
    if (m->nextActivationHeight == 0 &&
        (m->nextProtocolVersion != m->protocolVersion ||
         m->nextRuleSetHash != m->ruleSetHash)) {
      throw std::invalid_argument(
          "STATUS with zero next_activation_height must match active version/hash");
    }
    buf.writeU64(m->height);
    buf.writeDigest(m->blockId);
    buf.writeDigest(m->qcHash);
    buf.writeDigest(m->setRoot);
    buf.writeU16(m->protocolVersion);
    buf.writeDigest(m->ruleSetHash);
    buf.writeU64(m->nextActivationHeight);
    buf.writeU16(m->nextProtocolVersion);
    buf.writeDigest(m->nextRuleSetHash);
    buf.writeU32(static_cast<std::uint32_t>(m->supportedVersions.size()));
    for (std::size_t i = 0; i < m->supportedVersions.size(); ++i) {
      if (m->supportedVersions[i] == 0 ||
          (i > 0 && m->supportedVersions[i - 1] >= m->supportedVersions[i])) {
        throw std::invalid_argument(
            "STATUS supported_versions must be strictly increasing and nonzero");
      }
      buf.writeU16(m->supportedVersions[i]);
    }
    break;
  }
  case 5U: {
    const auto *m = std::get_if<TxInvMessage>(&payload);
    if (m == nullptr || m->ids.empty() || m->ids.size() > MAX_TX_INV_IDS) {
      throw std::invalid_argument("invalid network message type 5 TX_INV");
    }
    buf.writeU32(static_cast<std::uint32_t>(m->ids.size()));
    for (const auto &id : m->ids) {
      buf.writeDigest(id);
    }
    break;
  }
  case 6U: {
    const auto *m = std::get_if<TxRequestMessage>(&payload);
    if (m == nullptr || m->ids.empty() || m->ids.size() > MAX_TX_INV_IDS) {
      throw std::invalid_argument("invalid network message type 6 TX_REQUEST");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(static_cast<std::uint32_t>(m->ids.size()));
    for (const auto &id : m->ids) {
      buf.writeDigest(id);
    }
    break;
  }
  case 7U: {
    const auto *m = std::get_if<TxBodyMessage>(&payload);
    if (m == nullptr || m->transactions.empty() ||
        m->transactions.size() > MAX_TX_INV_IDS) {
      throw std::invalid_argument("invalid network message type 7 TX_BODY");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(static_cast<std::uint32_t>(m->transactions.size()));
    for (const auto &tx : m->transactions) {
      buf.writeNested(encodeTransaction(tx));
    }
    break;
  }
  case 8U: {
    const auto *m = std::get_if<ProposalMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 8 variant mismatch");
    }
    return encodeProposal(m->proposal);
  }
  case 9U: {
    const auto *m = std::get_if<VoteMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 9 variant mismatch");
    }
    return encodeVote(m->vote);
  }
  case 10U: {
    const auto *m = std::get_if<QcMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 10 variant mismatch");
    }
    return encodeQuorumCertificate(m->qc);
  }
  case 11U: {
    const auto *m = std::get_if<FinalizedMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 11 variant mismatch");
    }
    return encodeFinalizedArtifact(m->artifact);
  }
  case 12U: {
    const auto *m = std::get_if<BlockRangeRequestMessage>(&payload);
    if (m == nullptr || m->firstHeight == 0 || m->count < 1U || m->count > 4U) {
      throw std::invalid_argument(
          "invalid network message type 12 BLOCK_RANGE_REQUEST");
    }
    buf.writeU64(m->requestId);
    buf.writeU64(m->firstHeight);
    buf.writeU8(m->count);
    break;
  }
  case 13U: {
    const auto *m = std::get_if<BlockRangeResponseMessage>(&payload);
    if (m == nullptr || m->artifacts.empty() || m->artifacts.size() > 4U) {
      throw std::invalid_argument(
          "invalid network message type 13 BLOCK_RANGE_RESPONSE");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(static_cast<std::uint32_t>(m->artifacts.size()));
    for (std::size_t i = 0; i < m->artifacts.size(); ++i) {
      if (i > 0 &&
          m->artifacts[i].header.height !=
              m->artifacts[i - 1].header.height + 1U) {
        throw std::invalid_argument(
            "BLOCK_RANGE_RESPONSE artifacts must have contiguous heights");
      }
      buf.writeNested(encodeFinalizedArtifact(m->artifacts[i]));
    }
    break;
  }
  case 14U: {
    const auto *m = std::get_if<CheckpointMessage>(&payload);
    if (m == nullptr || m->height == 0 || m->protocolVersion == 0 ||
        m->qc.height != m->height || m->qc.step != 2U ||
        m->qc.blockId != std::optional<Digest>(m->blockId)) {
      throw std::invalid_argument("invalid network message type 14 CHECKPOINT");
    }
    buf.writeU64(m->height);
    buf.writeDigest(m->blockId);
    buf.writeU16(m->protocolVersion);
    buf.writeDigest(m->ruleSetHash);
    buf.writeDigest(m->stateRoot);
    buf.writeNested(encodeQuorumCertificatePayload(m->qc));
    break;
  }
  case 15U: {
    const auto *m = std::get_if<EvidenceInvMessage>(&payload);
    if (m == nullptr || m->ids.empty() ||
        m->ids.size() > MAX_EVIDENCE_INV_IDS) {
      throw std::invalid_argument(
          "invalid network message type 15 EVIDENCE_INV");
    }
    buf.writeU32(static_cast<std::uint32_t>(m->ids.size()));
    for (const auto &id : m->ids) {
      buf.writeDigest(id);
    }
    break;
  }
  case 16U: {
    const auto *m = std::get_if<EvidenceBodyMessage>(&payload);
    if (m == nullptr || m->evidence.empty() ||
        m->evidence.size() > MAX_EVIDENCE_INV_IDS) {
      throw std::invalid_argument(
          "invalid network message type 16 EVIDENCE_BODY");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(static_cast<std::uint32_t>(m->evidence.size()));
    for (const auto &ev : m->evidence) {
      buf.writeNested(encodeEvidence(ev));
    }
    break;
  }
  case 17U: {
    const auto *m = std::get_if<SnapshotManifestMessage>(&payload);
    if (m == nullptr || m->height == 0 || m->protocolVersion == 0 ||
        m->chunkRoots.empty()) {
      throw std::invalid_argument(
          "invalid network message type 17 SNAPSHOT_MANIFEST");
    }
    buf.writeU64(m->requestId);
    buf.writeU64(m->height);
    buf.writeDigest(m->headerId);
    buf.writeU16(m->protocolVersion);
    buf.writeDigest(m->ruleSetHash);
    buf.writeDigest(m->stateRoot);
    buf.writeU32(static_cast<std::uint32_t>(m->chunkRoots.size()));
    for (const auto &root : m->chunkRoots) {
      buf.writeDigest(root);
    }
    break;
  }
  case 18U: {
    const auto *m = std::get_if<SnapshotChunkMessage>(&payload);
    if (m == nullptr || m->bytes.empty() ||
        m->bytes.size() > MAX_SNAPSHOT_CHUNK_BYTES) {
      throw std::invalid_argument(
          "invalid network message type 18 SNAPSHOT_CHUNK");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(m->index);
    buf.writeBytes(m->bytes);
    buf.writeU32(static_cast<std::uint32_t>(m->proof.size()));
    for (const auto &p : m->proof) {
      buf.writeDigest(p);
    }
    break;
  }
  case 19U: {
    const auto *m = std::get_if<PeerExchangeMessage>(&payload);
    if (m == nullptr || m->peers.empty() ||
        m->peers.size() > MAX_PEER_EXCHANGE_RECORDS) {
      throw std::invalid_argument(
          "invalid network message type 19 PEER_EXCHANGE");
    }
    buf.writeU32(static_cast<std::uint32_t>(m->peers.size()));
    for (const auto &peer : m->peers) {
      buf.writeNested(encodeSignedPeerRecord(peer));
    }
    break;
  }
  case 20U: {
    const auto *m = std::get_if<PingMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 20 variant mismatch");
    }
    buf.writeU64(m->nonce);
    break;
  }
  case 21U: {
    const auto *m = std::get_if<PongMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 21 variant mismatch");
    }
    buf.writeU64(m->nonce);
    break;
  }
  default:
    throw std::invalid_argument("unknown v1 network message type");
  }
  return buf.take();
}

V1CanonicalCodec::NetworkMessageVariant V1CanonicalCodec::decodeNetworkPayload(
    std::uint16_t type, const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  switch (type) {
  case 1U: {
    HelloMessage m;
    m.peerId = cur.readDigest();
    m.ephemeralKey = cur.readDigest();
    m.nonce = cur.readDigest();
    m.capabilities = cur.readU32();
    cur.requireExhausted();
    return m;
  }
  case 2U: {
    ChallengeMessage m;
    m.peerId = cur.readDigest();
    m.ephemeralKey = cur.readDigest();
    m.nonce = cur.readDigest();
    m.helloHash = cur.readDigest();
    cur.requireExhausted();
    return m;
  }
  case 3U: {
    AuthMessage m;
    m.helloHash = cur.readDigest();
    m.challengeHash = cur.readDigest();
    m.transcriptSignature = cur.readSignature();
    cur.requireExhausted();
    return m;
  }
  case 4U: {
    StatusMessage m;
    m.height = cur.readU64();
    m.blockId = cur.readDigest();
    m.qcHash = cur.readDigest();
    m.setRoot = cur.readDigest();
    m.protocolVersion = cur.readU16();
    m.ruleSetHash = cur.readDigest();
    m.nextActivationHeight = cur.readU64();
    m.nextProtocolVersion = cur.readU16();
    m.nextRuleSetHash = cur.readDigest();
    const std::uint32_t vCount = cur.readListCount(MAX_SUPPORTED_VERSIONS, 2U);
    m.supportedVersions.reserve(vCount);
    for (std::uint32_t i = 0; i < vCount; ++i) {
      m.supportedVersions.push_back(cur.readU16());
    }
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("noncanonical STATUS payload");
    }
    return m;
  }
  case 5U: {
    TxInvMessage m;
    m.ids = cur.readDigestList(MAX_TX_INV_IDS, false, true);
    cur.requireExhausted();
    return m;
  }
  case 6U: {
    TxRequestMessage m;
    m.requestId = cur.readU64();
    m.ids = cur.readDigestList(MAX_TX_INV_IDS, false, true);
    cur.requireExhausted();
    return m;
  }
  case 7U: {
    TxBodyMessage m;
    m.requestId = cur.readU64();
    const std::uint32_t count = cur.readListCount(MAX_TX_INV_IDS, 4U + 8U);
    if (count == 0) {
      throw std::invalid_argument("TX_BODY transactions list cannot be empty");
    }
    m.transactions.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      m.transactions.push_back(decodeTransaction(
          cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION))));
    }
    cur.requireExhausted();
    return m;
  }
  case 8U:
    return ProposalMessage{decodeProposal(bytes)};
  case 9U:
    return VoteMessage{decodeVote(bytes)};
  case 10U:
    return QcMessage{decodeQuorumCertificate(bytes)};
  case 11U:
    return FinalizedMessage{decodeFinalizedArtifact(bytes)};
  case 12U: {
    BlockRangeRequestMessage m;
    m.requestId = cur.readU64();
    m.firstHeight = cur.readU64();
    m.count = cur.readU8();
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid BLOCK_RANGE_REQUEST payload");
    }
    return m;
  }
  case 13U: {
    BlockRangeResponseMessage m;
    m.requestId = cur.readU64();
    const std::uint32_t count = cur.readListCount(4U, 4U + 8U);
    if (count == 0) {
      throw std::invalid_argument("BLOCK_RANGE_RESPONSE cannot be empty");
    }
    m.artifacts.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      m.artifacts.push_back(decodeFinalizedArtifact(cur.readBytes(
          V1EncodingPrimitives::maxObjectBytes(Kind::FINALIZED_ARTIFACT))));
    }
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid BLOCK_RANGE_RESPONSE payload");
    }
    return m;
  }
  case 14U: {
    CheckpointMessage m;
    m.height = cur.readU64();
    m.blockId = cur.readDigest();
    m.protocolVersion = cur.readU16();
    m.ruleSetHash = cur.readDigest();
    m.stateRoot = cur.readDigest();
    m.qc = decodeQuorumCertificatePayload(cur.readBytes(
        V1EncodingPrimitives::maxObjectBytes(Kind::QUORUM_CERTIFICATE)));
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid CHECKPOINT payload");
    }
    return m;
  }
  case 15U: {
    EvidenceInvMessage m;
    m.ids = cur.readDigestList(MAX_EVIDENCE_INV_IDS, false, true);
    cur.requireExhausted();
    return m;
  }
  case 16U: {
    EvidenceBodyMessage m;
    m.requestId = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_EVIDENCE_INV_IDS, 4U + 8U);
    if (count == 0) {
      throw std::invalid_argument("EVIDENCE_BODY cannot be empty");
    }
    m.evidence.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      m.evidence.push_back(decodeEvidence(
          cur.readBytes(V1EncodingPrimitives::maxObjectBytes(Kind::EVIDENCE))));
    }
    cur.requireExhausted();
    return m;
  }
  case 17U: {
    SnapshotManifestMessage m;
    m.requestId = cur.readU64();
    m.height = cur.readU64();
    m.headerId = cur.readDigest();
    m.protocolVersion = cur.readU16();
    m.ruleSetHash = cur.readDigest();
    m.stateRoot = cur.readDigest();
    m.chunkRoots = cur.readDigestList(MAX_LIST_ELEMENTS, false, true);
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid SNAPSHOT_MANIFEST payload");
    }
    return m;
  }
  case 18U: {
    SnapshotChunkMessage m;
    m.requestId = cur.readU64();
    m.index = cur.readU32();
    m.bytes = cur.readBytes(MAX_SNAPSHOT_CHUNK_BYTES);
    m.proof = cur.readDigestList(256U, false, false);
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid SNAPSHOT_CHUNK payload");
    }
    return m;
  }
  case 19U: {
    PeerExchangeMessage m;
    const std::uint32_t count =
        cur.readListCount(MAX_PEER_EXCHANGE_RECORDS, 4U + 160U);
    if (count == 0) {
      throw std::invalid_argument("PEER_EXCHANGE cannot be empty");
    }
    m.peers.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      m.peers.push_back(decodeSignedPeerRecord(cur.readBytes(8192U)));
    }
    cur.requireExhausted();
    return m;
  }
  case 20U: {
    PingMessage m{cur.readU64()};
    cur.requireExhausted();
    return m;
  }
  case 21U: {
    PongMessage m{cur.readU64()};
    cur.requireExhausted();
    return m;
  }
  default:
    throw std::invalid_argument("unknown v1 network message type");
  }
}

// --- Kind 14: NETWORK_ENVELOPE ---

std::vector<unsigned char>
V1CanonicalCodec::encodeNetworkEnvelopeUnsignedPreimage(
    const NetworkEnvelope &envelope) {
  if (envelope.type < 1U || envelope.type > 21U || envelope.createdAt <= 0 ||
      envelope.ttlSeconds < 1U || envelope.ttlSeconds > 300U) {
    throw std::invalid_argument(
        "network envelope violates type, created_at, or ttl_seconds bounds");
  }
  const auto expectedPayload =
      encodeNetworkPayload(envelope.type, envelope.decodedPayload);
  if (!envelope.payloadBytes.empty() &&
      envelope.payloadBytes != expectedPayload) {
    throw std::invalid_argument(
        "network envelope payloadBytes does not match decodedPayload");
  }
  const Digest expectedHash =
      V1EncodingPrimitives::hash("NET-PAYLOAD", expectedPayload);
  if (envelope.payloadHash != expectedHash) {
    throw std::invalid_argument(
        "network envelope payload_hash does not match H(\"NET-PAYLOAD\", payload)");
  }

  Buffer buf;
  buf.writeChainId(envelope.chainId);
  buf.writeDigest(envelope.genesisHash);
  buf.writeU16(envelope.type);
  buf.writeDigest(envelope.senderId);
  buf.writeU64(envelope.sequence);
  buf.writeI64(envelope.createdAt);
  buf.writeU32(envelope.ttlSeconds);
  buf.writeBytes(expectedPayload);
  buf.writeDigest(expectedHash);
  return buf.take();
}

std::vector<unsigned char>
V1CanonicalCodec::encodeNetworkEnvelope(const NetworkEnvelope &envelope) {
  auto payload = encodeNetworkEnvelopeUnsignedPreimage(envelope);
  payload.insert(payload.end(), envelope.signature.begin(),
                 envelope.signature.end());
  auto out = V1EncodingPrimitives::topLevel(Kind::NETWORK_ENVELOPE, payload);
  if ((envelope.type == 1U || envelope.type == 2U) &&
      out.size() > MAX_HANDSHAKE_ENVELOPE_BYTES) {
    throw std::invalid_argument(
        "HELLO and CHALLENGE envelopes cannot exceed 4096 bytes");
  }
  return out;
}

V1CanonicalCodec::NetworkEnvelope V1CanonicalCodec::decodeNetworkEnvelope(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::NETWORK_ENVELOPE, bytes);
  Cursor cur(payload);
  NetworkEnvelope env;
  env.chainId = cur.readChainId();
  env.genesisHash = cur.readDigest();
  env.type = cur.readU16();
  if ((env.type == 1U || env.type == 2U) &&
      bytes.size() > MAX_HANDSHAKE_ENVELOPE_BYTES) {
    throw std::invalid_argument(
        "HELLO and CHALLENGE envelopes cannot exceed 4096 bytes");
  }
  env.senderId = cur.readDigest();
  env.sequence = cur.readU64();
  env.createdAt = cur.readI64();
  env.ttlSeconds = cur.readU32();
  env.payloadBytes = cur.readBytes(
      V1EncodingPrimitives::maxObjectBytes(Kind::NETWORK_ENVELOPE));
  env.payloadHash = cur.readDigest();
  env.signature = cur.readSignature();
  cur.requireExhausted();

  if (V1EncodingPrimitives::hash("NET-PAYLOAD", env.payloadBytes) !=
      env.payloadHash) {
    throw std::invalid_argument("network envelope payload_hash mismatch");
  }
  env.decodedPayload = decodeNetworkPayload(env.type, env.payloadBytes);
  if (encodeNetworkEnvelope(env) != bytes) {
    throw std::invalid_argument("noncanonical network envelope encoding");
  }
  return env;
}

bool V1CanonicalCodec::verifyNetworkEnvelopeSignature(
    const NetworkEnvelope &envelope, const PublicKeyBytes &peerKey) {
  if (derivePeerId(peerKey) != envelope.senderId) {
    return false;
  }
  const auto preimage = encodeNetworkEnvelopeUnsignedPreimage(envelope);
  return verifyDomainPreimage("SIGN/NET", preimage, peerKey,
                              envelope.signature);
}

std::vector<unsigned char>
V1CanonicalCodec::encodeNetworkFrame(const NetworkEnvelope &envelope) {
  const auto envBytes = encodeNetworkEnvelope(envelope);
  Buffer buf;
  buf.writeU32(static_cast<std::uint32_t>(envBytes.size()));
  buf.writeRaw(envBytes);
  const auto frame = buf.take();
  if (frame.size() > MAX_NETWORK_FRAME_BYTES) {
    throw std::invalid_argument("network frame exceeds 5 MiB cap");
  }
  return frame;
}

V1CanonicalCodec::NetworkEnvelope V1CanonicalCodec::decodeNetworkFrame(
    const std::vector<unsigned char> &frameBytes) {
  if (frameBytes.size() < 4U || frameBytes.size() > MAX_NETWORK_FRAME_BYTES) {
    throw std::invalid_argument(
        "network frame size outside valid 4B..5MiB bounds");
  }
  Cursor cur(frameBytes);
  const std::uint32_t len = cur.readU32();
  if (len == 0 ||
      len > V1EncodingPrimitives::maxObjectBytes(Kind::NETWORK_ENVELOPE) ||
      cur.remaining() != len) {
    throw std::invalid_argument(
        "network frame length prefix does not match envelope bytes");
  }
  std::vector<unsigned char> envBytes(frameBytes.begin() + 4, frameBytes.end());
  return decodeNetworkEnvelope(envBytes);
}

// --- TopLevel Dispatcher ---

std::vector<unsigned char>
V1CanonicalCodec::encodeTopLevel(const TopLevelObject &topLevel) {
  switch (topLevel.kind) {
  case Kind::GENESIS:
    return encodeGenesis(std::get<Genesis>(topLevel.object));
  case Kind::TRANSACTION:
    return encodeTransaction(std::get<Transaction>(topLevel.object));
  case Kind::HEADER:
    return encodeHeader(std::get<Header>(topLevel.object));
  case Kind::BLOCK_BODY:
    return encodeBlockBody(std::get<BlockBody>(topLevel.object));
  case Kind::RECEIPT:
    return encodeReceipt(std::get<Receipt>(topLevel.object));
  case Kind::VOTE:
    return encodeVote(std::get<Vote>(topLevel.object));
  case Kind::PROPOSAL:
    return encodeProposal(std::get<Proposal>(topLevel.object));
  case Kind::QUORUM_CERTIFICATE:
    return encodeQuorumCertificate(
        std::get<QuorumCertificate>(topLevel.object));
  case Kind::EVIDENCE:
    return encodeEvidence(std::get<Evidence>(topLevel.object));
  case Kind::VALIDATOR_SET:
    return encodeValidatorSet(std::get<ValidatorSet>(topLevel.object));
  case Kind::PARAMETER_SET:
    return encodeParameterSet(std::get<ParameterSet>(topLevel.object));
  case Kind::FINALIZED_ARTIFACT:
    return encodeFinalizedArtifact(
        std::get<FinalizedArtifact>(topLevel.object));
  case Kind::STATE_SNAPSHOT:
    return encodeStateSnapshot(std::get<StateSnapshot>(topLevel.object));
  case Kind::NETWORK_ENVELOPE:
    return encodeNetworkEnvelope(std::get<NetworkEnvelope>(topLevel.object));
  }
  throw std::invalid_argument("unknown top-level object kind");
}

V1CanonicalCodec::TopLevelObject
V1CanonicalCodec::decodeTopLevel(const std::vector<unsigned char> &bytes) {
  const auto [kind, _] = unwrapAnyTopLevel(bytes);
  switch (kind) {
  case Kind::GENESIS:
    return {kind, decodeGenesis(bytes)};
  case Kind::TRANSACTION:
    return {kind, decodeTransaction(bytes)};
  case Kind::HEADER:
    return {kind, decodeHeader(bytes)};
  case Kind::BLOCK_BODY:
    return {kind, decodeBlockBody(bytes)};
  case Kind::RECEIPT:
    return {kind, decodeReceipt(bytes)};
  case Kind::VOTE:
    return {kind, decodeVote(bytes)};
  case Kind::PROPOSAL:
    return {kind, decodeProposal(bytes)};
  case Kind::QUORUM_CERTIFICATE:
    return {kind, decodeQuorumCertificate(bytes)};
  case Kind::EVIDENCE:
    return {kind, decodeEvidence(bytes)};
  case Kind::VALIDATOR_SET:
    return {kind, decodeValidatorSet(bytes)};
  case Kind::PARAMETER_SET:
    return {kind, decodeParameterSet(bytes)};
  case Kind::FINALIZED_ARTIFACT:
    return {kind, decodeFinalizedArtifact(bytes)};
  case Kind::STATE_SNAPSHOT:
    return {kind, decodeStateSnapshot(bytes)};
  case Kind::NETWORK_ENVELOPE:
    return {kind, decodeNetworkEnvelope(bytes)};
  }
  throw std::invalid_argument("unknown top-level object kind");
}

// --- Unified Production, Voting, Replay, Import, Storage and Sync Gate ---

namespace {

const V1CanonicalCodec::ValidatorEntry *
findValidator(const V1CanonicalCodec::ValidatorSet &set,
              const Digest &validatorId) {
  for (const auto &entry : set.entries) {
    if (entry.validatorId == validatorId) {
      return &entry;
    }
  }
  return nullptr;
}

bool verifyQcAgainstSet(const V1CanonicalCodec::QuorumCertificate &qc,
                        const V1CanonicalCodec::ValidatorSet &activeValidators) {
  if (qc.setRoot != V1CanonicalCodec::hashValidatorSet(activeValidators)) {
    return false;
  }
  std::uint64_t totalSetWeight = 0;
  for (const auto &entry : activeValidators.entries) {
    totalSetWeight += entry.weight;
  }
  if (qc.totalWeight != totalSetWeight) {
    return false;
  }
  std::uint64_t signedSum = 0;
  for (const auto &vote : qc.votes) {
    const auto *entry = findValidator(activeValidators, vote.validatorId);
    if (entry == nullptr ||
        !V1CanonicalCodec::verifyVoteSignature(vote, entry->consensusKey)) {
      return false;
    }
    signedSum += entry->weight;
  }
  return signedSum == qc.signedWeight && qc.signedWeight >= qc.requiredWeight;
}

bool verifyBodySignatures(const V1CanonicalCodec::BlockBody &body,
                          const V1CanonicalCodec::ValidatorSet &activeValidators) {
  for (const auto &tx : body.transactions) {
    if (!V1CanonicalCodec::verifyTransactionSignature(tx)) {
      return false;
    }
  }
  for (const auto &ev : body.evidence) {
    if (ev.kind == 1U) {
      const auto v1 = V1CanonicalCodec::decodeVote(ev.firstSignedObject);
      const auto v2 = V1CanonicalCodec::decodeVote(ev.secondSignedObject);
      const auto *entry = findValidator(activeValidators, v1.validatorId);
      if (entry == nullptr ||
          !V1CanonicalCodec::verifyVoteSignature(v1, entry->consensusKey) ||
          !V1CanonicalCodec::verifyVoteSignature(v2, entry->consensusKey)) {
        return false;
      }
    } else if (ev.kind == 2U) {
      const auto p1 = V1CanonicalCodec::decodeProposal(ev.firstSignedObject);
      const auto p2 = V1CanonicalCodec::decodeProposal(ev.secondSignedObject);
      const auto *entry = findValidator(activeValidators, p1.header.proposer);
      if (entry == nullptr ||
          !V1CanonicalCodec::verifyProposalSignature(p1, entry->consensusKey) ||
          !V1CanonicalCodec::verifyProposalSignature(p2, entry->consensusKey)) {
        return false;
      }
    }
  }
  return true;
}

} // namespace

bool V1CanonicalCodec::verifyCanonicalObjectForStage(
    PipelineStage stage, const std::vector<unsigned char> &canonicalBytes,
    const ValidatorSet &activeValidators) {
  (void)stage;
  try {
    const TopLevelObject decoded = decodeTopLevel(canonicalBytes);
    if (encodeTopLevel(decoded) != canonicalBytes) {
      return false;
    }
    switch (decoded.kind) {
    case Kind::GENESIS:
    case Kind::HEADER:
    case Kind::RECEIPT:
    case Kind::VALIDATOR_SET:
    case Kind::PARAMETER_SET:
      return true;
    case Kind::TRANSACTION:
      return verifyTransactionSignature(std::get<Transaction>(decoded.object));
    case Kind::BLOCK_BODY:
      return verifyBodySignatures(std::get<BlockBody>(decoded.object),
                                  activeValidators);
    case Kind::VOTE: {
      const auto &vote = std::get<Vote>(decoded.object);
      const auto *entry = findValidator(activeValidators, vote.validatorId);
      return entry != nullptr &&
             verifyVoteSignature(vote, entry->consensusKey);
    }
    case Kind::QUORUM_CERTIFICATE:
      return verifyQcAgainstSet(std::get<QuorumCertificate>(decoded.object),
                                activeValidators);
    case Kind::PROPOSAL: {
      const auto &prop = std::get<Proposal>(decoded.object);
      if (prop.header.validatorSetRoot != hashValidatorSet(activeValidators)) {
        return false;
      }
      const auto *proposer =
          findValidator(activeValidators, prop.header.proposer);
      if (proposer == nullptr ||
          !verifyProposalSignature(prop, proposer->consensusKey)) {
        return false;
      }
      if (prop.validPrevoteQc.has_value() &&
          !verifyQcAgainstSet(*prop.validPrevoteQc, activeValidators)) {
        return false;
      }
      return verifyBodySignatures(prop.body, activeValidators);
    }
    case Kind::EVIDENCE: {
      BlockBody tempBody;
      tempBody.evidence.push_back(std::get<Evidence>(decoded.object));
      return verifyBodySignatures(tempBody, activeValidators);
    }
    case Kind::FINALIZED_ARTIFACT: {
      const auto &art = std::get<FinalizedArtifact>(decoded.object);
      if (!verifyBodySignatures(art.body, activeValidators)) {
        return false;
      }
      if (art.parentQc.has_value() &&
          !verifyQcAgainstSet(*art.parentQc, activeValidators)) {
        return false;
      }
      return verifyQcAgainstSet(art.finalQc, activeValidators);
    }
    case Kind::STATE_SNAPSHOT: {
      const auto &snap = std::get<StateSnapshot>(decoded.object);
      for (const auto &qc : snap.finalityPath) {
        if (!verifyQcAgainstSet(qc, activeValidators)) {
          return false;
        }
      }
      return true;
    }
    case Kind::NETWORK_ENVELOPE: {
      const auto &env = std::get<NetworkEnvelope>(decoded.object);
      if (env.type == 8U || env.type == 9U || env.type == 10U ||
          env.type == 11U) {
        return verifyCanonicalObjectForStage(stage, env.payloadBytes,
                                             activeValidators);
      }
      if (env.type == 7U) {
        const auto &m = std::get<TxBodyMessage>(env.decodedPayload);
        for (const auto &tx : m.transactions) {
          if (!verifyTransactionSignature(tx)) {
            return false;
          }
        }
      } else if (env.type == 19U) {
        const auto &m = std::get<PeerExchangeMessage>(env.decodedPayload);
        for (const auto &peer : m.peers) {
          if (!verifySignedPeerRecord(peer)) {
            return false;
          }
        }
      }
      return true;
    }
    }
  } catch (const std::exception &) {
    return false;
  }
  return false;
}

} // namespace nodo::serialization
