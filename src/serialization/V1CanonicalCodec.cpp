#include "serialization/V1CanonicalCodec.hpp"

#include "economics/V1ResourceFee.hpp"
#include "serialization/UnicodeNfc.hpp"
#include "serialization/V1MerkleTree.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <iterator>
#include <limits>
#include <set>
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
using Meter = economics::V1ResourceFee;

constexpr std::size_t MAX_LIST_ELEMENTS =
    V1EncodingPrimitives::kMaxListElements;
constexpr std::size_t TOP_LEVEL_PREFIX_SIZE = 8U;
constexpr std::size_t MAX_STRING_BYTES = 65536U;
constexpr std::size_t MAX_TX_INPUT_LOTS = Meter::kMaxInputLots;
constexpr std::size_t MAX_POSITION_LOTS = 256U;
constexpr std::size_t MAX_RECEIPT_EFFECT_IDS = Meter::kMaxEffects;
constexpr std::size_t MAX_BLOCK_TRANSACTIONS = Meter::kMaxTransactionsPerBlock;
constexpr std::size_t MAX_BLOCK_EVIDENCE = Meter::kMaxEvidencePerBlock;
constexpr std::size_t MAX_BLOCK_SYSTEM_RECORDS = Meter::kMaxSystemRecordsPerBlock;
constexpr std::size_t MAX_RECEIPTS =
    MAX_BLOCK_TRANSACTIONS + MAX_BLOCK_SYSTEM_RECORDS;
constexpr std::size_t MAX_VALIDATOR_SET_ENTRIES =
    V1CanonicalCodec::MAX_VALIDATORS;
static_assert(MAX_VALIDATOR_SET_ENTRIES == Meter::kMaxAccountedValidators);
constexpr std::size_t QC_VOTE_BYTES = 32U + 8U + 64U;
constexpr std::size_t MAX_SUPPORTED_VERSIONS = 32U;
constexpr std::size_t MAX_TX_INV_IDS = 128U;
constexpr std::size_t MAX_EVIDENCE_INV_IDS = 64U;
constexpr std::size_t MAX_PEER_EXCHANGE_RECORDS = 32U;
// A nested record or leaf is its largest value plus its fixed fields, so that
// every object the encoder accepts can also be decoded inside a container.
constexpr std::size_t MAX_STATE_BYTES_VALUE =
    68U + 52U * MAX_VALIDATOR_SET_ENTRIES; // A full LIVENESS_WINDOW.
constexpr std::size_t UPGRADE_VALUE_BYTES = 2U + 2U + 5U * 32U + 1U;
constexpr std::size_t MAX_SYSTEM_RECORD_BYTES =
    1U + 32U + 32U + 4U + UPGRADE_VALUE_BYTES;
static_assert(MAX_SYSTEM_RECORD_BYTES + 4 == Meter::kUpgradeRecordBytes);
constexpr std::size_t MAX_STATE_LEAF_BYTES =
    1U + 4U + 64U + 4U + MAX_STATE_BYTES_VALUE;

constexpr Digest ZERO_DIGEST{};

bool isZeroDigest(const Digest &digest) noexcept {
  return digest == ZERO_DIGEST;
}

bool isV1SigningDomain(std::string_view domain) noexcept {
  return domain == "SIGN/TX" || domain == "SIGN/VOTE" ||
         domain == "SIGN/PROPOSAL" || domain == "SIGN/ENVELOPE" ||
         domain == "SIGN/HANDSHAKE" || domain == "SIGN/PEER";
}

Meter::Parameters resources(const V1CanonicalCodec::ParameterSet &p) {
  return {p.maxTxBytes, p.maxBlockBytes, p.maxTxUnits, p.maxBlockUnits,
          p.feeBase, p.feePerUnit};
}

bool validStaticGovernanceParameter(std::uint8_t tag,
                                    std::uint64_t value) noexcept {
  switch (tag) {
  case 1U: // fee_base
    return true;
  case 2U: // fee_per_unit
    return value > 0;
  case 3U: // max_tx_bytes
    return value >= Meter::kMinTxBytes && value <= Meter::kMaxTxBytes;
  case 4U: // max_block_bytes; relation to max_tx_bytes is state-dependent
    return value >= Meter::kMinTxBytes + Meter::kBodyOverhead &&
           value <= Meter::kMaxBodyBytes;
  case 5U: // max_tx_units
    return value >= Meter::kMinTxBytes + Meter::kTxUnitOverhead &&
           value <= Meter::kMaxTxUnits;
  case 6U: // max_block_units
    return value >= Meter::kMinBlockUnits && value <= Meter::kMaxBlockUnits;
  case 7U: // max_treasury_spend_per_epoch
    return value > 0;
  default:
    return false;
  }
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
  std::u32string codepoints;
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

    codepoints.push_back(static_cast<char32_t>(codepoint));
  }
  if (!isUnicodeNfc(codepoints)) {
    throw std::invalid_argument("string is not in canonical Unicode NFC form");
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
    if (bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
      throw std::length_error("v1 byte field exceeds u32 length");
    }
    writeU32(static_cast<std::uint32_t>(bytes.size()));
    writeRaw(bytes);
  }

  void writeString(std::string_view text) {
    validateUtf8NoNulNfc(text);
    if (text.size() > std::numeric_limits<std::uint32_t>::max()) {
      throw std::length_error("v1 string field exceeds u32 length");
    }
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

  explicit Cursor(std::vector<unsigned char> &&bytes)
      : m_owned(std::move(bytes)), m_data(m_owned.data()),
        m_size(m_owned.size()), m_offset(0) {}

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
    return readRaw(len);
  }

  std::vector<unsigned char> readRaw(std::size_t len) {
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
  // Nested decoders frequently construct a cursor from readBytes(). Owning
  // rvalues here keeps the backing storage alive for the cursor's lifetime.
  std::vector<unsigned char> m_owned;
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
  if (rawKind < 1U || rawKind > static_cast<std::uint16_t>(Kind::SIGNED_PROPOSAL_HEADER)) {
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

// Object caps include the prefix that nested schema bytes omit.
std::size_t nestedCap(Kind kind) {
  return V1EncodingPrimitives::maxObjectBytes(kind) - TOP_LEVEL_PREFIX_SIZE;
}

std::vector<unsigned char>
completeTopLevel(Kind kind, const std::vector<unsigned char> &nestedBytes) {
  return V1EncodingPrimitives::topLevel(kind, nestedBytes);
}

void validateValidatorSet(const V1CanonicalCodec::ValidatorSet &set) {
  if (set.entries.empty() || set.entries.size() > MAX_VALIDATOR_SET_ENTRIES) {
    throw std::invalid_argument("validator set must have 1..9619 entries");
  }
  std::set<PublicKeyBytes> keys;
  std::uint64_t totalWeight = 0;
  for (std::size_t i = 0; i < set.entries.size(); ++i) {
    const auto &entry = set.entries[i];
    if (isZeroDigest(entry.validatorId) ||
        (i > 0 && !(set.entries[i - 1].validatorId < entry.validatorId))) {
      throw std::invalid_argument(
          "validator IDs must be nonzero and strictly sorted");
    }
    if (isZeroDigest(entry.consensusKey) ||
        !keys.insert(entry.consensusKey).second) {
      throw std::invalid_argument("consensus keys must be nonzero and unique");
    }
    if (entry.status < 1U || entry.status > 5U || entry.weight == 0 ||
        std::numeric_limits<std::uint64_t>::max() - totalWeight < entry.weight) {
      throw std::invalid_argument("invalid validator status or weight");
    }
    totalWeight += entry.weight;
  }
}

std::vector<unsigned char>
encodeValidatorEntryPayload(const V1CanonicalCodec::ValidatorEntry &entry) {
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
  return entry;
}

} // namespace

// --- Identity & Domain Hashes ---

Digest V1CanonicalCodec::deriveAccountId(const PublicKeyBytes &publicKey) {
  return V1EncodingPrimitives::hash("ACCOUNT", publicKey);
}

Digest V1CanonicalCodec::deriveValidatorId(const PublicKeyBytes &registrationKey) {
  return V1EncodingPrimitives::hash("VALIDATOR", registrationKey);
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
  return V1EncodingPrimitives::hash("BLOCK", encodeHeader(header));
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
  return V1EncodingPrimitives::hash("RECORD", encodeSystemRecord(record));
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
  if (!isV1SigningDomain(signDomain)) {
    throw std::invalid_argument("unknown v1 signing domain");
  }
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
  if (!isV1SigningDomain(signDomain)) {
    return false;
  }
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
    if (param.activationEpoch == 0 ||
        !validStaticGovernanceParameter(param.parameterTag, param.newValue)) {
      throw std::invalid_argument("governance parameter value out of range");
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
    if (act.activationEpoch == 0 ||
        !validStaticGovernanceParameter(act.parameterTag, act.newValue)) {
      throw std::invalid_argument("governance parameter value out of range");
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
  if (params.epochLengthBlocks == 0 ||
      params.targetBlockSeconds == 0 || params.targetBlockSeconds > 300U ||
      params.minValidatorStake == 0 || params.maxWeightChurnBps == 0 ||
      params.maxWeightChurnBps > 3333U ||
      params.activationDelayEpochs < 2U ||
      params.unbondingSeconds < 28U * 24U * 60U * 60U ||
      params.evidenceMaxAgeSeconds == 0 ||
      params.evidenceMaxAgeSeconds > 21U * 24U * 60U * 60U ||
      params.unbondingSeconds <= params.evidenceMaxAgeSeconds ||
      params.jailSeconds < params.unbondingSeconds ||
      params.weakSubjectivitySeconds == 0 ||
      params.weakSubjectivitySeconds > 14U * 24U * 60U * 60U ||
      params.doubleVoteSlashBps == 0 || params.doubleVoteSlashBps > 10000U ||
      params.doubleProposalSlashBps == 0 ||
      params.doubleProposalSlashBps > 10000U ||
      !Meter::validParameters(resources(params)) ||
      params.minProposalDeposit == 0 ||
      params.maxTreasurySpendPerEpoch == 0 ||
      params.treasuryTimelockEpochs == 0 ||
      params.maxFutureSkewSeconds == 0 || params.maxFutureSkewSeconds > 30U) {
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
  const unsigned __int128 maxSignedTime =
      static_cast<unsigned __int128>(std::numeric_limits<std::int64_t>::max());
  const unsigned __int128 minimumEarliestDeadline =
      static_cast<unsigned __int128>(1U) +
      static_cast<unsigned __int128>(params.activationDelayEpochs) *
          epochDuration +
      static_cast<unsigned __int128>(params.jailSeconds);
  if (minimumEarliestDeadline > maxSignedTime) {
    throw std::invalid_argument(
        "parameter set unbonding/jail duration cannot fit signed 64-bit BFT time");
  }
  Buffer buf;
  buf.writeU64(params.epochLengthBlocks);
  buf.writeU64(params.targetBlockSeconds);
  buf.writeU64(params.minValidatorStake);
  buf.writeU32(params.maxTxBytes);
  buf.writeU32(params.maxBlockBytes);
  buf.writeU64(params.maxBlockUnits);
  buf.writeU64(params.maxTxUnits);
  buf.writeU64(params.feeBase);
  buf.writeU64(params.feePerUnit);
  buf.writeU64(params.minProposalDeposit);
  buf.writeU64(params.maxTreasurySpendPerEpoch);
  buf.writeU64(params.treasuryTimelockEpochs);
  buf.writeU16(params.maxWeightChurnBps);
  buf.writeU64(params.activationDelayEpochs);
  buf.writeU64(params.unbondingSeconds);
  buf.writeU64(params.evidenceMaxAgeSeconds);
  buf.writeU64(params.weakSubjectivitySeconds);
  buf.writeU64(params.maxFutureSkewSeconds);
  buf.writeU16(params.doubleVoteSlashBps);
  buf.writeU16(params.doubleProposalSlashBps);
  buf.writeU64(params.jailSeconds);
  return buf.take();
}

V1CanonicalCodec::ParameterSet V1CanonicalCodec::decodeParameterSetPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  ParameterSet p;
  p.epochLengthBlocks = cur.readU64();
  p.targetBlockSeconds = cur.readU64();
  p.minValidatorStake = cur.readU64();
  p.maxTxBytes = cur.readU32();
  p.maxBlockBytes = cur.readU32();
  p.maxBlockUnits = cur.readU64();
  p.maxTxUnits = cur.readU64();
  p.feeBase = cur.readU64();
  p.feePerUnit = cur.readU64();
  p.minProposalDeposit = cur.readU64();
  p.maxTreasurySpendPerEpoch = cur.readU64();
  p.treasuryTimelockEpochs = cur.readU64();
  p.maxWeightChurnBps = cur.readU16();
  p.activationDelayEpochs = cur.readU64();
  p.unbondingSeconds = cur.readU64();
  p.evidenceMaxAgeSeconds = cur.readU64();
  p.weakSubjectivitySeconds = cur.readU64();
  p.maxFutureSkewSeconds = cur.readU64();
  p.doubleVoteSlashBps = cur.readU16();
  p.doubleProposalSlashBps = cur.readU16();
  p.jailSeconds = cur.readU64();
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

V1CanonicalCodec::ParameterSet V1CanonicalCodec::applyParameterChange(
    const ParameterSet &lastScheduled, const ParameterChangeAction &change) {
  (void)encodeParameterSetPayload(lastScheduled);
  const auto value = change.newValue;
  if (!change.activationEpoch ||
      !validStaticGovernanceParameter(change.parameterTag, value)) {
    throw std::invalid_argument("invalid parameter change");
  }
  auto next = lastScheduled;
  switch (change.parameterTag) {
  case 1: next.feeBase = value; break;
  case 2: next.feePerUnit = value; break;
  case 3: next.maxTxBytes = static_cast<std::uint32_t>(value); break;
  case 4: next.maxBlockBytes = static_cast<std::uint32_t>(value); break;
  case 5: next.maxTxUnits = value; break;
  case 6: next.maxBlockUnits = value; break;
  case 7: next.maxTreasurySpendPerEpoch = value; break;
  default: throw std::invalid_argument("unknown parameter tag");
  }
  if (next == lastScheduled) {
    throw std::invalid_argument("unchanged parameter");
  }
  (void)encodeParameterSetPayload(next);
  return next;
}

// --- Kind 10: VALIDATOR_SET ---

std::vector<unsigned char>
V1CanonicalCodec::encodeValidatorSetPayload(const ValidatorSet &set) {
  validateValidatorSet(set);
  Buffer buf;
  buf.writeU32(static_cast<std::uint32_t>(set.entries.size()));
  for (const auto &entry : set.entries) {
    buf.writeNested(encodeValidatorEntryPayload(entry));
  }
  return buf.take();
}

V1CanonicalCodec::ValidatorSet V1CanonicalCodec::decodeValidatorSetPayload(
    const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  const std::uint32_t count =
      cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 105U);
  ValidatorSet set;
  set.entries.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    set.entries.push_back(decodeValidatorEntryPayload(cur.readBytes(105U)));
  }
  cur.requireExhausted();
  validateValidatorSet(set);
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

namespace {

// Every active entry is backed by at least the minimum stake in distinct live
// lots, so the complete supply bounds every future set without a top-K cut.
void requireBoundedMembership(const V1CanonicalCodec::Genesis &genesis) {
  std::uint64_t supply = 0;
  bool overflow = false;
  for (const auto &lot : genesis.initialLots) {
    overflow |= __builtin_add_overflow(supply, lot.amount, &supply);
  }
  for (const auto &range : genesis.issuanceRanges) {
    std::uint64_t issued = 0; // The first epoch is positive, so +1 fits.
    overflow |= __builtin_mul_overflow(range.lastEpoch - range.firstEpoch + 1U,
                                       range.unitsPerEpoch, &issued);
    overflow |= __builtin_add_overflow(supply, issued, &supply);
  }
  if (overflow ||
      supply / genesis.parameters.minValidatorStake > MAX_VALIDATOR_SET_ENTRIES) {
    throw std::invalid_argument(
        "genesis supply and minimum stake do not bound the validator set");
  }
}

} // namespace

std::vector<unsigned char>
V1CanonicalCodec::encodeGenesis(const Genesis &genesis) {
  if (genesis.genesisTime <= 0 || isZeroDigest(genesis.ruleSetHash)) {
    throw std::invalid_argument(
        "genesis_time and rule_set_hash must be nonzero");
  }
  if (genesis.validators.entries.size() < 4U) {
    throw std::invalid_argument("genesis requires at least four validators");
  }
  if (genesis.initialAccounts.size() > MAX_LIST_ELEMENTS ||
      genesis.initialLots.size() > MAX_LIST_ELEMENTS ||
      genesis.initialStakes.size() > MAX_LIST_ELEMENTS ||
      genesis.issuanceRanges.size() > MAX_LIST_ELEMENTS) {
    throw std::invalid_argument("genesis list exceeds the v1 element cap");
  }
  Buffer buf;
  buf.writeChainId(genesis.chainId);
  buf.writeI64(genesis.genesisTime);
  buf.writeDigest(genesis.ruleSetHash);
  buf.writeNested(encodeParameterSetPayload(genesis.parameters));
  const unsigned __int128 epochDuration =
      static_cast<unsigned __int128>(genesis.parameters.epochLengthBlocks) *
      static_cast<unsigned __int128>(genesis.parameters.targetBlockSeconds);
  const unsigned __int128 maxSignedTime =
      static_cast<unsigned __int128>(std::numeric_limits<std::int64_t>::max());
  const unsigned __int128 genesisEarliestDeadline =
      static_cast<unsigned __int128>(genesis.genesisTime) +
      static_cast<unsigned __int128>(genesis.parameters.activationDelayEpochs) *
          epochDuration +
      static_cast<unsigned __int128>(genesis.parameters.jailSeconds);
  if (genesisEarliestDeadline > maxSignedTime) {
    throw std::invalid_argument(
        "genesis time and unbonding/jail durations cannot produce a valid signed 64-bit deadline");
  }
  buf.writeNested(encodeValidatorSetPayload(genesis.validators));
  for (const auto &entry : genesis.validators.entries) {
    if (entry.status != 2U ||
        entry.validatorId != deriveValidatorId(entry.consensusKey)) {
      throw std::invalid_argument(
          "genesis requires active validators bound to their registration keys");
    }
  }

  buf.writeU32(static_cast<std::uint32_t>(genesis.initialAccounts.size()));
  for (std::size_t i = 0; i < genesis.initialAccounts.size(); ++i) {
    if (i > 0 &&
        !(deriveAccountId(genesis.initialAccounts[i - 1]) <
          deriveAccountId(genesis.initialAccounts[i]))) {
      throw std::invalid_argument("genesis initial_accounts must be strictly "
                                  "sorted by derived account ID and unique");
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
          "genesis initial_lots must be strictly sorted by lot_id at index " +
          std::to_string(i));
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
    if (stake.lotIds.empty() || stake.lotIds.size() > MAX_TX_INPUT_LOTS) {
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
  requireBoundedMembership(genesis);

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
  gen.validators =
      decodeValidatorSetPayload(cur.readBytes(nestedCap(Kind::VALIDATOR_SET)));

  gen.initialAccounts = cur.readDigestList(MAX_LIST_ELEMENTS, false, false);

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

  const auto canonicalBytes = encodeGenesis(gen);
  if (canonicalBytes != bytes) {
    const auto mismatch = std::mismatch(canonicalBytes.begin(),
                                        canonicalBytes.end(), bytes.begin(),
                                        bytes.end());
    const std::size_t offset = static_cast<std::size_t>(
        std::distance(canonicalBytes.begin(), mismatch.first));
    throw std::invalid_argument("noncanonical genesis encoding at byte " +
                                std::to_string(offset) + " (encoded=" +
                                std::to_string(canonicalBytes[offset]) +
                                ", input=" + std::to_string(bytes[offset]) +
                                ")");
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
  return V1EncodingPrimitives::topLevel(Kind::TRANSACTION, buf.take());
}

std::vector<unsigned char>
V1CanonicalCodec::encodeTransaction(const Transaction &tx) {
  auto payload = encodeTransactionUnsignedPreimage(tx);
  payload.insert(payload.end(), tx.signature.begin(), tx.signature.end());
  if (payload.size() >
      V1EncodingPrimitives::maxObjectBytes(Kind::TRANSACTION)) {
    throw std::length_error("transaction exceeds its v1 byte limit");
  }
  return payload;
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
  if (header.protocolVersion != V1EncodingPrimitives::kVersion ||
      isZeroDigest(header.ruleSetHash) || header.time <= 0) {
    throw std::invalid_argument(
        "v1 header requires version 1, a nonzero rule hash and positive time");
  }
  // ADR 0010. The finalized schedule must authenticate both commitments
  // and the activation height separately.
  if (header.nextProtocolVersion == header.protocolVersion) {
    if (header.nextRuleSetHash != header.ruleSetHash) {
      throw std::invalid_argument(
          "unchanged header version requires the same rules");
    }
  } else if (header.height == 0 || header.nextProtocolVersion != 2U) {
    throw std::invalid_argument("invalid v1 header version transition");
  }
  if (header.height == 0 &&
      (!isZeroDigest(header.parentId) || !isZeroDigest(header.parentQcHash))) {
    throw std::invalid_argument(
        "genesis header must have zero parent and QC hashes");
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

namespace {

V1CanonicalCodec::UpgradeScheduleStateValue
decodeUpgradeValue(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  V1CanonicalCodec::UpgradeScheduleStateValue value;
  value.fromVersion = cur.readU16();
  value.toVersion = cur.readU16();
  value.previousRulesHash = cur.readDigest();
  value.nextRulesHash = cur.readDigest();
  value.ruleBundleHash = cur.readDigest();
  value.vectorsHash = cur.readDigest();
  value.migrationHash = cur.readDigest();
  value.status = cur.readU8();
  cur.requireExhausted();
  if (V1CanonicalCodec::encodeStateValue(11U, value) != bytes) {
    throw std::invalid_argument("invalid UPGRADE_SCHEDULE state value");
  }
  return value;
}

// A governance execution can emit any of tags 5, 7 and 8. Replay checks their
// transaction order. Other phases sort by affected ID within the phase.
enum class RecordPhase {
  Slash, Decision, Execution, Issuance, Maturity, ValidatorSet, Liveness, Proposer
};

RecordPhase recordPhase(std::uint8_t tag) {
  switch (tag) {
  case 1U: return RecordPhase::Slash;
  case 4U: return RecordPhase::Decision;
  case 5U:
  case 7U:
  case 8U: return RecordPhase::Execution;
  case 6U: return RecordPhase::Issuance;
  case 2U: return RecordPhase::Maturity;
  case 3U: return RecordPhase::ValidatorSet;
  case 10U: return RecordPhase::Liveness;
  case 9U: return RecordPhase::Proposer;
  default:
    throw std::invalid_argument("unknown v1 system transition record tag");
  }
}

} // namespace

std::vector<unsigned char>
V1CanonicalCodec::encodeSystemRecord(const SystemRecord &record) {
  (void)recordPhase(record.tag);
  if (record.tag == 8U) {
    (void)decodeUpgradeValue(record.newValue);
  } else if (record.newValue.size() != Digest{}.size()) {
    throw std::invalid_argument(
        "system transition requires a 32-byte next-value hash");
  }
  Buffer buf;
  buf.writeU8(record.tag);
  buf.writeDigest(record.affectedId);
  buf.writeDigest(record.previousValueHash);
  buf.writeBytes(record.newValue);
  return buf.take();
}

V1CanonicalCodec::SystemRecord
V1CanonicalCodec::decodeSystemRecord(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  SystemRecord out;
  out.tag = cur.readU8();
  out.affectedId = cur.readDigest();
  out.previousValueHash = cur.readDigest();
  out.newValue = cur.readBytes(out.tag == 8U ? UPGRADE_VALUE_BYTES : 32U);
  cur.requireExhausted();
  if (encodeSystemRecord(out) != bytes) {
    throw std::invalid_argument("noncanonical system transition record");
  }
  return out;
}

// --- Kind 9: EVIDENCE ---

namespace {

using Evidence = V1CanonicalCodec::Evidence;
using Proposal = V1CanonicalCodec::Proposal;
using SignedProposalHeader = V1CanonicalCodec::SignedProposalHeader;

void validateEvidence(const Evidence &evidence) {
  if (evidence.kind == 1U) {
    const auto v1 = V1CanonicalCodec::decodeVote(evidence.firstSignedObject);
    const auto v2 = V1CanonicalCodec::decodeVote(evidence.secondSignedObject);
    if (v1.chainId != v2.chainId || v1.genesisHash != v2.genesisHash ||
        v1.height != v2.height || v1.round != v2.round ||
        v1.step != v2.step || v1.validatorId != v2.validatorId ||
        v1.blockId == v2.blockId) {
      throw std::invalid_argument(
          "DOUBLE_VOTE evidence must carry conflicting votes for the same position");
    }
    return;
  }
  const auto p1 = V1CanonicalCodec::decodeSignedProposalHeader(evidence.firstSignedObject);
  const auto p2 = V1CanonicalCodec::decodeSignedProposalHeader(evidence.secondSignedObject);
  // The signer and its round, not the creator of a reproposed value.
  if (p1.header.chainId != p2.header.chainId ||
      p1.header.genesisHash != p2.header.genesisHash ||
      p1.header.height != p2.header.height || p1.round != p2.round ||
      p1.proposer != p2.proposer ||
      V1CanonicalCodec::hashHeader(p1.header) == V1CanonicalCodec::hashHeader(p2.header)) {
    throw std::invalid_argument(
        "DOUBLE_PROPOSAL evidence must carry conflicting headers for the same position");
  }
}

std::vector<unsigned char> evidencePayloadBytes(const Evidence &evidence) {
  if (evidence.kind != 1U && evidence.kind != 2U) {
    throw std::invalid_argument("evidence kind must be 1 or 2");
  }
  if (evidence.firstSignedObject >= evidence.secondSignedObject) {
    throw std::invalid_argument(
        "evidence signed objects must be distinct and strictly ordered");
  }
  validateEvidence(evidence);
  Buffer buf;
  buf.writeU8(evidence.kind);
  buf.writeBytes(evidence.firstSignedObject);
  buf.writeBytes(evidence.secondSignedObject);
  return buf.take();
}

std::vector<unsigned char> evidenceBytes(const Evidence &evidence) {
  return completeTopLevel(Kind::EVIDENCE, evidencePayloadBytes(evidence));
}

Evidence parseEvidencePayload(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  Evidence ev;
  ev.kind = cur.readU8();
  if (ev.kind != 1U && ev.kind != 2U) {
    throw std::invalid_argument("evidence kind must be 1 or 2");
  }
  const auto kind = ev.kind == 1U ? Kind::VOTE : Kind::SIGNED_PROPOSAL_HEADER;
  ev.firstSignedObject = cur.readBytes(V1EncodingPrimitives::maxObjectBytes(kind));
  ev.secondSignedObject = cur.readBytes(V1EncodingPrimitives::maxObjectBytes(kind));
  cur.requireExhausted();
  if (evidencePayloadBytes(ev) != bytes) {
    throw std::invalid_argument("noncanonical evidence encoding");
  }
  return ev;
}

} // namespace

std::vector<unsigned char>
V1CanonicalCodec::encodeEvidence(const Evidence &evidence) {
  return evidenceBytes(evidence);
}

V1CanonicalCodec::Evidence
V1CanonicalCodec::decodeEvidence(const std::vector<unsigned char> &bytes) {
  return parseEvidencePayload(unwrapTopLevel(Kind::EVIDENCE, bytes));
}

// --- Kind 4: BLOCK_BODY ---

namespace {

using BlockBody = V1CanonicalCodec::BlockBody;

std::vector<unsigned char> blockBodyPayloadBytes(
    const BlockBody &body, std::uint32_t maxTxBytes = Meter::kMaxTxBytes,
    std::uint32_t maxBlockBytes = Meter::kMaxBodyBytes) {
  if (body.transactions.size() > MAX_BLOCK_TRANSACTIONS ||
      body.evidence.size() > MAX_BLOCK_EVIDENCE ||
      body.systemRecords.size() > MAX_BLOCK_SYSTEM_RECORDS) {
    throw std::invalid_argument("block body list exceeds its v1 count cap");
  }
  Buffer buf;
  buf.writeU32(static_cast<std::uint32_t>(body.transactions.size()));
  std::set<Digest> txIds;
  for (const auto &tx : body.transactions) {
    const auto txBytes = V1CanonicalCodec::encodeTransaction(tx);
    if (txBytes.size() > maxTxBytes) {
      throw std::invalid_argument("v1 transaction exceeds active byte limit");
    }
    const Digest txId = V1EncodingPrimitives::hash("TXID", txBytes);
    if (!txIds.insert(txId).second) {
      throw std::invalid_argument("duplicate transaction ID in block body");
    }
    buf.writeNested(unwrapTopLevel(Kind::TRANSACTION, txBytes));
    if (TOP_LEVEL_PREFIX_SIZE + buf.bytes().size() > maxBlockBytes) {
      throw std::invalid_argument("v1 transactions exceed active block byte limit");
    }
  }

  buf.writeU32(static_cast<std::uint32_t>(body.evidence.size()));
  std::optional<Digest> prevEvId;
  for (const auto &ev : body.evidence) {
    const auto evPayload = evidencePayloadBytes(ev);
    if (body.evidence.size() > 1) {
      const Digest evId = V1EncodingPrimitives::hash(
          "EVIDENCE", completeTopLevel(Kind::EVIDENCE, evPayload));
      if (prevEvId.has_value() && !(*prevEvId < evId)) {
        throw std::invalid_argument(
            "block body evidence must be strictly sorted by evidence ID");
      }
      prevEvId = evId;
    }
    buf.writeNested(evPayload);
  }

  buf.writeU32(static_cast<std::uint32_t>(body.systemRecords.size()));
  std::set<std::pair<std::uint8_t, Digest>> seenRecords;
  RecordPhase previous = RecordPhase::Slash;
  for (std::size_t i = 0; i < body.systemRecords.size(); ++i) {
    const auto &rec = body.systemRecords[i];
    const auto phase = recordPhase(rec.tag);
    if (!seenRecords.emplace(rec.tag, rec.affectedId).second ||
        phase < previous ||
        (i > 0 && phase == previous && phase != RecordPhase::Execution &&
         body.systemRecords[i - 1].affectedId >= rec.affectedId)) {
      throw std::invalid_argument(
          "duplicate or out-of-order system transition record");
    }
    buf.writeNested(V1CanonicalCodec::encodeSystemRecord(rec));
    previous = phase;
  }
  if (TOP_LEVEL_PREFIX_SIZE + buf.bytes().size() > maxBlockBytes) {
    throw std::invalid_argument("v1 block exceeds active byte limit");
  }
  return buf.take();
}

BlockBody parseBlockBodyPayload(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  BlockBody body;
  const std::uint32_t txCount =
      cur.readListCount(MAX_BLOCK_TRANSACTIONS, 4U + 8U);
  body.transactions.reserve(txCount);
  for (std::uint32_t i = 0; i < txCount; ++i) {
    const auto txBytes = cur.readBytes(nestedCap(Kind::TRANSACTION));
    body.transactions.push_back(V1CanonicalCodec::decodeTransaction(
        completeTopLevel(Kind::TRANSACTION, txBytes)));
  }

  const std::uint32_t evCount =
      cur.readListCount(MAX_BLOCK_EVIDENCE, 4U + 8U);
  body.evidence.reserve(evCount);
  for (std::uint32_t i = 0; i < evCount; ++i) {
    body.evidence.push_back(
        parseEvidencePayload(cur.readBytes(nestedCap(Kind::EVIDENCE))));
  }

  const std::uint32_t sysCount =
      cur.readListCount(MAX_BLOCK_SYSTEM_RECORDS, 4U + 101U);
  body.systemRecords.reserve(sysCount);
  for (std::uint32_t i = 0; i < sysCount; ++i) {
    const auto recBytes = cur.readBytes(MAX_SYSTEM_RECORD_BYTES);
    body.systemRecords.push_back(
        V1CanonicalCodec::decodeSystemRecord(recBytes));
  }
  cur.requireExhausted();
  if (blockBodyPayloadBytes(body) != bytes) {
    throw std::invalid_argument("noncanonical block body payload");
  }
  return body;
}

} // namespace

std::vector<unsigned char>
V1CanonicalCodec::encodeBlockBodyPayload(const BlockBody &body) {
  return blockBodyPayloadBytes(body);
}

V1CanonicalCodec::BlockBody V1CanonicalCodec::decodeBlockBodyPayload(
    const std::vector<unsigned char> &bytes) {
  return parseBlockBodyPayload(bytes);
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
  return V1EncodingPrimitives::topLevel(Kind::VOTE, buf.take());
}

std::vector<unsigned char> V1CanonicalCodec::encodeVote(const Vote &vote) {
  auto payload = encodeVoteUnsignedPreimage(vote);
  payload.insert(payload.end(), vote.signature.begin(), vote.signature.end());
  if (payload.size() > V1EncodingPrimitives::maxObjectBytes(Kind::VOTE)) {
    throw std::length_error("vote exceeds its v1 byte limit");
  }
  return payload;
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

namespace {

V1CanonicalCodec::ValidatorEntry registrationSigner(const PublicKeyBytes &key) {
  return {.validatorId = V1CanonicalCodec::deriveValidatorId(key),
          .consensusKey = key};
}

} // namespace

bool V1CanonicalCodec::verifyVoteSignature(
    const Vote &vote, const PublicKeyBytes &registrationKey) {
  return verifyVoteSignature(vote, registrationSigner(registrationKey));
}

bool V1CanonicalCodec::verifyVoteSignature(
    const Vote &vote, const ValidatorEntry &signer) {
  return signer.validatorId == vote.validatorId &&
         !isZeroDigest(signer.consensusKey) &&
         verifyDomainPreimage("SIGN/VOTE", encodeVoteUnsignedPreimage(vote),
                              signer.consensusKey, vote.signature);
}

// --- Kind 8: QUORUM_CERTIFICATE ---

V1CanonicalCodec::Vote
V1CanonicalCodec::certificateVote(const QuorumCertificate &qc,
                                  const QcVote &entry) {
  Vote vote;
  vote.chainId = qc.chainId;
  vote.genesisHash = qc.genesisHash;
  vote.height = qc.height;
  vote.round = qc.round;
  vote.step = qc.step;
  vote.blockId = qc.blockId;
  vote.validatorId = entry.validatorId;
  vote.voteTime = entry.voteTime;
  vote.signature = entry.signature;
  return vote;
}

std::vector<unsigned char> V1CanonicalCodec::encodeQuorumCertificatePayload(
    const QuorumCertificate &qc) {
  if (qc.height == 0 || (qc.step != 1U && qc.step != 2U) || qc.votes.empty() ||
      qc.votes.size() > MAX_VALIDATOR_SET_ENTRIES || qc.totalWeight == 0) {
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
  buf.writeChainId(qc.chainId);
  buf.writeDigest(qc.genesisHash);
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
    const auto &entry = qc.votes[i];
    if (entry.voteTime <= 0) {
      throw std::invalid_argument("certificate vote times must be positive");
    }
    if (i > 0 && !(qc.votes[i - 1].validatorId < entry.validatorId)) {
      throw std::invalid_argument(
          "quorum certificate votes must be strictly sorted by validator_id");
    }
    buf.writeU32(static_cast<std::uint32_t>(QC_VOTE_BYTES));
    buf.writeDigest(entry.validatorId);
    buf.writeI64(entry.voteTime);
    buf.writeSignature(entry.signature);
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
  qc.chainId = cur.readChainId();
  qc.genesisHash = cur.readDigest();
  qc.height = cur.readU64();
  qc.round = cur.readU64();
  qc.step = cur.readU8();
  if (cur.readBool()) {
    qc.blockId = cur.readDigest();
  }
  qc.setRoot = cur.readDigest();
  const std::uint32_t voteCount =
      cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + QC_VOTE_BYTES);
  qc.votes.reserve(voteCount);
  for (std::uint32_t i = 0; i < voteCount; ++i) {
    Cursor entry(cur.readBytes(QC_VOTE_BYTES));
    QcVote vote;
    vote.validatorId = entry.readDigest();
    vote.voteTime = entry.readI64();
    vote.signature = entry.readSignature();
    entry.requireExhausted();
    qc.votes.push_back(vote);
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
    const V1CanonicalCodec::BlockBody &body,
    const std::vector<unsigned char> &bodyPayload) {
  const auto fullBodyBytes = completeTopLevel(Kind::BLOCK_BODY, bodyPayload);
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
    txLeaves.push_back(V1CanonicalCodec::encodeTransaction(tx));
  }
  if (header.txRoot != V1EncodingPrimitives::merkleRoot("tx", txLeaves)) {
    throw std::invalid_argument("header.tx_root does not match body transactions");
  }
  std::vector<std::vector<unsigned char>> evLeaves;
  evLeaves.reserve(body.evidence.size());
  for (const auto &ev : body.evidence) {
    evLeaves.push_back(evidenceBytes(ev));
  }
  if (header.evidenceRoot !=
      V1EncodingPrimitives::merkleRoot("evidence", evLeaves)) {
    throw std::invalid_argument(
        "header.evidence_root does not match body evidence");
  }
}

using QuorumCertificate = V1CanonicalCodec::QuorumCertificate;

bool sameNetwork(const QuorumCertificate &qc,
                 const V1CanonicalCodec::Header &header) {
  return qc.chainId == header.chainId && qc.genesisHash == header.genesisHash;
}

// Object-level binding only. The signatures need the parent height's set.
void requireParentCertificate(const V1CanonicalCodec::Header &header,
                              const std::optional<QuorumCertificate> &qc) {
  if (header.height == 1U) {
    if (qc.has_value()) {
      throw std::invalid_argument("height 1 must omit parent_qc");
    }
    return;
  }
  if (!qc.has_value()) {
    throw std::invalid_argument("every height above 1 requires parent_qc");
  }
  if (!sameNetwork(*qc, header) || qc->height != header.height - 1U ||
      qc->step != 2U || qc->blockId != std::optional<Digest>(header.parentId) ||
      V1CanonicalCodec::hashQuorumCertificate(*qc) != header.parentQcHash) {
    throw std::invalid_argument(
        "parent_qc does not match the header's parent commitment");
  }
}

// A certificate for this exact header. It cannot precede the value's round.
void requireValueCertificate(const V1CanonicalCodec::Header &header,
                             const QuorumCertificate &qc, std::uint8_t step) {
  if (!sameNetwork(qc, header) || qc.height != header.height ||
      qc.step != step || qc.round < header.round ||
      qc.blockId !=
          std::optional<Digest>(V1CanonicalCodec::hashHeader(header)) ||
      qc.setRoot != header.validatorSetRoot) {
    throw std::invalid_argument("certificate does not certify this header");
  }
}

void requireProposalBindings(const Proposal &proposal) {
  validateHeaderAndBodyCommitments(proposal.header, proposal.body,
                                   blockBodyPayloadBytes(proposal.body));
  requireParentCertificate(proposal.header, proposal.parentQc);
  if (proposal.validRound.has_value() != proposal.validPrevoteQc.has_value()) {
    throw std::invalid_argument(
        "proposal valid_round and valid_prevote_qc must have matching presence");
  }
  if (proposal.validPrevoteQc.has_value()) {
    requireValueCertificate(proposal.header, *proposal.validPrevoteQc, 1U);
    if (proposal.validPrevoteQc->round != *proposal.validRound) {
      throw std::invalid_argument("valid_prevote_qc is for another round");
    }
  }
}

void writeOptionalCertificate(Buffer &buf,
                              const std::optional<QuorumCertificate> &qc) {
  buf.writeBool(qc.has_value());
  if (qc.has_value()) {
    buf.writeNested(V1CanonicalCodec::encodeQuorumCertificatePayload(*qc));
  }
}

std::optional<QuorumCertificate> readOptionalCertificate(Cursor &cur) {
  if (!cur.readBool()) {
    return std::nullopt;
  }
  return V1CanonicalCodec::decodeQuorumCertificatePayload(
      cur.readBytes(nestedCap(Kind::QUORUM_CERTIFICATE)));
}

// Requires canonical fields and a canonical kind 15 commitment, nothing more.
std::vector<unsigned char> proposalBytes(const Proposal &proposal) {
  (void)V1CanonicalCodec::encodeProposalUnsignedPreimage(proposal);
  Buffer buf;
  buf.writeNested(V1CanonicalCodec::encodeHeaderPayload(proposal.header));
  buf.writeNested(blockBodyPayloadBytes(proposal.body));
  buf.writeU64(proposal.round);
  buf.writeDigest(proposal.proposer);
  writeOptionalCertificate(buf, proposal.parentQc);
  buf.writeBool(proposal.validRound.has_value());
  if (proposal.validRound.has_value()) {
    buf.writeU64(*proposal.validRound);
  }
  writeOptionalCertificate(buf, proposal.validPrevoteQc);
  buf.writeSignature(proposal.signature);
  return completeTopLevel(Kind::PROPOSAL, buf.take());
}

Proposal parseProposal(const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::PROPOSAL, bytes);
  Cursor cur(payload);
  Proposal prop;
  prop.header = V1CanonicalCodec::decodeHeaderPayload(
      cur.readBytes(nestedCap(Kind::HEADER)));
  prop.body = parseBlockBodyPayload(cur.readBytes(nestedCap(Kind::BLOCK_BODY)));
  prop.round = cur.readU64();
  prop.proposer = cur.readDigest();
  prop.parentQc = readOptionalCertificate(cur);
  if (cur.readBool()) {
    prop.validRound = cur.readU64();
  }
  prop.validPrevoteQc = readOptionalCertificate(cur);
  prop.signature = cur.readSignature();
  cur.requireExhausted();
  if (proposalBytes(prop) != bytes) {
    throw std::invalid_argument("noncanonical proposal encoding");
  }
  return prop;
}

constexpr std::size_t MAX_HEADER_PAYLOAD_BYTES = 564;

std::vector<unsigned char> signedProposalHeaderPreimage(
    const SignedProposalHeader &signedHeader) {
  const auto &header = signedHeader.header;
  const auto &validRound = signedHeader.validRound;
  // A value is either new in this round or certified since it was created.
  const bool authorized =
      validRound ? header.round <= *validRound &&
                       *validRound < signedHeader.round &&
                       !isZeroDigest(signedHeader.prevoteQcHash)
                 : header.round == signedHeader.round &&
                       header.proposer == signedHeader.proposer &&
                       isZeroDigest(signedHeader.prevoteQcHash);
  if (header.height == 0 || !authorized) {
    throw std::invalid_argument("invalid signed proposal header commitment");
  }
  const auto headerBytes = V1CanonicalCodec::encodeHeaderPayload(header);
  Buffer buf;
  buf.writeBytes(headerBytes);
  buf.writeRaw(std::vector<unsigned char>(MAX_HEADER_PAYLOAD_BYTES - headerBytes.size(), 0));
  buf.writeU64(signedHeader.round);
  buf.writeDigest(signedHeader.proposer);
  buf.writeU8(validRound.has_value() ? 1U : 0U);
  buf.writeU64(validRound.value_or(0));
  buf.writeDigest(signedHeader.prevoteQcHash);
  return completeTopLevel(Kind::SIGNED_PROPOSAL_HEADER, buf.take());
}

} // namespace

V1CanonicalCodec::SignedProposalHeader
V1CanonicalCodec::signedProposalHeader(const Proposal &proposal) {
  if (proposal.validRound.has_value() != proposal.validPrevoteQc.has_value()) {
    throw std::invalid_argument("proposal valid_round and valid_prevote_qc must have matching presence");
  }
  return {proposal.header, proposal.round, proposal.proposer,
          proposal.validRound,
          proposal.validPrevoteQc ? hashQuorumCertificate(*proposal.validPrevoteQc) : Digest{},
          proposal.signature};
}

std::vector<unsigned char>
V1CanonicalCodec::encodeSignedProposalHeader(const SignedProposalHeader &header) {
  auto bytes = signedProposalHeaderPreimage(header);
  bytes.insert(bytes.end(), header.signature.begin(), header.signature.end());
  return bytes;
}

V1CanonicalCodec::SignedProposalHeader V1CanonicalCodec::decodeSignedProposalHeader(
    const std::vector<unsigned char> &bytes) {
  if (bytes.size() != V1EncodingPrimitives::kSignedProposalHeaderBytes) {
    throw std::invalid_argument("signed proposal header must have its fixed size");
  }
  const auto payload = unwrapTopLevel(Kind::SIGNED_PROPOSAL_HEADER, bytes);
  Cursor cur(payload);
  const auto headerBytes = cur.readBytes(MAX_HEADER_PAYLOAD_BYTES);
  SignedProposalHeader result;
  result.header = decodeHeaderPayload(headerBytes);
  (void)cur.readRaw(MAX_HEADER_PAYLOAD_BYTES - headerBytes.size());
  result.round = cur.readU64();
  result.proposer = cur.readDigest();
  const bool hasValidRound = cur.readBool();
  const auto validRound = cur.readU64();
  if (hasValidRound) {
    result.validRound = validRound;
  }
  result.prevoteQcHash = cur.readDigest();
  result.signature = cur.readSignature();
  cur.requireExhausted();
  if (encodeSignedProposalHeader(result) != bytes) {
    throw std::invalid_argument("noncanonical signed proposal header");
  }
  return result;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeProposalUnsignedPreimage(const Proposal &proposal) {
  return signedProposalHeaderPreimage(signedProposalHeader(proposal));
}

std::vector<unsigned char>
V1CanonicalCodec::encodeProposal(const Proposal &proposal) {
  requireProposalBindings(proposal);
  return proposalBytes(proposal);
}

V1CanonicalCodec::Proposal
V1CanonicalCodec::decodeProposal(const std::vector<unsigned char> &bytes) {
  auto proposal = parseProposal(bytes);
  requireProposalBindings(proposal);
  return proposal;
}

V1CanonicalCodec::Proposal V1CanonicalCodec::decodeProposalFields(
    const std::vector<unsigned char> &bytes) {
  return parseProposal(bytes);
}

bool V1CanonicalCodec::verifySignedProposalHeader(
    const SignedProposalHeader &header, const PublicKeyBytes &registrationKey) {
  return verifySignedProposalHeader(header, registrationSigner(registrationKey));
}

bool V1CanonicalCodec::verifySignedProposalHeader(
    const SignedProposalHeader &header, const ValidatorEntry &signer) {
  return signer.validatorId == header.proposer &&
         !isZeroDigest(signer.consensusKey) &&
         verifyDomainPreimage("SIGN/PROPOSAL", signedProposalHeaderPreimage(header),
                              signer.consensusKey, header.signature);
}

bool V1CanonicalCodec::verifyProposalPrevote(
    const Proposal &proposal, const ValidatorSet &validators) {
  try {
    if (!proposal.validPrevoteQc) {
      return !proposal.validRound && proposal.round == proposal.header.round &&
             proposal.proposer == proposal.header.proposer;
    }
    const auto &qc = *proposal.validPrevoteQc;
    // The block ID includes both parent_id and parent_qc_hash. A quorum
    // for another parent certificate cannot authorize this reproposal.
    requireValueCertificate(proposal.header, qc, 1U);
    return proposal.validRound == qc.round && qc.round < proposal.round &&
           verifyQuorumCertificate(qc, validators);
  } catch (const std::exception &) {
    return false;
  }
}

// --- Kind 12: FINALIZED_ARTIFACT ---

namespace {

// Reserve certificate space before a proposal can depend on the identities
// or number of eventual signers. Use actual receipt framing, including the
// outer length and excluding the standalone prefix.
void checkReceiptBudget(std::size_t bodyBytes,
                        const std::vector<V1CanonicalCodec::Receipt> &receipts) {
  if (receipts.size() > MAX_RECEIPTS) {
    throw std::invalid_argument("too many v1 receipts");
  }
  std::uint64_t nested = 0;
  for (const auto &receipt : receipts) {
    if (receipt.effectIds.size() > MAX_RECEIPT_EFFECT_IDS) {
      throw std::invalid_argument("too many v1 receipt effects");
    }
    nested += Meter::kEmptyReceiptBytes - 4 + 32 * receipt.effectIds.size();
  }
  if (!Meter::fitsFinalizedArtifact(bodyBytes, nested)) {
    throw std::invalid_argument("v1 receipts exceed finalized transport budget");
  }
}

} // namespace

std::uint32_t V1CanonicalCodec::validateBlockInputCapacity(
    const ParameterSet &parameters, const BlockBody &body) {
  (void)encodeParameterSetPayload(parameters);
  const auto payload = blockBodyPayloadBytes(body, parameters.maxTxBytes,
                                              parameters.maxBlockBytes);
  return static_cast<std::uint32_t>(TOP_LEVEL_PREFIX_SIZE + payload.size());
}

std::uint64_t V1CanonicalCodec::validateBlockCapacity(
    const ParameterSet &parameters, const BlockBody &body,
    const std::vector<Receipt> &receipts, std::uint32_t accountedValidators,
    std::span<const std::uint32_t> newLots) {
  const auto bodyBytes = validateBlockInputCapacity(parameters, body);
  const auto limits = resources(parameters);
  const auto users = body.transactions.size();
  if (users != newLots.size() ||
      receipts.size() != users + body.systemRecords.size()) {
    throw std::invalid_argument("invalid body size or execution result count");
  }
  checkReceiptBudget(bodyBytes, receipts);

  std::vector<std::uint64_t> userUnits, proofUnits, systemUnits;
  std::size_t actions = 0;
  for (std::size_t i = 0; i < users; ++i) {
    const auto &tx = body.transactions[i];
    const auto &receipt = receipts[i];
    const auto bytes = encodeTransaction(tx);
    const auto units = Meter::transactionUnits(
        limits, {tx.type, static_cast<std::uint32_t>(bytes.size()),
                 static_cast<std::uint32_t>(encodeReceipt(receipt).size()),
                 static_cast<std::uint32_t>(tx.inputLots.size()), newLots[i],
                 static_cast<std::uint32_t>(receipt.effectIds.size())});
    if (!units || *units != receipt.units || receipt.fee != tx.fee ||
        receipt.txOrRecordId != V1EncodingPrimitives::hash("TXID", bytes)) {
      throw std::invalid_argument("invalid metered transaction receipt");
    }
    userUnits.push_back(*units);
    actions += tx.type == 13;
  }
  for (const auto &proof : body.evidence) {
    const auto units = Meter::evidenceUnits(
        static_cast<std::uint32_t>(encodeEvidence(proof).size()));
    if (!units) {
      throw std::invalid_argument("invalid metered evidence");
    }
    proofUnits.push_back(*units);
  }
  std::array<std::size_t, 11> counts{};
  for (std::size_t i = 0; i < body.systemRecords.size(); ++i) {
    const auto &record = body.systemRecords[i];
    const auto &receipt = receipts[users + i];
    const Meter::SystemRecordWork work{
        static_cast<std::uint32_t>(4 + encodeSystemRecord(record).size()),
        static_cast<std::uint32_t>(encodeReceipt(receipt).size()),
        static_cast<std::uint32_t>(receipt.effectIds.size())};
    const auto units = record.tag == 10
                           ? Meter::livenessRecordUnits(work, accountedValidators)
                           : Meter::systemRecordUnits(work);
    if (!units || *units != receipt.units || receipt.fee != 0 ||
        receipt.txOrRecordId != hashSystemRecord(record) ||
        receipt.effectIds.front() != record.affectedId) {
      throw std::invalid_argument("invalid metered system receipt");
    }
    ++counts.at(record.tag);
    systemUnits.push_back(*units);
  }
  // Exact eligibility and completeness still require execution on the parent.
  if (counts[1] != body.evidence.size() || counts[2] > 128 || counts[3] > 1 ||
      counts[4] > 128 || counts[6] > 1 || counts[8] > 1 ||
      counts[5] + counts[7] + counts[8] != actions ||
      (counts[4] && (counts[2] || counts[3] || counts[6])) ||
      counts[9] != 1 || counts[10] != 1) {
    throw std::invalid_argument("invalid v1 system record counts");
  }
  const auto total = Meter::blockUnits(limits, bodyBytes, userUnits, proofUnits,
                                        systemUnits);
  if (!total) {
    throw std::invalid_argument("v1 execution exceeds block limits");
  }
  return *total;
}

std::vector<unsigned char> V1CanonicalCodec::encodeFinalizedArtifact(
    const FinalizedArtifact &artifact) {
  if (artifact.header.height == 0) {
    throw std::invalid_argument(
        "finalized artifact header height must be positive");
  }
  const auto bodyPayload = blockBodyPayloadBytes(artifact.body);
  checkReceiptBudget(TOP_LEVEL_PREFIX_SIZE + bodyPayload.size(), artifact.receipts);
  validateHeaderAndBodyCommitments(artifact.header, artifact.body, bodyPayload);

  std::vector<std::vector<unsigned char>> receiptLeaves;
  receiptLeaves.reserve(artifact.receipts.size());
  for (const auto &rcpt : artifact.receipts) {
    receiptLeaves.push_back(encodeReceipt(rcpt));
  }
  if (artifact.header.receiptRoot !=
      V1EncodingPrimitives::merkleRoot("receipt", receiptLeaves)) {
    throw std::invalid_argument(
        "header.receipt_root does not match finalized artifact receipts");
  }

  requireParentCertificate(artifact.header, artifact.parentQc);
  requireValueCertificate(artifact.header, artifact.finalQc, 2U);

  Buffer buf;
  buf.writeNested(encodeHeaderPayload(artifact.header));
  buf.writeNested(bodyPayload);
  buf.writeU32(static_cast<std::uint32_t>(artifact.receipts.size()));
  for (const auto &rcpt : artifact.receipts) {
    buf.writeNested(unwrapTopLevel(Kind::RECEIPT, encodeReceipt(rcpt)));
  }
  writeOptionalCertificate(buf, artifact.parentQc);
  buf.writeNested(encodeQuorumCertificatePayload(artifact.finalQc));
  return V1EncodingPrimitives::topLevel(Kind::FINALIZED_ARTIFACT, buf.take());
}

V1CanonicalCodec::FinalizedArtifact V1CanonicalCodec::decodeFinalizedArtifact(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::FINALIZED_ARTIFACT, bytes);
  Cursor cur(payload);
  FinalizedArtifact art;
  art.header = decodeHeaderPayload(cur.readBytes(nestedCap(Kind::HEADER)));
  art.body = parseBlockBodyPayload(cur.readBytes(nestedCap(Kind::BLOCK_BODY)));
  const std::uint32_t rcptCount = cur.readListCount(MAX_RECEIPTS, 88U);
  art.receipts.reserve(rcptCount);
  for (std::uint32_t i = 0; i < rcptCount; ++i) {
    art.receipts.push_back(decodeReceipt(completeTopLevel(
        Kind::RECEIPT, cur.readBytes(nestedCap(Kind::RECEIPT)))));
  }
  art.parentQc = readOptionalCertificate(cur);
  art.finalQc = decodeQuorumCertificatePayload(
      cur.readBytes(nestedCap(Kind::QUORUM_CERTIFICATE)));
  cur.requireExhausted();
  if (encodeFinalizedArtifact(art) != bytes) {
    throw std::invalid_argument("noncanonical finalized artifact encoding");
  }
  return art;
}

// --- State Leaf Domains (1..13) ---

namespace {

Digest stateDigestKey(const std::vector<unsigned char> &key,
                      std::string_view domainName) {
  if (key.size() != Digest{}.size()) {
    throw std::invalid_argument(std::string(domainName) +
                                " state key must be exactly 32 bytes");
  }
  Digest out{};
  std::copy(key.begin(), key.end(), out.begin());
  return out;
}

std::uint64_t stateU64Key(const std::vector<unsigned char> &key,
                          std::string_view domainName) {
  if (key.size() != sizeof(std::uint64_t)) {
    throw std::invalid_argument(std::string(domainName) +
                                " state key must be exactly 8 bytes");
  }
  std::uint64_t value = 0;
  for (const unsigned char byte : key) {
    value = (value << 8U) | static_cast<std::uint64_t>(byte);
  }
  return value;
}

void validateStateLotList(const std::vector<Digest> &lots,
                          std::string_view fieldName) {
  if (lots.size() > MAX_POSITION_LOTS) {
    throw std::invalid_argument(std::string(fieldName) +
                                " exceeds the v1 list cap");
  }
  for (std::size_t i = 1; i < lots.size(); ++i) {
    if (!(lots[i - 1] < lots[i])) {
      throw std::invalid_argument(std::string(fieldName) +
                                  " must be strictly sorted and unique");
    }
  }
}

bool isZeroStateKey(const std::vector<unsigned char> &key) {
  return stateDigestKey(key, "singleton") == ZERO_DIGEST;
}

} // namespace

std::vector<unsigned char> V1CanonicalCodec::encodeStateValue(
    std::uint8_t domain, const StateValueVariant &value) {
  Buffer buf;
  switch (domain) {
  case 1U: {
    const auto *v = std::get_if<AccountStateValue>(&value);
    if (v == nullptr || (isZeroDigest(v->key) && v->nonce != 0)) {
      throw std::invalid_argument("invalid StateLeaf domain 1 ACCOUNT value");
    }
    buf.writeU64(v->nonce);
    buf.writeU64(v->available);
    buf.writeDigest(v->key);
    break;
  }
  case 2U: {
    const auto *v = std::get_if<CoinLotStateValue>(&value);
    if (v == nullptr || v->amount == 0 || v->status < 1U ||
        v->status > 7U || v->unlockTime < 0) {
      throw std::invalid_argument("invalid StateLeaf domain 2 COIN_LOT value");
    }
    buf.writeDigest(v->originId);
    buf.writeDigest(v->owner);
    buf.writeU64(v->amount);
    buf.writeU64(v->createdHeight);
    buf.writeU8(v->status);
    buf.writeI64(v->unlockTime);
    break;
  }
  case 3U: {
    const auto *v = std::get_if<StakeStateValue>(&value);
    if (v == nullptr || (v->unlockAmount == 0) != (v->unlockEpoch == 0)) {
      throw std::invalid_argument("invalid StateLeaf domain 3 STAKE value");
    }
    validateStateLotList(v->lockedLots, "STAKE locked_lots");
    validateStateLotList(v->unbondingLots, "STAKE unbonding_lots");
    if (v->lockedLots.size() + v->unbondingLots.size() > MAX_POSITION_LOTS) {
      throw std::invalid_argument("STAKE position exceeds its combined lot cap");
    }
    for (const auto &lot : v->lockedLots) {
      if (std::binary_search(v->unbondingLots.begin(), v->unbondingLots.end(),
                             lot)) {
        throw std::invalid_argument(
            "STAKE locked_lots and unbonding_lots must be disjoint");
      }
    }
    buf.writeDigest(v->owner);
    buf.writeDigest(v->validatorId);
    buf.writeU32(static_cast<std::uint32_t>(v->lockedLots.size()));
    for (const auto &lot : v->lockedLots) {
      buf.writeDigest(lot);
    }
    buf.writeU32(static_cast<std::uint32_t>(v->unbondingLots.size()));
    for (const auto &lot : v->unbondingLots) {
      buf.writeDigest(lot);
    }
    buf.writeU64(v->eligibleEpoch);
    buf.writeU64(v->unlockAmount);
    buf.writeU64(v->unlockEpoch);
    break;
  }
  case 4U: {
    const auto *v = std::get_if<ValidatorStateValue>(&value);
    if (v == nullptr || v->status < 1U || v->status > 5U ||
        v->jailedUntil < 0 || isZeroDigest(v->consensusKey) ||
        v->pendingKey == v->consensusKey ||
        isZeroDigest(v->pendingKey) != (v->rotationEpoch == 0)) {
      throw std::invalid_argument("invalid StateLeaf domain 4 VALIDATOR value");
    }
    buf.writeDigest(v->owner);
    buf.writeDigest(v->consensusKey);
    buf.writeU8(v->status);
    buf.writeU64(v->activationEpoch);
    buf.writeU64(v->exitEpoch);
    buf.writeI64(v->jailedUntil);
    buf.writeDigest(v->positionId);
    buf.writeDigest(v->pendingKey);
    buf.writeU64(v->rotationEpoch);
    break;
  }
  case 5U: {
    const auto *v = std::get_if<ProposalStateValue>(&value);
    if (v == nullptr || v->decodedAction.kind != v->kind ||
        v->closeEpoch < v->openEpoch || v->expiryEpoch < v->closeEpoch ||
        v->decision < 1U || v->decision > 5U) {
      throw std::invalid_argument("invalid StateLeaf domain 5 PROPOSAL value");
    }
    const auto action = encodeGovernanceAction(v->decodedAction);
    if (!v->actionBytes.empty() && v->actionBytes != action) {
      throw std::invalid_argument("PROPOSAL state actionBytes mismatch");
    }
    buf.writeU8(v->kind);
    buf.writeBytes(action);
    buf.writeDigest(v->depositLotId);
    buf.writeU64(v->openEpoch);
    buf.writeU64(v->closeEpoch);
    buf.writeU64(v->expiryEpoch);
    buf.writeU8(v->decision);
    break;
  }
  case 6U: {
    const auto *v = std::get_if<GovernanceVoteStateValue>(&value);
    if (v == nullptr || v->choice < 1U || v->choice > 3U ||
        v->snapshotWeight == 0) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 6 GOVERNANCE_VOTE value");
    }
    buf.writeU8(v->choice);
    buf.writeU64(v->snapshotWeight);
    break;
  }
  case 7U: {
    const auto *v = std::get_if<TreasuryExecutionStateValue>(&value);
    if (v == nullptr || v->amount == 0) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 7 TREASURY_EXECUTION value");
    }
    buf.writeDigest(v->recipient);
    buf.writeU64(v->amount);
    buf.writeU64(v->executionEpoch);
    break;
  }
  case 8U: {
    const auto *v = std::get_if<SupplyStateValue>(&value);
    if (v == nullptr || v->genesis == 0) {
      throw std::invalid_argument("invalid StateLeaf domain 8 SUPPLY value");
    }
    const unsigned __int128 created =
        static_cast<unsigned __int128>(v->genesis) + v->minted;
    const unsigned __int128 destroyed =
        static_cast<unsigned __int128>(v->burned) + v->slashedBurned;
    if (destroyed > created) {
      throw std::invalid_argument("SUPPLY destroyed units exceed created units");
    }
    buf.writeU64(v->genesis);
    buf.writeU64(v->minted);
    buf.writeU64(v->burned);
    buf.writeU64(v->slashedBurned);
    break;
  }
  case 9U: {
    const auto *v = std::get_if<ParameterScheduleStateValue>(&value);
    if (v == nullptr) {
      throw std::invalid_argument(
          "StateLeaf domain 9 PARAMETER_SCHEDULE variant mismatch");
    }
    return encodeParameterSet(v->parameters);
  }
  case 10U: {
    const auto *v = std::get_if<EvidenceStateValue>(&value);
    if (v == nullptr || v->inclusionHeight == 0) {
      throw std::invalid_argument("invalid StateLeaf domain 10 EVIDENCE value");
    }
    buf.writeU64(v->inclusionHeight);
    buf.writeDigest(v->offender);
    buf.writeU64(v->slash);
    break;
  }
  case 11U: {
    const auto *v = std::get_if<UpgradeScheduleStateValue>(&value);
    if (v == nullptr || v->fromVersion == 0 ||
        v->toVersion != static_cast<std::uint32_t>(v->fromVersion) + 1U ||
        v->status < 1U || v->status > 3U) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 11 UPGRADE_SCHEDULE value");
    }
    buf.writeU16(v->fromVersion);
    buf.writeU16(v->toVersion);
    buf.writeDigest(v->previousRulesHash);
    buf.writeDigest(v->nextRulesHash);
    buf.writeDigest(v->ruleBundleHash);
    buf.writeDigest(v->vectorsHash);
    buf.writeDigest(v->migrationHash);
    buf.writeU8(v->status);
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
    buf.writeU64(v->lastFinalizedHeight);
    buf.writeU64(v->totalWeight);
    buf.writeU32(static_cast<std::uint32_t>(v->entries.size()));
    for (std::size_t i = 0; i < v->entries.size(); ++i) {
      if (i > 0 &&
          !(v->entries[i - 1].validatorId < v->entries[i].validatorId)) {
        throw std::invalid_argument(
            "PROPOSER_SCHEDULE entries must be strictly sorted by validator_id");
      }
      Buffer entry;
      entry.writeDigest(v->entries[i].validatorId);
      entry.writeI128(v->entries[i].priority);
      buf.writeNested(entry.take());
    }
    break;
  }
  case 13U: {
    const auto *v = std::get_if<LivenessWindowStateValue>(&value);
    if (v == nullptr || v->totalWeight == 0 || v->entries.empty() ||
        v->entries.size() > MAX_VALIDATOR_SET_ENTRIES) {
      throw std::invalid_argument(
          "invalid StateLeaf domain 13 LIVENESS_WINDOW value");
    }
    buf.writeDigest(v->setRoot);
    buf.writeU64(v->lastFinalizedHeight);
    buf.writeU64(v->epoch);
    buf.writeU64(v->observedHeights);
    buf.writeU64(v->totalWeight);
    buf.writeU32(static_cast<std::uint32_t>(v->entries.size()));
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < v->entries.size(); ++i) {
      const auto &entryValue = v->entries[i];
      if (entryValue.weight == 0 ||
          entryValue.signedHeights > v->observedHeights) {
        throw std::invalid_argument(
            "invalid LIVENESS_WINDOW counter entry bounds");
      }
      if (i > 0 &&
          !(v->entries[i - 1].validatorId < entryValue.validatorId)) {
        throw std::invalid_argument(
            "LIVENESS_WINDOW entries must be strictly sorted by validator_id");
      }
      if (std::numeric_limits<std::uint64_t>::max() - sum <
          entryValue.weight) {
        throw std::invalid_argument("LIVENESS_WINDOW weight sum overflow");
      }
      sum += entryValue.weight;
      Buffer entry;
      entry.writeDigest(entryValue.validatorId);
      entry.writeU64(entryValue.weight);
      entry.writeU64(entryValue.signedHeights);
      buf.writeNested(entry.take());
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
    std::uint8_t domain, const std::vector<unsigned char> &key,
    const std::vector<unsigned char> &bytes) {
  if (bytes.size() > MAX_STATE_BYTES_VALUE) {
    throw std::invalid_argument("state value exceeds the byte cap");
  }
  Cursor cur(bytes);
  switch (domain) {
  case 1U: {
    const Digest accountId = stateDigestKey(key, "ACCOUNT");
    AccountStateValue value;
    value.nonce = cur.readU64();
    value.available = cur.readU64();
    value.key = cur.readDigest();
    cur.requireExhausted();
    if (isZeroDigest(value.key) ? value.nonce != 0
                               : deriveAccountId(value.key) != accountId) {
      throw std::invalid_argument(
          "ACCOUNT state key does not match its public key");
    }
    return value;
  }
  case 2U: {
    (void)stateDigestKey(key, "COIN_LOT");
    CoinLotStateValue value;
    value.originId = cur.readDigest();
    value.owner = cur.readDigest();
    value.amount = cur.readU64();
    value.createdHeight = cur.readU64();
    value.status = cur.readU8();
    value.unlockTime = cur.readI64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid COIN_LOT state value");
    }
    return value;
  }
  case 3U: {
    (void)stateDigestKey(key, "STAKE");
    StakeStateValue value;
    value.owner = cur.readDigest();
    value.validatorId = cur.readDigest();
    value.lockedLots = cur.readDigestList(MAX_POSITION_LOTS, true);
    value.unbondingLots = cur.readDigestList(
        MAX_POSITION_LOTS - value.lockedLots.size(), true);
    value.eligibleEpoch = cur.readU64();
    value.unlockAmount = cur.readU64();
    value.unlockEpoch = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid STAKE state value");
    }
    return value;
  }
  case 4U: {
    const Digest validatorId = stateDigestKey(key, "VALIDATOR");
    ValidatorStateValue value;
    value.owner = cur.readDigest();
    value.consensusKey = cur.readDigest();
    value.status = cur.readU8();
    value.activationEpoch = cur.readU64();
    value.exitEpoch = cur.readU64();
    value.jailedUntil = cur.readI64();
    value.positionId = cur.readDigest();
    value.pendingKey = cur.readDigest();
    value.rotationEpoch = cur.readU64();
    cur.requireExhausted();
    if (isZeroDigest(validatorId) || encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid VALIDATOR state value");
    }
    return value;
  }
  case 5U: {
    (void)stateDigestKey(key, "PROPOSAL");
    ProposalStateValue value;
    value.kind = cur.readU8();
    value.actionBytes = cur.readBytes(1024U);
    value.decodedAction =
        decodeGovernanceAction(value.kind, value.actionBytes);
    value.depositLotId = cur.readDigest();
    value.openEpoch = cur.readU64();
    value.closeEpoch = cur.readU64();
    value.expiryEpoch = cur.readU64();
    value.decision = cur.readU8();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid PROPOSAL state value");
    }
    return value;
  }
  case 6U: {
    if (key.size() != 64U) {
      throw std::invalid_argument(
          "GOVERNANCE_VOTE state key must be proposal_id || validator_id");
    }
    GovernanceVoteStateValue value;
    value.choice = cur.readU8();
    value.snapshotWeight = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid GOVERNANCE_VOTE state value");
    }
    return value;
  }
  case 7U: {
    (void)stateDigestKey(key, "TREASURY_EXECUTION");
    TreasuryExecutionStateValue value;
    value.recipient = cur.readDigest();
    value.amount = cur.readU64();
    value.executionEpoch = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid TREASURY_EXECUTION state value");
    }
    return value;
  }
  case 8U: {
    if (!isZeroStateKey(key)) {
      throw std::invalid_argument("SUPPLY singleton leaf requires zero key");
    }
    SupplyStateValue value;
    value.genesis = cur.readU64();
    value.minted = cur.readU64();
    value.burned = cur.readU64();
    value.slashedBurned = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid SUPPLY state value");
    }
    return value;
  }
  case 9U: {
    (void)stateU64Key(key, "PARAMETER_SCHEDULE");
    ParameterScheduleStateValue value{decodeParameterSet(bytes)};
    return value;
  }
  case 10U: {
    (void)stateDigestKey(key, "EVIDENCE");
    EvidenceStateValue value;
    value.inclusionHeight = cur.readU64();
    value.offender = cur.readDigest();
    value.slash = cur.readU64();
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("invalid EVIDENCE state value");
    }
    return value;
  }
  case 11U: {
    if (stateU64Key(key, "UPGRADE_SCHEDULE") == 0) {
      throw std::invalid_argument("invalid UPGRADE_SCHEDULE activation height");
    }
    return decodeUpgradeValue(bytes);
  }
  case 12U: {
    if (!isZeroStateKey(key)) {
      throw std::invalid_argument(
          "PROPOSER_SCHEDULE singleton leaf requires zero key");
    }
    ProposerScheduleStateValue value;
    value.setRoot = cur.readDigest();
    value.lastFinalizedHeight = cur.readU64();
    value.totalWeight = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 48U);
    value.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      Cursor entry(cur.readBytes(48U));
      ProposerPriorityEntry item;
      item.validatorId = entry.readDigest();
      item.priority = entry.readI128();
      entry.requireExhausted();
      value.entries.push_back(item);
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument(
          "noncanonical PROPOSER_SCHEDULE state value");
    }
    return value;
  }
  case 13U: {
    if (!isZeroStateKey(key)) {
      throw std::invalid_argument(
          "LIVENESS_WINDOW singleton leaf requires zero key");
    }
    LivenessWindowStateValue value;
    value.setRoot = cur.readDigest();
    value.lastFinalizedHeight = cur.readU64();
    value.epoch = cur.readU64();
    value.observedHeights = cur.readU64();
    value.totalWeight = cur.readU64();
    const std::uint32_t count =
        cur.readListCount(MAX_VALIDATOR_SET_ENTRIES, 4U + 48U);
    value.entries.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
      Cursor entry(cur.readBytes(48U));
      LivenessCounterEntry item;
      item.validatorId = entry.readDigest();
      item.weight = entry.readU64();
      item.signedHeights = entry.readU64();
      entry.requireExhausted();
      value.entries.push_back(item);
    }
    cur.requireExhausted();
    if (encodeStateValue(domain, value) != bytes) {
      throw std::invalid_argument("noncanonical LIVENESS_WINDOW state value");
    }
    return value;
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
  buf.writeBytes(leaf.key);
  buf.writeBytes(expectedValue);
  return buf.take();
}

V1CanonicalCodec::StateLeaf
V1CanonicalCodec::decodeStateLeaf(const std::vector<unsigned char> &bytes) {
  Cursor cur(bytes);
  StateLeaf leaf;
  leaf.domain = cur.readU8();
  leaf.key = cur.readBytes(64U);
  leaf.valueBytes = cur.readBytes(MAX_STATE_BYTES_VALUE);
  cur.requireExhausted();
  leaf.decodedValue = decodeStateValue(leaf.domain, leaf.key, leaf.valueBytes);
  if (encodeStateLeaf(leaf) != bytes) {
    throw std::invalid_argument("noncanonical state leaf encoding");
  }
  return leaf;
}

// --- Kind 13: STATE_SNAPSHOT ---

std::vector<unsigned char>
V1CanonicalCodec::encodeStateSnapshot(const StateSnapshot &page) {
  if (page.header.height == 0 || page.leaves.empty() ||
      page.leaves.size() > MAX_LIST_ELEMENTS) {
    throw std::invalid_argument(
        "state page requires a positive height and at least one leaf");
  }
  Buffer leaves;
  std::vector<std::vector<unsigned char>> elements;
  elements.reserve(page.leaves.size());
  std::set<PublicKeyBytes> validatorKeys;
  for (std::size_t i = 0; i < page.leaves.size(); ++i) {
    const auto &leaf = page.leaves[i];
    if (i > 0 && std::tie(page.leaves[i - 1].domain, page.leaves[i - 1].key) >=
                     std::tie(leaf.domain, leaf.key)) {
      throw std::invalid_argument(
          "state page leaves must be strictly sorted by (domain, key)");
    }
    elements.push_back(encodeStateLeaf(leaf));
    if (leaf.domain == 4U) {
      const auto &validator = std::get<ValidatorStateValue>(leaf.decodedValue);
      if (!validatorKeys.insert(validator.consensusKey).second ||
          (!isZeroDigest(validator.pendingKey) &&
           !validatorKeys.insert(validator.pendingKey).second)) {
        throw std::invalid_argument("duplicate consensus key in state page");
      }
    }
    leaves.writeNested(elements.back());
  }
  if (page.leaves.size() > 1U &&
      leaves.bytes().size() > MAX_SNAPSHOT_PAGE_LEAF_BYTES) {
    throw std::invalid_argument("state page exceeds its leaf byte limit");
  }
  if (V1MerkleTree::rootFromRange("state", page.leafCount, page.firstIndex,
                                  elements, page.rangeProof) !=
      std::optional<Digest>(page.header.stateRoot)) {
    throw std::invalid_argument("state page does not prove header.state_root");
  }

  Buffer buf;
  buf.writeNested(encodeHeaderPayload(page.header));
  buf.writeU32(page.leafCount);
  buf.writeU32(page.firstIndex);
  buf.writeU32(static_cast<std::uint32_t>(page.leaves.size()));
  buf.writeRaw(leaves.bytes());
  buf.writeU32(static_cast<std::uint32_t>(page.rangeProof.size()));
  for (const auto &hash : page.rangeProof) {
    buf.writeDigest(hash);
  }
  return V1EncodingPrimitives::topLevel(Kind::STATE_SNAPSHOT, buf.take());
}

V1CanonicalCodec::StateSnapshot V1CanonicalCodec::decodeStateSnapshot(
    const std::vector<unsigned char> &bytes) {
  const auto payload = unwrapTopLevel(Kind::STATE_SNAPSHOT, bytes);
  Cursor cur(payload);
  StateSnapshot page;
  page.header = decodeHeaderPayload(cur.readBytes(nestedCap(Kind::HEADER)));
  page.leafCount = cur.readU32();
  page.firstIndex = cur.readU32();
  // A SUPPLY leaf is the smallest: a 32-byte key and four u64 values.
  const std::uint32_t leafCount =
      cur.readListCount(MAX_LIST_ELEMENTS, 4U + 1U + 4U + 32U + 4U + 32U);
  page.leaves.reserve(leafCount);
  for (std::uint32_t i = 0; i < leafCount; ++i) {
    page.leaves.push_back(decodeStateLeaf(cur.readBytes(MAX_STATE_LEAF_BYTES)));
  }
  page.rangeProof = cur.readDigestList(V1MerkleTree::kMaxProofSiblings, false);
  cur.requireExhausted();
  if (encodeStateSnapshot(page) != bytes) {
    throw std::invalid_argument("noncanonical state page encoding");
  }
  return page;
}

// --- SignedPeerRecord and HandshakeTranscript ---

std::vector<unsigned char>
V1CanonicalCodec::encodeSignedPeerRecordUnsignedPreimage(
    const SignedPeerRecord &record) {
  if (derivePeerId(record.publicKey) != record.peerId) {
    throw std::invalid_argument(
        "SignedPeerRecord peer_id does not match H(\"PEER\", public_key)");
  }
  if (record.endpoint.empty() || record.endpoint.size() > 256U ||
      record.expiresAt <= 0) {
    throw std::invalid_argument(
        "SignedPeerRecord requires a 1..256 byte endpoint and positive expires_at");
  }
  Buffer buf;
  buf.writeChainId(record.chainId);
  buf.writeDigest(record.genesisHash);
  buf.writeDigest(record.peerId);
  buf.writeString(record.endpoint);
  buf.writeDigest(record.publicKey);
  buf.writeI64(record.expiresAt);
  constexpr std::string_view prefix = "NODO/V1/PEER";
  std::vector<unsigned char> preimage;
  preimage.reserve(prefix.size() + 1U + buf.bytes().size());
  preimage.insert(preimage.end(), prefix.begin(), prefix.end());
  preimage.push_back(0U);
  preimage.insert(preimage.end(), buf.bytes().begin(), buf.bytes().end());
  return preimage;
}

std::vector<unsigned char>
V1CanonicalCodec::encodeSignedPeerRecord(const SignedPeerRecord &record) {
  auto bytes = encodeSignedPeerRecordUnsignedPreimage(record);
  constexpr std::size_t prefixBytes = sizeof("NODO/V1/PEER");
  bytes.erase(bytes.begin(),
              bytes.begin() + static_cast<std::ptrdiff_t>(prefixBytes));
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
  rec.endpoint = cur.readString(256U);
  if (rec.endpoint.empty()) {
    throw std::invalid_argument("SignedPeerRecord endpoint cannot be empty");
  }
  rec.publicKey = cur.readDigest();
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
  if (transcript.initiatorHello.size() > MAX_HANDSHAKE_ENVELOPE_BYTES ||
      transcript.responderChallenge.size() > MAX_HANDSHAKE_ENVELOPE_BYTES) {
    throw std::invalid_argument(
        "HandshakeTranscript envelopes cannot exceed 4096 bytes");
  }
  const auto hello = decodeNetworkEnvelope(transcript.initiatorHello);
  const auto challenge =
      decodeNetworkEnvelope(transcript.responderChallenge);
  if (hello.type != 1U || challenge.type != 2U ||
      hello.chainId != transcript.chainId ||
      challenge.chainId != transcript.chainId ||
      hello.genesisHash != transcript.genesisHash ||
      challenge.genesisHash != transcript.genesisHash) {
    throw std::invalid_argument(
        "HandshakeTranscript contains wrong-network or wrong-kind envelopes");
  }
  const auto &helloPayload = std::get<HelloMessage>(hello.decodedPayload);
  const auto &challengePayload =
      std::get<ChallengeMessage>(challenge.decodedPayload);
  if (hello.senderId != helloPayload.peerId ||
      challenge.senderId != challengePayload.peerId ||
      challengePayload.helloHash !=
          V1EncodingPrimitives::hash("HANDSHAKE-MSG",
                                     transcript.initiatorHello)) {
    throw std::invalid_argument(
        "HandshakeTranscript envelope identities or hello_hash mismatch");
  }
  Buffer buf;
  buf.writeChainId(transcript.chainId);
  buf.writeDigest(transcript.genesisHash);
  buf.writeBytes(transcript.initiatorHello);
  buf.writeBytes(transcript.responderChallenge);
  buf.writeDigest(transcript.sessionKeysHash);
  buf.writeU8(transcript.role);
  constexpr std::string_view prefix = "NODO/V1/HANDSHAKE";
  std::vector<unsigned char> preimage;
  preimage.reserve(prefix.size() + 1U + buf.bytes().size());
  preimage.insert(preimage.end(), prefix.begin(), prefix.end());
  preimage.push_back(0U);
  preimage.insert(preimage.end(), buf.bytes().begin(), buf.bytes().end());
  return preimage;
}

V1CanonicalCodec::HandshakeTranscript
V1CanonicalCodec::decodeHandshakeTranscript(
    const std::vector<unsigned char> &bytes) {
  constexpr std::string_view prefix = "NODO/V1/HANDSHAKE";
  if (bytes.size() <= prefix.size() ||
      !std::equal(prefix.begin(), prefix.end(), bytes.begin()) ||
      bytes[prefix.size()] != 0U) {
    throw std::invalid_argument("invalid HandshakeTranscript prefix");
  }
  Cursor cur(bytes.data() + prefix.size() + 1U,
             bytes.size() - prefix.size() - 1U);
  HandshakeTranscript t;
  t.chainId = cur.readChainId();
  t.genesisHash = cur.readDigest();
  t.initiatorHello = cur.readBytes(MAX_HANDSHAKE_ENVELOPE_BYTES);
  t.responderChallenge = cur.readBytes(MAX_HANDSHAKE_ENVELOPE_BYTES);
  t.sessionKeysHash = cur.readDigest();
  t.role = cur.readU8();
  cur.requireExhausted();
  if (encodeHandshakeTranscript(t) != bytes) {
    throw std::invalid_argument("noncanonical HandshakeTranscript encoding");
  }
  return t;
}

bool V1CanonicalCodec::verifyHandshakeAuth(
    const HandshakeTranscript &transcript, const AuthMessage &auth,
    const PublicKeyBytes &signerKey) {
  const Digest helloHash = V1EncodingPrimitives::hash(
      "HANDSHAKE-MSG", transcript.initiatorHello);
  const Digest challengeHash = V1EncodingPrimitives::hash(
      "HANDSHAKE-MSG", transcript.responderChallenge);
  if (auth.helloHash != helloHash || auth.challengeHash != challengeHash) {
    return false;
  }
  const auto hello = decodeNetworkEnvelope(transcript.initiatorHello);
  const auto challenge =
      decodeNetworkEnvelope(transcript.responderChallenge);
  const Digest expectedPeerId = derivePeerId(signerKey);
  if (transcript.role == 1U && expectedPeerId != hello.senderId) {
    return false;
  }
  if (transcript.role == 2U && expectedPeerId != challenge.senderId) {
    return false;
  }
  const auto preimage = encodeHandshakeTranscript(transcript);
  return verifyDomainPreimage("SIGN/HANDSHAKE", preimage, signerKey,
                              auth.transcriptSignature);
}

// --- Network Message Payloads (Tags 1..21) ---

namespace {

const V1CanonicalCodec::ValidatorEntry *
findValidator(const V1CanonicalCodec::ValidatorSet &set,
              const Digest &validatorId) {
  const auto found = std::lower_bound(
      set.entries.begin(), set.entries.end(), validatorId,
      [](const auto &entry, const Digest &id) { return entry.validatorId < id; });
  return found != set.entries.end() && found->validatorId == validatorId
             ? &*found
             : nullptr;
}

// The set must already be valid: sorted, with a total weight that fits u64.
bool weightsMatchSet(const QuorumCertificate &qc,
                     const V1CanonicalCodec::ValidatorSet &validators) {
  std::uint64_t total = 0;
  for (const auto &entry : validators.entries) {
    total += entry.weight;
  }
  std::uint64_t signedWeight = 0;
  const Digest *previous = nullptr;
  for (const auto &vote : qc.votes) {
    const auto *entry = findValidator(validators, vote.validatorId);
    if (entry == nullptr ||
        (previous != nullptr && !(*previous < vote.validatorId))) {
      return false;
    }
    previous = &vote.validatorId;
    signedWeight += entry->weight;
  }
  return total > 0 && qc.totalWeight == total &&
         qc.signedWeight == signedWeight &&
         qc.requiredWeight == requiredQuorumWeight(total) &&
         signedWeight >= qc.requiredWeight;
}

} // namespace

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
      buf.writeNested(unwrapTopLevel(Kind::TRANSACTION,
                                     encodeTransaction(tx)));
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
          (m->artifacts[i - 1].header.height ==
               std::numeric_limits<std::uint64_t>::max() ||
           m->artifacts[i].header.height !=
               m->artifacts[i - 1].header.height + 1U)) {
        throw std::invalid_argument(
            "BLOCK_RANGE_RESPONSE artifacts must have contiguous heights");
      }
      buf.writeNested(unwrapTopLevel(
          Kind::FINALIZED_ARTIFACT,
          encodeFinalizedArtifact(m->artifacts[i])));
    }
    break;
  }
  case 14U: {
    const auto *m = std::get_if<CheckpointMessage>(&payload);
    if (m == nullptr || m->header.height == 0 ||
        m->header.validatorSetRoot != hashValidatorSet(m->validators) ||
        !weightsMatchSet(m->qc, m->validators)) {
      throw std::invalid_argument("invalid network message type 14 CHECKPOINT");
    }
    requireValueCertificate(m->header, m->qc, 2U);
    buf.writeNested(encodeHeaderPayload(m->header));
    buf.writeNested(encodeValidatorSetPayload(m->validators));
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
      buf.writeNested(unwrapTopLevel(Kind::EVIDENCE, encodeEvidence(ev)));
    }
    break;
  }
  case 17U: {
    const auto *m = std::get_if<SnapshotManifestMessage>(&payload);
    if (m == nullptr || m->header.height == 0 || m->pageCount == 0 ||
        m->pageCount > m->leafCount) {
      throw std::invalid_argument(
          "invalid network message type 17 SNAPSHOT_MANIFEST");
    }
    buf.writeU64(m->requestId);
    buf.writeNested(encodeHeaderPayload(m->header));
    buf.writeU32(m->leafCount);
    buf.writeU32(m->pageCount);
    break;
  }
  case 18U: {
    const auto *m = std::get_if<SnapshotChunkMessage>(&payload);
    if (m == nullptr) {
      throw std::invalid_argument("network message type 18 variant mismatch");
    }
    buf.writeU64(m->requestId);
    buf.writeU32(m->index);
    buf.writeNested(
        unwrapTopLevel(Kind::STATE_SNAPSHOT, encodeStateSnapshot(m->page)));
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
      m.transactions.push_back(decodeTransaction(completeTopLevel(
          Kind::TRANSACTION, cur.readBytes(nestedCap(Kind::TRANSACTION)))));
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
      m.artifacts.push_back(decodeFinalizedArtifact(completeTopLevel(
          Kind::FINALIZED_ARTIFACT,
          cur.readBytes(nestedCap(Kind::FINALIZED_ARTIFACT)))));
    }
    cur.requireExhausted();
    if (encodeNetworkPayload(type, m) != bytes) {
      throw std::invalid_argument("invalid BLOCK_RANGE_RESPONSE payload");
    }
    return m;
  }
  case 14U: {
    CheckpointMessage m;
    m.header = decodeHeaderPayload(cur.readBytes(nestedCap(Kind::HEADER)));
    m.validators =
        decodeValidatorSetPayload(cur.readBytes(nestedCap(Kind::VALIDATOR_SET)));
    m.qc = decodeQuorumCertificatePayload(
        cur.readBytes(nestedCap(Kind::QUORUM_CERTIFICATE)));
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
      m.evidence.push_back(decodeEvidence(completeTopLevel(
          Kind::EVIDENCE, cur.readBytes(nestedCap(Kind::EVIDENCE)))));
    }
    cur.requireExhausted();
    return m;
  }
  case 17U: {
    SnapshotManifestMessage m;
    m.requestId = cur.readU64();
    m.header = decodeHeaderPayload(cur.readBytes(nestedCap(Kind::HEADER)));
    m.leafCount = cur.readU32();
    m.pageCount = cur.readU32();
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
    m.page = decodeStateSnapshot(completeTopLevel(
        Kind::STATE_SNAPSHOT, cur.readBytes(nestedCap(Kind::STATE_SNAPSHOT))));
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
  return V1EncodingPrimitives::topLevel(Kind::NETWORK_ENVELOPE, buf.take());
}

std::vector<unsigned char>
V1CanonicalCodec::encodeNetworkEnvelope(const NetworkEnvelope &envelope) {
  auto payload = encodeNetworkEnvelopeUnsignedPreimage(envelope);
  payload.insert(payload.end(), envelope.signature.begin(),
                 envelope.signature.end());
  if (payload.size() >
      V1EncodingPrimitives::maxObjectBytes(Kind::NETWORK_ENVELOPE)) {
    throw std::length_error("network envelope exceeds its v1 byte limit");
  }
  auto out = std::move(payload);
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
  return verifyDomainPreimage("SIGN/ENVELOPE", preimage, peerKey,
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
  case Kind::SIGNED_PROPOSAL_HEADER:
    return encodeSignedProposalHeader(std::get<SignedProposalHeader>(topLevel.object));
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
  case Kind::SIGNED_PROPOSAL_HEADER:
    return {kind, decodeSignedProposalHeader(bytes)};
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

bool V1CanonicalCodec::verifyQuorumCertificate(const QuorumCertificate &qc,
                                               const ValidatorSet &validators) {
  try {
    validateValidatorSet(validators);
    if (qc.setRoot != hashValidatorSet(validators) ||
        !weightsMatchSet(qc, validators)) {
      return false;
    }
    return std::all_of(
        qc.votes.begin(), qc.votes.end(), [&](const QcVote &entry) {
          return verifyVoteSignature(
              certificateVote(qc, entry),
              *findValidator(validators, entry.validatorId));
        });
  } catch (const std::exception &) {
    return false;
  }
}

namespace {

using ValidatorSetAt = V1CanonicalCodec::ValidatorSetAt;

const V1CanonicalCodec::ValidatorEntry *
validatorAt(const ValidatorSetAt &validatorsAt, std::uint64_t height,
            const Digest &validatorId) {
  const auto *set = validatorsAt(height);
  if (set == nullptr) {
    return nullptr;
  }
  validateValidatorSet(*set);
  return findValidator(*set, validatorId);
}

bool verifyCertificateAt(const QuorumCertificate &qc,
                         const ValidatorSetAt &validatorsAt) {
  const auto *set = validatorsAt(qc.height);
  return set != nullptr && V1CanonicalCodec::verifyQuorumCertificate(qc, *set);
}

bool verifyBodySignatures(
    const V1CanonicalCodec::BlockBody &body, const ValidatorSetAt &validatorsAt,
    const std::string *expectedChainId = nullptr,
    const Digest *expectedGenesisHash = nullptr) {
  const auto matchesNetwork = [&](std::string_view chainId,
                                  const Digest &genesisHash) {
    return expectedChainId == nullptr ||
           (expectedGenesisHash != nullptr && chainId == *expectedChainId &&
            genesisHash == *expectedGenesisHash);
  };
  for (const auto &tx : body.transactions) {
    if (!matchesNetwork(tx.chainId, tx.genesisHash) ||
        !V1CanonicalCodec::verifyTransactionSignature(tx)) {
      return false;
    }
  }
  for (const auto &ev : body.evidence) {
    if (ev.kind == 1U) {
      const auto v1 = V1CanonicalCodec::decodeVote(ev.firstSignedObject);
      const auto v2 = V1CanonicalCodec::decodeVote(ev.secondSignedObject);
      const auto *entry = validatorAt(validatorsAt, v1.height, v1.validatorId);
      if (!matchesNetwork(v1.chainId, v1.genesisHash) || entry == nullptr ||
          !V1CanonicalCodec::verifyVoteSignature(v1, *entry) ||
          !V1CanonicalCodec::verifyVoteSignature(v2, *entry)) {
        return false;
      }
    } else if (ev.kind == 2U) {
      const auto p1 = V1CanonicalCodec::decodeSignedProposalHeader(ev.firstSignedObject);
      const auto p2 = V1CanonicalCodec::decodeSignedProposalHeader(ev.secondSignedObject);
      const auto *entry =
          validatorAt(validatorsAt, p1.header.height, p1.proposer);
      if (!matchesNetwork(p1.header.chainId, p1.header.genesisHash) ||
          entry == nullptr ||
          !V1CanonicalCodec::verifySignedProposalHeader(p1, *entry) ||
          !V1CanonicalCodec::verifySignedProposalHeader(p2, *entry)) {
        return false;
      }
    }
  }
  return true;
}

} // namespace

bool V1CanonicalCodec::verifyObjectSignatures(
    const std::vector<unsigned char> &canonicalBytes,
    const ValidatorSetAt &validatorsAt,
    const PublicKeyBytes *authenticatedPeerKey) {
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
    case Kind::STATE_SNAPSHOT: // Proven only against its own header.
      return true;
    case Kind::TRANSACTION:
      return verifyTransactionSignature(std::get<Transaction>(decoded.object));
    case Kind::BLOCK_BODY:
      return verifyBodySignatures(std::get<BlockBody>(decoded.object),
                                  validatorsAt);
    case Kind::VOTE: {
      const auto &vote = std::get<Vote>(decoded.object);
      const auto *entry =
          validatorAt(validatorsAt, vote.height, vote.validatorId);
      return entry != nullptr && verifyVoteSignature(vote, *entry);
    }
    case Kind::QUORUM_CERTIFICATE:
      return verifyCertificateAt(std::get<QuorumCertificate>(decoded.object),
                                 validatorsAt);
    case Kind::SIGNED_PROPOSAL_HEADER: {
      const auto &header = std::get<SignedProposalHeader>(decoded.object);
      const auto *proposer =
          validatorAt(validatorsAt, header.header.height, header.proposer);
      return proposer != nullptr && verifySignedProposalHeader(header, *proposer);
    }
    case Kind::PROPOSAL: {
      const auto &prop = std::get<Proposal>(decoded.object);
      const auto *active = validatorsAt(prop.header.height);
      if (active == nullptr ||
          prop.header.validatorSetRoot != hashValidatorSet(*active)) {
        return false;
      }
      const auto *proposer = findValidator(*active, prop.proposer);
      return proposer != nullptr &&
             verifySignedProposalHeader(signedProposalHeader(prop), *proposer) &&
             (!prop.parentQc ||
              verifyCertificateAt(*prop.parentQc, validatorsAt)) &&
             verifyProposalPrevote(prop, *active) &&
             verifyBodySignatures(prop.body, validatorsAt, &prop.header.chainId,
                                  &prop.header.genesisHash);
    }
    case Kind::EVIDENCE: {
      BlockBody tempBody;
      tempBody.evidence.push_back(std::get<Evidence>(decoded.object));
      return verifyBodySignatures(tempBody, validatorsAt);
    }
    case Kind::FINALIZED_ARTIFACT: {
      const auto &art = std::get<FinalizedArtifact>(decoded.object);
      return verifyBodySignatures(art.body, validatorsAt, &art.header.chainId,
                                  &art.header.genesisHash) &&
             (!art.parentQc ||
              verifyCertificateAt(*art.parentQc, validatorsAt)) &&
             verifyCertificateAt(art.finalQc, validatorsAt);
    }
    case Kind::NETWORK_ENVELOPE: {
      const auto &env = std::get<NetworkEnvelope>(decoded.object);
      if (authenticatedPeerKey == nullptr ||
          !verifyNetworkEnvelopeSignature(env, *authenticatedPeerKey)) {
        return false;
      }
      const auto sameEnvelopeNetwork = [&](std::string_view chainId,
                                           const Digest &genesisHash) {
        return chainId == env.chainId && genesisHash == env.genesisHash;
      };
      const auto verifyNested = [&](const std::vector<unsigned char> &bytes) {
        return verifyObjectSignatures(bytes, validatorsAt,
                                             authenticatedPeerKey);
      };
      if (env.type == 1U) {
        return std::get<HelloMessage>(env.decodedPayload).peerId ==
               env.senderId;
      }
      if (env.type == 2U) {
        return std::get<ChallengeMessage>(env.decodedPayload).peerId ==
               env.senderId;
      }
      if (env.type == 7U) {
        const auto &m = std::get<TxBodyMessage>(env.decodedPayload);
        for (const auto &tx : m.transactions) {
          if (!sameEnvelopeNetwork(tx.chainId, tx.genesisHash) ||
              !verifyTransactionSignature(tx)) {
            return false;
          }
        }
      } else if (env.type == 8U) {
        const auto &proposal =
            std::get<ProposalMessage>(env.decodedPayload).proposal;
        return sameEnvelopeNetwork(proposal.header.chainId,
                                   proposal.header.genesisHash) &&
               verifyNested(env.payloadBytes);
      } else if (env.type == 9U) {
        const auto &vote = std::get<VoteMessage>(env.decodedPayload).vote;
        return sameEnvelopeNetwork(vote.chainId, vote.genesisHash) &&
               verifyNested(env.payloadBytes);
      } else if (env.type == 10U) {
        const auto &qc = std::get<QcMessage>(env.decodedPayload).qc;
        return sameEnvelopeNetwork(qc.chainId, qc.genesisHash) &&
               verifyCertificateAt(qc, validatorsAt);
      } else if (env.type == 11U) {
        const auto &artifact =
            std::get<FinalizedMessage>(env.decodedPayload).artifact;
        return sameEnvelopeNetwork(artifact.header.chainId,
                                   artifact.header.genesisHash) &&
               verifyNested(env.payloadBytes);
      } else if (env.type == 13U) {
        const auto &m =
            std::get<BlockRangeResponseMessage>(env.decodedPayload);
        for (const auto &artifact : m.artifacts) {
          if (!sameEnvelopeNetwork(artifact.header.chainId,
                                   artifact.header.genesisHash) ||
              !verifyNested(encodeFinalizedArtifact(artifact))) {
            return false;
          }
        }
      } else if (env.type == 14U) {
        // The message carries its set, but only history can authorize it.
        const auto &m = std::get<CheckpointMessage>(env.decodedPayload);
        return sameEnvelopeNetwork(m.header.chainId, m.header.genesisHash) &&
               verifyCertificateAt(m.qc, validatorsAt);
      } else if (env.type == 16U) {
        const auto &m = std::get<EvidenceBodyMessage>(env.decodedPayload);
        for (const auto &evidence : m.evidence) {
          BlockBody evidenceBody;
          evidenceBody.evidence.push_back(evidence);
          if (!verifyBodySignatures(evidenceBody, validatorsAt, &env.chainId,
                                    &env.genesisHash)) {
            return false;
          }
        }
      } else if (env.type == 17U || env.type == 18U) {
        const auto &header =
            env.type == 17U
                ? std::get<SnapshotManifestMessage>(env.decodedPayload).header
                : std::get<SnapshotChunkMessage>(env.decodedPayload).page.header;
        return sameEnvelopeNetwork(header.chainId, header.genesisHash);
      } else if (env.type == 19U) {
        const auto &m = std::get<PeerExchangeMessage>(env.decodedPayload);
        for (const auto &peer : m.peers) {
          if (!sameEnvelopeNetwork(peer.chainId, peer.genesisHash) ||
              !verifySignedPeerRecord(peer)) {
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
