#ifndef NODO_SERIALIZATION_OBJECT_CODEC_HPP
#define NODO_SERIALIZATION_OBJECT_CODEC_HPP

#include "crypto/Hash256.hpp"
#include "serialization/CodecLimits.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signature.hpp"
#include "crypto/SignatureBundle.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

/*
 * Runtime profile of the v1 binary encoding (ADR 0008 and ADR 0016).
 *
 * Every object the runtime hashes, signs, sends or stores starts with the v1
 * prefix "NODO" || version:u16 || kind:u16 and uses the v1 primitives. The
 * runtime version is 0: a v1 decoder accepts only version 1, so no runtime
 * object can be read as a v1 object, nor the reverse. Kinds 1..14 keep their
 * v1 meaning; kinds from 256 exist only in the runtime.
 *
 * Encoded objects are byte strings held in std::string. They are never text.
 */
namespace nodo::serialization {

enum class ObjectKind : std::uint16_t {
  GENESIS = 1,
  TRANSACTION = 2,
  BLOCK_HEADER = 3,
  BLOCK = 4,
  RECEIPT = 5,
  VOTE = 6,
  PROPOSAL = 7,
  QUORUM_CERTIFICATE = 8,
  DOUBLE_VOTE_EVIDENCE = 9,
  VALIDATOR_SET = 10,
  NETWORK_PARAMETERS = 11,
  FINALIZED_RECORD = 12,
  STATE_SNAPSHOT = 13,
  NETWORK_ENVELOPE = 14,

  LEDGER_RECORD = 256,
  MINT_RECORD = 257,
  BURN_RECORD = 258,
  GENESIS_REWARD = 259,
  VALIDATION_WORK = 260,
  VALIDATOR_SCORE = 261,
  VALIDATOR_PENALTY = 262,
  PROTECTION_EPOCH = 263,
  PROTOCOL_EVIDENCE = 264,
  COIN_LOT = 265,
  COIN_LOT_REGISTRY = 266,
  SIGNATURE_BUNDLE = 267,
  PROPOSAL_JUSTIFICATION = 268,
  PROPOSER_EQUIVOCATION_EVIDENCE = 269,
  SLASHING_EVIDENCE_RECORD = 270,
  PENALTY_DECISION = 271,
  VALIDATOR_REGISTRATION = 272,
  PROTOCOL_EVENT = 273,
  EVENT_LOG = 274,
  BLOCK_PROPOSAL_SIGNATURE = 275,
  VALIDATOR_PROPOSAL_ENTRY = 276,
  PEER_CHALLENGE = 277,
  PEER_HELLO = 278,
  EVIDENCE_ANNOUNCEMENT = 279,
  EVIDENCE_INVENTORY = 280,
  EVIDENCE_REQUEST = 281,
  EVIDENCE_RESPONSE = 282,
  PEER_EXCHANGE = 283,
  DISCOVERY_DATAGRAM = 284,
  ENCRYPTED_FRAME = 285,
  SNAPSHOT_MANIFEST = 286,
  MEMPOOL_TRANSACTION = 287,
  FINALIZED_ARTIFACT_DIGEST = 288,
  BOOTSTRAP_VALIDATOR = 289,
  STAKING_STATE = 290,
  GOVERNANCE_STATE = 291,
  PENALTY_LEDGER = 292,
  SUPPLY_STATE = 293,
  BURN_STATE = 294,
  VALIDATOR_REGISTER_DATA = 295,
  VALIDATOR_KEY_ROTATE_DATA = 296,
  GOVERNANCE_PROPOSE_DATA = 297,
  GOVERNANCE_VOTE_DATA = 298,
  CHAIN_STATUS = 299,
  BLOCK_LOCATOR = 300,
  BLOCK_SYNC_REQUEST = 301,
  BLOCK_LIST = 302,
  ROUND_ADVANCE = 303,
  PEER_MESSAGE = 304,
  ARCHIVAL_CHALLENGE = 305,
  ARCHIVAL_PROOF_BODY = 306,
  ARCHIVAL_PROOF = 307,
  ARCHIVE_PROVIDER_BODY = 308,
  ARCHIVE_PROVIDER = 309,
  ARCHIVE_SEGMENT = 310,
  STATE_CHECKPOINT_BODY = 311,
  STATE_CHECKPOINT = 312,
  PROTOCOL_STATE_SNAPSHOT = 313,
  HISTORY_SYNC_MESSAGE = 314,
  SYNC_CHECKPOINT = 315,
  BLOCK_SYNC_ITEM = 316,
  BLOCK_SYNC_BATCH = 317,
  SIGNED_PROPOSAL_HEADER = 318,
  PREVOTE_QUORUM_CERTIFICATE = 319,
  TYPED_GOVERNANCE_STATE = 320,
  TYPED_GOVERNANCE_PROPOSE_DATA = 321,
  TYPED_STAKING_STATE = 322,
  BACKED_STAKING_STATE = 323,
  CONTINUATION_SNAPSHOT = 324,
  MONETARY_LOTS = 325,
};

// A writer that already holds the object prefix.
CanonicalWriter beginObject(ObjectKind kind);

// Checks the prefix of exactly this kind and returns a reader at the first
// field. The caller must call requireFullyConsumed(). Throws on any mismatch.
CanonicalReader openObject(ObjectKind kind, std::string_view bytes,
                           std::size_t maxBytes = kMaxObjectBytes);
CanonicalReader openObject(ObjectKind kind,
                           std::span<const unsigned char> bytes,
                           std::size_t maxBytes = kMaxObjectBytes);

// True when bytes start with the prefix of this kind.
bool isObject(ObjectKind kind, std::string_view bytes) noexcept;

// The kind named by the prefix, or nullopt when there is no runtime prefix.
std::optional<std::uint16_t> objectKindOf(std::string_view bytes) noexcept;

// The target of a transfer or protocol action: 1 || the 20 address bytes of a
// Nodo address; 2 || a 32-byte object ID (a governance proposal named by a vote);
// or 0 || length || label for development labels. A label that spells an
// address or an ID is refused, so each reference has one encoding and neither
// form enters a hash or signature as text.
void writeAccount(CanonicalWriter &writer, const std::string &address);
std::string readAccount(CanonicalReader &reader);

// optional<hash>: one flag byte, then the hash when the flag is 1.
void writeOptionalHash(CanonicalWriter &writer,
                       const std::optional<crypto::Hash256> &value);
std::optional<crypto::Hash256> readOptionalHash(CanonicalReader &reader);

// algorithm tag || raw key bytes.
void writePublicKey(CanonicalWriter &writer, const crypto::PublicKey &key);
crypto::PublicKey readPublicKey(CanonicalReader &reader);

// domain tag || public key || raw signature bytes.
void writeSignature(CanonicalWriter &writer, const crypto::Signature &value);
crypto::Signature readSignature(CanonicalReader &reader);

// A 32-bit value stored in an i64 field.
std::int32_t readInt32(CanonicalReader &reader);

// One byte holding an enumerator from zero to `last`.
template <typename Enum> Enum readEnum(CanonicalReader &reader, Enum last) {
  const std::uint8_t tag = reader.readUInt8();
  if (tag > static_cast<std::uint8_t>(last)) {
    throw std::invalid_argument("Encoded enumerator is out of range.");
  }
  return static_cast<Enum>(tag);
}

// H(domain, u32(count) || each item.encode()): one digest for a list of records.
template <typename Records>
crypto::Hash256 listDigest(std::string_view domain, const Records &records) {
  CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(records.size()));
  for (const auto &record : records) {
    writer.writeString(record.encode());
  }
  return crypto::taggedHash(domain, writer.byteString());
}

// Raw bytes held in memory as lowercase hex (keys, signatures, proofs).
void writeHexBytes(CanonicalWriter &writer, const std::string &hex);
std::string readHexBytes(CanonicalReader &reader, std::size_t maxBytes);

} // namespace nodo::serialization

#endif
