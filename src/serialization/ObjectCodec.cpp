#include "serialization/ObjectCodec.hpp"

#include "crypto/Address.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoSuiteId.hpp"
#include "crypto/Hex.hpp"
#include "crypto/SigningDomain.hpp"

#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::serialization {

namespace {

constexpr std::string_view kMagic = "NODO";
constexpr std::uint16_t kRuntimeVersion = 0;
constexpr std::size_t kPrefixBytes = 8;
constexpr std::size_t kMaxKeyBytes = 4096;
constexpr std::size_t kMaxSignatureBytes = 4096;
constexpr std::uint8_t kLabelReference = 0;
constexpr std::uint8_t kAddressReference = 1;
constexpr std::uint8_t kObjectReference = 2;

} // namespace

CanonicalWriter beginObject(ObjectKind kind) {
  CanonicalWriter writer;
  writer.writeRaw(kMagic);
  writer.writeUInt16(kRuntimeVersion);
  writer.writeUInt16(static_cast<std::uint16_t>(kind));
  return writer;
}

std::optional<std::uint16_t> objectKindOf(std::string_view bytes) noexcept {
  if (bytes.size() < kPrefixBytes || bytes.substr(0, 4) != kMagic ||
      bytes[4] != 0 || bytes[5] != 0) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(
      (static_cast<unsigned char>(bytes[6]) << 8U) |
      static_cast<unsigned char>(bytes[7]));
}

bool isObject(ObjectKind kind, std::string_view bytes) noexcept {
  return objectKindOf(bytes) == static_cast<std::uint16_t>(kind);
}

CanonicalReader openObject(ObjectKind kind, std::string_view bytes,
                           std::size_t maxBytes) {
  if (bytes.size() > maxBytes) {
    throw std::length_error("Encoded object exceeds its byte limit.");
  }
  if (!isObject(kind, bytes)) {
    throw std::invalid_argument(
        "Encoded object has another format, version or kind.");
  }
  bytes.remove_prefix(kPrefixBytes);
  return CanonicalReader(
      std::vector<unsigned char>(bytes.begin(), bytes.end()), maxBytes);
}

CanonicalReader openObject(ObjectKind kind,
                           std::span<const unsigned char> bytes,
                           std::size_t maxBytes) {
  return openObject(
      kind,
      std::string_view(reinterpret_cast<const char *>(bytes.data()),
                       bytes.size()),
      maxBytes);
}

void writeAccount(CanonicalWriter &writer, const std::string &address) {
  const std::optional<crypto::Address::Payload> payload =
      crypto::Address(address).payload();
  if (payload.has_value()) {
    writer.writeUInt8(kAddressReference);
    writer.writeRaw(std::string_view(
        reinterpret_cast<const char *>(payload->data()), payload->size()));
    return;
  }
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(address);
  if (id.has_value()) {
    writer.writeUInt8(kObjectReference);
    writer.writeHash(*id);
    return;
  }
  writer.writeUInt8(kLabelReference);
  writer.writeString(address);
}

std::string readAccount(CanonicalReader &reader) {
  switch (reader.readUInt8()) {
  case kAddressReference: {
    crypto::Address::Payload payload{};
    for (unsigned char &byte : payload) {
      byte = reader.readUInt8();
    }
    return crypto::Address::fromPayload(payload).value();
  }
  case kObjectReference:
    return reader.readHash().toHex();
  case kLabelReference: {
    std::string label = reader.readString();
    if (crypto::Address(label).isValid() ||
        crypto::Hash256::isCanonicalHex(label)) {
      throw std::invalid_argument("Address or object ID encoded as a label.");
    }
    return label;
  }
  default:
    throw std::invalid_argument("Unknown account reference form.");
  }
}

void writeOptionalHash(CanonicalWriter &writer,
                       const std::optional<crypto::Hash256> &value) {
  writer.writeBool(value.has_value());
  if (value.has_value()) {
    writer.writeHash(*value);
  }
}

std::optional<crypto::Hash256> readOptionalHash(CanonicalReader &reader) {
  if (!reader.readBool()) {
    return std::nullopt;
  }
  return reader.readHash();
}

std::int32_t readInt32(CanonicalReader &reader) {
  const std::int64_t value = reader.readInt64();
  if (value < std::numeric_limits<std::int32_t>::min() ||
      value > std::numeric_limits<std::int32_t>::max()) {
    throw std::out_of_range("Encoded 32-bit value is out of range.");
  }
  return static_cast<std::int32_t>(value);
}

void writeHexBytes(CanonicalWriter &writer, const std::string &hex) {
  writer.writeBytes(hex.empty() ? std::vector<unsigned char>()
                                : crypto::hexDecode(hex));
}

std::string readHexBytes(CanonicalReader &reader, std::size_t maxBytes) {
  const std::vector<unsigned char> bytes = reader.readBytes();
  if (bytes.size() > maxBytes) {
    throw std::length_error("Encoded byte field exceeds its limit.");
  }
  return crypto::hexEncode(bytes);
}

void writePublicKey(CanonicalWriter &writer, const crypto::PublicKey &key) {
  writer.writeUInt8(crypto::cryptoAlgorithmTag(key.algorithm()));
  writer.writeBytes(key.materialBytes());
}

crypto::PublicKey readPublicKey(CanonicalReader &reader) {
  const crypto::CryptoAlgorithm algorithm =
      crypto::cryptoAlgorithmFromTag(reader.readUInt8());
  const std::vector<unsigned char> material = reader.readBytes();
  if (material.size() > kMaxKeyBytes) {
    throw std::length_error("Encoded public key exceeds its limit.");
  }
  crypto::PublicKey key = crypto::PublicKey::fromMaterialBytes(algorithm, material);
  if (!key.isValid()) {
    throw std::invalid_argument("Encoded public key is invalid.");
  }
  return key;
}

void writeSignature(CanonicalWriter &writer, const crypto::Signature &value) {
  if (!value.isValid()) {
    throw std::invalid_argument("Cannot encode an invalid signature.");
  }
  writer.writeUInt8(crypto::signingDomainTag(value.domain()));
  writePublicKey(writer, value.publicKey());
  writeHexBytes(writer, value.signatureHex());
}

crypto::Signature readSignature(CanonicalReader &reader) {
  const crypto::SigningDomain domain =
      crypto::signingDomainFromTag(reader.readUInt8());
  crypto::PublicKey key = readPublicKey(reader);
  std::string signatureHex = readHexBytes(reader, kMaxSignatureBytes);
  const crypto::CryptoAlgorithm algorithm = key.algorithm();
  crypto::Signature signature(crypto::CryptoSuiteId::NODO_CRYPTO_SUITE_V1,
                              domain, algorithm, std::move(key),
                              std::move(signatureHex));
  if (!signature.isValid()) {
    throw std::invalid_argument("Encoded signature is invalid.");
  }
  return signature;
}

} // namespace nodo::serialization
