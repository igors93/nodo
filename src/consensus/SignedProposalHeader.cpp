#include "consensus/SignedProposalHeader.hpp"

#include "crypto/Address.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>

namespace nodo::consensus {
namespace {

constexpr std::size_t headerWidth(bool historical) { return historical ? 158 : 182; }
// Prefix, count and a single BLS12-381 signature with its domain and key.
constexpr std::size_t kBundleBytes = 166;

} // namespace

bool SignedProposalHeader::hasValidSigningFields() const {
  return header.isValid() && header.height > 0 && !genesisId.isZero() &&
         round > 0 && proposedAt > 0 &&
         crypto::Address(proposerAddress).isValid() &&
         (validRound ? *validRound > 0 && *validRound < round &&
                           !prevoteQcHash.isZero()
                     : prevoteQcHash.isZero());
}

bool SignedProposalHeader::isValid() const {
  const auto &signatures = signature.signatures();
  return hasValidSigningFields() &&
         signatures.size() == 1 &&
         signatures.front().domain() == crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL &&
         signatures.front().algorithm() == crypto::CryptoAlgorithm::BLS12_381 &&
         signatures.front().signatureHex().size() == 192;
}

std::string SignedProposalHeader::signingPayload() const {
  const auto address = crypto::Address(proposerAddress).payload();
  const std::string headerBytes = header.encode();
  const auto kMaxBlockHeaderBytes = headerWidth(historicalPadding);
  if (!address || headerBytes.size() > kMaxBlockHeaderBytes) {
    throw std::invalid_argument("Invalid proposal header or proposer address.");
  }
  auto writer = serialization::beginObject(
      serialization::ObjectKind::SIGNED_PROPOSAL_HEADER);
  writer.writeString(headerBytes);
  writer.writeRaw(std::string(kMaxBlockHeaderBytes - headerBytes.size(), '\0'));
  writer.writeHash(genesisId);
  writer.writeRaw(std::string_view(
      reinterpret_cast<const char *>(address->data()), address->size()));
  writer.writeUInt64(round);
  writer.writeInt64(proposedAt);
  writer.writeBool(validRound.has_value());
  writer.writeUInt64(validRound.value_or(0));
  writer.writeHash(prevoteQcHash);
  return writer.byteString();
}

std::string SignedProposalHeader::encode() const {
  if (!isValid()) {
    throw std::invalid_argument("Invalid signed proposal header.");
  }
  return signingPayload() + signature.encode();
}

SignedProposalHeader SignedProposalHeader::decode(std::string_view bytes) {
  const bool historical = bytes.size() == kHistoricalBytes;
  const auto kMaxBlockHeaderBytes = headerWidth(historical);
  if (!historical && bytes.size() != kEncodedBytes) {
    throw std::invalid_argument("Invalid signed proposal header length.");
  }
  auto reader = serialization::openObject(
      serialization::ObjectKind::SIGNED_PROPOSAL_HEADER, bytes, kEncodedBytes);
  const std::string headerBytes = reader.readString();
  if (headerBytes.size() > kMaxBlockHeaderBytes) {
    throw std::invalid_argument("Oversized proposal block header.");
  }
  SignedProposalHeader result;
  result.header = core::BlockHeader::decode(headerBytes);
  result.historicalPadding = historical;
  (void)reader.readRaw(kMaxBlockHeaderBytes - headerBytes.size());
  result.genesisId = reader.readHash();
  crypto::Address::Payload address{};
  for (auto &byte : address) {
    byte = reader.readUInt8();
  }
  result.proposerAddress = crypto::Address::fromPayload(address).value();
  result.round = reader.readUInt64();
  result.proposedAt = reader.readInt64();
  const bool hasValidRound = reader.readBool();
  const std::uint64_t validRound = reader.readUInt64();
  if (hasValidRound) {
    result.validRound = validRound;
  }
  result.prevoteQcHash = reader.readHash();
  result.signature = crypto::SignatureBundle::decode(reader.readRaw(kBundleBytes));
  reader.requireFullyConsumed();
  if (result.encode() != bytes) {
    throw std::invalid_argument("Noncanonical signed proposal header.");
  }
  return result;
}

bool SignedProposalHeader::verify(
    const std::string &expectedProposer,
    const core::ValidatorRegistry &validators, const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider) const {
  return isValid() && proposerAddress == expectedProposer &&
         validators.verifyValidatorIdentity(
             proposerAddress, signature.signatures().front().publicKey()) &&
         signature.verifyForPolicy(signingPayload(), policy,
                                   crypto::SecurityContext::VALIDATOR_OPERATION,
                                   provider);
}

} // namespace nodo::consensus
