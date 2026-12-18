#ifndef NODO_TEST_PROPOSER_EQUIVOCATION_FIXTURES_HPP
#define NODO_TEST_PROPOSER_EQUIVOCATION_FIXTURES_HPP

#include "consensus/SlashingEvidence.hpp"
#include "core/Block.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "serialization/ObjectCodec.hpp"

namespace nodo::test {

inline consensus::ProposerEquivocationEvidence makeProposerEquivocation(
    std::string_view first, std::string_view second, std::int64_t detectedAt) {
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("equivocation-fixture");
  const crypto::Bls12381SignatureProvider provider;
  const auto sign = [&](std::string_view label) {
    consensus::SignedProposalHeader header;
    header.header = {7, crypto::sha256("parent"), detectedAt - 1, 1,
                     crypto::sha256(label), std::nullopt, std::nullopt};
    header.genesisId = crypto::sha256("genesis");
    header.proposerAddress = key.address().value();
    header.round = 2;
    header.proposedAt = detectedAt - 1;
    header.signature = crypto::SignatureBundle::createSignature(
        header.signingPayload(), key.publicKey(), key.privateKeyForSigningOnly(),
        provider, crypto::SigningDomain::VALIDATOR_BLOCK_PROPOSAL);
    return header;
  };
  return {sign(first), sign(second), detectedAt};
}

// Opaque record payloads fill the wire budget without a large funded mempool.
// They exercise block encoding and authentication before state execution.
inline core::Block maxSizeProposalBlock(const crypto::Hash256 &parent,
                                        std::int64_t time, char fill) {
  const auto record = [&](std::size_t payloadSize, bool first) {
    auto writer = serialization::beginObject(serialization::ObjectKind::LEDGER_RECORD);
    writer.writeUInt8(2); // TRANSACTION
    writer.writeHash(crypto::sha256(first ? "first" : "second"));
    writer.writeInt64(time);
    writer.writeString(std::string(payloadSize, fill));
    return core::LedgerRecord::decode(writer.byteString());
  };
  const auto make = [&](std::size_t secondSize) {
    return core::Block(1, parent, {record(core::Block::MAX_RECORD_PAYLOAD_BYTES, true),
                                  record(secondSize, false)},
                       time, crypto::sha256("state"), crypto::sha256("receipts"));
  };
  const auto baseBytes = make(1).encode().size();
  return make(core::Block::MAX_SERIALIZED_BYTES - baseBytes + 1);
}

} // namespace nodo::test

#endif
