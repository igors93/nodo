#include "node/BlockTransportCapacity.hpp"

#include "consensus/BlockFinalizer.hpp"
#include "consensus/SignedProposalHeader.hpp"
#include "core/ProtocolLimits.hpp"
#include "economics/V1ResourceFee.hpp"

#include <string_view>

namespace nodo::node {
namespace {
namespace Limits = core::ProtocolLimits;
using Certificate = consensus::QuorumCertificate;
using Reason = consensus::VoteReason;

constexpr std::size_t kPrefix = 8;
constexpr std::size_t kLength = 4;
constexpr std::size_t kHash = crypto::Hash256::SIZE;
constexpr std::size_t kPeer = kLength + 160; // longest NetworkEnvelope scalar
constexpr std::size_t kFinalityLimit = Limits::MAX_SERIALIZED_BLOCK_BYTES;

// NetworkEnvelope inside an encrypted frame inside a routed TCP envelope.
// AES-GCM preserves the plaintext length. The nonce, ciphertext and tag
// each carry a binary length. Reserve maximum identifiers in both layers.
constexpr std::size_t kEnvelope = kPrefix + 4 * kPeer + 1 + 8 + 4 + kLength;
constexpr std::size_t kEncryption =
    kPrefix + kHash + 2 * kPeer + 2 * 8 + 3 * kLength + 12 + 16;
constexpr std::size_t kTcp =
    kLength + std::string_view("NODO_TCP_TRANSPORT_MESSAGE_V1").size() +
    2 * kPeer + 8 + kLength;

bool fitsNetwork(std::size_t payload) {
  if (payload > Limits::MAX_NETWORK_PAYLOAD_BYTES) return false;
  const auto sealed = kEncryption + kEnvelope + payload;
  return sealed <= Limits::MAX_NETWORK_PAYLOAD_BYTES &&
         kTcp + kEnvelope + sealed <= Limits::MAX_TRANSPORT_FRAME_BYTES;
}

// PersistentBlockStateSyncCodec sends one raw block and its finality record.
// The block already commits its receipts. Peers re-execute to derive them.
bool fitsSingleton(std::size_t blockBytes, std::size_t recordBytes) {
  if (blockBytes > Limits::MAX_SERIALIZED_BLOCK_BYTES ||
      recordBytes > kFinalityLimit) return false;
  constexpr auto batch = kPrefix + kPeer + 3 * 8 + 4 + kLength;
  constexpr auto item = kPrefix + 2 * 8 + 3 * kHash + 2 * kLength;
  const auto bytes = batch + item + blockBytes + recordBytes;
  return bytes <= BlockTransportCapacity::kMaxSyncResponseBytes &&
         fitsNetwork(bytes);
}

bool fitsBeforeSigning(std::size_t blockBytes, std::size_t validators) {
  if (!validators || validators > economics::V1ResourceFee::kMaxAccountedValidators ||
      blockBytes > Limits::MAX_SERIALIZED_BLOCK_BYTES) return false;

  // The compact QC encodes three hashes, five integers, a bitmap, the
  // timestamp vector, the vote reason and one 96-byte aggregate signature.
  const auto bitmap = Certificate::bitmapByteLength(validators);
  if (bitmap > Certificate::kMaxSignerBitmapBytes) return false;
  const auto qc = kPrefix + 3 * kHash + 5 * 8 + 4 * kLength + bitmap +
                  8 * validators + 96;
  const auto prevote = qc + Reason::prevote().wire().size();
  const auto precommit = qc + Reason::precommit().wire().size();
  const auto justification = kPrefix + 1 + kLength + prevote;
  const auto proposal = kPrefix + consensus::SignedProposalHeader::kEncodedBytes +
                        2 * kLength + justification + blockBytes;
  const auto record = kPrefix + 8 + kLength + precommit;
  return fitsNetwork(proposal) && fitsSingleton(blockBytes, record);
}
} // namespace

bool BlockTransportCapacity::fitsCandidate(const core::Block &block,
                                          std::size_t validatorCount) noexcept {
  try {
    return block.index() && block.isValid() &&
           fitsBeforeSigning(block.encode().size(), validatorCount);
  } catch (...) {
    return false;
  }
}

bool BlockTransportCapacity::fitsFinalized(
    const core::Block &block, std::size_t validatorCount,
    const consensus::FinalizedBlockRecord &record) noexcept {
  try {
    if (!block.index() || !block.isValid()) return false;
    const auto bytes = block.encode().size();
    if (!fitsBeforeSigning(bytes, validatorCount)) return false;
    // Historical certificates can carry a different reason length. Measure
    // the canonical record that sync will actually transmit in every profile.
    const auto &qc = record.quorumCertificate();
    return qc.signerBitmap().size() <= Certificate::bitmapByteLength(validatorCount) &&
           qc.voteTimestamps().size() <= validatorCount &&
           qc.voteReason().wire().size() <= kFinalityLimit &&
           record.matchesBlock(block) && record.isStructurallyValid() &&
           fitsSingleton(bytes, record.encode().size());
  } catch (...) {
    return false;
  }
}

} // namespace nodo::node
