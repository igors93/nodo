#include "economics/SupplyDelta.hpp"
#include "serialization/ObjectCodec.hpp"

#include <climits>
#include <sstream>
#include <utility>

namespace nodo::economics {

SupplyDelta::SupplyDelta()
    : m_blockHeight(0), m_blockHash(), m_epoch(0),
      m_supplyBefore(utils::Amount::fromRawUnits(0)),
      m_mintedAmount(utils::Amount::fromRawUnits(0)),
      m_burnedAmount(utils::Amount::fromRawUnits(0)),
      m_supplyAfter(utils::Amount::fromRawUnits(0)) {}

SupplyDelta::SupplyDelta(std::uint64_t blockHeight, crypto::Hash256 blockHash,
                         std::uint64_t epoch, utils::Amount supplyBefore,
                         utils::Amount mintedAmount, utils::Amount burnedAmount,
                         utils::Amount supplyAfter,
                         std::vector<MintRecord> mintRecords,
                         std::vector<BurnRecord> burnRecords)
    : m_blockHeight(blockHeight), m_blockHash(blockHash),
      m_epoch(epoch), m_supplyBefore(supplyBefore),
      m_mintedAmount(mintedAmount), m_burnedAmount(burnedAmount),
      m_supplyAfter(supplyAfter), m_mintRecords(std::move(mintRecords)),
      m_burnRecords(std::move(burnRecords)) {}

SupplyDelta SupplyDelta::noOp(std::uint64_t blockHeight,
                              const crypto::Hash256 &blockHash, std::uint64_t epoch,
                              utils::Amount currentSupply) {
  return SupplyDelta(blockHeight, blockHash, epoch, currentSupply,
                     utils::Amount::fromRawUnits(0),
                     utils::Amount::fromRawUnits(0), currentSupply, {}, {});
}

std::uint64_t SupplyDelta::blockHeight() const { return m_blockHeight; }
const crypto::Hash256 &SupplyDelta::blockHash() const { return m_blockHash; }
std::uint64_t SupplyDelta::epoch() const { return m_epoch; }
utils::Amount SupplyDelta::supplyBefore() const { return m_supplyBefore; }
utils::Amount SupplyDelta::mintedAmount() const { return m_mintedAmount; }
utils::Amount SupplyDelta::burnedAmount() const { return m_burnedAmount; }
utils::Amount SupplyDelta::supplyAfter() const { return m_supplyAfter; }
const std::vector<MintRecord> &SupplyDelta::mintRecords() const {
  return m_mintRecords;
}
const std::vector<BurnRecord> &SupplyDelta::burnRecords() const {
  return m_burnRecords;
}

bool SupplyDelta::isValid() const { return rejectionReason().empty(); }

std::string SupplyDelta::rejectionReason() const {
  if (m_blockHash.isZero()) {
    return "SupplyDelta rejected: blockHash is unset.";
  }
  if (m_supplyBefore.isNegative()) {
    return "SupplyDelta rejected: supplyBefore is negative.";
  }
  if (m_mintedAmount.isNegative()) {
    return "SupplyDelta rejected: mintedAmount is negative.";
  }
  if (m_burnedAmount.isNegative()) {
    return "SupplyDelta rejected: burnedAmount is negative.";
  }
  if (m_supplyAfter.isNegative()) {
    return "SupplyDelta rejected: supplyAfter is negative (supply underflow).";
  }

  // Validate individual mint records and sum them.
  std::int64_t mintSum = 0;
  for (const auto &mint : m_mintRecords) {
    if (!mint.isValid()) {
      return "SupplyDelta rejected: invalid MintRecord id='" + mint.id().toHex() + "'.";
    }
    // Consistency: every mint must belong to the same block and epoch as this
    // delta.
    if (mint.epoch() != m_epoch) {
      return "SupplyDelta rejected: MintRecord id='" + mint.id().toHex() + "' epoch " +
             std::to_string(mint.epoch()) + " does not match delta epoch " +
             std::to_string(m_epoch) + ".";
    }
    if (mint.sourceBlockIndex() != m_blockHeight) {
      return "SupplyDelta rejected: MintRecord id='" + mint.id().toHex() +
             "' sourceBlockIndex " + std::to_string(mint.sourceBlockIndex()) +
             " does not match delta blockHeight " +
             std::to_string(m_blockHeight) + ".";
    }
    if (mint.sourceBlockHash() != m_blockHash) {
      return "SupplyDelta rejected: MintRecord id='" + mint.id().toHex() +
             "' sourceBlockHash '" + mint.sourceBlockHash().toHex() +
             "' does not match delta blockHash '" + m_blockHash.toHex() + "'.";
    }
    // Overflow check: mintSum + mint.amount().rawUnits() must not overflow.
    if (mint.amount().rawUnits() > 0 &&
        mintSum > INT64_MAX - mint.amount().rawUnits()) {
      return "SupplyDelta rejected: mint records sum overflows int64.";
    }
    mintSum += mint.amount().rawUnits();
  }
  if (mintSum != m_mintedAmount.rawUnits()) {
    return "SupplyDelta rejected: mintedAmount (" +
           std::to_string(m_mintedAmount.rawUnits()) +
           ") does not equal sum of mint records (" + std::to_string(mintSum) +
           ").";
  }

  // Validate individual burn records and sum them.
  std::int64_t burnSum = 0;
  for (const auto &burn : m_burnRecords) {
    if (!burn.isValid()) {
      return "SupplyDelta rejected: invalid BurnRecord burnId='" +
             burn.burnId().toHex() + "': " + burn.rejectionReason();
    }
    // Consistency: every burn must belong to the same block and epoch as this
    // delta.
    if (burn.epoch() != m_epoch) {
      return "SupplyDelta rejected: BurnRecord burnId='" + burn.burnId().toHex() +
             "' epoch " + std::to_string(burn.epoch()) +
             " does not match delta epoch " + std::to_string(m_epoch) + ".";
    }
    if (burn.blockHeight() != m_blockHeight) {
      return "SupplyDelta rejected: BurnRecord burnId='" + burn.burnId().toHex() +
             "' blockHeight " + std::to_string(burn.blockHeight()) +
             " does not match delta blockHeight " +
             std::to_string(m_blockHeight) + ".";
    }
    if (burn.amount().rawUnits() > 0 &&
        burnSum > INT64_MAX - burn.amount().rawUnits()) {
      return "SupplyDelta rejected: burn records sum overflows int64.";
    }
    burnSum += burn.amount().rawUnits();
  }
  if (burnSum != m_burnedAmount.rawUnits()) {
    return "SupplyDelta rejected: burnedAmount (" +
           std::to_string(m_burnedAmount.rawUnits()) +
           ") does not equal sum of burn records (" + std::to_string(burnSum) +
           ").";
  }

  // Verify the supply equation.
  // supplyAfter == supplyBefore + mintedAmount - burnedAmount
  // Rearranged to avoid creating intermediate negative: check as int64
  const std::int64_t before = m_supplyBefore.rawUnits();
  const std::int64_t minted = m_mintedAmount.rawUnits();
  const std::int64_t burned = m_burnedAmount.rawUnits();
  const std::int64_t after = m_supplyAfter.rawUnits();

  // Overflow check for before + minted
  if (minted > 0 && before > INT64_MAX - minted) {
    return "SupplyDelta rejected: supplyBefore + mintedAmount overflows int64.";
  }
  const std::int64_t intermediate = before + minted;

  // Underflow check
  if (intermediate < burned) {
    return "SupplyDelta rejected: supply underflow "
           "(supplyBefore + mintedAmount < burnedAmount).";
  }

  const std::int64_t expected = intermediate - burned;
  if (after != expected) {
    return "SupplyDelta rejected: supply equation mismatch: "
           "supplyBefore(" +
           std::to_string(before) +
           ") + "
           "minted(" +
           std::to_string(minted) +
           ") - "
           "burned(" +
           std::to_string(burned) + ") = " + std::to_string(expected) +
           " but supplyAfter = " + std::to_string(after) + ".";
  }

  return "";
}

std::string SupplyDelta::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_blockHeight);
  writer.writeHash(m_blockHash);
  writer.writeUInt64(m_epoch);
  writer.writeInt64(m_supplyBefore.rawUnits());
  writer.writeInt64(m_mintedAmount.rawUnits());
  writer.writeInt64(m_burnedAmount.rawUnits());
  writer.writeInt64(m_supplyAfter.rawUnits());
  writer.writeUInt32(static_cast<std::uint32_t>(m_mintRecords.size()));
  for (const auto &item : m_mintRecords) {
    writer.writeString(item.encode());
  }
  writer.writeUInt32(static_cast<std::uint32_t>(m_burnRecords.size()));
  for (const auto &item : m_burnRecords) {
    writer.writeString(item.encode());
  }
  return writer.byteString();
}

SupplyDelta SupplyDelta::decode(std::string_view bytes) {
  serialization::CanonicalReader reader{std::string(bytes)};
  const std::uint64_t blockHeight = reader.readUInt64();
  const crypto::Hash256 blockHash = reader.readHash();
  const std::uint64_t epoch = reader.readUInt64();
  const utils::Amount supplyBefore = utils::Amount::fromRawUnits(reader.readInt64());
  const utils::Amount mintedAmount = utils::Amount::fromRawUnits(reader.readInt64());
  const utils::Amount burnedAmount = utils::Amount::fromRawUnits(reader.readInt64());
  const utils::Amount supplyAfter = utils::Amount::fromRawUnits(reader.readInt64());
  const std::uint32_t mintCount = reader.readCount(4);
  if (mintCount > 65536U) {
    throw std::invalid_argument("SupplyDelta mint record count exceeds limit.");
  }
  std::vector<MintRecord> mintRecords;
  mintRecords.reserve(mintCount);
  for (std::uint32_t i = 0; i < mintCount; ++i) {
    mintRecords.push_back(MintRecord::decode(reader.readString()));
  }
  const std::uint32_t burnCount = reader.readCount(4);
  if (burnCount > 65536U) {
    throw std::invalid_argument("SupplyDelta burn record count exceeds limit.");
  }
  std::vector<BurnRecord> burnRecords;
  burnRecords.reserve(burnCount);
  for (std::uint32_t i = 0; i < burnCount; ++i) {
    burnRecords.push_back(BurnRecord::decode(reader.readString()));
  }
  reader.requireFullyConsumed();
  SupplyDelta delta(blockHeight, blockHash, epoch, supplyBefore, mintedAmount,
                    burnedAmount, supplyAfter, std::move(mintRecords),
                    std::move(burnRecords));
  if (!delta.isValid()) {
    throw std::invalid_argument("Decoded SupplyDelta is invalid: " +
                                delta.rejectionReason());
  }
  if (delta.encode() != bytes) {
    throw std::invalid_argument("Non-canonical SupplyDelta encoding.");
  }
  return delta;
}

} // namespace nodo::economics
