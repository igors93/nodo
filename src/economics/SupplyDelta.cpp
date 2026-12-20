#include "economics/SupplyDelta.hpp"
#include "serialization/ObjectCodec.hpp"

#include <set>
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
  // Validate individual mint records and sum them.
  utils::Amount mintSum;
  std::set<crypto::Hash256> mintIds;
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
    if (!mintIds.insert(mint.id()).second) {
      return "SupplyDelta rejected: duplicate mint id.";
    }
    const auto next = mintSum.tryAdd(mint.amount());
    if (!next) {
      return "SupplyDelta rejected: mint records sum overflows Amount.";
    }
    mintSum = *next;
  }
  if (mintSum != m_mintedAmount) {
    return "SupplyDelta rejected: mintedAmount (" +
           std::to_string(m_mintedAmount.rawUnits()) +
           ") does not equal sum of mint records (" + std::to_string(mintSum.rawUnits()) +
           ").";
  }

  // Validate individual burn records and sum them.
  utils::Amount burnSum;
  std::set<crypto::Hash256> burnIds;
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
    if (!burnIds.insert(burn.burnId()).second) {
      return "SupplyDelta rejected: duplicate burn id.";
    }
    const auto next = burnSum.tryAdd(burn.amount());
    if (!next) {
      return "SupplyDelta rejected: burn records sum overflows Amount.";
    }
    burnSum = *next;
  }
  if (burnSum != m_burnedAmount) {
    return "SupplyDelta rejected: burnedAmount (" +
           std::to_string(m_burnedAmount.rawUnits()) +
           ") does not equal sum of burn records (" + std::to_string(burnSum.rawUnits()) +
           ").";
  }

  const auto issued = m_supplyBefore.tryAdd(m_mintedAmount);
  if (!issued) {
    return "SupplyDelta rejected: supplyBefore + mintedAmount overflows Amount.";
  }
  const auto expected = issued->trySubtract(m_burnedAmount);
  if (!expected) {
    return "SupplyDelta rejected: supply underflow "
           "(supplyBefore + mintedAmount < burnedAmount).";
  }
  if (*expected != m_supplyAfter) {
    return "SupplyDelta rejected: supply equation mismatch: expected " +
           std::to_string(expected->rawUnits()) + " but supplyAfter = " +
           std::to_string(m_supplyAfter.rawUnits()) + ".";
  }

  return "";
}

std::string SupplyDelta::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_blockHeight);
  writer.writeHash(m_blockHash);
  writer.writeUInt64(m_epoch);
  writer.writeAmount(m_supplyBefore);
  writer.writeAmount(m_mintedAmount);
  writer.writeAmount(m_burnedAmount);
  writer.writeAmount(m_supplyAfter);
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
  const utils::Amount supplyBefore = reader.readAmount();
  const utils::Amount mintedAmount = reader.readAmount();
  const utils::Amount burnedAmount = reader.readAmount();
  const utils::Amount supplyAfter = reader.readAmount();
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
