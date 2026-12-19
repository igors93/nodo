#include "economics/BurnRecord.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::economics {

std::string burnTypeToString(BurnType burnType) {
    switch (burnType) {
        case BurnType::FEE_BURN:               return "FEE_BURN";
        case BurnType::SLASH_BURN:             return "SLASH_BURN";
        case BurnType::VOLUNTARY_BURN:         return "VOLUNTARY_BURN";
        case BurnType::GOVERNANCE_DEPOSIT_BURN: return "GOVERNANCE_DEPOSIT_BURN";
        case BurnType::PENALTY_BURN:           return "PENALTY_BURN";
        default:                               return "UNKNOWN";
    }
}

BurnType burnTypeFromString(const std::string& value) {
    if (value == "FEE_BURN")               return BurnType::FEE_BURN;
    if (value == "SLASH_BURN")             return BurnType::SLASH_BURN;
    if (value == "VOLUNTARY_BURN")         return BurnType::VOLUNTARY_BURN;
    if (value == "GOVERNANCE_DEPOSIT_BURN") return BurnType::GOVERNANCE_DEPOSIT_BURN;
    if (value == "PENALTY_BURN")           return BurnType::PENALTY_BURN;
    throw std::invalid_argument("Unknown BurnType: " + value);
}

BurnRecord::BurnRecord()
    : m_burnId(),
      m_blockHeight(0),
      m_epoch(0),
      m_sourceAddress(""),
      m_amount(utils::Amount::fromRawUnits(0)),
      m_burnType(BurnType::FEE_BURN) {}

BurnRecord::BurnRecord(
    crypto::Hash256 burnId,
    std::uint64_t blockHeight,
    std::uint64_t epoch,
    std::string sourceAddress,
    utils::Amount amount,
    BurnType burnType
)
    : m_burnId(std::move(burnId)),
      m_blockHeight(blockHeight),
      m_epoch(epoch),
      m_sourceAddress(std::move(sourceAddress)),
      m_amount(amount),
      m_burnType(burnType) {}

const crypto::Hash256& BurnRecord::burnId() const { return m_burnId; }
std::uint64_t BurnRecord::blockHeight() const { return m_blockHeight; }
std::uint64_t BurnRecord::epoch() const { return m_epoch; }
const std::string& BurnRecord::sourceAddress() const { return m_sourceAddress; }
utils::Amount BurnRecord::amount() const { return m_amount; }
BurnType BurnRecord::burnType() const { return m_burnType; }

std::string_view BurnRecord::wireReason() const {
    // Frozen binary-profile tokens. Changing these bytes requires a fork.
    switch (m_burnType) {
        case BurnType::FEE_BURN:                return "fee burn";
        case BurnType::SLASH_BURN:              return "slash burn";
        case BurnType::VOLUNTARY_BURN:          return "voluntary burn";
        case BurnType::GOVERNANCE_DEPOSIT_BURN: return "governance deposit burn";
        case BurnType::PENALTY_BURN:            return "penalty burn";
    }
    throw std::invalid_argument("Unknown burn type.");
}

bool BurnRecord::isValid() const {
    return rejectionReason().empty();
}

std::string BurnRecord::rejectionReason() const {
    if (m_burnId.isZero()) {
        return "BurnRecord rejected: burnId is empty.";
    }
    if (m_sourceAddress.empty()) {
        return "BurnRecord rejected: sourceAddress is empty.";
    }
    if (!m_amount.isPositive()) {
        return "BurnRecord rejected: amount must be positive, got " +
               std::to_string(m_amount.rawUnits()) + ".";
    }
    if (m_burnType > BurnType::PENALTY_BURN) {
        return "BurnRecord rejected: burn type is unknown.";
    }
    return "";
}

std::string BurnRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::BURN_RECORD);
  writer.writeHash(m_burnId);
  writer.writeUInt64(m_blockHeight);
  writer.writeUInt64(m_epoch);
  serialization::writeAccount(writer, m_sourceAddress);
  writer.writeInt64(m_amount.rawUnits());
  writer.writeString(wireReason());
  writer.writeUInt8(static_cast<std::uint8_t>(m_burnType));
  return writer.byteString();
}

BurnRecord BurnRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::BURN_RECORD, bytes);
  const crypto::Hash256 burnId = reader.readHash();
  const std::uint64_t blockHeight = reader.readUInt64();
  const std::uint64_t epoch = reader.readUInt64();
  std::string sourceAddress = serialization::readAccount(reader);
  const utils::Amount amount =
      utils::Amount::fromRawUnits(reader.readInt64());
  std::string reason = reader.readString();
  const BurnType burnType =
      serialization::readEnum(reader, BurnType::PENALTY_BURN);
  reader.requireFullyConsumed();
  BurnRecord value(burnId, blockHeight, epoch, std::move(sourceAddress), amount, burnType);
  if (!value.isValid() || value.wireReason() != reason) {
    throw std::invalid_argument("Encoded BurnRecord is invalid.");
  }
  return value;
}

crypto::Hash256 BurnRecord::feeBurnId(std::uint64_t blockHeight) {
    serialization::CanonicalWriter writer;
    writer.writeUInt64(blockHeight);
    return crypto::taggedHash("BURN/FEE", writer.byteString());
}

} // namespace nodo::economics
