#include "core/CoinLot.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>

namespace nodo::core {

std::string coinLotStatusToString(CoinLotStatus status) {
    switch (status) {
        case CoinLotStatus::AVAILABLE:
            return "AVAILABLE";

        case CoinLotStatus::LOCKED_FOR_SECURITY:
            return "LOCKED_FOR_SECURITY";

        case CoinLotStatus::SPENT:
            return "SPENT";

        case CoinLotStatus::SLASHED:
            return "SLASHED";

        default:
            return "UNKNOWN";
    }
}

CoinLot::CoinLot(
    crypto::Hash256 id,
    crypto::Hash256 originMintRecordId,
    std::string ownerAddress,
    utils::Amount amount,
    CoinLotStatus status,
    std::uint64_t createdAtBlock,
    std::uint64_t lockedUntilBlock,
    std::int64_t timestamp
)
    : m_id(std::move(id)),
      m_originMintRecordId(std::move(originMintRecordId)),
      m_ownerAddress(std::move(ownerAddress)),
      m_amount(amount),
      m_status(status),
      m_createdAtBlock(createdAtBlock),
      m_lockedUntilBlock(lockedUntilBlock),
      m_timestamp(timestamp) {}

const crypto::Hash256& CoinLot::id() const {
    return m_id;
}

const crypto::Hash256& CoinLot::originMintRecordId() const {
    return m_originMintRecordId;
}

const std::string& CoinLot::ownerAddress() const {
    return m_ownerAddress;
}

utils::Amount CoinLot::amount() const {
    return m_amount;
}

CoinLotStatus CoinLot::status() const {
    return m_status;
}

std::uint64_t CoinLot::createdAtBlock() const {
    return m_createdAtBlock;
}

std::uint64_t CoinLot::lockedUntilBlock() const {
    return m_lockedUntilBlock;
}

std::int64_t CoinLot::timestamp() const {
    return m_timestamp;
}

bool CoinLot::isAvailable() const {
    return m_status == CoinLotStatus::AVAILABLE;
}

bool CoinLot::isLockedForSecurity() const {
    return m_status == CoinLotStatus::LOCKED_FOR_SECURITY;
}

bool CoinLot::isSpent() const {
    return m_status == CoinLotStatus::SPENT;
}

bool CoinLot::isSlashed() const {
    return m_status == CoinLotStatus::SLASHED;
}

bool CoinLot::isSpendable() const {
    return m_status == CoinLotStatus::AVAILABLE;
}

bool CoinLot::isValid() const {
    if (m_id.isZero()) {
        return false;
    }

    if (m_originMintRecordId.isZero()) {
        return false;
    }

    if (m_ownerAddress.empty()) {
        return false;
    }

    if (!m_amount.isPositive() ||
        !(isAvailable() || isLockedForSecurity() || isSpent() || isSlashed())) {
        return false;
    }

    if (m_timestamp <= 0) {
        return false;
    }

    if (m_status == CoinLotStatus::LOCKED_FOR_SECURITY &&
        m_lockedUntilBlock <= m_createdAtBlock) {
        return false;
    }

    return true;
}

void CoinLot::lockForSecurity(std::uint64_t lockedUntilBlock) {
    if (!isAvailable()) {
        throw std::logic_error("Only available coin lots can be locked.");
    }

    if (lockedUntilBlock <= m_createdAtBlock) {
        throw std::invalid_argument("Lock expiration block must be greater than creation block.");
    }

    m_status = CoinLotStatus::LOCKED_FOR_SECURITY;
    m_lockedUntilBlock = lockedUntilBlock;
}

void CoinLot::unlockIfMature(std::uint64_t currentBlock) {
    if (m_status != CoinLotStatus::LOCKED_FOR_SECURITY) {
        return;
    }

    if (currentBlock >= m_lockedUntilBlock) {
        m_status = CoinLotStatus::AVAILABLE;
        m_lockedUntilBlock = 0;
    }
}

void CoinLot::markSpent() {
    if (!isSpendable()) {
        throw std::logic_error("Only spendable coin lots can be marked as spent.");
    }

    m_status = CoinLotStatus::SPENT;
    m_lockedUntilBlock = 0;
}

void CoinLot::markSlashed() {
    if (!isAvailable() && !isLockedForSecurity()) {
        throw std::logic_error("Only live coin lots can be slashed.");
    }

    m_status = CoinLotStatus::SLASHED;
}

std::string CoinLot::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::COIN_LOT);
  writer.writeHash(m_id);
  writer.writeHash(m_originMintRecordId);
  serialization::writeAccount(writer, m_ownerAddress);
  writer.writeAmount(m_amount);
  writer.writeUInt8(static_cast<std::uint8_t>(m_status));
  writer.writeUInt64(m_createdAtBlock);
  writer.writeUInt64(m_lockedUntilBlock);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

CoinLot CoinLot::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::COIN_LOT, bytes);
  const crypto::Hash256 id = reader.readHash();
  const crypto::Hash256 originMintRecordId = reader.readHash();
  std::string ownerAddress = serialization::readAccount(reader);
  const utils::Amount amount =
      reader.readAmount();
  const CoinLotStatus status =
      serialization::readEnum(reader, CoinLotStatus::SLASHED);
  const std::uint64_t createdAtBlock = reader.readUInt64();
  const std::uint64_t lockedUntilBlock = reader.readUInt64();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  CoinLot value(id, originMintRecordId, std::move(ownerAddress), amount, status, createdAtBlock, lockedUntilBlock, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded CoinLot is invalid.");
  }
  return value;
}

} // namespace nodo::core