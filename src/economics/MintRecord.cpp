#include "economics/MintRecord.hpp"

#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

std::string mintReasonToString(MintReason reason) {
    switch (reason) {
        case MintReason::GENESIS_ALLOCATION:
            return "GENESIS_ALLOCATION";

        case MintReason::NETWORK_DEFENSE_REWARD:
            return "NETWORK_DEFENSE_REWARD";

        case MintReason::LOCKED_RESERVE_REWARD:
            return "LOCKED_RESERVE_REWARD";

        case MintReason::TREASURY_REWARD:
            return "TREASURY_REWARD";

        default:
            return "UNKNOWN";
    }
}

MintReason mintReasonFromString(const std::string& value) {
    if (value == "GENESIS_ALLOCATION") {
        return MintReason::GENESIS_ALLOCATION;
    }

    if (value == "NETWORK_DEFENSE_REWARD") {
        return MintReason::NETWORK_DEFENSE_REWARD;
    }

    if (value == "LOCKED_RESERVE_REWARD") {
        return MintReason::LOCKED_RESERVE_REWARD;
    }

    if (value == "TREASURY_REWARD") {
        return MintReason::TREASURY_REWARD;
    }

    throw std::invalid_argument("Unknown MintReason: " + value);
}

MintRecord::MintRecord(
    crypto::Hash256 id,
    crypto::Hash256 authorizationId,
    std::string recipientAddress,
    utils::Amount amount,
    MintReason reason,
    std::uint64_t epoch,
    std::uint64_t sourceBlockIndex,
    crypto::Hash256 sourceBlockHash,
    std::int64_t timestamp
)
    : m_id(std::move(id)),
      m_authorizationId(std::move(authorizationId)),
      m_recipientAddress(std::move(recipientAddress)),
      m_amount(amount),
      m_reason(reason),
      m_epoch(epoch),
      m_sourceBlockIndex(sourceBlockIndex),
      m_sourceBlockHash(std::move(sourceBlockHash)),
      m_timestamp(timestamp) {}

const crypto::Hash256& MintRecord::id() const { return m_id; }
const crypto::Hash256& MintRecord::authorizationId() const { return m_authorizationId; }
const std::string& MintRecord::recipientAddress() const { return m_recipientAddress; }
utils::Amount MintRecord::amount() const { return m_amount; }
MintReason MintRecord::reason() const { return m_reason; }
std::uint64_t MintRecord::epoch() const { return m_epoch; }
std::uint64_t MintRecord::sourceBlockIndex() const { return m_sourceBlockIndex; }
const crypto::Hash256& MintRecord::sourceBlockHash() const { return m_sourceBlockHash; }
std::int64_t MintRecord::timestamp() const { return m_timestamp; }

bool MintRecord::isValid() const {
    return rejectionReason().empty();
}

std::string MintRecord::rejectionReason() const {
    if (m_id.isZero()) {
        return "MintRecord rejected: id is empty.";
    }
    if (m_authorizationId.isZero()) {
        return "MintRecord rejected: authorizationId is empty. "
               "Every mint must be linked to a MintAuthorization.";
    }
    if (m_recipientAddress.empty()) {
        return "MintRecord rejected: recipientAddress is empty.";
    }
    if (!m_amount.isPositive()) {
        return "MintRecord rejected: amount must be positive, got " +
               std::to_string(m_amount.rawUnits()) + ".";
    }
    if (m_sourceBlockHash.isZero()) {
        return "MintRecord rejected: sourceBlockHash is empty.";
    }
    if (m_timestamp <= 0) {
        return "MintRecord rejected: timestamp must be positive.";
    }
    return "";
}

std::string MintRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::MINT_RECORD);
  writer.writeHash(m_id);
  writer.writeHash(m_authorizationId);
  serialization::writeAccount(writer, m_recipientAddress);
  writer.writeInt64(m_amount.rawUnits());
  writer.writeUInt8(static_cast<std::uint8_t>(m_reason));
  writer.writeUInt64(m_epoch);
  writer.writeUInt64(m_sourceBlockIndex);
  writer.writeHash(m_sourceBlockHash);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

MintRecord MintRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::MINT_RECORD, bytes);
  const crypto::Hash256 id = reader.readHash();
  const crypto::Hash256 authorizationId = reader.readHash();
  std::string recipientAddress = serialization::readAccount(reader);
  const utils::Amount amount =
      utils::Amount::fromRawUnits(reader.readInt64());
  const MintReason reason =
      serialization::readEnum(reader, MintReason::TREASURY_REWARD);
  const std::uint64_t epoch = reader.readUInt64();
  const std::uint64_t sourceBlockIndex = reader.readUInt64();
  const crypto::Hash256 sourceBlockHash = reader.readHash();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  MintRecord value(id, authorizationId, std::move(recipientAddress), amount, reason, epoch, sourceBlockIndex, sourceBlockHash, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded MintRecord is invalid.");
  }
  return value;
}

} // namespace nodo::economics
