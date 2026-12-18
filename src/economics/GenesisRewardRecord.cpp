#include "economics/GenesisRewardRecord.hpp"

#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

std::string genesisRewardReasonToString(
    GenesisRewardReason reason
) {
    switch (reason) {
        case GenesisRewardReason::NETWORK_PROTECTION:
            return "NETWORK_PROTECTION";

        case GenesisRewardReason::BOOTSTRAP_PROTECTION:
            return "BOOTSTRAP_PROTECTION";

        case GenesisRewardReason::STORAGE_PROTECTION:
            return "STORAGE_PROTECTION";

        case GenesisRewardReason::CHALLENGE_RESPONSE:
            return "CHALLENGE_RESPONSE";

        default:
            return "UNKNOWN";
    }
}

GenesisRewardReason genesisRewardReasonFromString(
    const std::string& value
) {
    if (value == "NETWORK_PROTECTION") {
        return GenesisRewardReason::NETWORK_PROTECTION;
    }

    if (value == "BOOTSTRAP_PROTECTION") {
        return GenesisRewardReason::BOOTSTRAP_PROTECTION;
    }

    if (value == "STORAGE_PROTECTION") {
        return GenesisRewardReason::STORAGE_PROTECTION;
    }

    if (value == "CHALLENGE_RESPONSE") {
        return GenesisRewardReason::CHALLENGE_RESPONSE;
    }

    throw std::invalid_argument("Unknown GenesisRewardReason: " + value);
}

GenesisRewardRecord::GenesisRewardRecord()
    : m_epoch(0),
      m_validatorAddress(""),
      m_amount(utils::Amount::fromRawUnits(0)),
      m_reason(GenesisRewardReason::UNKNOWN),
      m_workSummaryHash(),
      m_policyVersion(""),
      m_acceptedBlockHash(),
      m_timestamp(0) {}

GenesisRewardRecord::GenesisRewardRecord(
    std::uint64_t epoch,
    std::string validatorAddress,
    utils::Amount amount,
    GenesisRewardReason reason,
    crypto::Hash256 workSummaryHash,
    std::string policyVersion,
    crypto::Hash256 acceptedBlockHash,
    std::int64_t timestamp
)
    : m_epoch(epoch),
      m_validatorAddress(std::move(validatorAddress)),
      m_amount(amount),
      m_reason(reason),
      m_workSummaryHash(std::move(workSummaryHash)),
      m_policyVersion(std::move(policyVersion)),
      m_acceptedBlockHash(std::move(acceptedBlockHash)),
      m_timestamp(timestamp) {}

std::uint64_t GenesisRewardRecord::epoch() const {
    return m_epoch;
}

const std::string& GenesisRewardRecord::validatorAddress() const {
    return m_validatorAddress;
}

utils::Amount GenesisRewardRecord::amount() const {
    return m_amount;
}

GenesisRewardReason GenesisRewardRecord::reason() const {
    return m_reason;
}

const crypto::Hash256& GenesisRewardRecord::workSummaryHash() const {
    return m_workSummaryHash;
}

const std::string& GenesisRewardRecord::policyVersion() const {
    return m_policyVersion;
}

const crypto::Hash256& GenesisRewardRecord::acceptedBlockHash() const {
    return m_acceptedBlockHash;
}

std::int64_t GenesisRewardRecord::timestamp() const {
    return m_timestamp;
}

bool GenesisRewardRecord::isValid() const {
    if (m_epoch == 0) {
        return false;
    }

    if (m_validatorAddress.empty()) {
        return false;
    }

    if (!m_amount.isPositive()) {
        return false;
    }

    if (m_reason == GenesisRewardReason::UNKNOWN) {
        return false;
    }

    if (m_workSummaryHash.isZero()) {
        return false;
    }

    if (m_policyVersion.empty()) {
        return false;
    }

    if (m_acceptedBlockHash.isZero()) {
        return false;
    }

    if (m_timestamp <= 0) {
        return false;
    }

    return true;
}

crypto::Hash256 GenesisRewardRecord::rewardCoinLotId(
    const crypto::Hash256& rewardId
) {
    return crypto::taggedHash("COIN-LOT/REWARD", rewardId.span());
}

core::CoinLot GenesisRewardRecord::createRewardCoinLot(
    std::uint64_t createdAtBlock
) const {
    if (!isValid()) {
        throw std::logic_error("Invalid GenesisRewardRecord cannot create a coin lot.");
    }

    const crypto::Hash256 rewardId =
        deterministicId();

    return core::CoinLot(
        rewardCoinLotId(rewardId),
        rewardId,
        m_validatorAddress,
        m_amount,
        core::CoinLotStatus::AVAILABLE,
        createdAtBlock,
        0,
        m_timestamp
    );
}

std::string GenesisRewardRecord::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::GENESIS_REWARD);
  writer.writeUInt64(m_epoch);
  serialization::writeAccount(writer, m_validatorAddress);
  writer.writeInt64(m_amount.rawUnits());
  writer.writeUInt8(static_cast<std::uint8_t>(m_reason));
  writer.writeHash(m_workSummaryHash);
  writer.writeString(m_policyVersion);
  writer.writeHash(m_acceptedBlockHash);
  writer.writeInt64(m_timestamp);
  return writer.byteString();
}

GenesisRewardRecord GenesisRewardRecord::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::GENESIS_REWARD, bytes);
  const std::uint64_t epoch = reader.readUInt64();
  std::string validatorAddress = serialization::readAccount(reader);
  const utils::Amount amount =
      utils::Amount::fromRawUnits(reader.readInt64());
  const GenesisRewardReason reason =
      serialization::readEnum(reader, GenesisRewardReason::CHALLENGE_RESPONSE);
  const crypto::Hash256 workSummaryHash = reader.readHash();
  std::string policyVersion = reader.readString();
  const crypto::Hash256 acceptedBlockHash = reader.readHash();
  const std::int64_t timestamp = reader.readInt64();
  reader.requireFullyConsumed();
  GenesisRewardRecord value(epoch, std::move(validatorAddress), amount, reason, workSummaryHash, std::move(policyVersion), acceptedBlockHash, timestamp);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded GenesisRewardRecord is invalid.");
  }
  return value;
}

crypto::Hash256 GenesisRewardRecord::deterministicId() const {
  return crypto::taggedHash("GENESIS-REWARD", encode());
}

} // namespace nodo::economics
