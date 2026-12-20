#include "economics/ProtectionEpoch.hpp"

#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

ProtectionEpoch::ProtectionEpoch()
    : m_epochId(0), m_startBlock(0), m_endBlock(0),
      m_feesCollected(utils::Amount::fromRawUnits(0)),
      m_emissionCap(utils::Amount::fromRawUnits(0)), m_workDemandBasisPoints(0),
      m_targetWorkWeight(0), m_acceptedWorkWeight(0), m_policyVersion(""),
      m_evidenceBlockHash() {}

ProtectionEpoch::ProtectionEpoch(std::uint64_t epochId,
                                 std::uint64_t startBlock,
                                 std::uint64_t endBlock,
                                 utils::Amount feesCollected,
                                 utils::Amount emissionCap,
                                 std::uint32_t workDemandBasisPoints)
    : m_epochId(epochId), m_startBlock(startBlock), m_endBlock(endBlock),
      m_feesCollected(feesCollected), m_emissionCap(emissionCap),
      m_workDemandBasisPoints(workDemandBasisPoints), m_targetWorkWeight(0),
      m_acceptedWorkWeight(0), m_policyVersion(""), m_evidenceBlockHash() {}

ProtectionEpoch::ProtectionEpoch(
    std::uint64_t epochId, std::uint64_t startBlock, std::uint64_t endBlock,
    utils::Amount feesCollected, utils::Amount emissionCap,
    std::uint32_t workDemandBasisPoints, std::uint64_t targetWorkWeight,
    std::uint64_t acceptedWorkWeight, std::string policyVersion,
    crypto::Hash256 evidenceBlockHash)
    : m_epochId(epochId), m_startBlock(startBlock), m_endBlock(endBlock),
      m_feesCollected(feesCollected), m_emissionCap(emissionCap),
      m_workDemandBasisPoints(workDemandBasisPoints),
      m_targetWorkWeight(targetWorkWeight),
      m_acceptedWorkWeight(acceptedWorkWeight),
      m_policyVersion(std::move(policyVersion)),
      m_evidenceBlockHash(std::move(evidenceBlockHash)) {}

std::uint64_t ProtectionEpoch::epochId() const { return m_epochId; }

std::uint64_t ProtectionEpoch::startBlock() const { return m_startBlock; }

std::uint64_t ProtectionEpoch::endBlock() const { return m_endBlock; }

utils::Amount ProtectionEpoch::feesCollected() const { return m_feesCollected; }

utils::Amount ProtectionEpoch::emissionCap() const { return m_emissionCap; }

std::uint32_t ProtectionEpoch::workDemandBasisPoints() const {
  return m_workDemandBasisPoints;
}

std::uint64_t ProtectionEpoch::targetWorkWeight() const {
  return m_targetWorkWeight;
}
std::uint64_t ProtectionEpoch::acceptedWorkWeight() const {
  return m_acceptedWorkWeight;
}
const std::string &ProtectionEpoch::policyVersion() const {
  return m_policyVersion;
}
const crypto::Hash256&ProtectionEpoch::evidenceBlockHash() const {
  return m_evidenceBlockHash;
}

bool ProtectionEpoch::hasCanonicalSettlementMetadata() const {
  return m_targetWorkWeight > 0 && m_acceptedWorkWeight <= m_targetWorkWeight &&
         !m_policyVersion.empty() && !m_evidenceBlockHash.isZero();
}

bool ProtectionEpoch::isValid() const {
  if (m_epochId == 0) {
    return false;
  }

  if (m_endBlock < m_startBlock) {
    return false;
  }

  if (m_workDemandBasisPoints > BASIS_POINTS_DENOMINATOR) {
    return false;
  }

  if (hasCanonicalSettlementMetadata()) {
    const unsigned __int128 expected =
        (static_cast<unsigned __int128>(m_acceptedWorkWeight) *
         BASIS_POINTS_DENOMINATOR) /
        m_targetWorkWeight;
    const std::uint32_t bounded = expected >= BASIS_POINTS_DENOMINATOR
                                      ? BASIS_POINTS_DENOMINATOR
                                      : static_cast<std::uint32_t>(expected);
    if (bounded != m_workDemandBasisPoints)
      return false;
  } else if (m_targetWorkWeight != 0 || m_acceptedWorkWeight != 0 ||
             !m_policyVersion.empty() || !m_evidenceBlockHash.isZero()) {
    return false;
  }

  const auto emission = m_emissionCap.mulDiv(m_workDemandBasisPoints, BASIS_POINTS_DENOMINATOR);
  return m_feesCollected.tryAdd(emission).has_value();
}

utils::Amount ProtectionEpoch::securityEmission() const {
  if (!isValid()) {
    throw std::logic_error("Invalid protection epoch.");
  }

  return m_emissionCap.mulDiv(m_workDemandBasisPoints, BASIS_POINTS_DENOMINATOR);
}

utils::Amount ProtectionEpoch::rewardPool() const {
  return m_feesCollected + securityEmission();
}

std::string ProtectionEpoch::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::PROTECTION_EPOCH);
  writer.writeUInt64(m_epochId);
  writer.writeUInt64(m_startBlock);
  writer.writeUInt64(m_endBlock);
  writer.writeAmount(m_feesCollected);
  writer.writeAmount(m_emissionCap);
  writer.writeUInt32(m_workDemandBasisPoints);
  writer.writeUInt64(m_targetWorkWeight);
  writer.writeUInt64(m_acceptedWorkWeight);
  writer.writeString(m_policyVersion);
  writer.writeHash(m_evidenceBlockHash);
  return writer.byteString();
}

ProtectionEpoch ProtectionEpoch::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::PROTECTION_EPOCH, bytes);
  const std::uint64_t epochId = reader.readUInt64();
  const std::uint64_t startBlock = reader.readUInt64();
  const std::uint64_t endBlock = reader.readUInt64();
  const utils::Amount feesCollected =
      reader.readAmount();
  const utils::Amount emissionCap =
      reader.readAmount();
  const std::uint32_t workDemandBasisPoints = reader.readUInt32();
  const std::uint64_t targetWorkWeight = reader.readUInt64();
  const std::uint64_t acceptedWorkWeight = reader.readUInt64();
  std::string policyVersion = reader.readString();
  const crypto::Hash256 evidenceBlockHash = reader.readHash();
  reader.requireFullyConsumed();
  ProtectionEpoch value(epochId, startBlock, endBlock, feesCollected, emissionCap, workDemandBasisPoints, targetWorkWeight, acceptedWorkWeight, std::move(policyVersion), evidenceBlockHash);
  if (!value.isValid()) {
    throw std::invalid_argument("Encoded ProtectionEpoch is invalid.");
  }
  return value;
}

crypto::Hash256 ProtectionEpoch::deterministicId() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_epochId);
  return crypto::taggedHash("PROTECTION-EPOCH", writer.byteString());
}

} // namespace nodo::economics
