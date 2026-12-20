#include "economics/ArchivalRewardSchedule.hpp"

#include "crypto/Hash256.hpp"
#include "serialization/ObjectCodec.hpp"
#include "economics/ProtectionWorkType.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1EncodingPrimitives.hpp"
#include "utils/SafeScalar.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>

namespace nodo::economics {

namespace {

using Wide = unsigned __int128;

constexpr std::uint32_t kBasisPoints = config::HistoryParameters::kBasisPoints;
constexpr Wide kUnitWeight =
    static_cast<Wide>(kBasisPoints) * kBasisPoints * kBasisPoints;

Wide checkedAdd(Wide left, Wide right) {
  if (left > std::numeric_limits<Wide>::max() - right) {
    throw std::overflow_error("Archival reward weight overflow.");
  }
  return left + right;
}

Wide checkedMultiply(Wide left, Wide right) {
  if (right != 0 && left > std::numeric_limits<Wide>::max() / right) {
    throw std::overflow_error("Archival reward weight overflow.");
  }
  return left * right;
}

// Compute floor(amount * part / whole) without discarding low bits of
// wide weights. Each bit doubles the prior quotient and remainder, then
// contributes the provider's fraction when the amount bit is set.
utils::Amount proportional(utils::Amount amount, Wide part, Wide whole) {
  if (whole == 0 || part > whole) {
    throw std::logic_error("Invalid archival reward share.");
  }
  if (whole <= std::numeric_limits<std::uint64_t>::max()) {
    return amount.mulDiv(part, whole);
  }
  std::uint64_t quotient = 0;
  Wide remainder = 0;
  const auto add = [&](Wide term) {
    // Compare before adding to keep the remainder below the denominator,
    // including when the denominator occupies all 128 bits.
    if (remainder >= whole - term) {
      remainder -= whole - term;
      ++quotient;
    } else {
      remainder += term;
    }
  };
  for (int bit = 63; bit >= 0; --bit) {
    quotient *= 2;
    add(remainder);
    if ((amount.rawUnits() >> bit) & 1U) add(part);
  }
  return utils::Amount::fromRawUnits(quotient);
}

void writeWide(serialization::CanonicalWriter &writer, Wide value) {
  writer.writeUInt64(static_cast<std::uint64_t>(value >> 64));
  writer.writeUInt64(static_cast<std::uint64_t>(value));
}

} // namespace

bool ArchivalRewardSettlement::isValid() const {
  if (distributed.tryAdd(unminted) != budget ||
      demandBasisPoints > kBasisPoints) {
    return false;
  }
  utils::Amount sum;
  std::set<std::string> providers;
  for (const ArchivalProviderReward &reward : rewards) {
    if (!reward.amount.isPositive() || !providers.insert(reward.providerId).second) {
      return false;
    }
    const auto next = sum.tryAdd(reward.amount);
    if (!next) return false;
    sum = *next;
  }
  return sum == distributed;
}

crypto::Hash256 ArchivalRewardSettlement::digest() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(epoch);
  writer.writeAmount(budget);
  writer.writeAmount(distributed);
  writer.writeAmount(unminted);
  writer.writeUInt32(demandBasisPoints);
  writer.writeUInt32(static_cast<std::uint32_t>(rewards.size()));
  for (const ArchivalProviderReward &reward : rewards) {
    serialization::writeAccount(writer, reward.providerId);
    serialization::writeAccount(writer, reward.operatorId);
    writer.writeAmount(reward.amount);
    writer.writeHash(reward.evidenceDigest);
  }
  return crypto::taggedHash("ARCHIVE/REWARD-SETTLEMENT", writer.bytes());
}

ArchivalRewardSettlement
ArchivalRewardSchedule::settle(const config::HistoryParameters &parameters,
                               const ArchivalRewardInputs &inputs) {
  if (!parameters.isValid()) {
    throw std::invalid_argument("Archival rewards need valid parameters.");
  }
  ArchivalRewardSettlement settlement;
  settlement.epoch = inputs.epoch;
  settlement.budget =
      ProtectionBudgetSplit::withArchival(parameters.archiveRewardShareBasisPoints())
          .slice(inputs.epochEmissionCap, ProtectionWorkType::HISTORICAL_ARCHIVAL);

  std::map<std::uint64_t, ArchivalRewardSegment> segments;
  Wide target = 0;
  for (const ArchivalRewardSegment &segment : inputs.segments) {
    if (segment.totalBytes == 0 ||
        !segments.emplace(segment.segmentIndex, segment).second) {
      throw std::invalid_argument("Invalid or duplicate archival reward segment.");
    }
    target = checkedAdd(
        target, checkedMultiply(checkedMultiply(segment.totalBytes,
                                                parameters.archiveReplicationTarget()),
                                kUnitWeight));
  }

  struct ProviderWeight {
    std::string operatorId;
    Wide weight = 0;
    serialization::CanonicalWriter evidence;
  };
  std::map<std::string, ProviderWeight> providers;
  std::set<std::pair<std::string, std::uint64_t>> seenSlots;
  std::set<std::pair<std::string, std::uint64_t>> seenOperators;
  std::map<std::string, std::string> operatorByProvider;
  std::map<std::uint64_t, std::set<std::string>> provenOperators;
  std::map<std::uint64_t, std::uint32_t> slotCount;
  for (const ArchivalRewardSlot &slot : inputs.slots) {
    if (!utils::isSafeIdentifier(slot.providerId, 128, "_-.:") ||
        !utils::isSafeIdentifier(slot.operatorId, 128, "_-.:") ||
        slot.passed > slot.issued ||
        segments.count(slot.segmentIndex) == 0 ||
        !seenSlots.insert({slot.providerId, slot.segmentIndex}).second ||
        !seenOperators.insert({slot.operatorId, slot.segmentIndex}).second ||
        ++slotCount[slot.segmentIndex] > parameters.archiveReplicationTarget()) {
      throw std::invalid_argument("Archival reward slot is not a unique assigned replica.");
    }
    const auto [provider, inserted] =
        operatorByProvider.emplace(slot.providerId, slot.operatorId);
    if (!inserted && provider->second != slot.operatorId) {
      throw std::invalid_argument("Provider changed economic operator within an epoch.");
    }
    if (slot.issued != 0 && slot.passed != 0 && !slot.fraud &&
        static_cast<std::uint64_t>(slot.passed) * kBasisPoints >=
            static_cast<std::uint64_t>(slot.issued) *
                parameters.archiveMinAvailabilityBasisPoints()) {
      provenOperators[slot.segmentIndex].insert(slot.operatorId);
    }
  }
  for (const auto &[providerId, reliability] : inputs.reliabilityBasisPoints) {
    if (reliability > kBasisPoints ||
        !utils::isSafeIdentifier(providerId, 128, "_-.:")) {
      throw std::invalid_argument("Invalid archival reliability input.");
    }
  }
  Wide total = 0;
  for (const ArchivalRewardSlot &slot : inputs.slots) {
    const auto segment = segments.find(slot.segmentIndex);
    if (slot.issued == 0 || slot.passed == 0 || slot.fraud) {
      continue; // No proof, no reward; fraud forfeits the slot.
    }
    const std::uint32_t availability = static_cast<std::uint32_t>(
        (static_cast<std::uint64_t>(slot.passed) * kBasisPoints) / slot.issued);
    if (availability < parameters.archiveMinAvailabilityBasisPoints()) {
      continue;
    }
    const std::uint32_t scarcity =
        parameters.scarcityMultiplierBasisPoints(
            static_cast<std::uint32_t>(provenOperators[slot.segmentIndex].size()));
    const auto reliabilityFound = inputs.reliabilityBasisPoints.find(slot.providerId);
    const std::uint32_t reliability =
        reliabilityFound == inputs.reliabilityBasisPoints.end()
            ? parameters.archiveReliabilityFloorBasisPoints()
            : reliabilityFound->second;
    const Wide weight = checkedMultiply(
        checkedMultiply(checkedMultiply(segment->second.totalBytes, scarcity),
                        availability),
        reliability);
    ProviderWeight &provider = providers[slot.providerId];
    provider.operatorId = slot.operatorId;
    provider.weight = checkedAdd(provider.weight, weight);
    provider.evidence.writeUInt64(slot.segmentIndex);
    provider.evidence.writeUInt32(slot.issued);
    provider.evidence.writeUInt32(slot.passed);
    provider.evidence.writeUInt32(scarcity);
    provider.evidence.writeUInt32(reliability);
    total = checkedAdd(total, weight);
  }

  const Wide denominator = std::max(target, total);
  settlement.demandBasisPoints =
      target == 0 ? 0
                  : static_cast<std::uint32_t>(
                        std::min<Wide>(kBasisPoints,
                                       checkedMultiply(total, kBasisPoints) / target));
  for (auto &[providerId, provider] : providers) {
    const auto amount = proportional(settlement.budget, provider.weight, denominator);
    if (amount.isZero()) {
      continue;
    }
    serialization::CanonicalWriter evidence;
    evidence.writeUInt64(inputs.epoch);
    serialization::writeAccount(evidence, providerId);
    writeWide(evidence, provider.weight);
    const std::vector<unsigned char> &slots = provider.evidence.bytes();
    evidence.writeBytes(slots);
    ArchivalProviderReward reward;
    reward.providerId = providerId;
    reward.operatorId = provider.operatorId;
    reward.amount = amount;
    reward.evidenceDigest =
        crypto::taggedHash("ARCHIVE/REWARD-EVIDENCE", evidence.bytes());
    settlement.distributed = settlement.distributed + reward.amount;
    settlement.rewards.push_back(std::move(reward));
  }
  settlement.unminted = settlement.budget - settlement.distributed;
  if (!settlement.isValid()) {
    throw std::logic_error("Archival reward settlement broke an invariant.");
  }
  return settlement;
}

bool ArchivalRewardSchedule::audit(const config::HistoryParameters &parameters,
                                   const ArchivalRewardInputs &inputs,
                                   const ArchivalRewardSettlement &settlement,
                                   std::string &reason) {
  try {
    if (!settlement.isValid()) {
      reason = "settlement violates a monetary invariant";
      return false;
    }
    if (settlement.budget > inputs.epochEmissionCap) {
      reason = "archival budget exceeds the epoch emission cap";
      return false;
    }
    const ArchivalRewardSettlement expected = settle(parameters, inputs);
    if (expected.digest() != settlement.digest()) {
      reason = "settlement does not match the proven archival work";
      return false;
    }
    reason.clear();
    return true;
  } catch (const std::exception &error) {
    reason = error.what();
    return false;
  }
}

} // namespace nodo::economics
