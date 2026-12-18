#include "node/LockedStakePosition.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

LockedStakePosition::LockedStakePosition()
    : m_ownerAddress(""),
      m_amount(),
      m_createdAtHeight(0),
      m_unlockAtHeight(0),
      m_slashable(false),
      m_sourceRewardId() {}

LockedStakePosition::LockedStakePosition(
    std::string ownerAddress,
    utils::Amount amount,
    std::uint64_t createdAtHeight,
    std::uint64_t unlockAtHeight,
    bool slashable,
    crypto::Hash256 sourceRewardId
)
    : m_ownerAddress(std::move(ownerAddress)),
      m_amount(amount),
      m_createdAtHeight(createdAtHeight),
      m_unlockAtHeight(unlockAtHeight),
      m_slashable(slashable),
      m_sourceRewardId(std::move(sourceRewardId)) {}

const std::string& LockedStakePosition::ownerAddress() const {
    return m_ownerAddress;
}

utils::Amount LockedStakePosition::amount() const {
    return m_amount;
}

std::uint64_t LockedStakePosition::createdAtHeight() const {
    return m_createdAtHeight;
}

std::uint64_t LockedStakePosition::unlockAtHeight() const {
    return m_unlockAtHeight;
}

bool LockedStakePosition::slashable() const {
    return m_slashable;
}

const crypto::Hash256& LockedStakePosition::sourceRewardId() const {
    return m_sourceRewardId;
}

bool LockedStakePosition::isMatureAt(
    std::uint64_t height
) const {
    return isValid() &&
           height >= m_unlockAtHeight;
}

bool LockedStakePosition::isValid() const {
    return !m_ownerAddress.empty() &&
           m_amount.isPositive() &&
           m_createdAtHeight > 0 &&
           m_unlockAtHeight > m_createdAtHeight &&
           !m_sourceRewardId.isZero();
}

std::string LockedStakePosition::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_ownerAddress);
  writer.writeInt64(m_amount.rawUnits());
  writer.writeUInt64(m_createdAtHeight);
  writer.writeUInt64(m_unlockAtHeight);
  writer.writeBool(m_slashable);
  writer.writeHash(m_sourceRewardId);
  return writer.byteString();
}

crypto::Hash256 LockedStakePosition::digest() const {
  return crypto::taggedHash("AUDIT/LockedStakePosition", encode());
}

crypto::Hash256 LockedStakePositionBuilder::sourceRewardId(
    const RewardDistribution& rewardDistribution
) {
    if (!rewardDistribution.isValid()) {
        throw std::invalid_argument("Cannot build locked stake source id from invalid reward distribution.");
    }

    return rewardDistribution.digest();
}

LockedStakePosition LockedStakePositionBuilder::buildFromRewardDistribution(
    const RewardDistribution& rewardDistribution,
    std::uint64_t lockPeriodBlocks
) {
    if (!rewardDistribution.isValid()) {
        throw std::invalid_argument("Cannot build locked stake from invalid reward distribution.");
    }

    if (rewardDistribution.lockedReward().isZero()) {
        throw std::invalid_argument("Cannot build locked stake from zero locked reward.");
    }

    if (lockPeriodBlocks == 0) {
        throw std::invalid_argument("Locked stake period must be greater than zero.");
    }

    if (rewardDistribution.blockHeight() >
        std::numeric_limits<std::uint64_t>::max() - lockPeriodBlocks) {
        throw std::overflow_error("Locked stake unlock height would overflow.");
    }

    return LockedStakePosition(
        rewardDistribution.validatorAddress(),
        rewardDistribution.lockedReward(),
        rewardDistribution.blockHeight(),
        rewardDistribution.blockHeight() + lockPeriodBlocks,
        true,
        sourceRewardId(rewardDistribution)
    );
}

std::vector<LockedStakePosition> LockedStakePositionBuilder::buildFromRewardDistributions(
    const std::vector<RewardDistribution>& rewardDistributions,
    std::uint64_t lockPeriodBlocks
) {
    std::vector<LockedStakePosition> positions;

    for (const RewardDistribution& reward : rewardDistributions) {
        if (!reward.isValid()) {
            throw std::invalid_argument("Cannot build locked stake positions from invalid reward distribution.");
        }

        if (reward.lockedReward().isZero()) {
            continue;
        }

        positions.push_back(
            buildFromRewardDistribution(
                reward,
                lockPeriodBlocks
            )
        );
    }

    return positions;
}

utils::Amount LockedStakePositionBuilder::totalLockedAmount(
    const std::vector<LockedStakePosition>& positions
) {
    utils::Amount total;

    for (const LockedStakePosition& position : positions) {
        if (!position.isValid()) {
            throw std::invalid_argument("Cannot sum invalid locked stake position.");
        }

        total = total + position.amount();
    }

    return total;
}

bool LockedStakePositionBuilder::samePositions(
    const std::vector<LockedStakePosition>& left,
    const std::vector<LockedStakePosition>& right
) {
    if (left.size() != right.size()) {
        return false;
    }

    for (std::size_t index = 0; index < left.size(); ++index) {
        if (left[index].encode() != right[index].encode()) {
            return false;
        }
    }

    return true;
}

} // namespace nodo::node
