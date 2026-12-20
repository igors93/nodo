#include "node/ProtectionTreasury.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

utils::Amount minAmount(
    utils::Amount left,
    utils::Amount right
) {
    return left <= right ? left : right;
}

std::uint16_t scoreForValidator(
    const std::vector<SecurityScoreRecord>& securityScoreRecords,
    const std::string& validatorAddress
) {
    for (const SecurityScoreRecord& record : securityScoreRecords) {
        if (record.validatorAddress() == validatorAddress) {
            return record.score();
        }
    }

    return SECURITY_SCORE_MIN;
}

} // namespace

GenesisTreasurySnapshot::GenesisTreasurySnapshot()
    : m_status("NOT_EVALUATED"),
      m_treasuryAddress(""),
      m_blockHeight(0),
      m_genesisTreasuryBalance(),
      m_protectedReserve(),
      m_protectionBudget(),
      m_availableBalance(),
      m_reason(ProtectionTreasury::NOT_EVALUATED_REASON) {}

GenesisTreasurySnapshot::GenesisTreasurySnapshot(
    std::string status,
    std::string treasuryAddress,
    std::uint64_t blockHeight,
    utils::Amount genesisTreasuryBalance,
    utils::Amount protectedReserve,
    utils::Amount protectionBudget,
    utils::Amount availableBalance,
    std::string reason
)
    : m_status(std::move(status)),
      m_treasuryAddress(std::move(treasuryAddress)),
      m_blockHeight(blockHeight),
      m_genesisTreasuryBalance(genesisTreasuryBalance),
      m_protectedReserve(protectedReserve),
      m_protectionBudget(protectionBudget),
      m_availableBalance(availableBalance),
      m_reason(std::move(reason)) {}

GenesisTreasurySnapshot GenesisTreasurySnapshot::notEvaluated() {
    return GenesisTreasurySnapshot();
}

const std::string& GenesisTreasurySnapshot::status() const {
    return m_status;
}

const std::string& GenesisTreasurySnapshot::treasuryAddress() const {
    return m_treasuryAddress;
}

std::uint64_t GenesisTreasurySnapshot::blockHeight() const {
    return m_blockHeight;
}

utils::Amount GenesisTreasurySnapshot::genesisTreasuryBalance() const {
    return m_genesisTreasuryBalance;
}

utils::Amount GenesisTreasurySnapshot::protectedReserve() const {
    return m_protectedReserve;
}

utils::Amount GenesisTreasurySnapshot::protectionBudget() const {
    return m_protectionBudget;
}

utils::Amount GenesisTreasurySnapshot::availableBalance() const {
    return m_availableBalance;
}

const std::string& GenesisTreasurySnapshot::reason() const {
    return m_reason;
}

bool GenesisTreasurySnapshot::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool GenesisTreasurySnapshot::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_reason == ProtectionTreasury::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" ||
        m_treasuryAddress != ProtectionTreasury::TREASURY_ADDRESS ||
        m_blockHeight == 0 ||
        m_reason != ProtectionTreasury::TREASURY_SNAPSHOT_REASON) {
        return false;
    }

    return m_protectedReserve.tryAdd(m_protectionBudget) == m_genesisTreasuryBalance &&
           m_availableBalance == m_genesisTreasuryBalance;
}

std::string GenesisTreasurySnapshot::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeString(m_treasuryAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_genesisTreasuryBalance);
  writer.writeAmount(m_protectedReserve);
  writer.writeAmount(m_protectionBudget);
  writer.writeAmount(m_availableBalance);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 GenesisTreasurySnapshot::digest() const {
  return crypto::taggedHash("AUDIT/GenesisTreasurySnapshot", encode());
}

ProtectionRewardBudget::ProtectionRewardBudget()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_treasuryAddress(""),
      m_availableBudget(),
      m_plannedTotal(),
      m_remainingBudget(),
      m_beneficiaryCount(0),
      m_reason(ProtectionTreasury::NOT_EVALUATED_REASON),
      m_sourceTreasuryDigest() {}

ProtectionRewardBudget::ProtectionRewardBudget(
    std::string status,
    std::uint64_t blockHeight,
    std::string treasuryAddress,
    utils::Amount availableBudget,
    utils::Amount plannedTotal,
    utils::Amount remainingBudget,
    std::uint64_t beneficiaryCount,
    std::string reason,
    crypto::Hash256 sourceTreasuryDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_treasuryAddress(std::move(treasuryAddress)),
      m_availableBudget(availableBudget),
      m_plannedTotal(plannedTotal),
      m_remainingBudget(remainingBudget),
      m_beneficiaryCount(beneficiaryCount),
      m_reason(std::move(reason)),
      m_sourceTreasuryDigest(std::move(sourceTreasuryDigest)) {}

ProtectionRewardBudget ProtectionRewardBudget::notEvaluated() {
    return ProtectionRewardBudget();
}

const std::string& ProtectionRewardBudget::status() const {
    return m_status;
}

std::uint64_t ProtectionRewardBudget::blockHeight() const {
    return m_blockHeight;
}

const std::string& ProtectionRewardBudget::treasuryAddress() const {
    return m_treasuryAddress;
}

utils::Amount ProtectionRewardBudget::availableBudget() const {
    return m_availableBudget;
}

utils::Amount ProtectionRewardBudget::plannedTotal() const {
    return m_plannedTotal;
}

utils::Amount ProtectionRewardBudget::remainingBudget() const {
    return m_remainingBudget;
}

std::uint64_t ProtectionRewardBudget::beneficiaryCount() const {
    return m_beneficiaryCount;
}

const std::string& ProtectionRewardBudget::reason() const {
    return m_reason;
}

const crypto::Hash256& ProtectionRewardBudget::sourceTreasuryDigest() const {
    return m_sourceTreasuryDigest;
}

bool ProtectionRewardBudget::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool ProtectionRewardBudget::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_reason == ProtectionTreasury::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" ||
        m_blockHeight == 0 ||
        m_treasuryAddress != ProtectionTreasury::TREASURY_ADDRESS ||
        m_plannedTotal > m_availableBudget ||
        m_remainingBudget != m_availableBudget - m_plannedTotal ||
        m_reason != ProtectionTreasury::PROTECTION_BUDGET_REASON ||
        m_sourceTreasuryDigest.isZero()) {
        return false;
    }

    if (m_plannedTotal.isZero()) {
        return m_beneficiaryCount == 0;
    }

    return m_beneficiaryCount > 0;
}

std::string ProtectionRewardBudget::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeString(m_treasuryAddress);
  writer.writeAmount(m_availableBudget);
  writer.writeAmount(m_plannedTotal);
  writer.writeAmount(m_remainingBudget);
  writer.writeUInt64(m_beneficiaryCount);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceTreasuryDigest);
  return writer.byteString();
}

crypto::Hash256 ProtectionRewardBudget::digest() const {
  return crypto::taggedHash("AUDIT/ProtectionRewardBudget", encode());
}

ProtectionRewardGrant::ProtectionRewardGrant()
    : m_validatorAddress(""),
      m_blockHeight(0),
      m_plannedReward(),
      m_securityScore(0),
      m_reason(""),
      m_sourceBudgetDigest() {}

ProtectionRewardGrant::ProtectionRewardGrant(
    std::string validatorAddress,
    std::uint64_t blockHeight,
    utils::Amount plannedReward,
    std::uint16_t securityScore,
    std::string reason,
    crypto::Hash256 sourceBudgetDigest
)
    : m_validatorAddress(std::move(validatorAddress)),
      m_blockHeight(blockHeight),
      m_plannedReward(plannedReward),
      m_securityScore(securityScore),
      m_reason(std::move(reason)),
      m_sourceBudgetDigest(std::move(sourceBudgetDigest)) {}

const std::string& ProtectionRewardGrant::validatorAddress() const {
    return m_validatorAddress;
}

std::uint64_t ProtectionRewardGrant::blockHeight() const {
    return m_blockHeight;
}

utils::Amount ProtectionRewardGrant::plannedReward() const {
    return m_plannedReward;
}

std::uint16_t ProtectionRewardGrant::securityScore() const {
    return m_securityScore;
}

const std::string& ProtectionRewardGrant::reason() const {
    return m_reason;
}

const crypto::Hash256& ProtectionRewardGrant::sourceBudgetDigest() const {
    return m_sourceBudgetDigest;
}

bool ProtectionRewardGrant::isValid() const {
    return !m_validatorAddress.empty() &&
           m_blockHeight > 0 &&
           m_plannedReward.isPositive() &&
           m_securityScore >= SECURITY_SCORE_MIN &&
           m_securityScore <= SECURITY_SCORE_MAX &&
           m_reason == ProtectionTreasury::PROTECTION_GRANT_REASON &&
           !m_sourceBudgetDigest.isZero();
}

std::string ProtectionRewardGrant::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_validatorAddress);
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_plannedReward);
  writer.writeUInt16(m_securityScore);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceBudgetDigest);
  return writer.byteString();
}

crypto::Hash256 ProtectionRewardGrant::digest() const {
  return crypto::taggedHash("AUDIT/ProtectionRewardGrant", encode());
}

utils::Amount ProtectionTreasury::treasuryBalanceFromGenesis(
    const config::GenesisConfig& genesisConfig
) {
    if (!genesisConfig.isValid()) {
        throw std::invalid_argument("Cannot calculate genesis treasury balance from invalid genesis config.");
    }

    return genesisConfig.balanceAtGenesis(TREASURY_ADDRESS);
}

GenesisTreasurySnapshot ProtectionTreasury::buildGenesisTreasurySnapshot(
    const config::GenesisConfig& genesisConfig,
    std::uint64_t blockHeight
) {
    return buildGenesisTreasurySnapshot(
        genesisConfig,
        blockHeight,
        utils::Amount()
    );
}

GenesisTreasurySnapshot ProtectionTreasury::buildGenesisTreasurySnapshot(
    const config::GenesisConfig& genesisConfig,
    std::uint64_t blockHeight,
    utils::Amount treasuryDelta
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Cannot build genesis treasury snapshot at genesis height.");
    }

    const utils::Amount balance =
        treasuryBalanceFromGenesis(genesisConfig) + treasuryDelta;

    const auto protectionBudget =
        balance.mulDiv(NODO_TREASURY_PROTECTION_BUDGET_BASIS_POINTS, 10000);

    return GenesisTreasurySnapshot(
        "ACTIVE",
        TREASURY_ADDRESS,
        blockHeight,
        balance,
        balance - protectionBudget,
        protectionBudget,
        balance,
        TREASURY_SNAPSHOT_REASON
    );
}

ProtectionRewardBudget ProtectionTreasury::buildProtectionRewardBudget(
    const GenesisTreasurySnapshot& treasurySnapshot,
    const std::vector<RewardDistribution>& rewardDistributions
) {
    if (!treasurySnapshot.active()) {
        throw std::invalid_argument("Cannot build protection reward budget from inactive treasury snapshot.");
    }

    const utils::Amount requested =
        RewardDistributionCalculator::totalReward(
            rewardDistributions
        );

    const utils::Amount planned =
        minAmount(
            requested,
            treasurySnapshot.protectionBudget()
        );

    const std::uint64_t beneficiaryCount =
        planned.isPositive() ? static_cast<std::uint64_t>(rewardDistributions.size()) : 0;

    return ProtectionRewardBudget(
        "ACTIVE",
        treasurySnapshot.blockHeight(),
        treasurySnapshot.treasuryAddress(),
        treasurySnapshot.protectionBudget(),
        planned,
        treasurySnapshot.protectionBudget() - planned,
        beneficiaryCount,
        PROTECTION_BUDGET_REASON,
        treasurySnapshot.digest()
    );
}

std::vector<ProtectionRewardGrant> ProtectionTreasury::buildProtectionRewardGrants(
    const ProtectionRewardBudget& budget,
    const std::vector<RewardDistribution>& rewardDistributions,
    const std::vector<SecurityScoreRecord>& securityScoreRecords
) {
    if (!budget.active()) {
        throw std::invalid_argument("Cannot build protection reward grants from inactive budget.");
    }

    if (budget.plannedTotal().isZero()) {
        return {};
    }

    if (rewardDistributions.empty()) {
        throw std::invalid_argument("Cannot allocate protection rewards without beneficiaries.");
    }

    std::uint64_t totalWeight = 0;
    std::vector<std::uint16_t> weights;
    weights.reserve(rewardDistributions.size());

    for (const RewardDistribution& reward : rewardDistributions) {
        if (!reward.isValid()) {
            throw std::invalid_argument("Cannot allocate protection rewards from invalid reward distribution.");
        }

        const std::uint16_t score =
            scoreForValidator(
                securityScoreRecords,
                reward.validatorAddress()
            );

        weights.push_back(score);
        if (totalWeight > std::numeric_limits<std::uint64_t>::max() - score) {
            throw std::overflow_error("Protection reward weight overflow.");
        }
        totalWeight += score;
    }

    if (totalWeight == 0) {
        throw std::invalid_argument("Cannot allocate protection rewards with zero weight.");
    }

    std::vector<ProtectionRewardGrant> grants;
    grants.reserve(rewardDistributions.size());

    utils::Amount remaining = budget.plannedTotal();
    for (std::size_t index = 0; index < rewardDistributions.size(); ++index) {
        // Preserve the historical rounding rule. The last beneficiary gets
        // the exact residual after truncating each preceding share.
        const auto grant = index + 1 == rewardDistributions.size()
            ? remaining
            : budget.plannedTotal().mulDiv(weights[index], totalWeight);
        remaining = remaining - grant;
        if (grant.isZero()) {
            continue;
        }

        grants.emplace_back(
            rewardDistributions[index].validatorAddress(),
            budget.blockHeight(),
            grant,
            weights[index],
            PROTECTION_GRANT_REASON,
            budget.digest()
        );
    }

    return grants;
}

bool ProtectionTreasury::sameTreasurySnapshot(
    const GenesisTreasurySnapshot& left,
    const GenesisTreasurySnapshot& right
) {
    return left.encode() == right.encode();
}

bool ProtectionTreasury::sameBudget(
    const ProtectionRewardBudget& left,
    const ProtectionRewardBudget& right
) {
    return left.encode() == right.encode();
}

bool ProtectionTreasury::sameGrants(
    const std::vector<ProtectionRewardGrant>& left,
    const std::vector<ProtectionRewardGrant>& right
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
