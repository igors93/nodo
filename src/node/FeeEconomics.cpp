#include "node/FeeEconomics.hpp"
#include "FeeBurnValidation.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

FeeSplitPolicy::FeeSplitPolicy()
    : m_validatorRewardBasisPoints(0),
      m_treasuryBasisPoints(0),
      m_burnBasisPoints(0),
      m_policyId(),
      m_reason("") {}

FeeSplitPolicy::FeeSplitPolicy(
    std::uint32_t validatorRewardBasisPoints,
    std::uint32_t treasuryBasisPoints,
    std::uint32_t burnBasisPoints,
    std::string policyId,
    std::string reason
)
    : m_validatorRewardBasisPoints(validatorRewardBasisPoints),
      m_treasuryBasisPoints(treasuryBasisPoints),
      m_burnBasisPoints(burnBasisPoints),
      m_policyId(std::move(policyId)),
      m_reason(std::move(reason)) {}

std::uint32_t FeeSplitPolicy::validatorRewardBasisPoints() const {
    return m_validatorRewardBasisPoints;
}

std::uint32_t FeeSplitPolicy::treasuryBasisPoints() const {
    return m_treasuryBasisPoints;
}

std::uint32_t FeeSplitPolicy::burnBasisPoints() const {
    return m_burnBasisPoints;
}

const std::string& FeeSplitPolicy::policyId() const {
    return m_policyId;
}

const std::string& FeeSplitPolicy::reason() const {
    return m_reason;
}

bool FeeSplitPolicy::isValid() const {
    return !m_policyId.empty() &&
           m_reason == FeeEconomics::FEE_SPLIT_POLICY_REASON &&
           static_cast<std::uint64_t>(m_validatorRewardBasisPoints) +
               m_treasuryBasisPoints +
               m_burnBasisPoints == 10000;
}

std::string FeeSplitPolicy::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(m_validatorRewardBasisPoints);
  writer.writeUInt32(m_treasuryBasisPoints);
  writer.writeUInt32(m_burnBasisPoints);
  writer.writeString(m_policyId);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 FeeSplitPolicy::digest() const {
  return crypto::taggedHash("AUDIT/FeeSplitPolicy", encode());
}

FeeSplitPolicy FeeSplitPolicy::protocolDefault() {
    return FeeSplitPolicy(
        NODO_FEE_VALIDATOR_REWARD_BASIS_POINTS,
        NODO_FEE_TREASURY_BASIS_POINTS,
        NODO_FEE_BURN_BASIS_POINTS,
        "NODO_FEE_SPLIT_POLICY_V1",
        FeeEconomics::FEE_SPLIT_POLICY_REASON
    );
}

FeeSplitPolicy FeeSplitPolicy::fullBurn() {
    // Keep the historical audit schema, with a distinct committed policy ID
    // even when a block pays zero or rounding would give the same result.
    return FeeSplitPolicy(0, 0, 10000, "NODO_METERED_FULL_BURN",
                          FeeEconomics::FEE_SPLIT_POLICY_REASON);
}

FeeEconomicBalance::FeeEconomicBalance()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_totalFee(),
      m_validatorRewardAmount(),
      m_treasuryAmount(),
      m_burnAmount(),
      m_policyId(),
      m_reason(FeeEconomics::NOT_EVALUATED_REASON) {}

FeeEconomicBalance::FeeEconomicBalance(
    std::string status,
    std::uint64_t blockHeight,
    utils::Amount totalFee,
    utils::Amount validatorRewardAmount,
    utils::Amount treasuryAmount,
    utils::Amount burnAmount,
    crypto::Hash256 policyId,
    std::string reason
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_totalFee(totalFee),
      m_validatorRewardAmount(validatorRewardAmount),
      m_treasuryAmount(treasuryAmount),
      m_burnAmount(burnAmount),
      m_policyId(std::move(policyId)),
      m_reason(std::move(reason)) {}

FeeEconomicBalance FeeEconomicBalance::notEvaluated() {
    return FeeEconomicBalance();
}

const std::string& FeeEconomicBalance::status() const {
    return m_status;
}

std::uint64_t FeeEconomicBalance::blockHeight() const {
    return m_blockHeight;
}

utils::Amount FeeEconomicBalance::totalFee() const {
    return m_totalFee;
}

utils::Amount FeeEconomicBalance::validatorRewardAmount() const {
    return m_validatorRewardAmount;
}

utils::Amount FeeEconomicBalance::treasuryAmount() const {
    return m_treasuryAmount;
}

utils::Amount FeeEconomicBalance::burnAmount() const {
    return m_burnAmount;
}

const crypto::Hash256& FeeEconomicBalance::policyId() const {
    return m_policyId;
}

const std::string& FeeEconomicBalance::reason() const {
    return m_reason;
}

bool FeeEconomicBalance::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool FeeEconomicBalance::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_blockHeight == 0 &&
               m_totalFee.isZero() &&
               m_validatorRewardAmount.isZero() &&
               m_treasuryAmount.isZero() &&
               m_burnAmount.isZero() &&
               m_policyId.isZero() &&
               m_reason == FeeEconomics::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" || !m_blockHeight) return false;
    return FeeEconomics::sameBalance(
        *this, FeeEconomics::buildFeeEconomicBalance(
                   m_blockHeight, m_totalFee, m_policyId == FeeSplitPolicy::fullBurn().digest()));
}

std::string FeeEconomicBalance::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_totalFee);
  writer.writeAmount(m_validatorRewardAmount);
  writer.writeAmount(m_treasuryAmount);
  writer.writeAmount(m_burnAmount);
  writer.writeHash(m_policyId);
  writer.writeString(m_reason);
  return writer.byteString();
}

crypto::Hash256 FeeEconomicBalance::digest() const {
  return crypto::taggedHash("AUDIT/FeeEconomicBalance", encode());
}

FeeBurnRecord::FeeBurnRecord()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_burnAmount(),
      m_supplyBefore(),
      m_supplyAfter(),
      m_reason(FeeEconomics::NOT_EVALUATED_REASON),
      m_sourceFeeBalanceDigest() {}

FeeBurnRecord::FeeBurnRecord(
    std::string status,
    std::uint64_t blockHeight,
    utils::Amount burnAmount,
    utils::Amount supplyBefore,
    utils::Amount supplyAfter,
    std::string reason,
    crypto::Hash256 sourceFeeBalanceDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_burnAmount(burnAmount),
      m_supplyBefore(supplyBefore),
      m_supplyAfter(supplyAfter),
      m_reason(std::move(reason)),
      m_sourceFeeBalanceDigest(std::move(sourceFeeBalanceDigest)) {}

FeeBurnRecord FeeBurnRecord::notEvaluated() {
    return FeeBurnRecord();
}

const std::string& FeeBurnRecord::status() const {
    return m_status;
}

std::uint64_t FeeBurnRecord::blockHeight() const {
    return m_blockHeight;
}

utils::Amount FeeBurnRecord::burnAmount() const {
    return m_burnAmount;
}

utils::Amount FeeBurnRecord::supplyBefore() const {
    return m_supplyBefore;
}

utils::Amount FeeBurnRecord::supplyAfter() const {
    return m_supplyAfter;
}

const std::string& FeeBurnRecord::reason() const {
    return m_reason;
}

const crypto::Hash256& FeeBurnRecord::sourceFeeBalanceDigest() const {
    return m_sourceFeeBalanceDigest;
}

bool FeeBurnRecord::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool FeeBurnRecord::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_reason == FeeEconomics::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" ||
        m_blockHeight == 0 ||
        m_supplyBefore.trySubtract(m_burnAmount) != m_supplyAfter ||
        (m_reason != FeeEconomics::FEE_BURN_REASON &&
         m_reason != FeeEconomics::FULL_BURN_REASON) ||
        m_sourceFeeBalanceDigest.isZero()) {
        return false;
    }

    return true;
}

std::string FeeBurnRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeAmount(m_burnAmount);
  writer.writeAmount(m_supplyBefore);
  writer.writeAmount(m_supplyAfter);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceFeeBalanceDigest);
  return writer.byteString();
}

crypto::Hash256 FeeBurnRecord::digest() const {
  return crypto::taggedHash("AUDIT/FeeBurnRecord", encode());
}

TreasuryFeeRecord::TreasuryFeeRecord()
    : m_status("NOT_EVALUATED"),
      m_blockHeight(0),
      m_treasuryAddress(""),
      m_treasuryAmount(),
      m_reason(FeeEconomics::NOT_EVALUATED_REASON),
      m_sourceFeeBalanceDigest() {}

TreasuryFeeRecord::TreasuryFeeRecord(
    std::string status,
    std::uint64_t blockHeight,
    std::string treasuryAddress,
    utils::Amount treasuryAmount,
    std::string reason,
    crypto::Hash256 sourceFeeBalanceDigest
)
    : m_status(std::move(status)),
      m_blockHeight(blockHeight),
      m_treasuryAddress(std::move(treasuryAddress)),
      m_treasuryAmount(treasuryAmount),
      m_reason(std::move(reason)),
      m_sourceFeeBalanceDigest(std::move(sourceFeeBalanceDigest)) {}

TreasuryFeeRecord TreasuryFeeRecord::notEvaluated() {
    return TreasuryFeeRecord();
}

const std::string& TreasuryFeeRecord::status() const {
    return m_status;
}

std::uint64_t TreasuryFeeRecord::blockHeight() const {
    return m_blockHeight;
}

const std::string& TreasuryFeeRecord::treasuryAddress() const {
    return m_treasuryAddress;
}

utils::Amount TreasuryFeeRecord::treasuryAmount() const {
    return m_treasuryAmount;
}

const std::string& TreasuryFeeRecord::reason() const {
    return m_reason;
}

const crypto::Hash256& TreasuryFeeRecord::sourceFeeBalanceDigest() const {
    return m_sourceFeeBalanceDigest;
}

bool TreasuryFeeRecord::active() const {
    return m_status == "ACTIVE" && isValid();
}

bool TreasuryFeeRecord::isValid() const {
    if (m_status == "NOT_EVALUATED") {
        return m_reason == FeeEconomics::NOT_EVALUATED_REASON;
    }

    if (m_status != "ACTIVE" ||
        m_blockHeight == 0 ||
        m_treasuryAddress != ProtectionTreasury::TREASURY_ADDRESS ||
        (m_reason != FeeEconomics::TREASURY_FEE_REASON &&
         (m_reason != FeeEconomics::NO_TREASURY_FEE_REASON || !m_treasuryAmount.isZero())) ||
        m_sourceFeeBalanceDigest.isZero()) {
        return false;
    }

    return true;
}

std::string TreasuryFeeRecord::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeString(m_status);
  writer.writeUInt64(m_blockHeight);
  writer.writeString(m_treasuryAddress);
  writer.writeAmount(m_treasuryAmount);
  writer.writeString(m_reason);
  writer.writeHash(m_sourceFeeBalanceDigest);
  return writer.byteString();
}

crypto::Hash256 TreasuryFeeRecord::digest() const {
  return crypto::taggedHash("AUDIT/TreasuryFeeRecord", encode());
}

FeeEconomicBalance FeeEconomics::buildFeeEconomicBalance(
    std::uint64_t blockHeight,
    utils::Amount totalFee,
    bool metered
) {
    if (blockHeight == 0) {
        throw std::invalid_argument("Cannot build fee economic balance at genesis height.");
    }

    if (metered) {
        return FeeEconomicBalance("ACTIVE", blockHeight, totalFee, {}, {}, totalFee,
                                  FeeSplitPolicy::fullBurn().digest(), FEE_BALANCE_REASON);
    }
    const FeeSplitPolicy policy = FeeSplitPolicy::protocolDefault();

    if (!policy.isValid()) {
        throw std::invalid_argument("Default fee split policy is invalid.");
    }

    const auto validatorReward = totalFee.mulDiv(policy.validatorRewardBasisPoints(), 10000);
    const auto treasuryAmount = totalFee.mulDiv(policy.treasuryBasisPoints(), 10000);

    const utils::Amount burnAmount =
        totalFee - validatorReward - treasuryAmount;

    return FeeEconomicBalance(
        "ACTIVE",
        blockHeight,
        totalFee,
        validatorReward,
        treasuryAmount,
        burnAmount,
        policy.digest(),
        FEE_BALANCE_REASON
    );
}

FeeBurnRecord FeeEconomics::buildFeeBurnRecord(
    const FeeEconomicBalance& feeBalance,
    utils::Amount supplyBefore
) {
    if (!feeBalance.active() ||
        feeBalance.burnAmount() > supplyBefore) {
        throw std::invalid_argument("Cannot build fee burn record from invalid fee balance or supply.");
    }

    return FeeBurnRecord(
        "ACTIVE",
        feeBalance.blockHeight(),
        feeBalance.burnAmount(),
        supplyBefore,
        supplyBefore - feeBalance.burnAmount(),
        feeBalance.policyId() == FeeSplitPolicy::fullBurn().digest()
            ? FULL_BURN_REASON : FEE_BURN_REASON,
        feeBalance.digest()
    );
}

TreasuryFeeRecord FeeEconomics::buildTreasuryFeeRecord(
    const FeeEconomicBalance& feeBalance
) {
    if (!feeBalance.active()) {
        throw std::invalid_argument("Cannot build treasury fee record from inactive fee balance.");
    }

    return TreasuryFeeRecord(
        "ACTIVE",
        feeBalance.blockHeight(),
        ProtectionTreasury::TREASURY_ADDRESS,
        feeBalance.treasuryAmount(),
        feeBalance.policyId() == FeeSplitPolicy::fullBurn().digest()
            ? NO_TREASURY_FEE_REASON : TREASURY_FEE_REASON,
        feeBalance.digest()
    );
}

std::uint64_t FeeEconomics::accountingEpoch(std::uint64_t blockHeight) {
    if (blockHeight == 0) return 0;
    return EpochRewardSettlementService::isSettlementHeight(blockHeight)
        ? EpochRewardSettlementService::settledEpochForHeight(blockHeight)
        : ValidatorLifecycle::epochIndexForBlock(blockHeight);
}

bool FeeEconomics::matchesBlock(
    const core::Block& block, utils::Amount totalFee, const FeeEconomicBalance& balance,
    const FeeBurnRecord& burn, const TreasuryFeeRecord& treasury,
    const economics::SupplyDelta& delta
) {
    if (block.isGenesisBlock() ||
        !sameBalance(buildFeeEconomicBalance(block.index(), totalFee, block.metered()), balance) ||
        balance.burnAmount() > delta.supplyBefore() ||
        !sameBurn(buildFeeBurnRecord(balance, delta.supplyBefore()), burn) ||
        !sameTreasuryFee(buildTreasuryFeeRecord(balance), treasury)) {
        return false;
    }
    // The protocol charges fees before any settlement issuance is available.
    if (block.metered() &&
        (delta.burnedAmount() > delta.supplyBefore() ||
         delta.epoch() != accountingEpoch(block.index()))) {
        return false;
    }
    return matchesFeeBurn(delta, burn);
}

bool FeeEconomics::sameBalance(
    const FeeEconomicBalance& left,
    const FeeEconomicBalance& right
) {
    return left.encode() == right.encode();
}

bool FeeEconomics::sameBurn(
    const FeeBurnRecord& left,
    const FeeBurnRecord& right
) {
    return left.encode() == right.encode();
}

bool FeeEconomics::sameTreasuryFee(
    const TreasuryFeeRecord& left,
    const TreasuryFeeRecord& right
) {
    return left.encode() == right.encode();
}

} // namespace nodo::node
