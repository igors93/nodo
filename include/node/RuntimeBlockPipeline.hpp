#ifndef NODO_NODE_RUNTIME_BLOCK_PIPELINE_HPP
#define NODO_NODE_RUNTIME_BLOCK_PIPELINE_HPP

#include "consensus/BlockFinalizer.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "core/Block.hpp"
#include "core/MempoolBlockProducer.hpp"
#include "crypto/Signer.hpp"
#include "economics/SupplyDelta.hpp"
#include "economics/TreasuryExecutionEvidence.hpp"
#include "node/ControlledIssuance.hpp"
#include "node/CryptographicSlashing.hpp"
#include "node/FeeEconomics.hpp"
#include "node/Governance.hpp"
#include "node/LockedStakePosition.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtectionRewards.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/RewardDistribution.hpp"
#include "node/SecurityCheckpoint.hpp"
#include "node/SecurityScore.hpp"
#include "node/SlashingEvidence.hpp"
#include "node/ValidatorContainmentDecision.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorNetworkPolicy.hpp"
#include "node/ValidatorRiskAssessment.hpp"
#include "utils/Amount.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::node {

class RuntimeBlockPipeline;
class NodeDataDirectoryConfig;
class V1ValidationContext;

/*
 * RuntimeBlockPipelineConfig controls one local block production/finalization
 * attempt.
 *
 * Security principle:
 * A runtime pipeline must not create a block unless the mempool, validator
 * registry, quorum certificate and finalization registry all agree.
 */
class RuntimeBlockPipelineConfig {
public:
  RuntimeBlockPipelineConfig();

  RuntimeBlockPipelineConfig(std::size_t maxTransactionsPerBlock,
                             std::size_t minTransactionsPerBlock,
                             std::uint64_t consensusRound,
                             std::int64_t timestamp);

  std::size_t maxTransactionsPerBlock() const;
  std::size_t minTransactionsPerBlock() const;
  std::uint64_t consensusRound() const;
  std::int64_t timestamp() const;

  bool isValid() const;
  std::string serialize() const;

private:
  std::size_t m_maxTransactionsPerBlock;
  std::size_t m_minTransactionsPerBlock;
  std::uint64_t m_consensusRound;
  std::int64_t m_timestamp;
};

enum class RuntimeBlockPipelineStatus {
  FINALIZED,
  INVALID_CONFIG,
  INVALID_RUNTIME,
  BLOCK_PRODUCTION_FAILED,
  STATE_TRANSITION_FAILED,
  MONETARY_VALIDATION_FAILED,
  NOT_ENOUGH_VALIDATORS,
  VOTE_BUILD_FAILED,
  QUORUM_BUILD_FAILED,
  FINALIZATION_FAILED,
  PERSISTENCE_FAILED
};

std::string
runtimeBlockPipelineStatusToString(RuntimeBlockPipelineStatus status);

class RuntimeBlockPipelineResult {
public:
  RuntimeBlockPipelineResult();

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee,
            std::vector<RewardDistribution> rewardDistributions);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee,
            std::vector<RewardDistribution> rewardDistributions,
            std::vector<LockedStakePosition> lockedStakePositions);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee,
            std::vector<RewardDistribution> rewardDistributions,
            std::vector<LockedStakePosition> lockedStakePositions,
            std::vector<SecurityScoreRecord> securityScoreRecords);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee,
            std::vector<RewardDistribution> rewardDistributions,
            std::vector<LockedStakePosition> lockedStakePositions,
            std::vector<SecurityScoreRecord> securityScoreRecords,
            std::vector<ValidatorSecurityCheckpoint> securityCheckpoints);

  static RuntimeBlockPipelineResult
  finalized(core::Block block, consensus::QuorumCertificate certificate,
            consensus::FinalizedBlockRecord finalizedRecord,
            std::vector<crypto::Hash256> finalizedTransactionIds,
            crypto::Hash256 postStateRoot, utils::Amount totalFee,
            std::vector<RewardDistribution> rewardDistributions,
            std::vector<LockedStakePosition> lockedStakePositions,
            std::vector<SecurityScoreRecord> securityScoreRecords,
            std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
            std::vector<ValidatorRiskAssessment> validatorRiskAssessments);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord,
      std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords,
      std::vector<SlashingPreparationRecord> slashingPreparationRecords,
      SlashingEvidenceSummary slashingEvidenceSummary);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord,
      std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords,
      std::vector<SlashingPreparationRecord> slashingPreparationRecords,
      SlashingEvidenceSummary slashingEvidenceSummary,
      std::vector<CryptographicSlashingEvidenceRecord>
          cryptographicSlashingEvidenceRecords,
      std::vector<StakePenaltyRecord> stakePenaltyRecords,
      CryptographicSlashingSummary cryptographicSlashingSummary);

  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord,
      std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords,
      std::vector<SlashingPreparationRecord> slashingPreparationRecords,
      SlashingEvidenceSummary slashingEvidenceSummary,
      std::vector<CryptographicSlashingEvidenceRecord>
          cryptographicSlashingEvidenceRecords,
      std::vector<StakePenaltyRecord> stakePenaltyRecords,
      CryptographicSlashingSummary cryptographicSlashingSummary,
      GovernancePolicySnapshot governancePolicySnapshot,
      std::vector<GovernanceActionGuard> governanceActionGuards,
      GovernanceSummary governanceSummary);

  /*
   * Full finalized result including the validated SupplyDelta.
   *
   * This is the canonical factory for the normal runtime path.
   * SupplyDelta must be valid and match the finalized block identity.
   * All shorter overloads produce a result with a default (invalid) SupplyDelta
   * and are only valid for tests that do not assert result.finalized().
   */
  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord,
      std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords,
      std::vector<SlashingPreparationRecord> slashingPreparationRecords,
      SlashingEvidenceSummary slashingEvidenceSummary,
      std::vector<CryptographicSlashingEvidenceRecord>
          cryptographicSlashingEvidenceRecords,
      std::vector<StakePenaltyRecord> stakePenaltyRecords,
      CryptographicSlashingSummary cryptographicSlashingSummary,
      GovernancePolicySnapshot governancePolicySnapshot,
      std::vector<GovernanceActionGuard> governanceActionGuards,
      GovernanceSummary governanceSummary, economics::SupplyDelta supplyDelta);

  /*
   * Full finalized result including treasury execution evidence for any
   * treasury-spend proposal that transitioned to EXECUTED while applying
   * this block (see TreasuryExecutionEvidenceBuilder). The shorter overload
   * above defaults this to empty, which is correct for any block that did
   * not execute a treasury spend.
   */
  static RuntimeBlockPipelineResult finalized(
      core::Block block, consensus::QuorumCertificate certificate,
      consensus::FinalizedBlockRecord finalizedRecord,
      std::vector<crypto::Hash256> finalizedTransactionIds,
      crypto::Hash256 postStateRoot, utils::Amount totalFee,
      std::vector<RewardDistribution> rewardDistributions,
      std::vector<LockedStakePosition> lockedStakePositions,
      std::vector<SecurityScoreRecord> securityScoreRecords,
      std::vector<ValidatorSecurityCheckpoint> securityCheckpoints,
      std::vector<ValidatorRiskAssessment> validatorRiskAssessments,
      std::vector<ValidatorContainmentDecision> validatorContainmentDecisions,
      std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies,
      MonetaryFirewallAudit monetaryFirewallAudit,
      GenesisTreasurySnapshot genesisTreasurySnapshot,
      ProtectionRewardBudget protectionRewardBudget,
      std::vector<ProtectionRewardGrant> protectionRewardGrants,
      std::vector<ProtectionWorkRecord> protectionWorkRecords,
      ProtectionRewardSummary protectionRewardSummary,
      std::vector<ProtectionRewardSettlement> protectionRewardSettlements,
      InflationEpochSnapshot inflationEpochSnapshot,
      MintAuthorizationRecord mintAuthorizationRecord,
      SupplyExpansionRecord supplyExpansionRecord,
      FeeEconomicBalance feeEconomicBalance, FeeBurnRecord feeBurnRecord,
      TreasuryFeeRecord treasuryFeeRecord,
      std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords,
      std::vector<SlashingPreparationRecord> slashingPreparationRecords,
      SlashingEvidenceSummary slashingEvidenceSummary,
      std::vector<CryptographicSlashingEvidenceRecord>
          cryptographicSlashingEvidenceRecords,
      std::vector<StakePenaltyRecord> stakePenaltyRecords,
      CryptographicSlashingSummary cryptographicSlashingSummary,
      GovernancePolicySnapshot governancePolicySnapshot,
      std::vector<GovernanceActionGuard> governanceActionGuards,
      GovernanceSummary governanceSummary, economics::SupplyDelta supplyDelta,
      std::vector<economics::TreasuryExecutionEvidence>
          treasuryExecutionEvidence);

  static RuntimeBlockPipelineResult rejected(RuntimeBlockPipelineStatus status,
                                             std::string reason);

  RuntimeBlockPipelineStatus status() const;
  const std::string &reason() const;
  bool finalized() const;
  bool maintenancePending() const { return m_maintenancePending; }
  bool recoveryRequired() const { return m_recoveryRequired; }

  const core::Block &block() const;
  const consensus::QuorumCertificate &certificate() const;
  const consensus::FinalizedBlockRecord &finalizedRecord() const;
  const std::vector<crypto::Hash256> &finalizedTransactionIds() const;
  const crypto::Hash256 &postStateRoot() const;
  utils::Amount totalFee() const;
  const std::vector<RewardDistribution> &rewardDistributions() const;
  const std::vector<LockedStakePosition> &lockedStakePositions() const;
  const std::vector<SecurityScoreRecord> &securityScoreRecords() const;
  const std::vector<ValidatorSecurityCheckpoint> &securityCheckpoints() const;
  const std::vector<ValidatorRiskAssessment> &validatorRiskAssessments() const;
  const std::vector<ValidatorContainmentDecision> &
  validatorContainmentDecisions() const;
  const std::vector<ValidatorNetworkPolicy> &validatorNetworkPolicies() const;
  const MonetaryFirewallAudit &monetaryFirewallAudit() const;
  const GenesisTreasurySnapshot &genesisTreasurySnapshot() const;
  const ProtectionRewardBudget &protectionRewardBudget() const;
  const std::vector<ProtectionRewardGrant> &protectionRewardGrants() const;
  const std::vector<ProtectionWorkRecord> &protectionWorkRecords() const;
  const ProtectionRewardSummary &protectionRewardSummary() const;
  const std::vector<ProtectionRewardSettlement> &
  protectionRewardSettlements() const;
  const InflationEpochSnapshot &inflationEpochSnapshot() const;
  const MintAuthorizationRecord &mintAuthorizationRecord() const;
  const SupplyExpansionRecord &supplyExpansionRecord() const;
  const FeeEconomicBalance &feeEconomicBalance() const;
  const FeeBurnRecord &feeBurnRecord() const;
  const TreasuryFeeRecord &treasuryFeeRecord() const;
  const std::vector<ValidatorRiskEvidenceRecord> &slashingEvidenceRecords() const;
  const std::vector<SlashingPreparationRecord> &
  slashingPreparationRecords() const;
  const SlashingEvidenceSummary &slashingEvidenceSummary() const;
  const std::vector<CryptographicSlashingEvidenceRecord> &
  cryptographicSlashingEvidenceRecords() const;
  const std::vector<StakePenaltyRecord> &stakePenaltyRecords() const;
  const CryptographicSlashingSummary &cryptographicSlashingSummary() const;
  const GovernancePolicySnapshot &governancePolicySnapshot() const;
  const std::vector<GovernanceActionGuard> &governanceActionGuards() const;
  const GovernanceSummary &governanceSummary() const;
  const std::vector<ValidatorLifecycleRecord> &
  validatorLifecycleRecords() const;
  const EpochAccountingRecord &epochAccountingRecord() const;
  const ValidatorLifecycleSummary &validatorLifecycleSummary() const;
  const economics::SupplyDelta &supplyDelta() const;
  const std::vector<economics::TreasuryExecutionEvidence> &
  treasuryExecutionEvidence() const;
  const std::optional<crypto::Hash256> &snapshotDigest() const;
  const std::optional<crypto::Hash256> &receiptsRoot() const;

  std::string serialize() const;

private:
  friend class RuntimeBlockPipeline;
  friend class CertifiedBlockAlarm;

  bool m_maintenancePending = false;
  bool m_recoveryRequired = false;
  RuntimeBlockPipelineStatus m_status;
  std::string m_reason;

  /*
   * Block has no default constructor in the current core model.
   * Optional keeps rejected results representable without creating a fake
   * block.
   */
  std::optional<core::Block> m_block;

  consensus::QuorumCertificate m_certificate;
  consensus::FinalizedBlockRecord m_finalizedRecord;
  std::vector<crypto::Hash256> m_finalizedTransactionIds;
  crypto::Hash256 m_postStateRoot;
  utils::Amount m_totalFee;
  std::vector<RewardDistribution> m_rewardDistributions;
  std::vector<LockedStakePosition> m_lockedStakePositions;
  std::vector<SecurityScoreRecord> m_securityScoreRecords;
  std::vector<ValidatorSecurityCheckpoint> m_securityCheckpoints;
  std::vector<ValidatorRiskAssessment> m_validatorRiskAssessments;
  std::vector<ValidatorContainmentDecision> m_validatorContainmentDecisions;
  std::vector<ValidatorNetworkPolicy> m_validatorNetworkPolicies;
  MonetaryFirewallAudit m_monetaryFirewallAudit;
  GenesisTreasurySnapshot m_genesisTreasurySnapshot;
  ProtectionRewardBudget m_protectionRewardBudget;
  std::vector<ProtectionRewardGrant> m_protectionRewardGrants;
  std::vector<ProtectionWorkRecord> m_protectionWorkRecords;
  ProtectionRewardSummary m_protectionRewardSummary;
  std::vector<ProtectionRewardSettlement> m_protectionRewardSettlements;
  InflationEpochSnapshot m_inflationEpochSnapshot;
  MintAuthorizationRecord m_mintAuthorizationRecord;
  SupplyExpansionRecord m_supplyExpansionRecord;
  FeeEconomicBalance m_feeEconomicBalance;
  FeeBurnRecord m_feeBurnRecord;
  TreasuryFeeRecord m_treasuryFeeRecord;
  std::vector<ValidatorRiskEvidenceRecord> m_slashingEvidenceRecords;
  std::vector<SlashingPreparationRecord> m_slashingPreparationRecords;
  SlashingEvidenceSummary m_slashingEvidenceSummary;
  std::vector<CryptographicSlashingEvidenceRecord>
      m_cryptographicSlashingEvidenceRecords;
  std::vector<StakePenaltyRecord> m_stakePenaltyRecords;
  CryptographicSlashingSummary m_cryptographicSlashingSummary;
  GovernancePolicySnapshot m_governancePolicySnapshot;
  std::vector<GovernanceActionGuard> m_governanceActionGuards;
  GovernanceSummary m_governanceSummary;
  std::vector<ValidatorLifecycleRecord> m_validatorLifecycleRecords;
  EpochAccountingRecord m_epochAccountingRecord;
  ValidatorLifecycleSummary m_validatorLifecycleSummary;
  economics::SupplyDelta m_supplyDelta;
  std::vector<economics::TreasuryExecutionEvidence> m_treasuryExecutionEvidence;
  std::optional<crypto::Hash256> m_snapshotDigest;
  std::optional<crypto::Hash256> m_receiptsRoot;
};

/*
 * RuntimeBlockPipeline owns the canonical post-quorum state transition:
 *
 *   certified block -> state/economics/governance -> finality -> persistence.
 * Distributed consensus enters through commitCertifiedBlock after a real QC.
 * The localnet production helper is explicitly development-only and cannot be
 * used on staging or production network classes.
 */
class RuntimeBlockPipeline {
public:
  static bool commitCertifiedBlock(V1ValidationContext &chain,
                                   const std::vector<unsigned char> &proposal,
                                   const std::vector<unsigned char> &certificate);

  /*
   * Apply every deterministic post-quorum effect as one transaction.
   * The live runtime is replaced only after state validation and optional
   * durable persistence both succeed.
   */
  static RuntimeBlockPipelineResult commitCertifiedBlock(
      NodeRuntime &runtime, const core::Block &block,
      const consensus::QuorumCertificate &certificate, std::int64_t finalizedAt,
      const NodeDataDirectoryConfig *directoryConfig = nullptr);

  // Sync executes against a private prefix. Publication still belongs to
  // persistBatch, but a certified rejection must survive discarding the copy.
  static RuntimeBlockPipelineResult stageCertifiedBlock(
      NodeRuntime &runtime, const core::Block &block,
      const consensus::QuorumCertificate &certificate, std::int64_t finalizedAt,
      const NodeDataDirectoryConfig &directory,
      const std::vector<RuntimeBlockPipelineResult> &prefix);
  static RuntimeBlockPipelineResult validateImportUnderLock(
      NodeRuntime &runtime, const core::Block &block,
      const consensus::FinalizedBlockRecord &record, const NodeDataDirectoryConfig &directory);

  /*
   * Development-only convenience path for localnet CLI/tests. It may produce
   * a block and build one local PRECOMMIT-backed QC in-process, but it rejects
   * every non-DEVELOPMENT_LOCAL network. Real networks must use distributed
   * PREVOTE/PRECOMMIT consensus and then call commitCertifiedBlock.
   */
  static RuntimeBlockPipelineResult produceAndFinalizeLocalnetBlock(
      NodeRuntime &runtime, const RuntimeBlockPipelineConfig &config,
      const crypto::Signer &localValidatorSigner,
      const NodeDataDirectoryConfig *directoryConfig = nullptr);

private:
  static std::vector<consensus::ValidatorVoteRecord>
  buildLocalnetPrecommitVotes(const NodeRuntime &runtime,
                              const core::Block &block,
                              std::uint64_t consensusRound,
                              std::int64_t timestamp,
                              const crypto::Signer &localValidatorSigner);

  static void removeFinalizedTransactionsFromMempool(
      NodeRuntime &runtime, const std::vector<crypto::Hash256> &transactionIds);

  friend class CertifiedBlockAlarm;
  static RuntimeBlockPipelineResult
  applyCertifiedBlock(NodeRuntime &runtime, const core::Block &block,
                      const consensus::QuorumCertificate &certificate,
                      std::int64_t finalizedAt, CertifiedAlarmReport &diagnostic);
};

} // namespace nodo::node

#endif
