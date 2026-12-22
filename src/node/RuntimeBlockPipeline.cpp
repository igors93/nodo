#include "node/RuntimeBlockPipeline.hpp"
#include "config/HistoryParameters.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/AtomicFile.hpp"

#include "node/EpochRewardSettlementService.hpp"
#include "node/FastSyncSnapshot.hpp"
#include "node/FeeEconomics.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/FinalizedSlashingEvidenceAudit.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeMonetaryValidation.hpp"
#include "node/StakingRegistry.hpp"
#include "node/StateSnapshot.hpp"
#include "node/TreasuryExecutionEvidenceBuilder.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockSigningValidation.hpp"
#include "node/consensus/DurableVote.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/BlockStateTransitionValidator.hpp"
#include "core/State.hpp"
#include "crypto/ProtocolCryptoContext.hpp"

#include <algorithm>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

std::int64_t minimumFeeRawUnitsForRuntime(const NodeRuntime &runtime) {
  return utils::Amount::fromRawUnits(runtime.effectiveMinimumFeeRawUnits()).signedRawUnits();
}

} // namespace

RuntimeBlockPipelineResult RuntimeBlockPipeline::commitCertifiedBlock(
    NodeRuntime &runtime, const core::Block &block,
    const consensus::QuorumCertificate &certificate, std::int64_t finalizedAt,
    const NodeDataDirectoryConfig *directoryConfig) {
  NodeRuntime stagedRuntime = runtime;
  const consensus::FinalizedBlockRecord record(block.index(), block.hash(), block.previousHash(),
                                                certificate.round(), finalizedAt, certificate);
  auto result = CertifiedBlockAlarm::evaluate(stagedRuntime, block, record, directoryConfig,
                                               {}, "RUNTIME", false);
  if (!result.finalized()) {
    if (result.recoveryRequired()) runtime.haltForCertifiedBlock(stagedRuntime.certifiedBlockAlarm());
    return result;
  }

  if (directoryConfig != nullptr) {
    const FinalizedBlockStoreResult persisted = FinalizedBlockStore::persistStaged(
        *directoryConfig, stagedRuntime, result, finalizedAt);

    if (!persisted.success()) {
      auto failure = RuntimeBlockPipelineResult::rejected(
          RuntimeBlockPipelineStatus::PERSISTENCE_FAILED,
          "Canonical block persistence failed: " + persisted.reason());
      if (persisted.recoveryRequired()) {
        if (persisted.publicationVisible()) runtime = std::move(stagedRuntime);
        runtime.halt();
        failure.m_recoveryRequired = true;
      }
      return failure;
    }
    if (persisted.maintenancePending()) {
      result.m_maintenancePending = true;
      result.m_recoveryRequired = true;
      result.m_reason = persisted.reason();
      stagedRuntime.halt();
    }
  }

  runtime = std::move(stagedRuntime);
  return result;
}

RuntimeBlockPipelineResult RuntimeBlockPipeline::stageCertifiedBlock(
    NodeRuntime &runtime, const core::Block &block,
    const consensus::QuorumCertificate &certificate, std::int64_t finalizedAt,
    const NodeDataDirectoryConfig &directory,
    const std::vector<RuntimeBlockPipelineResult> &prefix) {
  const consensus::FinalizedBlockRecord record(block.index(), block.hash(), block.previousHash(),
                                               certificate.round(), finalizedAt, certificate);
  auto staged = runtime;
  auto result = CertifiedBlockAlarm::evaluate(staged, block, record, &directory,
                                               prefix, "SYNC", false);
  if (result.finalized()) runtime = std::move(staged);
  else if (result.recoveryRequired()) runtime.haltForCertifiedBlock(staged.certifiedBlockAlarm());
  return result;
}

RuntimeBlockPipelineResult RuntimeBlockPipeline::validateImportUnderLock(
    NodeRuntime &runtime, const core::Block &block,
    const consensus::FinalizedBlockRecord &record, const NodeDataDirectoryConfig &directory) {
  auto staged = runtime;
  auto result = CertifiedBlockAlarm::evaluate(staged, block, record, &directory, {}, "IMPORT", true);
  if (result.recoveryRequired()) runtime.haltForCertifiedBlock(staged.certifiedBlockAlarm());
  return result;
}

RuntimeBlockPipelineResult RuntimeBlockPipeline::applyCertifiedBlock(
    NodeRuntime &runtime, const core::Block &block,
    const consensus::QuorumCertificate &certificate, std::int64_t finalizedAt,
    CertifiedAlarmReport &diagnostic) {
  const auto enterStage = [&diagnostic](const char *name) {
    diagnostic.stage = name;
    storage::AtomicFile::notifyFaultHookForTesting(name, {});
  };
  enterStage("CAPACITY");
  if (!runtime.isValid()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_RUNTIME,
        "Node runtime is invalid.");
  }

  if (!runtime.validatorSetHistory().hasSet(block.index())) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::FINALIZATION_FAILED,
        "Historical validator set is missing for certified block.");
  }
  try {
    const auto &params = runtime.config().genesisConfig().networkParameters();
    const auto &historicalSet = runtime.validatorSetHistory().setAt(block.index());
    const consensus::FinalizedBlockRecord record(
        block.index(), block.hash(), block.previousHash(), certificate.round(),
        finalizedAt, certificate);
    if (!BlockTransportCapacity::fitsFinalized(block, historicalSet.size(), record)) {
      return RuntimeBlockPipelineResult::rejected(
          RuntimeBlockPipelineStatus::FINALIZATION_FAILED,
          "Block capacity or binding failed for the finalized sync artifact.");
    }
    const std::uint64_t requiredWeight =
        consensus::QuorumCertificateBuilder::requiredVotingWeight(
            historicalSet.totalConsensusWeight(),
            params.quorumThresholdNumerator(), params.quorumThresholdDenominator());
    if (certificate.requiredVotingWeight() != requiredWeight ||
        certificate.totalVotingWeight() != historicalSet.totalConsensusWeight() ||
        certificate.validatorSetRoot() != historicalSet.validatorSetRoot()) {
      return RuntimeBlockPipelineResult::rejected(
          RuntimeBlockPipelineStatus::FINALIZATION_FAILED,
          "Certified block quorum does not match historical network parameters.");
    }
  } catch (const std::exception &error) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::FINALIZATION_FAILED, error.what());
  }

  enterStage("EPOCH_SETTLEMENT");
  std::string epochRewardRejection;
  bool historyUnavailable = false;
  if (!EpochRewardSettlementService::candidateRecordsMatch(
          runtime, block, epochRewardRejection, &historyUnavailable)) {
    if (historyUnavailable) diagnostic.category = "LOCAL_HISTORY";
    return RuntimeBlockPipelineResult::rejected(
        historyUnavailable ? RuntimeBlockPipelineStatus::PERSISTENCE_FAILED
                           : RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        "Epoch reward validation failed: " + epochRewardRejection);
  }

  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(
          runtime.config().genesisConfig().networkParameters().networkName());

  if (!cryptoContext.isValid()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_CONFIG,
        "Protocol crypto context is invalid: " +
            cryptoContext.rejectionReason());
  }

  // One authoritative execution supplies capacity, both commitments, the
  // fee total and every post-state domain used by the staged commit.
  enterStage("PARENT_CONTEXT");
  core::BlockValidationResult transitionValidation;
  std::shared_ptr<ProtocolExecutionState> executionTracker;
  GovernanceExecutor governanceBeforeBlock;
  try {
    auto [protocolContext, tracker] =
        ProtocolStateTransition::contextForNextBlockWithState(
            runtime, minimumFeeRawUnitsForRuntime(runtime), finalizedAt);
    executionTracker = tracker;
    if (!executionTracker) throw std::logic_error("Missing protocol execution tracker.");
    governanceBeforeBlock = executionTracker->governance;
    enterStage("STATE_TRANSITION");
    transitionValidation =
        core::BlockStateTransitionValidator::validateCandidateBlock(
            runtime.blockchain(), block, protocolContext,
            core::BlockValidationMode::ProtocolCommitment);
  } catch (const std::system_error &) {
    throw;
  } catch (const std::exception &error) {
    if (!executionTracker) diagnostic.category = "LOCAL_HISTORY";
    return RuntimeBlockPipelineResult::rejected(
        executionTracker ? RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED
                         : RuntimeBlockPipelineStatus::PERSISTENCE_FAILED, error.what());
  }

  diagnostic.localStateRoot = transitionValidation.stateRoot();
  diagnostic.localReceiptsRoot = transitionValidation.receiptsRoot();
  if (!transitionValidation.accepted()) {
    if (transitionValidation.status() == core::BlockValidationStatus::INVALID_BLOCKCHAIN ||
        transitionValidation.status() == core::BlockValidationStatus::STATE_PREVIEW_FAILED) {
      diagnostic.category = "LOCAL_HISTORY";
      return RuntimeBlockPipelineResult::rejected(
          RuntimeBlockPipelineStatus::PERSISTENCE_FAILED, transitionValidation.reason());
    }
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        transitionValidation.reason());
  }

  enterStage("MONETARY_VALIDATION");
  const FeeEconomicBalance preMintFeeBalance =
      FeeEconomics::buildFeeEconomicBalance(block.index(),
                                            transitionValidation.totalFee(), block.metered());
  const RuntimeMonetaryValidationResult monetaryValidationResult =
      RuntimeMonetaryValidation::validateCandidate(
          runtime.config().genesisConfig(), block,
          preMintFeeBalance.burnAmount(), runtime.supplyState().latestSupply(),
          executionTracker->burns);

  if (!monetaryValidationResult.isAccepted()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::MONETARY_VALIDATION_FAILED,
        "Monetary gate rejected certified block: " +
            monetaryValidationResult.reason());
  }

  enterStage("ECONOMIC_ACCOUNTING");
  std::vector<RewardDistribution> rewardDistributions;
  std::vector<LockedStakePosition> lockedStakePositions;
  std::vector<SecurityScoreRecord> securityScoreRecords;
  std::vector<ValidatorSecurityCheckpoint> securityCheckpoints;
  std::vector<ValidatorRiskAssessment> validatorRiskAssessments;
  std::vector<ValidatorContainmentDecision> validatorContainmentDecisions;
  std::vector<ValidatorNetworkPolicy> validatorNetworkPolicies;
  MonetaryFirewallAudit monetaryFirewallAudit;
  GenesisTreasurySnapshot genesisTreasurySnapshot;
  ProtectionRewardBudget protectionRewardBudget;
  std::vector<ProtectionRewardGrant> protectionRewardGrants;
  std::vector<ProtectionWorkRecord> protectionWorkRecords;
  ProtectionRewardSummary protectionRewardSummary;
  std::vector<ProtectionRewardSettlement> protectionRewardSettlements;
  InflationEpochSnapshot inflationEpochSnapshot;
  MintAuthorizationRecord mintAuthorizationRecord;
  SupplyExpansionRecord supplyExpansionRecord;
  FeeEconomicBalance feeEconomicBalance;
  FeeBurnRecord feeBurnRecord;
  TreasuryFeeRecord treasuryFeeRecord;
  std::vector<ValidatorRiskEvidenceRecord> slashingEvidenceRecords;
  std::vector<SlashingPreparationRecord> slashingPreparationRecords;
  SlashingEvidenceSummary slashingEvidenceSummary;
  std::vector<CryptographicSlashingEvidenceRecord>
      cryptographicSlashingEvidenceRecords;
  std::vector<StakePenaltyRecord> stakePenaltyRecords;
  CryptographicSlashingSummary cryptographicSlashingSummary;
  GovernancePolicySnapshot governancePolicySnapshot;
  std::vector<GovernanceActionGuard> governanceActionGuards;
  GovernanceSummary governanceSummary;
  std::vector<economics::TreasuryExecutionEvidence> treasuryExecutionEvidence;

  try {
    feeEconomicBalance = FeeEconomics::buildFeeEconomicBalance(
        block.index(), transitionValidation.totalFee(), block.metered());
    rewardDistributions =
        RewardDistributionCalculator::buildFromQuorumCertificate(
            feeEconomicBalance.validatorRewardAmount(), certificate,
            runtime.validatorSetHistory().setAt(block.index()),
            block.index());
    lockedStakePositions =
        LockedStakePositionBuilder::buildFromRewardDistributions(
            rewardDistributions);
    securityScoreRecords =
        SecurityScoreCalculator::buildFromLockedStakePositions(
            lockedStakePositions, block.index());
    securityCheckpoints =
        ValidatorSecurityCheckpointBuilder::buildFromSecurityScores(
            securityScoreRecords, lockedStakePositions, block.index());
    validatorRiskAssessments =
        ValidatorRiskAssessmentBuilder::buildFromCheckpoints(
            securityCheckpoints);
    validatorContainmentDecisions =
        ValidatorContainmentDecisionBuilder::buildFromRiskAssessments(
            validatorRiskAssessments);
    validatorNetworkPolicies =
        ValidatorNetworkPolicyBuilder::buildFromContainmentDecisions(
            validatorContainmentDecisions);
    feeBurnRecord = FeeEconomics::buildFeeBurnRecord(
        feeEconomicBalance,
        monetaryValidationResult.supplyDelta().supplyBefore());
    treasuryFeeRecord =
        FeeEconomics::buildTreasuryFeeRecord(feeEconomicBalance);
    monetaryFirewallAudit =
        monetaryValidationResult.supplyDelta().mintedAmount().isPositive()
            ? MonetaryFirewall::buildEpochRewardAuditWithSupplyBefore(
                  block.index(),
                  monetaryValidationResult.supplyDelta().supplyBefore(),
                  monetaryValidationResult.supplyDelta().mintedAmount(),
                  monetaryValidationResult.supplyDelta().burnedAmount(),
                  treasuryFeeRecord.treasuryAmount(), utils::Amount())
            : MonetaryFirewall::buildAuditWithSupplyBefore(
                  block.index(),
                  monetaryValidationResult.supplyDelta().supplyBefore(),
                  utils::Amount(),
                  monetaryValidationResult.supplyDelta().burnedAmount(),
                  treasuryFeeRecord.treasuryAmount(), utils::Amount());

    if (!monetaryFirewallAudit.passed()) {
      throw std::runtime_error("Monetary firewall audit did not pass.");
    }

    genesisTreasurySnapshot = ProtectionTreasury::buildGenesisTreasurySnapshot(
        runtime.config().genesisConfig(), block.index(),
        treasuryFeeRecord.treasuryAmount());
    protectionRewardBudget = ProtectionTreasury::buildProtectionRewardBudget(
        genesisTreasurySnapshot, rewardDistributions);
    protectionRewardGrants = ProtectionTreasury::buildProtectionRewardGrants(
        protectionRewardBudget, rewardDistributions, securityScoreRecords);
    protectionWorkRecords = ProtectionRewards::buildWorkRecords(
        protectionRewardGrants, securityScoreRecords, validatorRiskAssessments,
        validatorNetworkPolicies);
    protectionRewardSettlements = ProtectionRewards::buildSettlements(
        protectionRewardGrants, protectionWorkRecords);
    protectionRewardSummary = ProtectionRewards::buildSummary(
        protectionRewardBudget, protectionRewardSettlements);
    inflationEpochSnapshot = ControlledIssuance::buildInflationEpochSnapshot(
        runtime.config().genesisConfig(), block.index(),
        monetaryFirewallAudit.annualMintUsedAfter());
    if (monetaryValidationResult.supplyDelta().mintedAmount().isPositive()) {
      const auto &mints = monetaryValidationResult.supplyDelta().mintRecords();
      if (mints.empty()) {
        throw std::logic_error("Minted supply has no canonical mint records.");
      }
      std::optional<crypto::Hash256> rewardEvidenceDigest;
      for (const auto &ledgerRecord : block.records()) {
        if (ledgerRecord.type() == core::LedgerRecordType::PROTECTION_EPOCH) {
          rewardEvidenceDigest = ledgerRecord.payloadHash();
          break;
        }
      }
      mintAuthorizationRecord =
          ControlledIssuance::buildEpochRewardAuthorization(
              inflationEpochSnapshot,
              monetaryValidationResult.supplyDelta().mintedAmount(),
              mints.front().authorizationId(), rewardEvidenceDigest);
      supplyExpansionRecord = ControlledIssuance::buildEpochRewardExpansion(
          mintAuthorizationRecord, inflationEpochSnapshot);
    } else {
      mintAuthorizationRecord =
          ControlledIssuance::buildNoMintAuthorization(inflationEpochSnapshot);
      supplyExpansionRecord = ControlledIssuance::buildNoSupplyExpansion(
          mintAuthorizationRecord, inflationEpochSnapshot);
    }
    slashingEvidenceRecords = SlashingEvidence::buildEvidenceRecords(
        validatorRiskAssessments, validatorNetworkPolicies,
        protectionWorkRecords);
    slashingPreparationRecords = SlashingEvidence::buildPreparationRecords(
        slashingEvidenceRecords, lockedStakePositions);
    slashingEvidenceSummary = SlashingEvidence::buildSummary(
        block.index(), slashingEvidenceRecords, slashingPreparationRecords);
    // Aggregated QCs bind unique signers to a single block via bitmap, so no
    // conflicting votes exist inside a QC. Individual double-vote evidence is
    // captured and slashed through DoubleVoteEvidence and CanonicalSlashingTransition.
    cryptographicSlashingEvidenceRecords = {};
    stakePenaltyRecords = CryptographicSlashing::buildStakePenaltyRecords(
        cryptographicSlashingEvidenceRecords, lockedStakePositions);
    cryptographicSlashingSummary = CryptographicSlashing::buildSummary(
        block.index(), cryptographicSlashingEvidenceRecords,
        stakePenaltyRecords);
    governancePolicySnapshot = Governance::buildPolicySnapshot(block.index());
    governanceActionGuards =
        Governance::buildActionGuards(governancePolicySnapshot);
    governanceSummary = Governance::buildSummary(
        block.index(), governanceActionGuards,
        static_cast<std::uint64_t>(
            executionTracker->governance.activeProposalCount()),
        static_cast<std::uint64_t>(
            executionTracker->governance.approvedProposalCount()),
        static_cast<std::uint64_t>(
            executionTracker->governance.executableProposalCount(block.index() +
                                                                 1)),
        static_cast<std::uint64_t>(
            executionTracker->governance.executedProposalCount()),
        executionTracker->governanceDigest());
    treasuryExecutionEvidence =
        TreasuryExecutionEvidenceBuilder::buildForNewlyExecuted(
            governanceBeforeBlock, executionTracker->governance,
            runtime.config().genesisConfig().networkParameters());
  } catch (const std::system_error &) {
    throw;
  } catch (const std::exception &error) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        std::string("Economic accounting failed: ") + error.what());
  }

  enterStage("SUPPLY_CONTINUITY");
  try {
    RuntimeSupplyState supplyStateProbe = runtime.supplyState();
    supplyStateProbe.applyFinalizedDelta(
        monetaryValidationResult.supplyDelta());
  } catch (const std::system_error &) {
    throw;
  } catch (const std::exception &error) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        std::string("Supply continuity check failed: ") + error.what());
  }

  if (!runtime.validatorSetHistory().hasSet(block.index())) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::FINALIZATION_FAILED,
        "Validator set history is missing for the finalized block height.");
  }

  const core::ValidatorRegistry &finalizingValidatorSet =
      runtime.validatorSetHistory().setAt(block.index());

  enterStage("FINALIZATION");
  const consensus::BlockFinalizationResult finalization =
      consensus::BlockFinalizer::finalizeBlock(
          runtime.mutableBlockchain(), block, certificate,
          finalizingValidatorSet, runtime.mutableFinalizationRegistry(),
          cryptoContext.policy(), cryptoContext.signatureProvider(),
          finalizedAt);

  if (!finalization.finalized()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::FINALIZATION_FAILED,
        finalization.duplicate() ? "Certified block was already finalized."
                                 : finalization.reason());
  }

  // A certified block commits to a post-state root; it is never absent here.
  if (!transitionValidation.stateRoot().has_value()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        "Certified block state transition produced no state root.");
  }

  enterStage("POST_QUORUM");
  std::vector<crypto::Hash256> finalizedTransactionIds;
  for (const core::LedgerRecord &record : block.records()) {
    const std::optional<crypto::Hash256> transactionId =
        record.sourceTransactionId();
    if (transactionId.has_value()) {
      finalizedTransactionIds.push_back(*transactionId);
    }
  }

  RuntimeBlockPipelineResult finalResult =
      RuntimeBlockPipelineResult::finalized(
          block, certificate, finalization.record(), finalizedTransactionIds,
          *transitionValidation.stateRoot(), transitionValidation.totalFee(),
          rewardDistributions, lockedStakePositions, securityScoreRecords,
          securityCheckpoints, validatorRiskAssessments,
          validatorContainmentDecisions, validatorNetworkPolicies,
          monetaryFirewallAudit, genesisTreasurySnapshot,
          protectionRewardBudget, protectionRewardGrants, protectionWorkRecords,
          protectionRewardSummary, protectionRewardSettlements,
          inflationEpochSnapshot, mintAuthorizationRecord,
          supplyExpansionRecord, feeEconomicBalance, feeBurnRecord,
          treasuryFeeRecord, slashingEvidenceRecords,
          slashingPreparationRecords, slashingEvidenceSummary,
          cryptographicSlashingEvidenceRecords, stakePenaltyRecords,
          cryptographicSlashingSummary, governancePolicySnapshot,
          governanceActionGuards, governanceSummary,
          monetaryValidationResult.supplyDelta(), treasuryExecutionEvidence);

  try {
    runtime.mutableSupplyState().applyFinalizedDelta(
        monetaryValidationResult.supplyDelta());
    if (executionTracker->supply != runtime.supplyState().latestSupply()) {
      throw std::logic_error(
          "Canonical transaction execution and monetary supply diverged.");
    }
    runtime.mutableGovernanceExecutor() = executionTracker->governance;
    runtime.mutableValidatorRegistry() = executionTracker->validators;
    runtime.mutableValidatorPenaltyLedger() = executionTracker->penaltyLedger;
    runtime.mutableStakingRegistry() = executionTracker->staking;
    runtime.mutableMonetaryLots() = executionTracker->lots;
    runtime.mutableBurnRecords() = executionTracker->burns;
    runtime.setEncodedState(executionTracker->encoded);
    runtime.appendFinalizedParticipation(block, finalizingValidatorSet, finalization.record());
    if (runtime.m_epoch && runtime.persistentChainStore()) {
      const auto params = config::HistoryParameters::forNetwork(
          runtime.config().genesisConfig().networkParameters().networkName());
      if (params.isCheckpointHeight(block.index()) || ValidatorSetSchedule::isBoundary(block.index()))
        runtime.m_stagedEpochs.insert_or_assign(block.index(), runtime.m_epoch);
    }

    enterStage("SLASHING_AUDIT");
    const FinalizedSlashingEvidenceAuditResult slashingAudit =
        FinalizedSlashingEvidenceAudit::auditBlockEffects(
            block, runtime.validatorPenaltyLedger(),
            runtime.validatorRegistry(), runtime.stakingRegistry());
    if (!slashingAudit.passed()) {
      throw std::logic_error("Finalized slashing evidence audit failed: " +
                             slashingAudit.reason());
    }

    enterStage("POST_STATE");
    removeFinalizedTransactionsFromMempool(runtime, finalizedTransactionIds);
    runtime.mutableMempool().reprice(runtime.effectiveMinimumFeeRawUnits(), runtime.nextBaseFeePerUnit());
    runtime.setCachedAccountStateAtTip(transitionValidation.accountState());

    finalResult.m_receiptsRoot = transitionValidation.receiptsRoot();

    runtime.mutableStatePruner().recordStateRoot(block.index(),
                                                 finalResult.postStateRoot());
    runtime.mutableStatePruner().pruneHistory(block.index());

    if (ValidatorSetSchedule::isBoundary(block.index())) {
      const std::int64_t boundaryTimestamp = block.timestamp();
      try {
        const FastSyncSnapshot epochSnapshot =
            FastSyncSnapshot::fromRuntime(runtime, boundaryTimestamp);
        finalResult.m_snapshotDigest = epochSnapshot.digest();
      } catch (...) {
        // The canonical state remains valid without this derived cache.
      }
    }

    constexpr std::uint64_t nextRound = 1;
    const std::uint64_t nextHeight = runtime.blockchain().nextHeight();
    if (!ValidatorSetSchedule::recordNext(
            block.index(), runtime.validatorRegistry(),
            runtime.mutableValidatorSetHistory(), &runtime.stakingRegistry())) {
      throw std::logic_error(
          "Validator set history conflicts at the next consensus height.");
    }
    const std::string nextProposer =
        consensus::ProposerSchedule::selectProposer(
            runtime.validatorSetHistory().setAt(nextHeight),
            runtime.config().genesisConfig().networkParameters().chainId(),
            nextHeight, nextRound);
    runtime.mutableConsensusRoundManager().advanceToHeight(
        nextHeight, nextRound, nextProposer, finalizedAt + 1,
        runtime.config()
            .genesisConfig()
            .networkParameters()
            .targetBlockTimeSeconds());
  } catch (const std::system_error &) {
    throw;
  } catch (const std::exception &error) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::STATE_TRANSITION_FAILED,
        std::string("Canonical post-quorum commit failed: ") + error.what());
  }

  return finalResult;
}

RuntimeBlockPipelineResult
RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
    NodeRuntime &runtime, const RuntimeBlockPipelineConfig &config,
    const crypto::Signer &localValidatorSigner,
    const NodeDataDirectoryConfig *directoryConfig) {
  if (!config.isValid()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_CONFIG,
        "Runtime block pipeline config is invalid.");
  }

  if (!runtime.isValid()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_RUNTIME,
        "Node runtime is invalid.");
  }

  if (runtime.config().genesisConfig().networkParameters().networkClass() !=
      config::NetworkClass::DEVELOPMENT_LOCAL) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_CONFIG,
        "Local block production/finalization helper is restricted to "
        "DEVELOPMENT_LOCAL networks. "
        "Staging and production networks must finalize through distributed "
        "PREVOTE/PRECOMMIT consensus.");
  }

  const consensus::ConsensusRoundState activeRound =
      runtime.consensusRoundManager().currentState();

  if (config.consensusRound() != activeRound.round()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED,
        "Consensus round mismatch: pipeline requested round " +
            std::to_string(config.consensusRound()) +
            " but runtime is at round " + std::to_string(activeRound.round()) +
            ".");
  }

  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(
          runtime.config().genesisConfig().networkParameters().networkName());

  if (!cryptoContext.isValid()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::INVALID_CONFIG,
        "Protocol crypto context is invalid for network '" +
            runtime.config().genesisConfig().networkParameters().networkName() +
            "': " + cryptoContext.rejectionReason());
  }

  const consensus::BlockCandidateResult production =
      consensus::BlockProductionPhase::produce(runtime, config);

  if (!production.produced()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::BLOCK_PRODUCTION_FAILED,
        production.reason());
  }

  const auto &candidateBlock = production.block();

  if (candidateBlock.index() != activeRound.height()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED,
        "Candidate block height " + std::to_string(candidateBlock.index()) +
            " does not match active consensus height " +
            std::to_string(activeRound.height()) + ".");
  }

  // Production already executed the complete block and the monetary gate.
  // Sign exactly those bytes. Each signer entry checks the immutable target
  // against the current parent before requesting a signature.
  std::vector<consensus::ValidatorVoteRecord> votes;

  try {
    if (directoryConfig) {
      votes.push_back(consensus::signLocalFinalityVote(
          runtime, *directoryConfig, candidateBlock, config.timestamp() + 1,
          localValidatorSigner));
    } else {
      votes = buildLocalnetPrecommitVotes(
          runtime, candidateBlock, activeRound.round(), config.timestamp() + 1,
          localValidatorSigner);
    }
  } catch (const std::exception &error) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED, error.what());
  }

  if (votes.empty()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::NOT_ENOUGH_VALIDATORS,
        "No active validators are available to vote.");
  }

  for (const consensus::ValidatorVoteRecord &vote : votes) {
    const consensus::VoteCollectResult collected =
        runtime.submitConsensusVote(vote);

    if (directoryConfig && collected.status() == consensus::VoteCollectStatus::REJECTED_REPLAY) {
      // A fully rolled back publication may retry the exact durable vote.
      const auto existing = runtime.consensusRoundManager().voteCollector().votePool()
          .votesForBlock(vote.blockIndex(), vote.blockHash(), vote.round());
      if (std::any_of(existing.begin(), existing.end(), [&](const auto &prior) {
            return prior.encode() == vote.encode();
          })) continue;
    }
    if (!collected.accepted()) {
      return RuntimeBlockPipelineResult::rejected(
          RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED,
          "Consensus vote rejected by active round manager: " +
              consensus::voteCollectStatusToString(collected.status()) + ": " +
              collected.reason());
    }
  }

  const consensus::QuorumCertificateBuildResult certificate =
      consensus::QuorumCertificateBuilder::buildFromVotes(
          candidateBlock.index(), candidateBlock.hash(),
          candidateBlock.previousHash(), activeRound.round(), votes,
          runtime.validatorSetHistory().setAt(candidateBlock.index()),
          cryptoContext.policy(), cryptoContext.signatureProvider(),
          runtime.config()
              .genesisConfig()
              .networkParameters()
              .quorumThresholdNumerator(),
          runtime.config()
              .genesisConfig()
              .networkParameters()
              .quorumThresholdDenominator());

  if (!certificate.certified()) {
    return RuntimeBlockPipelineResult::rejected(
        RuntimeBlockPipelineStatus::QUORUM_BUILD_FAILED, certificate.reason());
  }

  return commitCertifiedBlock(runtime, candidateBlock,
                              certificate.certificate(), config.timestamp() + 2,
                              directoryConfig);
}

std::vector<consensus::ValidatorVoteRecord>
RuntimeBlockPipeline::buildLocalnetPrecommitVotes(
    const NodeRuntime &runtime, const core::Block &block,
    std::uint64_t consensusRound, std::int64_t timestamp,
    const crypto::Signer &localValidatorSigner) {
  std::vector<consensus::ValidatorVoteRecord> votes;

  if (!runtime.validatorSetHistory().hasSet(block.index())) {
    throw std::runtime_error(
        "Validator set history is missing for vote height.");
  }

  std::optional<storage::HistoryWriteLock> lock;
  if (const auto dir = CertifiedBlockAlarm::directoryFor(runtime)) {
    lock.emplace(dir->rootPath());
    CertifiedBlockAlarm::requireStagedParent(*dir, runtime);
  }
  consensus::requireSignableBlock(runtime, block);
  votes.push_back(consensus::ValidatorVoteBuilder::buildPrecommit(
      runtime.validatorSetHistory().setAt(block.index()), block, consensusRound,
      timestamp, localValidatorSigner));

  return votes;
}

void RuntimeBlockPipeline::removeFinalizedTransactionsFromMempool(
    NodeRuntime &runtime, const std::vector<crypto::Hash256> &transactionIds) {
  auto &pool = runtime.mutableMempool();
  if (pool.empty()) return;
  std::size_t matched = 0;
  for (const auto &id : transactionIds) {
    if (pool.removeTransaction(id)) ++matched;
  }
  if (pool.empty() || matched == transactionIds.size()) return;

  // A peer may finalize a different payment at a locally queued nonce.
  // In-memory finalization has no journal to remove those conflicts.
  // Keep later nonces only up to the first spend of displaced change.
  for (const auto &record : runtime.blockchain().latestBlock().records()) {
    if (!record.sourceTransactionId()) continue;
    const auto tx = core::Transaction::decode(record.payload());
    pool.removeConflicting(tx.fromAddress(), tx.nonce());
    if (pool.empty()) break;
  }
}

} // namespace nodo::node
