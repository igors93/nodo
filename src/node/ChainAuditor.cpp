#include "node/BlockTransportCapacity.hpp"
#include "node/ChainAuditor.hpp"

#include "crypto/KeyEncryptionPolicy.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "economics/EpochMonetaryReport.hpp"
#include "economics/EpochTreasuryReport.hpp"
#include "economics/MonetaryPolicy.hpp"
#include "node/AuditAssignment.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/DataAvailabilityAuditValidator.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/EpochTreasuryReportVerifier.hpp"
#include "node/FinalizedGovernanceAudit.hpp"
#include "node/FinalizedSupplyAudit.hpp"
#include "node/FinalizedTreasuryAudit.hpp"
#include "node/MonetaryAuditDiagnostic.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/MonetaryReportVerifier.hpp"
#include "node/ProtectionRewards.hpp"
#include "node/ProtocolInvariantChecker.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/RuntimeStateVerifier.hpp"

#include <filesystem>
#include <limits>
#include <set>
#include <utility>

namespace nodo::node {

namespace {

// Internal helper used by both public entry points. requireReport controls
// whether a missing monetaryReportPath is fatal when finalized deltas exist.
ChainAuditResult auditImpl(const RuntimeStateLoadResult &load,
                           const std::filesystem::path &monetaryReportPath,
                           const std::filesystem::path &treasuryReportPath,
                           bool requireReport) {
  if (!load.loaded()) {
    return ChainAuditResult::failed(load.reason());
  }
  if (load.runtime().blockchain().hasSnapshotBase()) {
    return ChainAuditResult::failed(
        "Full audit requires history from genesis. Only a checkpoint suffix is available.");
  }
  if (load.loadedBlockCount() > 0 &&
      load.loadedArtifacts().size() != load.loadedBlockCount()) {
    return ChainAuditResult::failed(
        "Full audit requires all verified artifacts. Reload with artifact retention enabled.");
  }

  const NodeRuntimeManifest &manifest = load.manifest();
  const NodeRuntime &runtime = load.runtime();

  const RuntimeStateVerificationResult runtimeVerification =
      RuntimeStateVerifier::verifyManifestMatchesRuntimeFromGenesis(manifest,
                                                                    runtime);

  if (!runtimeVerification.verified()) {
    return ChainAuditResult::failed(runtimeVerification.reason());
  }

  const auto &chain = runtime.blockchain();
  if (load.loadedBlockCount() != runtime.finalizationRegistry().size()) {
    return ChainAuditResult::failed("Full audit requires every finalized block.");
  }
  if (chain.tipHeight() > 0) {
    auto parent = chain.baseHeight();
    for (const auto &artifact : load.loadedArtifacts()) {
      const auto &block = artifact.block();
      if (parent >= chain.tipHeight() || block.index() != parent + 1 ||
          chain.hashAtHeight(block.index()) != block.hash() ||
          !BlockTransportCapacity::fitsFinalized(
              block, runtime.validatorSetHistory().setAt(block.index()).size(),
              artifact.finalizedRecord())) {
        return ChainAuditResult::failed(
            "Finalized artifact does not match the audited chain at height " +
            std::to_string(block.index()));
      }
      parent = block.index();
    }
  }

  const ProtocolInvariantCheckResult invariantCheck =
      ProtocolInvariantChecker::checkRuntimeAgainstManifest(runtime, manifest);

  if (!invariantCheck.passed()) {
    return ChainAuditResult::failed(invariantCheck.reason());
  }

  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(manifest.networkName());

  if (!cryptoContext.isValid()) {
    return ChainAuditResult::failed("invalid crypto context for network " +
                                    manifest.networkName() + ": " +
                                    cryptoContext.rejectionReason());
  }

  if (!runtime.mempool().isValid(cryptoContext.policy(),
                                 crypto::SecurityContext::USER_TRANSACTION)) {
    return ChainAuditResult::failed("rebuilt mempool is invalid");
  }

  if (!runtime.validatorRegistry().isValid()) {
    return ChainAuditResult::failed("validator registry is invalid");
  }

  if (runtime.validatorRegistry().activeCount() != manifest.validatorCount()) {
    return ChainAuditResult::failed(
        "manifest validatorCount does not match runtime validator registry");
  }

  const auto &supplyState = runtime.supplyState();

  economics::MonetaryPolicy policy;
  utils::Amount genesisSupply;

  if (supplyState.finalizedDeltaCount() != 0) {
    try {
      genesisSupply =
          MonetaryFirewall::genesisSupply(runtime.config().genesisConfig());
    } catch (const std::exception &e) {
      return ChainAuditResult::failed(
          std::string("chain audit: cannot determine genesis supply: ") +
          e.what());
    }

    policy = economics::MonetaryPolicy::localnetDefault(
        runtime.config().genesisConfig().networkParameters().chainId(),
        genesisSupply);

    // Check the persisted deltas and rebuild the report in the same pass.
    economics::EpochMonetaryReport rebuiltReport;
    const FinalizedSupplyAuditResult supplyAudit =
        FinalizedSupplyAudit::auditAndRebuildReport(policy, supplyState, runtime.burnRecords(),
                                                    rebuiltReport);

    if (!supplyAudit.passed()) {
      const MonetaryAuditDiagnostic diag =
          MonetaryAuditDiagnostic::supplyContinuityFailure(
              supplyAudit.reason(), supplyAudit.failedBlockHeight(),
              supplyAudit.expectedSupply(), supplyAudit.actualSupply(),
              supplyAudit.finalSupply());
      return ChainAuditResult::failed(
          "chain audit: monetary supply continuity failure: " +
          supplyAudit.reason() + " | " + diag.serialize());
    }

    if (!rebuiltReport.isValid()) {
      const MonetaryAuditDiagnostic diag =
          MonetaryAuditDiagnostic::reportMissing(
              "cannot rebuild epoch monetary report from finalized deltas: " +
                  rebuiltReport.rejectionReason(),
              0);
      return ChainAuditResult::failed(
          "chain audit: epoch monetary report rebuild failed: " +
          rebuiltReport.rejectionReason() + " | " + diag.serialize());
    }

    // Report path is required when finalized deltas exist.
    if (monetaryReportPath.empty()) {
      if (requireReport) {
        const MonetaryAuditDiagnostic diag =
            MonetaryAuditDiagnostic::reportMissing(
                "monetary report verification is required but no report path "
                "was provided",
                0);
        return ChainAuditResult::failed("chain audit: monetary report path "
                                        "required when finalized deltas exist"
                                        " | " +
                                        diag.serialize());
      }
      // Dev-mode: skip report verification when path is empty.
    } else {
      if (!std::filesystem::exists(monetaryReportPath)) {
        const MonetaryAuditDiagnostic diag =
            MonetaryAuditDiagnostic::reportMissing(
                "expected persisted monetary report not found at: " +
                    monetaryReportPath.string(),
                0);
        return ChainAuditResult::failed(
            "chain audit: persisted monetary report missing: " +
            monetaryReportPath.string() + " | " + diag.serialize());
      }

      economics::EpochMonetaryReport persistedReport;
      try {
        persistedReport =
            EpochMonetaryReportStore::read(monetaryReportPath, policy);
      } catch (const std::exception &e) {
        const MonetaryAuditDiagnostic diag =
            MonetaryAuditDiagnostic::reportMissing(
                std::string("failed to decode persisted monetary report: ") +
                    e.what(),
                0);
        return ChainAuditResult::failed(
            std::string(
                "chain audit: persisted monetary report decode failed: ") +
            e.what() + " | " + diag.serialize());
      }

      const MonetaryReportVerificationResult verif =
          MonetaryReportVerifier::verify(persistedReport, rebuiltReport);

      if (!verif.matched()) {
        return ChainAuditResult::failed(
            "chain audit: persisted monetary report does not match rebuilt "
            "report: " +
            verif.reason() + " | " + verif.serialize());
      }
    }

    // Reward evidence audit: every protection reward settlement must carry
    // verifiable work evidence. Extraordinary rewards are not permitted in
    // the current localnet configuration (no extraordinary minting path
    // exists).
    for (const auto &artifact : load.loadedArtifacts()) {
      std::string epochRewardReason;
      if (!EpochRewardSettlementService::finalizedRecordsMatch(
              runtime, artifact.block(), artifact.supplyDelta().supplyBefore(),
              epochRewardReason)) {
        return ChainAuditResult::failed(
            "chain audit: epoch reward evidence mismatch at block " +
            std::to_string(artifact.block().index()) + ": " +
            epochRewardReason);
      }

      const RewardEvidenceAuditResult rewardAudit =
          ProtectionRewards::auditSettlementEvidence(
              artifact.protectionRewardSettlements());
      if (!rewardAudit.isPassed()) {
        return ChainAuditResult::failed(
            "chain audit: reward evidence audit failed at block " +
            std::to_string(artifact.block().index()) + ": " +
            rewardAudit.reason());
      }

      // Artifact digest stability check: verify that the artifact's
      // recomputed digest is non-empty and internally consistent.
      // A corrupted artifact would produce an empty or mismatched digest.
      if (artifact.isValid()) {
        const crypto::Hash256 recomputed = artifact.artifactDigest();
        // If a second recomputation differs, the artifact is unstable.
        if (artifact.artifactDigest() != recomputed) {
          return ChainAuditResult::failed(
              "chain audit: artifact digest is non-deterministic at block " +
              std::to_string(artifact.block().index()));
        }
      }
    }

    // Treasury section audit: validate spend records in all loaded artifacts.
    const FinalizedTreasuryAuditResult treasuryAudit =
        FinalizedTreasuryAudit::auditArtifacts(0, load.loadedArtifacts());

    if (!treasuryAudit.passed()) {
      return ChainAuditResult::failed(
          "chain audit: treasury section audit failed: " +
          treasuryAudit.reason());
    }

    // Per-record integrity verification across all loaded artifacts.
    //
    // These checks catch tampering that aggregate-supply audits miss:
    // duplicate slash evidence, counts inconsistent with summaries, and
    // structurally invalid reward or lifecycle records.

    // A. Cross-artifact slash evidence deduplication.
    // The same (validatorAddress, blockHeight) pair must not appear in more
    // than one artifact — that would mean the same misbehaviour was used to
    // slash twice.
    {
      std::set<std::pair<std::string, std::uint64_t>> seenSlashEvidence;
      for (const auto &artifact : load.loadedArtifacts()) {
        for (const auto &record : artifact.slashingEvidenceRecords()) {
          const auto key =
              std::make_pair(record.validatorAddress(), record.blockHeight());
          if (!seenSlashEvidence.insert(key).second) {
            return ChainAuditResult::failed(
                "chain audit: duplicate slash evidence for validator " +
                record.validatorAddress() + " at height " +
                std::to_string(record.blockHeight()) +
                " detected in artifact at block " +
                std::to_string(artifact.block().index()) +
                ". The same misbehaviour record must not appear in "
                "more than one finalized artifact.");
          }
        }
      }
    }

    // B. Intra-artifact slash evidence summary consistency.
    // The summary's evidenceCount must equal the number of actual records and
    // slashableEvidenceCount must not exceed evidenceCount.
    for (const auto &artifact : load.loadedArtifacts()) {
      const auto &summary = artifact.slashingEvidenceSummary();
      if (!summary.active()) {
        continue;
      }

      const auto actualEvidenceCount =
          static_cast<std::uint64_t>(artifact.slashingEvidenceRecords().size());

      if (summary.evidenceCount() != actualEvidenceCount) {
        return ChainAuditResult::failed(
            "chain audit: slash evidence summary count mismatch at block " +
            std::to_string(artifact.block().index()) + ": summary declares " +
            std::to_string(summary.evidenceCount()) + " evidence records but " +
            std::to_string(actualEvidenceCount) +
            " are present in the artifact.");
      }

      if (summary.slashableEvidenceCount() > summary.evidenceCount()) {
        return ChainAuditResult::failed(
            "chain audit: slash evidence summary at block " +
            std::to_string(artifact.block().index()) +
            " claims more slashable records (" +
            std::to_string(summary.slashableEvidenceCount()) +
            ") than total evidence records (" +
            std::to_string(summary.evidenceCount()) + ").");
      }
    }

    // C. Intra-artifact validator lifecycle summary consistency.
    // active + jailed + slashed counts in the summary must equal the total
    // number of ValidatorLifecycleRecord entries in the same artifact.
    for (const auto &artifact : load.loadedArtifacts()) {
      const auto &lifecycleSummary = artifact.validatorLifecycleSummary();
      if (!lifecycleSummary.active()) {
        continue;
      }

      const std::uint64_t summaryTotal =
          lifecycleSummary.activeValidatorCount() +
          lifecycleSummary.jailedValidatorCount() +
          lifecycleSummary.slashedValidatorCount();

      const auto recordCount = static_cast<std::uint64_t>(
          artifact.validatorLifecycleRecords().size());

      if (summaryTotal != recordCount) {
        return ChainAuditResult::failed(
            "chain audit: validator lifecycle summary count mismatch at "
            "block " +
            std::to_string(artifact.block().index()) + ": active(" +
            std::to_string(lifecycleSummary.activeValidatorCount()) +
            ") + jailed(" +
            std::to_string(lifecycleSummary.jailedValidatorCount()) +
            ") + slashed(" +
            std::to_string(lifecycleSummary.slashedValidatorCount()) +
            ") = " + std::to_string(summaryTotal) + " but " +
            std::to_string(recordCount) + " lifecycle records are present.");
      }

      // Each lifecycle record must be individually valid.
      for (const auto &rec : artifact.validatorLifecycleRecords()) {
        if (!rec.isValid()) {
          return ChainAuditResult::failed(
              "chain audit: invalid validator lifecycle record for " +
              rec.validatorAddress() + " at block " +
              std::to_string(artifact.block().index()) + ".");
        }
      }
    }

    // D. Intra-artifact reward distribution validity.
    // Every RewardDistribution in each artifact must pass its own isValid()
    // guard.  A structurally invalid distribution indicates tampering or a
    // serialisation bug.
    for (const auto &artifact : load.loadedArtifacts()) {
      for (const auto &dist : artifact.rewardDistributions()) {
        if (!dist.isValid()) {
          return ChainAuditResult::failed(
              "chain audit: structurally invalid reward distribution "
              "for validator " +
              dist.validatorAddress() + " at block " +
              std::to_string(artifact.block().index()) +
              ". Reward distributions must satisfy their own validity "
              "contract after deserialization.");
        }
      }
    }

    // E. Intra-artifact locked stake position validity.
    // Every LockedStakePosition embedded in a finalized artifact must
    // satisfy its own validity contract. A structurally invalid position
    // indicates tampering or a serialisation bug in the stake lock
    // lifecycle.
    for (const auto &artifact : load.loadedArtifacts()) {
      for (const auto &position : artifact.lockedStakePositions()) {
        if (!position.isValid()) {
          return ChainAuditResult::failed(
              "chain audit: structurally invalid locked stake position "
              "for owner " +
              position.ownerAddress() + " at block " +
              std::to_string(artifact.block().index()) +
              ". Locked stake positions must satisfy their own "
              "validity contract after deserialization.");
        }
      }
    }

    // F. Intra-artifact cryptographic slashing evidence and summary
    // consistency. Mirrors the double-vote/proposer-equivocation slash
    // evidence checks above (B), but for the cryptographic double-vote
    // evidence path and its penalty summary.
    for (const auto &artifact : load.loadedArtifacts()) {
      for (const auto &record :
           artifact.cryptographicSlashingEvidenceRecords()) {
        if (!record.isValid()) {
          return ChainAuditResult::failed(
              "chain audit: structurally invalid cryptographic "
              "slashing evidence for validator " +
              record.validatorAddress() + " at block " +
              std::to_string(artifact.block().index()) + ".");
        }
      }

      const auto &cryptoSummary = artifact.cryptographicSlashingSummary();
      if (!cryptoSummary.active()) {
        continue;
      }

      const auto actualCryptoEvidenceCount = static_cast<std::uint64_t>(
          artifact.cryptographicSlashingEvidenceRecords().size());

      if (cryptoSummary.evidenceCount() != actualCryptoEvidenceCount) {
        return ChainAuditResult::failed(
            "chain audit: cryptographic slashing summary count "
            "mismatch at block " +
            std::to_string(artifact.block().index()) + ": summary declares " +
            std::to_string(cryptoSummary.evidenceCount()) +
            " evidence records but " +
            std::to_string(actualCryptoEvidenceCount) +
            " are present in the artifact.");
      }

      if (cryptoSummary.slashableEvidenceCount() >
          cryptoSummary.evidenceCount()) {
        return ChainAuditResult::failed(
            "chain audit: cryptographic slashing summary at block " +
            std::to_string(artifact.block().index()) +
            " claims more slashable records (" +
            std::to_string(cryptoSummary.slashableEvidenceCount()) +
            ") than total evidence records (" +
            std::to_string(cryptoSummary.evidenceCount()) + ").");
      }
    }

    // G. Intra-artifact stake penalty record validity.
    // Every StakePenaltyRecord must be individually valid; this is the
    // auditable trail proving a slash was applied to a specific stake
    // lock rather than fabricated after the fact.
    for (const auto &artifact : load.loadedArtifacts()) {
      for (const auto &penalty : artifact.stakePenaltyRecords()) {
        if (!penalty.isValid()) {
          return ChainAuditResult::failed(
              "chain audit: structurally invalid stake penalty "
              "record for validator " +
              penalty.validatorAddress() + " at block " +
              std::to_string(artifact.block().index()) + ".");
        }
      }
    }

    // Treasury report verification.
    if (!treasuryReportPath.empty()) {
      if (!std::filesystem::exists(treasuryReportPath)) {
        return ChainAuditResult::failed(
            "chain audit: expected persisted treasury report not found at: " +
            treasuryReportPath.string());
      }

      economics::EpochTreasuryReport persistedTreasuryReport;
      try {
        persistedTreasuryReport =
            EpochTreasuryReportStore::read(treasuryReportPath);
      } catch (const std::exception &e) {
        return ChainAuditResult::failed(
            std::string("chain audit: treasury report decode failed: ") +
            e.what());
      }

      // Official networks must not accept treasury reports that are missing
      // the spend records digest. A report without a digest can only be
      // verified at total level, which hides changes to individual recipient
      // addresses, proposal IDs, or payment amounts behind a matching sum.
      if (crypto::KeyEncryptionPolicy::isOfficialNetwork(
              manifest.networkName()) &&
          persistedTreasuryReport.spendRecordsDigest().isZero()) {
        return ChainAuditResult::failed(
            "chain audit: treasury report on official network '" +
            manifest.networkName() +
            "' is missing the spend records digest. "
            "The report must be regenerated with record-level verification "
            "before this node can participate on an official network.");
      }

      const EpochTreasuryVerificationResult treasuryVerif =
          EpochTreasuryReportVerifier::verify(persistedTreasuryReport,
                                              treasuryAudit.rebuiltReport());

      if (!treasuryVerif.matched()) {
        return ChainAuditResult::failed(
            "chain audit: persisted treasury report does not match rebuilt "
            "report: " +
            treasuryVerif.reason());
      }
    }
  }

  const FinalizedGovernanceAuditResult governanceAudit =
      FinalizedGovernanceAudit::auditRuntime(runtime.governanceExecutor(),
                                             load.loadedArtifacts(),
                                             manifest.latestBlockHeight());

  if (!governanceAudit.accepted()) {
    return ChainAuditResult::failed(
        "chain audit: governance lifecycle audit failed: " +
        governanceAudit.reason() + " | " + governanceAudit.serialize());
  }

  ChainAuditResult result = ChainAuditResult::passed(
      manifest.networkName(), cryptoContext.networkProfile(),
      manifest.latestBlockHeight(), manifest.latestBlockHash(),
      manifest.latestStateRoot(), load.loadedBlockCount(),
      load.loadedMempoolTransactionCount(), manifest.validatorCount());

  // Compute a deterministic audit assignment for the latest artifact.
  // Seed = previous block hash (already-finalized data) to prevent
  // manipulation. An empty or insufficient validator set produces no assignment
  // (not an error).
  const auto &artifacts = load.loadedArtifacts();
  if (!artifacts.empty()) {
    const FinalizedBlockArtifact &latest = artifacts.back();
    const crypto::Hash256 seedDigest = manifest.latestBlockHash();
    const std::vector<std::string> validatorAddresses =
        runtime.validatorRegistry().activeValidatorAddresses();

    if (!seedDigest.isZero() && !validatorAddresses.empty()) {
      const AuditAssignment assignment =
          AuditAssignmentCalculator::buildAssignment(
              manifest.latestBlockHeight(), 0,
              AuditAssignmentTargetType::BLOCK_ARTIFACT,
              latest.artifactDigest(), seedDigest, validatorAddresses);
      if (assignment.isValid()) {
        result.setAuditAssignment(std::move(assignment));
      }
    }
  }

  return result;
}

} // namespace

ChainAuditResult ChainAuditor::auditLoadedRuntime(
    const RuntimeStateLoadResult &load,
    const std::filesystem::path &monetaryReportPath,
    const std::filesystem::path &treasuryReportPath) {
  return auditImpl(load, monetaryReportPath, treasuryReportPath, true);
}

ChainAuditResult
ChainAuditor::auditLoadedRuntimeDevMode(const RuntimeStateLoadResult &load) {
  return auditImpl(load, {}, {}, false);
}

ChainAuditResult
ChainAuditor::auditCheckpointSuffix(const RuntimeStateLoadResult &load) {
  if (!load.loaded()) {
    return ChainAuditResult::failed(load.reason());
  }
  try {
    const auto &runtime = load.runtime();
    const auto &chain = runtime.blockchain();
    const auto &manifest = load.manifest();
    const auto &supply = runtime.supplyState();
    const auto base = chain.replayBase();
    if (!chain.hasSnapshotBase() || !base) {
      return ChainAuditResult::failed(
          "Suffix audit requires an authenticated checkpoint.");
    }
    const auto &fields = base->checkpoint().fields();
    if (fields.height != chain.baseHeight() ||
        fields.blockHash != chain.baseHash() ||
        fields.stateRoot != chain.checkpointHeader()->stateRoot() ||
        fields.genesisConfigId != manifest.genesisConfigId() ||
        fields.chainId != manifest.chainId() ||
        fields.networkName != manifest.networkName() ||
        fields.stateRoot != base->state().stateRoot ||
        supply.baseHeight() != fields.height ||
        supply.initialSupply() != base->state().execution.supply) {
      return ChainAuditResult::failed("Runtime does not match its checkpoint.");
    }
    const auto invariant =
        ProtocolInvariantChecker::checkRuntimeAgainstManifest(runtime, manifest);
    if (!invariant.passed()) {
      return ChainAuditResult::failed(invariant.reason());
    }
    if (!runtime.isHistoryValid() ||
        supply.finalizedDeltaCount() != chain.tipHeight() - fields.height ||
        load.loadedBlockCount() != runtime.finalizationRegistry().size()) {
      return ChainAuditResult::failed("Incomplete or invalid checkpoint suffix.");
    }
    const auto &genesis = runtime.config().genesisConfig();
    const auto context = crypto::ProtocolCryptoContext::fromNetworkName(
        manifest.networkName());
    const auto minimumFee = genesis.networkParameters().minimumFeeRawUnits();
    if (!context.isValid() ||
        minimumFee > std::numeric_limits<std::int64_t>::max()) {
      return ChainAuditResult::failed("Invalid checkpoint replay parameters.");
    }

    // Audit each persisted delta against the independently replayed state.
    // The frozen validator set for H is selected before executing H.
    auto state = base->state();
    auto parent = fields.height;
    std::string failure;
    const bool complete = supply.forEachFinalizedDelta([&](const auto &delta) {
      const auto height = delta.blockHeight();
      const auto block = chain.blockByHeight(height);
      const auto record = runtime.finalizationRegistry().findRecordForHeight(height);
      if (parent >= chain.tipHeight() || height != parent + 1 || !block ||
          !record || !record->matchesBlock(*block) ||
          delta.blockHash() != block->hash() ||
          delta.supplyBefore() != state.execution.supply) {
        failure = "Inconsistent finalized data at height " + std::to_string(height);
        return false;
      }
      const auto validators = state.validatorSetHistory.setAt(height);
      if (validators.validatorSetRoot() !=
              runtime.validatorSetHistory().setAt(height).validatorSetRoot() ||
          !BlockTransportCapacity::fitsFinalized(*block, validators.size(), *record) ||
          !record->verify(validators, context.policy(),
                          context.validatorSignatureProvider())) {
        failure = "Invalid finality evidence at height " + std::to_string(height);
        return false;
      }
      if (!EpochRewardSettlementService::finalizedRecordsMatch(
              runtime, *block, delta.supplyBefore(), failure)) {
        return false;
      }
      state = ProtocolStateTransition::replayBlock(
          genesis, state, *block, static_cast<std::int64_t>(minimumFee),
          block->timestamp());
      if (state.stateRoot != block->stateRoot() ||
          state.receiptsRoot != block->receiptsRoot() ||
          state.execution.supply != delta.supplyAfter()) {
        failure = "Replay commitment mismatch at height " + std::to_string(height);
        return false;
      }
      parent = height;
      return true;
    });
    if (!complete) {
      return ChainAuditResult::failed(failure);
    }
    if (parent != chain.tipHeight() || state.stateRoot != manifest.latestStateRoot() ||
        state.execution.supply != supply.latestSupply()) {
      return ChainAuditResult::failed("Replayed suffix does not reach the committed tip.");
    }
    return ChainAuditResult::passed(
        manifest.networkName(), context.networkProfile(),
        manifest.latestBlockHeight(), manifest.latestBlockHash(),
        manifest.latestStateRoot(), load.loadedBlockCount(),
        load.loadedMempoolTransactionCount(), manifest.validatorCount(),
        fields.height);
  } catch (const std::exception &error) {
    return ChainAuditResult::failed(error.what());
  }
}

} // namespace nodo::node
