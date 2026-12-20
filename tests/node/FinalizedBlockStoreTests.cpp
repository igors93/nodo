#include "../common/HashTestSupport.hpp"
#include "node/FinalizationJournal.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/FinalizedArtifactSchema.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "config/NetworkParameters.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionBuilder.hpp"
#include "core/TransactionType.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/Signer.hpp"
#include "crypto/SignatureBundle.hpp"
#include "node/NodeRuntime.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "storage/AtomicFile.hpp"
#include "utils/Amount.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sstream>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisAccountConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::core::Transaction;
using nodo::core::TransactionType;
using nodo::crypto::CryptoAlgorithm;
using nodo::crypto::CryptoPolicy;
using nodo::crypto::KeyPair;
using nodo::crypto::Bls12381SignatureProvider;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::PrivateKey;
using nodo::crypto::PublicKey;
using nodo::crypto::SecurityContext;
using nodo::crypto::Signer;
using nodo::crypto::SignatureBundle;
using nodo::node::FinalizedBlockStore;
using nodo::node::FinalizedArtifactSchema;
using nodo::node::FinalizedBlockArtifactCodec;
using nodo::node::NodeDataDirectory;
using nodo::node::NodeDataDirectoryConfig;
using nodo::node::NodeRuntime;
using nodo::node::NodeRuntimeConfig;
using nodo::node::NodeRuntimeFactory;
using nodo::node::RuntimeBlockPipeline;
using nodo::node::RuntimeBlockPipelineConfig;
using nodo::p2p::PeerInfo;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(
    bool condition,
    const std::string& message
) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::filesystem::path tempPath(
    const std::string& suffix
) {
    return std::filesystem::temp_directory_path()
        / ("nodo-finalized-block-store-tests-" + suffix);
}

void clean(
    const std::filesystem::path& path
) {
    std::error_code error;
    std::filesystem::remove_all(
        path,
        error
    );
}

std::string replaceFirst(
    std::string contents,
    const std::string& from,
    const std::string& to
) {
    const std::size_t position =
        contents.find(from);

    requireCondition(
        position != std::string::npos,
        "Expected substring should be present before replacement."
    );

    contents.replace(
        position,
        from.size(),
        to
    );

    return contents;
}

std::string removeLineContaining(
    const std::string& contents,
    const std::string& needle
) {
    std::istringstream input(contents);
    std::ostringstream output;
    std::string line;
    bool removed = false;

    while (std::getline(input, line)) {
        if (!removed &&
            line.find(needle) != std::string::npos) {
            removed = true;
            continue;
        }

        output << line << "\n";
    }

    requireCondition(
        removed,
        "Expected line should be present before removal."
    );

    return output.str();
}

void expectDecodeRejected(
    const std::string& contents,
    const std::string& message
) {
    bool rejected = false;

    try {
        (void)FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(contents);
    } catch (const std::exception&) {
        rejected = true;
    }

    requireCondition(
        rejected,
        message
    );
}

KeyPair localValidatorKeyPair() {
    return KeyPair::createDeterministicBls12381KeyPair(
        "finalized-block-store-validator"
    );
}

KeyPair localUserKeyPair() {
    return KeyPair::createDeterministicEd25519KeyPair(
        "finalized-block-store-user"
    );
}

BootstrapValidatorConfig validator(
    const std::string& metadata
) {
    return BootstrapValidatorConfig::funded(
        localValidatorKeyPair(),
        1,
        1'000'000,
        metadata
    );
}

GenesisConfig genesisConfig() {
    const BootstrapValidatorConfig bootstrap =
        validator("finalized-block-store-validator");

    return GenesisConfig(
        NetworkParameters::developmentLocal(),
        kTimestamp,
        {
            bootstrap
        },
        {
            GenesisAccountConfig(
                localUserKeyPair().address().value(),
                Amount::fromRawUnits(1000000000000),
                0
            )
        },
        "finalized-block-store-genesis"
    );
}

Signer localValidatorSigner() {
    static const Bls12381SignatureProvider provider;

    return Signer(
        localValidatorKeyPair(),
        provider
    );
}

Signer localUserSigner() {
    static const Ed25519SignatureProvider provider;

    return Signer(
        localUserKeyPair(),
        provider
    );
}

PeerInfo localPeer() {
    return PeerInfo(
        "finalized-block-store-peer",
        "127.0.0.1:9400",
        "nodo/0.11",
        0,
        kTimestamp
    );
}

Transaction signedTransfer() {
    return nodo::core::TransactionBuilder::buildSignedTransfer(
        nodo::core::TransactionBuildRequest(
            "store-recipient",
            Amount::fromRawUnits(1000),
            Amount::fromRawUnits(10000),
            1,
            kTimestamp + 10
        ),
        localUserSigner(),
        "nodo-localnet-1"
    );
}

NodeRuntime startRuntime() {
    const auto result =
        NodeRuntimeFactory::startFromGenesis(
            NodeRuntimeConfig(
                genesisConfig(),
                localPeer(),
                16
            )
        );

    requireCondition(
        result.started(),
        "Runtime should start."
    );

    return result.runtime();
}

void admitTransaction(
    NodeRuntime& runtime
) {
    requireCondition(
        runtime.mutableMempool().admitTransaction(
            signedTransfer(),
            CryptoPolicy::developmentPolicy(),
            SecurityContext::USER_TRANSACTION,
            kTimestamp + 11
        ).accepted(),
        "Transaction should be admitted."
    );
}

void checkInterruptedCommit(
    const NodeDataDirectoryConfig& directory,
    const nodo::node::RuntimeBlockPipelineResult& pipeline
) {
    using nodo::node::FinalizationJournal;
    using nodo::node::PersistentMempoolStore;
    using nodo::storage::AtomicFile;
    const auto& ids = pipeline.finalizedTransactionIds();
    requireCondition(ids.size() == 1, "Expected a single finalized transaction.");
    const auto pending = FinalizedBlockStore::commitJournalPath(directory);
    const auto entry = PersistentMempoolStore::transactionFilePath(directory, ids[0]);
    std::filesystem::create_directories(entry.parent_path());
    AtomicFile::writeTextFile(entry, "interrupted mempool cleanup");
    const auto published = FinalizationJournal::serialize(
        pipeline.block().index(), pipeline.block().hash(), pipeline.postStateRoot(), ids);
    const auto malformed = replaceFirst(published, "transaction.0=", "transaction.0=x");

    // An unpublished target rolls back without consuming any transaction ID.
    AtomicFile::writeTextFile(pending, replaceFirst(malformed, "targetHeight=1", "targetHeight=2"));
    FinalizedBlockStore::recoverInterruptedCommit(directory);
    requireCondition(!std::filesystem::exists(pending) && std::filesystem::exists(entry),
                     "An unpublished target must preserve the mempool.");

    AtomicFile::writeTextFile(pending, malformed);
    bool refused = false;
    try {
        FinalizedBlockStore::recoverInterruptedCommit(directory);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    requireCondition(refused && std::filesystem::exists(pending) &&
                         std::filesystem::exists(entry),
                     "A malformed published ID must stop cleanup and keep the journal.");

    AtomicFile::writeTextFile(pending, published);
    FinalizedBlockStore::recoverInterruptedCommit(directory);
    requireCondition(!std::filesystem::exists(pending) && !std::filesystem::exists(entry),
                     "A published target must finish cleanup.");
}

void testPersistsFinalizedBlockAndUpdatesManifest() {
    const std::filesystem::path path =
        tempPath("persist");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 1
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    admitTransaction(runtime);

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 20
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize block."
    );

    requireCondition(
        pipeline.totalFee().rawUnits() == 10000,
        "Pipeline should report total transaction fees for the finalized block."
    );

    requireCondition(
        pipeline.block().metered() && pipeline.feeEconomicBalance().active() &&
        pipeline.feeEconomicBalance().totalFee() == pipeline.totalFee() &&
        pipeline.feeEconomicBalance().validatorRewardAmount().isZero() &&
        pipeline.feeEconomicBalance().treasuryAmount().isZero() &&
        pipeline.feeEconomicBalance().burnAmount() == pipeline.totalFee(),
        "The complete transaction fee must be burned."
    );

    requireCondition(
        pipeline.rewardDistributions().empty() && pipeline.lockedStakePositions().empty() &&
        pipeline.securityScoreRecords().empty() && pipeline.securityCheckpoints().empty() &&
        pipeline.validatorRiskAssessments().empty() &&
        pipeline.validatorContainmentDecisions().empty() &&
        pipeline.validatorNetworkPolicies().empty(),
        "A metered fee must not create a validator reward or derivative records."
    );

    requireCondition(
        pipeline.monetaryFirewallAudit().passed() &&
        pipeline.monetaryFirewallAudit().supplyLedger().minted().rawUnits() == 0 &&
        pipeline.monetaryFirewallAudit().supplyLedger().burned() == pipeline.totalFee() &&
        pipeline.feeBurnRecord().active() &&
        pipeline.treasuryFeeRecord().active(),
        "Pipeline should pass the monetary firewall audit with full fee burn."
    );

    requireCondition(
        pipeline.genesisTreasurySnapshot().active() &&
        pipeline.protectionRewardBudget().active(),
        "Pipeline should build an active genesis treasury and protection reward budget."
    );

    requireCondition(
        pipeline.protectionRewardSummary().active() && pipeline.protectionRewardGrants().empty() &&
        pipeline.protectionWorkRecords().size() == pipeline.protectionRewardGrants().size() &&
        pipeline.protectionRewardSettlements().size() == pipeline.protectionRewardGrants().size(),
        "Fee burning must not issue protection grants."
    );

    requireCondition(
        pipeline.inflationEpochSnapshot().active() &&
        pipeline.mintAuthorizationRecord().isValid() &&
        pipeline.supplyExpansionRecord().isValid() &&
        pipeline.supplyExpansionRecord().mintedAmount().rawUnits() == 0,
        "Pipeline should build controlled issuance records without executing mint."
    );

    requireCondition(
        pipeline.slashingEvidenceSummary().active() &&
        pipeline.slashingEvidenceRecords().size() == pipeline.slashingPreparationRecords().size() &&
        pipeline.slashingEvidenceSummary().evidenceCount() == pipeline.slashingEvidenceRecords().size(),
        "Pipeline should build slashing evidence review records."
    );

    requireCondition(
        pipeline.cryptographicSlashingSummary().active() &&
        pipeline.cryptographicSlashingEvidenceRecords().empty() &&
        pipeline.stakePenaltyRecords().empty(),
        "Pipeline should build an active cryptographic slashing summary without inventing penalties."
    );

    const auto persisted =
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 30
        );

    requireCondition(
        persisted.stored(),
        "Finalized block should be stored."
    );

    requireCondition(
        !pipeline.snapshotDigest() &&
        !std::filesystem::exists(directoryConfig.fastSyncSnapshotsDirectoryPath() / "1.fastsnap") &&
        !std::filesystem::exists(directoryConfig.fastSyncSnapshotsDirectoryPath() / "latest"),
        "An ordinary commit must not materialize a full fast-sync snapshot."
    );

    requireCondition(
        !std::filesystem::exists(
            FinalizedBlockStore::commitJournalPath(directoryConfig)
        ),
        "Successful finalization must clear its durable commit journal."
    );

    checkInterruptedCommit(directoryConfig, pipeline);

    requireCondition(
        std::filesystem::exists(persisted.blockPath()),
        "Finalized block file should exist."
    );

    requireCondition(
        persisted.manifest().latestBlockHeight() == 1U,
        "Manifest should update latest height."
    );

    requireCondition(
        persisted.manifest().latestStateRoot() == pipeline.postStateRoot(),
        "Manifest should update latest state root from finalized block."
    );

    std::ifstream blockFile(persisted.blockPath());
    const std::string blockContents(
        (std::istreambuf_iterator<char>(blockFile)),
        std::istreambuf_iterator<char>()
    );

    requireCondition(
        blockContents.rfind(FinalizedArtifactSchema::currentSchemaId() + "\n", 0) == 0,
        "Finalized block file should use the versionless finalized artifact schema id."
    );

    requireCondition(
        !FinalizedArtifactSchema::hasVersionSuffix(FinalizedArtifactSchema::currentSchemaId()),
        "Current finalized artifact schema id should not have a version suffix."
    );

    requireCondition(
        blockContents.find("postStateRoot=" + pipeline.postStateRoot().toHex()) != std::string::npos,
        "Finalized block file should persist post-state root."
    );

    requireCondition(
        blockContents.find("totalFeeRawUnits=10000\n") != std::string::npos,
        "Finalized block file should persist total block fees."
    );

    requireCondition(
        blockContents.find("rewardDistributionCount=0") != std::string::npos &&
        blockContents.find("lockedStakePositionCount=0") != std::string::npos &&
        blockContents.find("securityScoreRecordCount=0") != std::string::npos &&
        blockContents.find("securityCheckpointCount=0") != std::string::npos &&
        blockContents.find("validatorRiskAssessmentCount=0") != std::string::npos &&
        blockContents.find("validatorContainmentDecisionCount=0") != std::string::npos &&
        blockContents.find("validatorNetworkPolicyCount=0") != std::string::npos,
        "Metered artifacts must not persist a validator subsidy or derivative records."
    );

    requireCondition(
        blockContents.find("monetaryFirewallStatus=PASS") != std::string::npos &&
        blockContents.find("monetary.mintedRawUnits=0") != std::string::npos &&
        blockContents.find("monetary.burnedRawUnits=10000\n") != std::string::npos &&
        blockContents.find("monetary.treasuryDeltaRawUnits=0\n") != std::string::npos &&
        blockContents.find("monetary.reason=MONETARY_FIREWALL_ZERO_MINT") != std::string::npos,
        "Finalized block file should persist monetary firewall audit with fee burn."
    );

    requireCondition(
        blockContents.find("supplyDelta.blockHeight=1") != std::string::npos &&
        blockContents.find("supplyDelta.blockHash=" + pipeline.block().hash().toHex()) != std::string::npos &&
        blockContents.find("supplyDelta.supplyBeforeRawUnits=1000001000000") != std::string::npos &&
        blockContents.find("supplyDelta.mintedAmountRawUnits=0") != std::string::npos &&
        blockContents.find("supplyDelta.burnedAmountRawUnits=10000\n") != std::string::npos &&
        blockContents.find("supplyDelta.supplyAfterRawUnits=1000000990000\n") != std::string::npos &&
        blockContents.find("supplyDelta.mintRecordCount=0") != std::string::npos &&
        blockContents.find("supplyDelta.burnRecordCount=1") != std::string::npos &&
        blockContents.find("supplyDelta.burn.0.amountRawUnits=10000\n") != std::string::npos &&
        blockContents.find("supplyDelta.burn.0.burnType=FEE_BURN") != std::string::npos,
        "Finalized block file should persist canonical SupplyDelta fields."
    );

    expectDecodeRejected(
        replaceFirst(blockContents, "totalFeeRawUnits=10000\n", "totalFeeRawUnits=9999\n"),
        "The finalized total must equal the signed offers."
    );
    expectDecodeRejected(
        replaceFirst(blockContents, "feeBurn.reason=FULL_FEE_BURN",
                     "feeBurn.reason=PARTIAL_FEE_BURN"),
        "A historical burn policy must not be substituted for a metered burn."
    );
    expectDecodeRejected(
        replaceFirst(blockContents, "supplyDelta.burn.0.burnType=FEE_BURN",
                     "supplyDelta.burn.0.burnType=VOLUNTARY_BURN"),
        "A voluntary burn cannot replace the mandatory fee burn."
    );
    expectDecodeRejected(
        replaceFirst(blockContents, "feeBalance.treasuryRawUnits=0",
                     "feeBalance.treasuryRawUnits=3000"),
        "The treasury cannot claim a metered fee."
    );

    const auto decodedArtifact =
        FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(blockContents);

    requireCondition(
        decodedArtifact.supplyDelta().blockHeight() == pipeline.supplyDelta().blockHeight() &&
        decodedArtifact.supplyDelta().blockHash() == pipeline.supplyDelta().blockHash() &&
        decodedArtifact.supplyDelta().supplyBefore() == pipeline.supplyDelta().supplyBefore() &&
        decodedArtifact.supplyDelta().burnedAmount() == pipeline.supplyDelta().burnedAmount() &&
        decodedArtifact.supplyDelta().supplyAfter() == pipeline.supplyDelta().supplyAfter(),
        "Finalized block codec should round-trip the persisted SupplyDelta."
    );

    expectDecodeRejected(
        removeLineContaining(blockContents, "supplyDelta.supplyAfterRawUnits="),
        "Finalized block codec should reject artifacts missing SupplyDelta fields."
    );

    expectDecodeRejected(
        replaceFirst(
            blockContents,
            "supplyDelta.blockHeight=1",
            "supplyDelta.blockHeight=2"
        ),
        "Finalized block codec should reject a SupplyDelta block-height mismatch."
    );

    expectDecodeRejected(
        replaceFirst(
            blockContents,
            "supplyDelta.blockHash=" + pipeline.block().hash().toHex(),
            "supplyDelta.blockHash=tampered-supply-delta-hash"
        ),
        "Finalized block codec should reject a SupplyDelta block-hash mismatch."
    );

    expectDecodeRejected(
        blockContents + "unexpectedSupplyDeltaField=1\n",
        "Finalized block codec should reject unexpected artifact fields."
    );

    expectDecodeRejected(
        replaceFirst(
            blockContents,
            FinalizedArtifactSchema::currentSchemaId(),
            "NODO_FINALIZED_BLOCK_V19"
        ),
        "Finalized block codec should reject the legacy V19 schema id."
    );

    expectDecodeRejected(
        replaceFirst(
            blockContents,
            FinalizedArtifactSchema::currentSchemaId(),
            "NODO_FINALIZED_BLOCK_V20"
        ),
        "Finalized block codec should reject the legacy V20 schema id."
    );

    requireCondition(
        blockContents.find("feeEconomicBalanceStatus=ACTIVE") != std::string::npos &&
        blockContents.find("feeBalance.totalFeeRawUnits=10000\n") != std::string::npos &&
        blockContents.find("feeBalance.validatorRewardRawUnits=0\n") != std::string::npos &&
        blockContents.find("feeBalance.treasuryRawUnits=0\n") != std::string::npos &&
        blockContents.find("feeBalance.burnRawUnits=10000\n") != std::string::npos &&
        blockContents.find("feeBurn.reason=FULL_FEE_BURN") != std::string::npos &&
        blockContents.find("treasuryFee.reason=NO_TREASURY_FEE") != std::string::npos &&
        blockContents.find("feeBurnStatus=ACTIVE") != std::string::npos &&
        blockContents.find("feeBurn.burnAmountRawUnits=10000\n") != std::string::npos &&
        blockContents.find("treasuryFeeStatus=ACTIVE") != std::string::npos &&
        blockContents.find("treasuryFee.treasuryAmountRawUnits=0\n") != std::string::npos,
        "Finalized block file should persist fee economics records."
    );

    requireCondition(
        blockContents.find("genesisTreasuryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("treasury.treasuryAddress=treasury-protocol-account") != std::string::npos &&
        blockContents.find("protectionRewardBudgetStatus=ACTIVE") != std::string::npos &&
        blockContents.find("protectionBudget.reason=INITIAL_PROTECTION_REWARD_BUDGET") != std::string::npos,
        "Finalized block file should persist genesis treasury and protection reward budget."
    );

    requireCondition(
        blockContents.find("protectionWorkRecordCount=0\n") != std::string::npos &&
        blockContents.find("protectionRewardSummaryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("protectionRewardSettlementCount=0\n") != std::string::npos &&
        blockContents.find("protectionSummary.reason=REAL_PROTECTION_REWARD_SUMMARY") != std::string::npos,
        "Finalized block file should persist real protection reward records."
    );

    requireCondition(
        blockContents.find("inflationEpochStatus=ACTIVE") != std::string::npos &&
        blockContents.find("inflationEpoch.maxAnnualInflationBasisPoints=400") != std::string::npos &&
        blockContents.find("mintAuthorizationStatus=NONE") != std::string::npos &&
        blockContents.find("mintAuthorization.reason=NO_ACTIVE_MINT_AUTHORIZATION") != std::string::npos &&
        blockContents.find("supplyExpansionStatus=NONE") != std::string::npos &&
        blockContents.find("supplyExpansion.mintedAmountRawUnits=0") != std::string::npos,
        "Finalized block file should persist controlled issuance records."
    );

    requireCondition(
        blockContents.find("slashingEvidenceSummaryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("slashingEvidenceRecordCount=0\n") != std::string::npos &&
        blockContents.find("slashingPreparationRecordCount=0\n") != std::string::npos &&
        blockContents.find("slashingSummary.reason=SLASHING_EVIDENCE_SUMMARY") != std::string::npos,
        "Finalized block file should persist slashing evidence preparation records."
    );

    requireCondition(
        blockContents.find("cryptographicSlashingSummaryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("cryptographicSlashingEvidenceCount=0") != std::string::npos &&
        blockContents.find("stakePenaltyRecordCount=0") != std::string::npos &&
        blockContents.find("cryptographicSlashingSummary.reason=CRYPTOGRAPHIC_SLASHING_SUMMARY") != std::string::npos,
        "Finalized block file should persist cryptographic slashing accounting records."
    );

    requireCondition(
        blockContents.find("governancePolicyStatus=ACTIVE") != std::string::npos &&
        blockContents.find("governanceActionGuardCount=2") != std::string::npos &&
        blockContents.find("governanceGuard.0.actionType=TREASURY_SPEND") != std::string::npos &&
        blockContents.find("governanceGuard.1.actionType=MINT_AUTHORIZATION") != std::string::npos &&
        blockContents.find("governanceSummaryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("governanceSummary.reason=GOVERNANCE_STATE_SUMMARY") != std::string::npos,
        "Finalized block file should persist governance guards for treasury and controlled issuance."
    );

    requireCondition(
        blockContents.find("validatorLifecycleRecordCount=0\n") != std::string::npos &&
        blockContents.find("epochAccountingStatus=ACTIVE") != std::string::npos &&
        blockContents.find("epochAccounting.activeValidatorCount=0") != std::string::npos &&
        blockContents.find("epochAccounting.epochIndex=1") != std::string::npos &&
        blockContents.find("validatorLifecycleSummaryStatus=ACTIVE") != std::string::npos &&
        blockContents.find("validatorLifecycleSummary.activeValidatorCount=0") != std::string::npos &&
        blockContents.find("validatorLifecycleSummary.jailedValidatorCount=0\n") != std::string::npos &&
        blockContents.find("validatorLifecycleSummary.reason=VALIDATOR_LIFECYCLE_SUMMARY") != std::string::npos,
        "Finalized block file should persist validator lifecycle and epoch accounting."
    );

    const auto loaded =
        NodeDataDirectory::loadManifest(directoryConfig);

    requireCondition(
        loaded.loaded() &&
        loaded.manifest().latestBlockHeight() == 1U &&
        loaded.manifest().latestStateRoot() == pipeline.postStateRoot(),
        "Updated manifest should reload with latest state root."
    );

    clean(path);
}

void testPersistIsIdempotentForSameFinalizedBlock() {
    const std::filesystem::path path =
        tempPath("idempotent");

    clean(path);

    const NodeDataDirectoryConfig directoryConfig(path);

    requireCondition(
        NodeDataDirectory::initialize(
            directoryConfig,
            genesisConfig(),
            localPeer(),
            kTimestamp + 40
        ).initialized(),
        "Data directory should initialize."
    );

    NodeRuntime runtime =
        startRuntime();

    admitTransaction(runtime);

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 50
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize block."
    );

    requireCondition(
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 60
        ).stored(),
        "First persist should store block."
    );

    requireCondition(
        FinalizedBlockStore::persist(
            directoryConfig,
            runtime,
            pipeline,
            kTimestamp + 61
        ).alreadyStored(),
        "Second persist should be idempotent."
    );

    clean(path);
}

void testRejectsPersistBeforeInit() {
    const std::filesystem::path path =
        tempPath("missing");

    clean(path);

    NodeRuntime runtime =
        startRuntime();

    admitTransaction(runtime);

    const auto pipeline =
        RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
            runtime,
            RuntimeBlockPipelineConfig(
                100,
                1,
                1,
                kTimestamp + 70
            ),
            localValidatorSigner()
        );

    requireCondition(
        pipeline.finalized(),
        "Pipeline should finalize block."
    );

    requireCondition(
        !FinalizedBlockStore::persist(
            NodeDataDirectoryConfig(path),
            runtime,
            pipeline,
            kTimestamp + 80
        ).success(),
        "Persist before init should fail safely."
    );

    clean(path);
}

} // namespace

int main() {
    try {
        testPersistsFinalizedBlockAndUpdatesManifest();
        testPersistIsIdempotentForSameFinalizedBlock();
        testRejectsPersistBeforeInit();

        std::cout << "Nodo finalized block store tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Nodo finalized block store tests failed: "
                  << error.what()
                  << "\n";
        return 1;
    }
}
