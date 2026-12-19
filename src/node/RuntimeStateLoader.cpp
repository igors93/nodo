#include "node/RuntimeStateLoader.hpp"
#include "config/GenesisDocumentCodec.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "core/TransactionType.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedArtifactValidationContext.hpp"
#include "node/FinalizedArtifactValidator.hpp"
#include "node/FinalizedSlashingEvidenceAudit.hpp"
#include "node/FinalityArtifactValidator.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/NodePruningService.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/ProtocolInvariantChecker.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateVerifier.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/ProtocolCryptoContext.hpp"

#include <exception>
#include <filesystem>
#include <limits>
#include <optional>
#include <sstream>
#include <utility>

namespace nodo::node {

namespace {

std::int64_t minimumFeeRawUnits(
    const config::GenesisConfig& genesisConfig
) {
    const std::uint64_t minimumFee =
        genesisConfig.networkParameters().minimumFeeRawUnits();

    if (minimumFee > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::numeric_limits<std::int64_t>::max();
    }

    return static_cast<std::int64_t>(minimumFee);
}

std::uint64_t expectedQuorumVotingWeight(
    const config::GenesisConfig& genesisConfig,
    const core::ValidatorRegistry& validatorRegistry
) {
    return consensus::QuorumCertificateBuilder::requiredVotingWeight(
        validatorRegistry.totalConsensusWeight(),
        genesisConfig.networkParameters().quorumThresholdNumerator(),
        genesisConfig.networkParameters().quorumThresholdDenominator()
    );
}

RuntimeStateLoadStatus statusForArtifactValidation(
    const ArtifactValidationResult& result
) {
    if (result.appendFailed()) {
        return RuntimeStateLoadStatus::BLOCK_APPEND_FAILED;
    }

    return RuntimeStateLoadStatus::BLOCK_FILE_INVALID;
}

} // namespace

std::string runtimeStateLoadStatusToString(
    RuntimeStateLoadStatus status
) {
    switch (status) {
        case RuntimeStateLoadStatus::LOADED:
            return "LOADED";
        case RuntimeStateLoadStatus::INVALID_CONFIG:
            return "INVALID_CONFIG";
        case RuntimeStateLoadStatus::NOT_INITIALIZED:
            return "NOT_INITIALIZED";
        case RuntimeStateLoadStatus::GENESIS_MISMATCH:
            return "GENESIS_MISMATCH";
        case RuntimeStateLoadStatus::RUNTIME_START_FAILED:
            return "RUNTIME_START_FAILED";
        case RuntimeStateLoadStatus::BLOCK_FILE_MISSING:
            return "BLOCK_FILE_MISSING";
        case RuntimeStateLoadStatus::BLOCK_FILE_INVALID:
            return "BLOCK_FILE_INVALID";
        case RuntimeStateLoadStatus::BLOCK_APPEND_FAILED:
            return "BLOCK_APPEND_FAILED";
        case RuntimeStateLoadStatus::MANIFEST_MISMATCH:
            return "MANIFEST_MISMATCH";
        case RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED:
            return "MEMPOOL_LOAD_FAILED";
        default:
            return "BLOCK_FILE_INVALID";
    }
}

RuntimeStateLoadResult::RuntimeStateLoadResult()
    : m_status(RuntimeStateLoadStatus::INVALID_CONFIG),
      m_reason("Uninitialized runtime state load result."),
      m_runtime(),
      m_manifest(),
      m_loadedBlockCount(0),
      m_loadedMempoolTransactionCount(0) {}

RuntimeStateLoadResult RuntimeStateLoadResult::loaded(
    NodeRuntime runtime,
    NodeRuntimeManifest manifest,
    std::size_t loadedBlockCount,
    std::size_t loadedMempoolTransactionCount,
    std::vector<FinalizedBlockArtifact> loadedArtifacts
) {
    RuntimeStateLoadResult result;
    result.m_status = RuntimeStateLoadStatus::LOADED;
    result.m_reason = "";
    result.m_runtime = std::move(runtime);
    result.m_manifest = std::move(manifest);
    result.m_loadedBlockCount = loadedBlockCount;
    result.m_loadedMempoolTransactionCount = loadedMempoolTransactionCount;
    result.m_loadedArtifacts = std::move(loadedArtifacts);
    return result;
}

RuntimeStateLoadResult RuntimeStateLoadResult::rejected(
    RuntimeStateLoadStatus status,
    std::string reason
) {
    RuntimeStateLoadResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

RuntimeStateLoadStatus RuntimeStateLoadResult::status() const {
    return m_status;
}

const std::string& RuntimeStateLoadResult::reason() const {
    return m_reason;
}

bool RuntimeStateLoadResult::loaded() const {
    return m_status == RuntimeStateLoadStatus::LOADED &&
           m_runtime.isValid() &&
           m_manifest.isValid();
}

const NodeRuntime& RuntimeStateLoadResult::runtime() const {
    return m_runtime;
}

const NodeRuntimeManifest& RuntimeStateLoadResult::manifest() const {
    return m_manifest;
}

std::size_t RuntimeStateLoadResult::loadedBlockCount() const {
    return m_loadedBlockCount;
}

std::size_t RuntimeStateLoadResult::loadedMempoolTransactionCount() const {
    return m_loadedMempoolTransactionCount;
}

const std::vector<FinalizedBlockArtifact>& RuntimeStateLoadResult::loadedArtifacts() const {
    return m_loadedArtifacts;
}

std::string RuntimeStateLoadResult::serialize() const {
    std::ostringstream oss;

    oss << "RuntimeStateLoadResult{"
        << "status=" << runtimeStateLoadStatusToString(m_status)
        << ";reason=" << m_reason
        << ";loadedBlockCount=" << m_loadedBlockCount
        << ";loadedMempoolTransactionCount=" << m_loadedMempoolTransactionCount
        << ";manifest=" << (m_manifest.isValid() ? m_manifest.serialize() : "NONE")
        << "}";

    return oss.str();
}

RuntimeStateLoadResult RuntimeStateLoader::loadFromDataDirectory(
    const NodeDataDirectoryConfig& directoryConfig,
    const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer,
    bool retainLoadedArtifacts,
    RuntimeStorageCacheConfig cacheConfig
) {
    if (!directoryConfig.isValid() ||
        !genesisConfig.isValid() || genesisConfig.networkParameters().isHistoricalReplay() ||
        !localPeer.isValid()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::INVALID_CONFIG, "Runtime loader config is invalid.");
    }

    const NodeDataDirectoryReadResult manifestResult =
        NodeDataDirectory::loadManifest(directoryConfig);

    if (!manifestResult.loaded()) {
        const RuntimeStateLoadStatus status =
            manifestResult.status() == NodeDataDirectoryReadStatus::INVALID_MANIFEST
                ? RuntimeStateLoadStatus::MANIFEST_MISMATCH
                : RuntimeStateLoadStatus::NOT_INITIALIZED;

        return RuntimeStateLoadResult::rejected(status, manifestResult.reason());
    }

    // Recovery can truncate a tail. Pin the manifest under the same lock
    // as the writer and keep it through replay and the last index flush.
    std::optional<storage::HistoryWriteLock> historyLock;
    try {
        historyLock.emplace(directoryConfig.rootPath());
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED, error.what());
    }
    const auto pinned = NodeDataDirectory::loadManifest(directoryConfig);
    if (!pinned.loaded()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH, pinned.reason());
    }
    const NodeRuntimeManifest manifest = pinned.manifest();

    if (manifest.protocolVersion() != genesisConfig.networkParameters().protocolVersion()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                                                "Manifest protocol version mismatch.");
    }
    if (manifest.genesisConfigId() != genesisConfig.deterministicId()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::GENESIS_MISMATCH, "Data directory genesis does not match loader genesis config.");
    }

    try {
        FinalizedBlockStore::recoverInterruptedCommit(directoryConfig);
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            std::string("Unable to recover interrupted finalization commit: ") + error.what()
        );
    }

    // Finish (or quarantine) a pruning run interrupted by a crash before the
    // pruning manifest is trusted; the manifest only advances on COMMIT.
    try {
        const PruningRecoveryResult recovery =
            HistoryPruningEngine::recover(directoryConfig);
        if (recovery.status == PruningRecoveryStatus::QUARANTINED) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                "Unable to recover interrupted pruning run: " + recovery.reason
            );
        }
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            std::string("Unable to recover interrupted pruning run: ") +
                error.what()
        );
    }

    std::string pruningReason;
    if (!NodePruningService::validateManifestAgainstRuntime(
            directoryConfig, manifest, pruningReason)) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Pruning manifest validation failed: " + pruningReason
        );
    }

    try {
        return replay(directoryConfig, genesisConfig, localPeer, manifest, nullptr,
                      retainLoadedArtifacts, cacheConfig);
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            std::string("Failed to replay persistent history: ") + error.what());
    }
}

RuntimeStateLoader::HistoricalProjection RuntimeStateLoader::verifyHistorical(
    const NodeDataDirectoryConfig& directory, const crypto::Hash256& genesis,
    const crypto::Hash256& tip) {
    using storage::AtomicFile;
    const auto schema = storage::StorageSchemaVersion::fromFileContents(
        AtomicFile::readTextFile(directory.storageSchemaVersionPath()));
    if (!directory.isValid() || schema.schemaId() != storage::StorageSchemaVersion::nodeDataDirectorySchemaId() ||
        schema.version() != 4 || schema.minimumCompatibleVersion() != 4 ||
        !schema.isStructurallyValid() || std::filesystem::exists(directory.rootPath() / "history.v1")) {
        throw std::invalid_argument("Expected an intact schema-4 development history.");
    }
    const auto config = config::GenesisDocumentCodec::decodeHistorical(
        AtomicFile::readTextFile(directory.genesisConfigPath()), genesis);
    const auto manifest = NodeRuntimeManifest::fromFileContents(
        AtomicFile::readTextFile(directory.manifestPath()));
    const auto& params = config.networkParameters();
    if (!manifest.isValid() || manifest.genesisConfigId() != genesis ||
        manifest.networkName() != params.networkName() || manifest.chainId() != params.chainId() ||
        manifest.protocolVersion() != params.protocolVersion() || tip.isZero() ||
        manifest.latestBlockHash() != tip) {
        throw std::invalid_argument("Historical manifest differs from the pinned chain.");
    }
    const p2p::PeerInfo peer("historical-audit", "127.0.0.1:1", params.protocolVersion(),
                             0, config.genesisTimestamp());
    HistoricalProjection projection;
    const auto result = replay(directory, config, peer, manifest, &projection);
    if (!result.loaded()) throw std::runtime_error(result.reason());
    return projection;
}

bool RuntimeStateLoader::validateRecoveredRoundProposer(
    const core::ValidatorSetHistory& validatorSetHistory,
    const std::string& chainId,
    const consensus::ConsensusRoundState& recoveredRound,
    std::string* reason
) {
    if (!validatorSetHistory.hasSet(recoveredRound.height())) {
        if (reason != nullptr) {
            *reason = "Frozen validator set is missing for recovered consensus height " +
                      std::to_string(recoveredRound.height()) + ".";
        }
        return false;
    }

    const std::string expectedProposer =
        consensus::ProposerSchedule::selectProposer(
            validatorSetHistory.setAt(recoveredRound.height()),
            chainId,
            recoveredRound.height(),
            recoveredRound.round()
        );
    if (expectedProposer.empty() ||
        recoveredRound.proposerAddress() != expectedProposer) {
        if (reason != nullptr) {
            *reason = "Persisted consensus recovery proposer '" +
                      recoveredRound.proposerAddress() +
                      "' does not match scheduled proposer '" +
                      expectedProposer + "' for height " +
                      std::to_string(recoveredRound.height()) + " round " +
                      std::to_string(recoveredRound.round()) + ".";
        }
        return false;
    }
    return true;
}

RuntimeStateLoadResult RuntimeStateLoader::replay(
    const NodeDataDirectoryConfig& directoryConfig, const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer, const NodeRuntimeManifest& manifest,
    HistoricalProjection* projection, bool retainLoadedArtifacts,
    RuntimeStorageCacheConfig cacheConfig) {
    NodeRuntimeConfig runtimeConfig(genesisConfig, localPeer, genesisConfig.networkParameters().maxPeerCount());
    runtimeConfig.m_historicalVerification = projection != nullptr;
    const NodeRuntimeStartResult start = NodeRuntimeFactory::startFromGenesis(runtimeConfig);

    if (!start.started()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::RUNTIME_START_FAILED, start.reason());
    }

    NodeRuntime runtime = start.runtime();

    std::shared_ptr<storage::PersistentChainStore> chainStore;
    if (projection == nullptr) {
        try {
            chainStore = std::make_shared<storage::PersistentChainStore>(
                directoryConfig.chainStoreDirectoryPath(), false);
            const auto storedGenesis = chainStore->loadBlockByHeight(0);
            if ((storedGenesis && storedGenesis->hash() != runtime.blockchain().genesisBlock().hash()) ||
                (!storedGenesis && chainStore->storedBlockCount() != 0)) {
                throw std::runtime_error("Persistent history does not match the configured genesis.");
            }
            // The indices are independent. Other tables can have a pending
            // tail even if the first block write never completed.
            chainStore->recoverToCommittedHeight(manifest.latestBlockHeight());
            runtime.attachPersistentChainStore(chainStore, cacheConfig);
            runtime.flushPersistentChainStoreOverlays();
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::RUNTIME_START_FAILED,
                std::string("Unable to initialize persistent chain store: ") + error.what()
            );
        }
    }

    // Load the persisted consensus round but defer its application until after
    // block replay. Applying it here would advance the consensus height before
    // the validator-set history has entries for that height, causing
    // NodeRuntime::isValid() to return false during artifact validation.
    const std::optional<consensus::ConsensusRoundState> recoveredRound =
        projection ? std::nullopt : consensus::ConsensusRecoveryStore::load(
            directoryConfig.consensusRecoveryPath()
        );

    const crypto::ProtocolCryptoContext cryptoContext =
        crypto::ProtocolCryptoContext::fromNetworkName(manifest.networkName());

    if (!cryptoContext.isValid()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Manifest network has invalid crypto context: " + cryptoContext.rejectionReason()
        );
    }

    std::size_t loadedBlockCount = 0;
    std::vector<FinalizedBlockArtifact> loadedArtifacts;
    const std::int64_t minFee = minimumFeeRawUnits(genesisConfig);
    ProtocolReplayState replayState;

    try {
        replayState = ProtocolStateTransition::initialReplayState(genesisConfig);
        replayState.validatorSetHistory = runtime.validatorSetHistory();
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            std::string("Unable to initialize canonical protocol replay: ") + error.what()
        );
    }

    for (std::uint64_t height = 1; height <= manifest.latestBlockHeight(); ++height) {
        const std::filesystem::path blockPath =
            FinalizedBlockStore::blockFilePath(directoryConfig, height);

        if (!std::filesystem::exists(blockPath)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_MISSING,
                "Missing finalized block file: " + blockPath.string()
            );
        }

        FinalizedBlockArtifact artifact;

        try {
            artifact = FinalizedBlockArtifactCodec::readBlockArtifactFile(blockPath);
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Invalid finalized block file " + blockPath.string() + ": " + error.what()
            );
        }

        FinalizedArtifactValidationContext validationContext(
            genesisConfig,
            runtime,
            cryptoContext,
            blockPath,
            expectedQuorumVotingWeight(genesisConfig, runtime.validatorRegistry()),
            minimumFeeRawUnits(genesisConfig)
        );

        const ArtifactValidationResult validation =
            FinalizedArtifactValidator::validate(
                validationContext,
                artifact
            );

        if (!validation.accepted()) {
            return RuntimeStateLoadResult::rejected(
                statusForArtifactValidation(validation),
                validation.reason()
            );
        }

        const ArtifactValidationResult finalization =
            FinalityArtifactValidator::applyFinalization(
                validationContext,
                artifact
            );

        if (!finalization.accepted()) {
            return RuntimeStateLoadResult::rejected(
                statusForArtifactValidation(finalization),
                finalization.reason()
            );
        }

        // Enforce artifact digest integrity during reload.
        // An empty digest means the artifact cannot produce a deterministic
        // fingerprint — a sign of storage corruption or incomplete serialization.
        // A non-deterministic digest (two calls yield different results) means
        // the artifact's canonical form is unstable, which breaks availability
        // challenge binding and chain audit assignments.
        if (artifact.isValid()) {
            const crypto::Hash256 firstDigest = artifact.artifactDigest();
            if (artifact.artifactDigest() != firstDigest) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                    "Failed to reload Nodo runtime: non-deterministic artifact digest at block " +
                    std::to_string(height) +
                    ". Storage integrity cannot be guaranteed."
                );
            }
        }

        try {
            replayState = ProtocolStateTransition::replayBlock(
                genesisConfig,
                replayState,
                artifact.block(),
                minFee,
                artifact.block().timestamp()
            );
            if (replayState.execution.supply != artifact.supplyDelta().supplyAfter()) {
                throw std::logic_error("Replayed transaction supply differs from persisted delta.");
            }
            runtime.mutableSupplyState().applyFinalizedDelta(artifact.supplyDelta());
            ProtocolStateTransition::applyReplayDomainsToRuntime(runtime, replayState);
            runtime.setCachedAccountStateAtTip(replayState.accounts);

            const FinalizedSlashingEvidenceAuditResult slashingAudit =
                FinalizedSlashingEvidenceAudit::auditBlockEffects(
                    artifact.block(),
                    runtime.validatorPenaltyLedger(),
                    runtime.validatorRegistry(),
                    runtime.stakingRegistry()
                );
            if (!slashingAudit.passed()) {
                throw std::logic_error(slashingAudit.reason());
            }
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Protocol state replay failed at block " +
                    std::to_string(artifact.block().index()) + ": " +
                    error.what()
            );
        }

        if (!ValidatorSetSchedule::recordNext(
                artifact.block().index(), runtime.validatorRegistry(),
                runtime.mutableValidatorSetHistory())) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Validator set history conflict while replaying block "
                    + std::to_string(artifact.block().index())
            );
        }

        runtime.mutableStatePruner().recordStateRoot(
            artifact.block().index(),
            artifact.postStateRoot()
        );
        runtime.mutableStatePruner().pruneHistory(artifact.block().index());

        if (chainStore && (height % 32 == 0 || height == manifest.latestBlockHeight())) {
            runtime.flushPersistentChainStoreOverlays();
            // Drop the replay cursor's own changes as well as the runtime's.
            replayState.validatorSetHistory = runtime.validatorSetHistory();
        }

        if (retainLoadedArtifacts) {
            loadedArtifacts.push_back(std::move(artifact));
        }
        ++loadedBlockCount;
    }

    if (chainStore) {
        runtime.flushPersistentChainStoreOverlays();
        chainStore->setDurableSync(true);
        chainStore->sync();
    }

    if (manifest.latestBlockHeight() > 0) {
        runtime.mutableStatePruner().pruneHistory(manifest.latestBlockHeight());
    }

    const std::uint64_t nextConsensusHeight =
        runtime.blockchain().latestBlock().index() + 1;
    if (runtime.consensusRoundManager().currentState().height() != nextConsensusHeight) {
        constexpr std::uint64_t nextRound = 1;
        const std::string proposer = consensus::ProposerSchedule::selectProposer(
            runtime.validatorSetHistory().setAt(nextConsensusHeight),
            genesisConfig.networkParameters().chainId(),
            nextConsensusHeight,
            nextRound
        );
        runtime.mutableConsensusRoundManager().advanceToHeight(
            nextConsensusHeight,
            nextRound,
            proposer,
            runtime.blockchain().latestBlock().timestamp() + 1,
            genesisConfig.networkParameters().targetBlockTimeSeconds()
        );
    }

    // Restore only the round coordinates for the next unfinalized height,
    // verifying the stored proposer against the frozen validator set before
    // accepting the state as valid.
    if (recoveredRound.has_value() &&
        recoveredRound->height() == nextConsensusHeight) {
        std::string proposerError;
        if (!validateRecoveredRoundProposer(
                runtime.validatorSetHistory(),
                genesisConfig.networkParameters().chainId(),
                *recoveredRound,
                &proposerError)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                proposerError
            );
        }
        runtime.mutableConsensusRoundManager().advanceToHeight(
            recoveredRound->height(),
            recoveredRound->round(),
            recoveredRound->proposerAddress(),
            recoveredRound->roundStartedAt(),
            genesisConfig.networkParameters().targetBlockTimeSeconds()
        );
    }

    if (runtime.blockchain().latestBlock().index() != manifest.latestBlockHeight() ||
        runtime.blockchain().latestBlock().hash() != manifest.latestBlockHash()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH, "Rebuilt chain latest block does not match manifest.");
    }

    // The manifest state root is rebuilt from the same canonical replay state
    // that advanced runtime domains during reload.  Account-only snapshots are
    // intentionally not used for this protocol commitment because they do not
    // contain governance, staking, validator, supply or slashing domains.
    const core::AccountStateView tipAccountState = replayState.accounts;
    const std::optional<crypto::Hash256> computedStateRoot =
        replayState.stateRoot;

    if (!computedStateRoot.has_value() ||
        *computedStateRoot != manifest.latestStateRoot()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Manifest latestStateRoot does not match rebuilt protocol state."
        );
    }

    if (projection) {
        // Work on a private copy after every old root and QC has passed.
        // There is no rewrite of old headers, signatures, IDs or files.
        auto migrated = replayState.execution;
        migrated.governance.activateTypedEncoding();
        migrated.staking.activateTypedEncoding();
        const auto domains = ProtocolDomainCodec::encodeState(migrated);
        if (ProtocolDomainCodec::encodeState(ProtocolDomainCodec::decodeState(domains)) != domains) {
            throw std::logic_error("Noncanonical typed state projection.");
        }
        projection->height = manifest.latestBlockHeight();
        projection->historicalRoot = *computedStateRoot;
        projection->typedRoot = core::StateRootCalculator::calculateProtocolStateRoot(
            tipAccountState, domains).value();
        return RuntimeStateLoadResult::loaded(runtime, manifest, loadedBlockCount, 0);
    }

    const std::uint64_t effectiveMinimumFeeRaw =
        runtime.effectiveMinimumFeeRawUnits();
    if (effectiveMinimumFeeRaw > static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max())) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED,
            "Governed minimum fee exceeds supported Amount range."
        );
    }

    const TransactionAdmissionContext admissionContext(
        tipAccountState, runtime.mempool(), runtime.stakingRegistry(),
        runtime.validatorRegistry(), runtime.governanceExecutor(),
        runtime.blockchain().latestBlock().index() + 1,
        runtime.blockchain().latestBlock().timestamp()
    );
    const PersistentMempoolLoadResult mempoolLoad =
        PersistentMempoolStore::loadIntoMempool(
            directoryConfig,
            runtime.mutableMempool(),
            cryptoContext.policy(),
            crypto::SecurityContext::USER_TRANSACTION,
            tipAccountState,
            static_cast<std::int64_t>(effectiveMinimumFeeRaw),
            cryptoContext.userSignatureProvider(),
            &admissionContext
        );

    if (!mempoolLoad.loaded()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED, mempoolLoad.reason());
    }

    const ProtocolInvariantCheckResult invariantCheck =
        ProtocolInvariantChecker::checkManifestImpl(
            runtime, manifest, &*computedStateRoot
        );

    if (!invariantCheck.passed()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            "Rebuilt runtime failed protocol invariant audit: " +
                invariantCheck.reason()
        );
    }

    if (!runtime.isHistoryValid()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::RUNTIME_START_FAILED, "Rebuilt runtime failed final audit.");
    }

    return RuntimeStateLoadResult::loaded(
        runtime, manifest,
        loadedBlockCount, mempoolLoad.loadedTransactionCount(),
        std::move(loadedArtifacts)
    );
}

} // namespace nodo::node
