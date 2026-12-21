#include "node/AuthenticatedReplayBase.hpp"
#include "AuthenticatedAccountTip.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "config/GenesisDocumentCodec.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/StateRootCalculator.hpp"
#include "economics/GovernanceLifecycleVerifier.hpp"
#include "node/GovernanceLifecycleCodec.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistedTipState.hpp"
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
#include "FinalizationTransaction.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/NodePruningService.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/DeferredCheckpoints.hpp"
#include "FinalizationWorker.hpp"
#include "node/history/RetainedHistory.hpp"
#include "node/ProtocolInvariantChecker.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeStateVerifier.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/ProtocolCryptoContext.hpp"

#include <charconv>
#include <exception>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <utility>

namespace nodo::node {

namespace {

std::int64_t minimumFeeRawUnits(
    const config::GenesisConfig& genesisConfig
) {
    return utils::Amount::fromRawUnits(genesisConfig.networkParameters().minimumFeeRawUnits()).signedRawUnits();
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

// Schema 4 is an offline source. Never run recovery, rebuild its indexes
// or follow links to a second history during an audit.
std::string readHistoricalFile(const std::filesystem::path& path) {
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)) ||
        std::filesystem::hard_link_count(path) != 1) {
        throw std::runtime_error("Expected a regular historical file: " + path.string());
    }
    const auto size = std::filesystem::file_size(path);
    if (size == 0 || size > storage::PersistedTipState::kMaxEncodedBytes) {
        throw std::length_error("Invalid historical file size: " + path.string());
    }
    std::ifstream input(path, std::ios::binary);
    std::string bytes(static_cast<std::size_t>(size), '\0');
    if (!input.read(bytes.data(), static_cast<std::streamsize>(size)) ||
        input.peek() != std::char_traits<char>::eof() || input.bad()) {
        throw std::runtime_error("Cannot read a stable historical file: " + path.string());
    }
    return bytes;
}

void checkHistoricalSource(const NodeDataDirectoryConfig& directory) {
    namespace fs = std::filesystem;
    auto root = directory.rootPath().lexically_normal();
    if (!root.has_filename() && root.has_relative_path()) root = root.parent_path();
    if (!directory.isValid() || !fs::is_directory(fs::symlink_status(root)) ||
        CertifiedBlockAlarm::pending(directory)) {
        throw std::invalid_argument("Expected an intact schema-4 development history.");
    }
    for (const auto& path : {directory.runtimeDirectoryPath(), directory.historyDirectoryPath(),
                             directory.historyPruningDirectoryPath()}) {
        const auto status = fs::symlink_status(path);
        if (fs::exists(status) && !fs::is_directory(status)) {
            throw std::invalid_argument("Historical source contains an invalid directory.");
        }
    }
    for (const auto& path : {root / "history.v1", root / "writer.v1.lock",
                             root / "history.v1.pending", directory.pruningJournalPath(),
                             FinalizedBlockStore::commitJournalPath(directory)}) {
        if (fs::exists(fs::symlink_status(path))) {
            throw std::invalid_argument("Expected an intact schema-4 development history.");
        }
    }
}

void checkHistoricalBlocks(const NodeDataDirectoryConfig& directory, std::uint64_t tip) {
    namespace fs = std::filesystem;
    const auto blocks = directory.blocksDirectoryPath();
    if (!fs::is_directory(fs::symlink_status(blocks))) {
        throw std::runtime_error("Missing historical blocks directory.");
    }
    std::uint64_t count = 0;
    for (const auto& entry : fs::directory_iterator(blocks)) {
        const auto name = entry.path().filename().string();
        const auto status = entry.symlink_status();
        // This derived cache has no authority over the historical replay.
        if (name == "store" && fs::is_directory(status)) continue;
        std::uint64_t height = 0;
        if (!fs::is_regular_file(status) || !name.starts_with("block_") ||
            std::from_chars(name.data() + 6, name.data() + name.size(), height).ec != std::errc{} ||
            height == 0 || height > tip ||
            entry.path() != FinalizedBlockStore::blockFilePath(directory, height)) {
            throw std::runtime_error("Unexpected historical block entry: " + name);
        }
        ++count;
    }
    if (count != tip) throw std::runtime_error("Incomplete historical block range.");
}

crypto::Hash256 historicalBaseHash(const std::string& schema, const std::string& genesis,
                                   const std::string& manifest) {
    serialization::CanonicalWriter writer;
    writer.writeHash(crypto::sha256(schema));
    writer.writeHash(crypto::sha256(genesis));
    writer.writeHash(crypto::sha256(manifest));
    return crypto::taggedHash("STORAGE/SCHEMA4/BASE", writer.bytes());
}

crypto::Hash256 appendHistoricalBlock(const crypto::Hash256& previous, std::uint64_t height,
                                      const crypto::Hash256& artifactHash) {
    serialization::CanonicalWriter writer;
    writer.writeHash(previous);
    writer.writeUInt64(height);
    writer.writeHash(artifactHash);
    return crypto::taggedHash("STORAGE/SCHEMA4/BLOCK", writer.bytes());
}

crypto::Hash256 appendHistoricalEvidence(const NodeDataDirectoryConfig& directory,
                                        const GovernanceExecutor& historical,
                                        crypto::Hash256 previous) {
    namespace fs = std::filesystem;
    const auto path = directory.governanceLifecycleDirectoryPath();
    const auto status = fs::symlink_status(path);
    if (!fs::exists(status)) return previous;
    if (!fs::is_directory(status) || !historical.isHistorical()) {
        throw std::runtime_error("Invalid historical governance evidence directory or policy.");
    }
    std::map<crypto::Hash256, crypto::Hash256> proofs;
    for (const auto& entry : fs::directory_iterator(path)) {
        const auto bytes = readHistoricalFile(entry.path());
        const auto proof = GovernanceLifecycleCodec::decode(bytes);
        const auto id = proof.lifecycleId();
        if (entry.path() != directory.governanceLifecyclePath(id.toHex()) ||
            !economics::GovernanceLifecycleVerifier::verify(proof).verified()) {
            throw std::runtime_error("Invalid historical governance evidence.");
        }
        // Check the original decision against the old proposal and votes.
        // Only the existing file bytes, never a rebuilt proof, enter the hash.
        const auto snapshot = historical.proposalSnapshot(id);
        if (!snapshot.payload.isHistorical()) {
            throw std::runtime_error("Governance evidence has no historical proposal.");
        }
        auto expected = GovernanceLifecycleRecordBuilder::buildDecided(snapshot);
        if (!expected) {
            throw std::runtime_error("Governance evidence has no historical decision.");
        }
        if (proof.declaredCurrentState() == economics::GovernanceLifecycleState::EXECUTED) {
            if (snapshot.status != GovernanceProposalStatus::EXECUTED || snapshot.executedAtHeight == 0) {
                throw std::runtime_error("Governance evidence has no historical execution.");
            }
            expected = GovernanceLifecycleRecordBuilder::buildExecuted(*expected, snapshot.executedAtHeight);
        }
        if (GovernanceLifecycleCodec::encode(*expected) != bytes ||
            !proofs.emplace(id, crypto::sha256(bytes)).second) {
            throw std::runtime_error("Governance evidence differs from its historical decision.");
        }
    }
    for (const auto& [id, hash] : proofs) {
        serialization::CanonicalWriter writer;
        writer.writeHash(previous);
        writer.writeHash(id);
        writer.writeHash(hash);
        previous = crypto::taggedHash("STORAGE/SCHEMA4/GOVERNANCE", writer.bytes());
    }
    return previous;
}

void checkProjectedObligations(const ProtocolExecutionState& old,
                               const ProtocolExecutionState& typed) {
    // The schema change affects presentation and derived record identifiers.
    // Compare amounts per owner and proposal, including pending obligations.
    const auto original = old.staking.positions();
    const auto projected = typed.staking.positions();
    if (old.supply != typed.supply || old.staking.accounts() != typed.staking.accounts() ||
        original.size() != projected.size()) {
        throw std::logic_error("Supply or staking accounts changed during projection.");
    }
    for (std::size_t i = 0; i < original.size(); ++i) {
        if (original[i].positionId != projected[i].positionId ||
            original[i].encode() != projected[i].encode()) {
            throw std::logic_error("Stake position changed during projection.");
        }
    }
    const auto proposals = old.governance.allProposalRecords();
    const auto converted = typed.governance.allProposalRecords();
    if (proposals.size() != converted.size()) {
        throw std::logic_error("Governance proposal count changed during projection.");
    }
    for (std::size_t i = 0; i < proposals.size(); ++i) {
        const auto& before = proposals[i];
        const auto& after = converted[i];
        if (before.proposalId != after.proposalId || before.status != after.status ||
            before.outcome != after.outcome || before.decidedAtHeight != after.decidedAtHeight ||
            before.payload.typed().encode() != after.payload.encode() ||
            before.payload.treasuryAmountRaw() != after.payload.treasuryAmountRaw() ||
            before.payload.treasuryRecipient() != after.payload.treasuryRecipient() ||
            before.treasuryExecutableAtHeight != after.treasuryExecutableAtHeight ||
            before.executedAtHeight != after.executedAtHeight ||
            before.treasuryBalanceBeforeExecution != after.treasuryBalanceBeforeExecution ||
            before.finalTally.encode() != after.finalTally.encode()) {
            throw std::logic_error("Governance decision or treasury obligation changed during projection.");
        }
    }
}

void buildHistoricalImages(const NodeRuntime& runtime, const NodeRuntimeManifest& manifest,
                           const ProtocolReplayState& replay, const crypto::Hash256& artifactHash,
                           RuntimeStateLoader::HistoricalProjection& result) {
    const auto& genesis = runtime.config().genesisConfig();
    const auto& ledger = runtime.supplyState();
    if (runtime.validatorRegistry().activeCount() != manifest.validatorCount() ||
        runtime.finalizationRegistry().highestFinalizedHeight() != manifest.latestBlockHeight() ||
        ledger.initialSupply() != MonetaryFirewall::genesisSupply(genesis) ||
        ledger.finalizedDeltaCount() != manifest.latestBlockHeight() ||
        ledger.latestSupply() != replay.execution.supply) {
        throw std::runtime_error("Historical finality, validators or monetary ledger disagree with replay.");
    }
    result.height = manifest.latestBlockHeight();
    result.historicalRoot = manifest.latestStateRoot();
    result.supplyRaw = ledger.latestSupply().rawUnits();
    storage::PersistedTipState image{
        manifest.genesisConfigId(), result.height, manifest.latestBlockHash(), result.historicalRoot,
        replay.accounts.stateRoot(), artifactHash, replay.accounts.accounts(),
        ProtocolDomainCodec::encodeState(replay.execution)};
    result.historicalState = image.encode();
    const auto source = storage::PersistedTipState::decode(result.historicalState);
    const auto historical = ProtocolStateTransition::authenticatePersistedTipState(
        genesis, source, runtime.blockchain(), &runtime.validatorSetHistory());
    if (source.encode() != result.historicalState || source.tipArtifactFileHash != artifactHash ||
        historical.stateRoot != result.historicalRoot || historical.execution.supply != ledger.latestSupply() ||
        ProtocolDomainCodec::encodeState(historical.execution) != source.protocolDomains) {
        throw std::logic_error("Historical state failed canonical round trip.");
    }

    // There is no QC for the typed image. Authenticate the source once and
    // carry over exactly its accounts, tip identity and unaffected domains.
    auto migrated = historical.execution;
    migrated.governance.activateTypedEncoding();
    migrated.staking.activateTypedEncoding();
    image.protocolDomains = ProtocolDomainCodec::encodeHistoricalProjection(migrated);
    for (const auto& [name, bytes] : source.protocolDomains) {
        if (name != "staking" && name != "governance" && bytes != image.protocolDomains.at(name)) {
            throw std::logic_error("Unrelated state domain changed during projection: " + name);
        }
    }
    image.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
        historical.accounts, image.protocolDomains).value();
    result.typedRoot = image.stateRoot;
    result.typedState = image.encode();
    const auto target = storage::PersistedTipState::decode(result.typedState);
    core::AccountStateView accounts;
    for (const auto& account : target.accounts) {
        if (!accounts.putAccount(account)) throw std::logic_error("Invalid projected account.");
    }
    const auto typed = ProtocolDomainCodec::decodeHistoricalProjection(target.protocolDomains);
    if (target.encode() != result.typedState || target.genesisConfigId != source.genesisConfigId ||
        target.blockHash != source.blockHash || target.height != source.height ||
        target.tipArtifactFileHash != artifactHash || target.accountRoot != source.accountRoot ||
        accounts.stateRoot() != source.accountRoot || target.stateRoot != result.typedRoot ||
        ProtocolDomainCodec::encodeHistoricalProjection(typed) != target.protocolDomains ||
        core::StateRootCalculator::calculateProtocolStateRoot(accounts, target.protocolDomains) != result.typedRoot) {
        throw std::logic_error("Projected state failed canonical round trip.");
    }
    checkProjectedObligations(historical.execution, typed);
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
    std::vector<FinalizedBlockArtifact> loadedArtifacts,
    bool restoredFromPersistedTipState,
    std::size_t replayedBlockCount
) {
    RuntimeStateLoadResult result;
    result.m_status = RuntimeStateLoadStatus::LOADED;
    result.m_reason = "";
    result.m_runtime = std::move(runtime);
    result.m_manifest = std::move(manifest);
    result.m_loadedBlockCount = loadedBlockCount;
    result.m_loadedMempoolTransactionCount = loadedMempoolTransactionCount;
    result.m_loadedArtifacts = std::move(loadedArtifacts);
    result.m_restoredFromPersistedTipState = restoredFromPersistedTipState;
    result.m_replayedBlockCount = replayedBlockCount;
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

bool RuntimeStateLoadResult::restoredFromPersistedTipState() const {
    return m_restoredFromPersistedTipState;
}

std::size_t RuntimeStateLoadResult::replayedBlockCount() const {
    return m_replayedBlockCount;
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
    const RuntimeStateLoadMode mode =
        retainLoadedArtifacts ? RuntimeStateLoadMode::FULL_REPLAY_AUDIT
                              : RuntimeStateLoadMode::AUTHENTICATED_TIP;
    return loadFromDataDirectoryWithMode(
        directoryConfig, genesisConfig, localPeer, mode, retainLoadedArtifacts,
        cacheConfig
    );
}

RuntimeStateLoadResult RuntimeStateLoader::loadFromDataDirectoryWithMode(
    const NodeDataDirectoryConfig& directoryConfig,
    const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer,
    RuntimeStateLoadMode mode,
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
    // as the writer and keep it through reload and the last index flush.
    std::optional<storage::HistoryWriteLock> historyLock;
    try {
        historyLock.emplace(directoryConfig.rootPath());
        CertifiedBlockAlarm::requireClear(directoryConfig);
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED, error.what());
    }
    return loadUnderLock(directoryConfig, genesisConfig, localPeer, mode,
                         retainLoadedArtifacts, cacheConfig);
}

RuntimeStateLoadResult RuntimeStateLoader::loadUnderLock(
    const NodeDataDirectoryConfig& directoryConfig, const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer, RuntimeStateLoadMode mode, bool retainLoadedArtifacts,
    RuntimeStorageCacheConfig cacheConfig) {
    const auto pinned = NodeDataDirectory::loadManifest(directoryConfig);
    if (!pinned.loaded()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH, pinned.reason());
    }
    const NodeRuntimeManifest manifest = pinned.manifest();

    if (manifest.latestBlockHeight() == std::numeric_limits<std::uint64_t>::max()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                                                "Manifest tip has no successor height.");
    }
    if (manifest.protocolVersion() != genesisConfig.networkParameters().protocolVersion()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                                                "Manifest protocol version mismatch.");
    }
    if (manifest.genesisConfigId() != genesisConfig.deterministicId()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::GENESIS_MISMATCH, "Data directory genesis does not match loader genesis config.");
    }

    // Recovery and full audits can replace derived indexes or invalidate
    // the clean marker. Reject another chain before either path can write.
    const auto& params = genesisConfig.networkParameters();
    if (manifest.chainId() != params.chainId() || manifest.networkName() != params.networkName()) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                                                "Manifest chainId or networkName mismatch.");
    }

    try {
        FinalizedBlockStore::recoverUnderLock(directoryConfig);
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
            HistoryPruningEngine::recoverUnderLock(directoryConfig, genesisConfig);
        if (recovery.status != PruningRecoveryStatus::NOTHING_TO_RECOVER &&
            recovery.status != PruningRecoveryStatus::RECOVERED) {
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
        auto result = mode == RuntimeStateLoadMode::AUTHENTICATED_TIP && !retainLoadedArtifacts
            ? loadAuthenticatedTip(directoryConfig, genesisConfig, localPeer, manifest, cacheConfig)
            : replay(directoryConfig, genesisConfig, localPeer, manifest, nullptr,
                     retainLoadedArtifacts, cacheConfig);
        if (result.loaded()) {
            RetainedHistory::checkAnchor(result.runtime().blockchain(),
                                         HistoryPruningEngine::loadManifest(directoryConfig));
            const bool repairDeferred = mode == RuntimeStateLoadMode::AUTHENTICATED_TIP &&
                !retainLoadedArtifacts && DeferredCheckpoints::pending(directoryConfig) &&
                !finalization::Worker::pending(directoryConfig) &&
                !std::filesystem::exists(std::filesystem::symlink_status(
                    FinalizedBlockStore::commitJournalPath(directoryConfig)));
            finalization::finishRecovery(directoryConfig, result.runtime(), manifest);
            if (repairDeferred)
                DeferredCheckpoints::maintainUnderLock(directoryConfig, result.runtime(), manifest,
                                                       manifest.latestBlockHeight());
        }
        return result;
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            std::string("Failed to load persistent history: ") + error.what());
    }
}

RuntimeStateLoader::HistoricalProjection RuntimeStateLoader::verifyHistorical(
    const NodeDataDirectoryConfig& directory, const crypto::Hash256& genesis,
    const crypto::Hash256& tip) {
    checkHistoricalSource(directory);
    const auto schemaFile = readHistoricalFile(directory.storageSchemaVersionPath());
    const auto schema = storage::StorageSchemaVersion::fromFileContents(schemaFile);
    if (schema.schemaId() != storage::StorageSchemaVersion::nodeDataDirectorySchemaId() ||
        schema.version() != 4 || schema.minimumCompatibleVersion() != 4 ||
        !schema.isStructurallyValid() || schema.toFileContents() != schemaFile) {
        throw std::invalid_argument("Expected an intact schema-4 development history.");
    }
    const auto genesisFile = readHistoricalFile(directory.genesisConfigPath());
    const auto manifestFile = readHistoricalFile(directory.manifestPath());
    const auto config = config::GenesisDocumentCodec::decodeHistorical(genesisFile, genesis);
    const auto manifest = NodeRuntimeManifest::fromFileContents(manifestFile);
    const auto& params = config.networkParameters();
    if (!params.isHistoricalReplay() || params.protocolVersion() != config::kHistoricalProtocolVersion ||
        !manifest.isValid() || manifest.genesisConfigId() != genesis ||
        manifest.latestBlockHeight() == std::numeric_limits<std::uint64_t>::max() ||
        manifest.networkName() != params.networkName() || manifest.chainId() != params.chainId() ||
        manifest.protocolVersion() != params.protocolVersion() || tip.isZero() ||
        manifest.latestBlockHash() != tip) {
        throw std::invalid_argument("Historical manifest differs from the pinned chain.");
    }
    checkHistoricalBlocks(directory, manifest.latestBlockHeight());
    const p2p::PeerInfo peer("historical-audit", "127.0.0.1:1", params.protocolVersion(),
                             0, config.genesisTimestamp());
    HistoricalProjection projection;
    projection.chainId = params.chainId();
    projection.historyHash = historicalBaseHash(schemaFile, genesisFile, manifestFile);
    const auto result = replay(directory, config, peer, manifest, &projection);
    if (!result.loaded()) throw std::runtime_error(result.reason());

    // A source changed during replay must never be associated with an image
    // assembled from another generation of the files.
    checkHistoricalSource(directory);
    checkHistoricalBlocks(directory, projection.height);
    auto observed = historicalBaseHash(readHistoricalFile(directory.storageSchemaVersionPath()),
                                        readHistoricalFile(directory.genesisConfigPath()),
                                        readHistoricalFile(directory.manifestPath()));
    for (std::uint64_t height = 1; height <= projection.height; ++height) {
        const auto file = FinalizedBlockStore::blockFilePath(directory, height);
        observed = appendHistoricalBlock(observed, height, crypto::sha256(readHistoricalFile(file)));
    }
    if (appendHistoricalEvidence(directory, result.runtime().governanceExecutor(), observed) !=
        projection.historyHash) {
        throw std::runtime_error("Historical source changed during verification.");
    }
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

RuntimeStateLoadResult RuntimeStateLoader::loadAuthenticatedTip(
    const NodeDataDirectoryConfig& directoryConfig,
    const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer,
    const NodeRuntimeManifest& manifest,
    RuntimeStorageCacheConfig cacheConfig
) {
    const crypto::ProtocolCryptoContext cryptoContext =
        crypto::ProtocolCryptoContext::fromNetworkName(manifest.networkName());
    if (!cryptoContext.isValid()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Manifest network has invalid crypto context: " + cryptoContext.rejectionReason()
        );
    }

    const config::GenesisBuildResult genesisBuild =
        config::GenesisBuilder::build(genesisConfig);
    if (!genesisBuild.built()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            "Unable to build genesis for authenticated reload: " + genesisBuild.reason()
        );
    }

    const auto anchor = AuthenticatedReplayBase::load(directoryConfig, genesisConfig, manifest);
    const auto anchorHeight = manifest.checkpointHeight();
    const auto firstSetHeight = anchor
        ? anchor->state().validatorSetHistory.firstRecordedHeight() : 1;
    std::shared_ptr<storage::PersistentChainStore> chainStore;
    bool checkRecoveredHistory = false;
    try {
        chainStore = std::make_shared<storage::PersistentChainStore>(
            directoryConfig.chainStoreDirectoryPath(), false);
        const auto storedBase = chainStore->loadBlockByHeight(anchorHeight);
        if (anchor && storedBase) {
            throw std::runtime_error("A checkpoint height cannot contain a block body.");
        }
        if (storedBase && (!storedBase->isGenesisBlock() ||
                   storedBase->hash() != genesisBuild.blockchain().genesisBlock().hash())) {
            throw std::runtime_error("Persistent history does not match the configured genesis.");
        }
        if (!anchor && !storedBase) {
            if (chainStore->storedBlockCount() != 0) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::RUNTIME_START_FAILED,
                    "Persistent history does not match the configured genesis."
                );
            }
            // Empty/cleared store: rebuild cleanly via full replay and refresh persisted state.
            return replay(directoryConfig, genesisConfig, localPeer, manifest, nullptr,
                          false, cacheConfig);
        }
        checkRecoveredHistory = !chainStore->usedCleanOpen() ||
            chainStore->highestStoredBlockHeight() > manifest.latestBlockHeight();
        chainStore->recoverToCommittedHeight(manifest.latestBlockHeight(), /*deferSync=*/true);
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            std::string("Unable to open persistent chain store: ") + error.what()
        );
    }

    const std::uint64_t targetHeight = manifest.latestBlockHeight();
    std::optional<storage::PersistedTipState> persistedTip;
    try {
        persistedTip = chainStore->loadLatestTipState(targetHeight);
    } catch (const std::exception& error) {
        // Fail closed on corrupt persisted tip state; operators must run
        // explicit full-replay audit/recovery rather than silently ignoring tampering.
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            std::string("Persisted authenticated tip state is corrupt: ") + error.what()
        );
    }

    if (!persistedTip.has_value()) {
        // Legacy or unmigrated directory without tipstate yet: rebuild via full
        // replay, which also persists the authenticated tip state on completion.
        return replay(directoryConfig, genesisConfig, localPeer, manifest, nullptr,
                      false, cacheConfig);
    }

    // The trusted anchor is fixed for this directory. The tip cache may lag
    // the manifest and must never move the start of any history index.
    const std::uint64_t baseHeight = persistedTip->height;
    if (baseHeight < anchorHeight || baseHeight > targetHeight) {
        return RuntimeStateLoadResult::rejected(RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                                                "Cached state outside retained heights.");
    }
    // The state cache can lag the manifest. Open a logical prefix for replay
    // and keep published rows intact even if a later artifact is unavailable.
    const auto header = anchor ? std::optional(anchor->header()) : std::nullopt;
    auto chainOpt = core::Blockchain::openFromBackingStore(
        chainStore, baseHeight, cacheConfig.maxCachedBlocks,
        cacheConfig.maxCachedBlockHashes, header);
    auto finalityOpt = consensus::BlockFinalizationRegistry::openFromBackingStore(
        chainStore, baseHeight, cacheConfig.maxCachedFinalizationRecords,
        header ? &*header : nullptr);
    auto valSetOpt = core::ValidatorSetHistory::openFromBackingStore(
        chainStore, baseHeight + 1, cacheConfig.maxCachedValidatorSets, firstSetHeight);
    auto prunerOpt = core::StatePruner::openFromBackingStore(
        chainStore, baseHeight, 100, cacheConfig.maxCachedStateRoots, anchorHeight);
    const auto startingSupply = anchor ? anchor->state().execution.supply
                                       : MonetaryFirewall::genesisSupply(genesisConfig);
    auto supplyOpt = RuntimeSupplyState::openFromBackingStore(
        chainStore, startingSupply, baseHeight, cacheConfig.maxCachedSupplyDeltas, anchorHeight);

    if (!chainOpt.has_value() || !finalityOpt.has_value() ||
        !valSetOpt.has_value() || !prunerOpt.has_value() ||
        !supplyOpt.has_value()) {
        if (baseHeight == 0) {
            return replay(directoryConfig, genesisConfig, localPeer, manifest, nullptr,
                          false, cacheConfig);
        }
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Persistent chain store indices are incomplete for persisted tip height " +
                std::to_string(baseHeight) + "."
        );
    }

    // Cryptographically authenticate persistedTip against genesis, block header,
    // all protocol domains including coin lots, BLS certificate, supply delta, state root,
    // and deterministic next-validator-set projection.
    ProtocolReplayState baseState;
    try {
        if (anchor) {
            anchor->requireMatch(genesisConfig, *chainOpt);
            const auto& window = anchor->state().validatorSetHistory;
            if (chainStore->loadStateRoot(anchorHeight) != anchor->state().stateRoot ||
                chainStore->storedValidatorSetChangeCountThrough(anchorHeight + 1) !=
                    window.totalChangeCount() ||
                !window.forEachChange([&](auto height, const auto& registry) {
                    const auto stored = chainStore->loadValidatorSetChange(height);
                    return stored && stored->encode() == registry.encode();
                })) {
                throw std::runtime_error("History index differs from the pinned checkpoint.");
            }
        } else if (valSetOpt->setAt(1).encode() != genesisBuild.validatorRegistry().encode()) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                "Initial validator set differs from the configured genesis.");
        }
        baseState = ProtocolStateTransition::authenticatePersistedTipState(
            genesisConfig, *persistedTip, *chainOpt, &*valSetOpt);

        if (baseHeight > anchorHeight) {
            const auto tipFinality = finalityOpt->findRecordForHeight(baseHeight);
            if (!tipFinality.has_value() ||
                !BlockTransportCapacity::fitsFinalized(
                    chainOpt->latestBlock(), valSetOpt->setAt(baseHeight).size(), *tipFinality) ||
                !tipFinality->verify(
                    valSetOpt->setAt(baseHeight), cryptoContext.policy(),
                    cryptoContext.signatureProvider())) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                    "Persisted tip finality certificate failed cryptographic verification."
                );
            }

            const auto tipSupplyDelta = supplyOpt->deltaAtHeight(baseHeight);
            if (!tipSupplyDelta.has_value() ||
                tipSupplyDelta->blockHash() != chainOpt->latestBlock().hash() ||
                tipSupplyDelta->supplyAfter() != baseState.execution.supply) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                    "Persisted tip supply delta does not match authenticated supply domain."
                );
            }

            const core::ValidatorRegistry& setAtBase = valSetOpt->setAt(baseHeight);
            const core::ValidatorRegistry expectedNextSet =
                ValidatorSetSchedule::isBoundary(baseHeight)
                    ? ValidatorSetSchedule::project(
                          setAtBase, baseState.execution.validators,
                          baseHeight / NODO_VALIDATOR_EPOCH_BLOCKS + 1, &baseState.execution.staking)
                    : setAtBase;
            if (valSetOpt->setAt(baseHeight + 1).encode() != expectedNextSet.encode()) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                    "Persisted next-height validator set does not match deterministic projection."
                );
            }

            if (prunerOpt->getStateRoot(baseHeight) != persistedTip->stateRoot) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                    "Persisted state root index does not match authenticated tip stateRoot."
                );
            }
        }
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            std::string("Persisted tip state authentication failed: ") + error.what()
        );
    }

    const NodeRuntimeConfig runtimeConfig(
        genesisConfig, localPeer, genesisConfig.networkParameters().maxPeerCount());
    NodeRuntime runtime = NodeRuntime::openAuthenticatedFromStore(
        runtimeConfig, std::move(*chainOpt), std::move(*finalityOpt),
        std::move(*valSetOpt), std::move(*prunerOpt), std::move(*supplyOpt),
        baseState.accounts, baseState.execution.validators,
        baseState.execution.penaltyLedger, baseState.execution.staking, baseState.execution.lots,
        baseState.execution.governance, baseState.execution.burns,
        baseState.execution.encoded, chainStore, cacheConfig, persistedTip->epochCursor);

    // The saved state must identify its own artifact, including during catch-up.
    if (baseHeight > anchorHeight) {
        const std::filesystem::path tipBlockPath =
            FinalizedBlockStore::blockFilePath(directoryConfig, baseHeight);
        if (!std::filesystem::exists(tipBlockPath)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_MISSING,
                "Missing finalized block file: " + tipBlockPath.string()
            );
        }

        std::string rawTipContents;
        try {
            rawTipContents = storage::AtomicFile::readTextFile(tipBlockPath);
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Invalid finalized block file " + tipBlockPath.string() + ": " + error.what()
            );
        }

        const crypto::Hash256 actualFileHash = crypto::sha256(rawTipContents);
        if (persistedTip->tipArtifactFileHash.isZero() ||
            actualFileHash != persistedTip->tipArtifactFileHash) {
            if (baseHeight != targetHeight) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                    "Catch-up base artifact does not match the persisted state.");
            }
            // Decode and validate the tip artifact against the prior state (H-1)
            // so any tampering yields the exact canonical artifact rejection.
            FinalizedBlockArtifact decodedTip;
            try {
                decodedTip =
                    FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(
                        rawTipContents);
            } catch (const std::exception& error) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                    "Invalid finalized block file " + tipBlockPath.string() + ": " + error.what()
                );
            }

            std::optional<NodeRuntime> probeRuntime;
            if (anchor && targetHeight == anchorHeight + 1) {
                probeRuntime = anchor->start(runtimeConfig);
            } else if (targetHeight == 1) {
                const auto started = NodeRuntimeFactory::startFromGenesis(runtimeConfig);
                if (started.started()) {
                    probeRuntime = started.runtime();
                }
            } else {
                try {
                    const auto prevTip = chainStore->loadTipState(targetHeight - 1);
                    // The diagnostic must use the same verified base and
                    // committed prefix as normal replay, even for a stale cache.
                    auto probeChain = core::Blockchain::openFromBackingStore(
                        chainStore, targetHeight - 1, cacheConfig.maxCachedBlocks,
                        cacheConfig.maxCachedBlockHashes, header);
                    auto probeFinality = consensus::BlockFinalizationRegistry::openFromBackingStore(
                        chainStore, targetHeight - 1, cacheConfig.maxCachedFinalizationRecords,
                        header ? &*header : nullptr);
                    // The parent authorizes votes at targetHeight. Its state
                    // cannot authenticate a set chosen by the disputed block.
                    auto probeSets = core::ValidatorSetHistory::openFromBackingStore(
                        chainStore, targetHeight, cacheConfig.maxCachedValidatorSets, firstSetHeight);
                    if (prevTip && prevTip->height == targetHeight - 1 &&
                        probeChain && probeFinality && probeSets) {
                        const ProtocolReplayState prevState =
                            ProtocolStateTransition::authenticatePersistedTipState(
                                genesisConfig, *prevTip, *probeChain, &*probeSets);
                        probeRuntime = NodeRuntime::openAuthenticatedFromStore(
                            runtimeConfig, std::move(*probeChain),
                            std::move(*probeFinality),
                            std::move(*probeSets), core::StatePruner(),
                            RuntimeSupplyState(prevState.execution.supply, targetHeight - 1),
                            prevState.accounts, prevState.execution.validators,
                            prevState.execution.penaltyLedger,
                            prevState.execution.staking, prevState.execution.lots,
                            prevState.execution.governance,
                            prevState.execution.burns,
                            prevState.execution.encoded, nullptr, cacheConfig, prevTip->epochCursor);
                    }
                } catch (const std::exception&) {
                    probeRuntime.reset();
                }
            }

            if (probeRuntime.has_value()) {
                FinalizedArtifactValidationContext probeContext(
                    genesisConfig, *probeRuntime, cryptoContext, tipBlockPath,
                    expectedQuorumVotingWeight(genesisConfig, probeRuntime->validatorSetHistory().setAt(targetHeight)),
                    minimumFeeRawUnits(genesisConfig)
                );
                const ArtifactValidationResult validation =
                    FinalizedArtifactValidator::validate(probeContext, decodedTip);
                if (!validation.accepted()) {
                    return RuntimeStateLoadResult::rejected(
                        statusForArtifactValidation(validation),
                        validation.reason()
                    );
                }
            }
            // A diagnostic replay could overwrite a conflicting digest before
            // reporting rejection. Only migrate a genuinely unbound legacy tip.
            if (!persistedTip->tipArtifactFileHash.isZero()) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                    "Invalid finalized block file " + tipBlockPath.string() +
                        ": artifact file digest does not match authenticated persisted state."
                );
            }
            return replay(directoryConfig, genesisConfig, localPeer, manifest,
                          nullptr, false, cacheConfig);
        }
    }

    // Incremental catch-up when persisted tip state lags the manifest tip:
    // validate and apply ONLY blocks (baseHeight + 1) .. targetHeight.
    const std::int64_t minFee = minimumFeeRawUnits(genesisConfig);
    ProtocolReplayState replayState = std::move(baseState);
    std::size_t replayedDeltaCount = 0;
    crypto::Hash256 lastArtifactFileHash = persistedTip->tipArtifactFileHash;

    for (std::uint64_t height = baseHeight + 1; height <= targetHeight; ++height) {
        const std::filesystem::path blockPath =
            FinalizedBlockStore::blockFilePath(directoryConfig, height);
        if (!std::filesystem::exists(blockPath)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_MISSING,
                "Missing finalized block file: " + blockPath.string()
            );
        }

        std::string rawContents;
        FinalizedBlockArtifact artifact;
        try {
            rawContents = storage::AtomicFile::readTextFile(blockPath);
            artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(
                rawContents);
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Invalid finalized block file " + blockPath.string() + ": " + error.what()
            );
        }

        FinalizedArtifactValidationContext validationContext(
            genesisConfig, runtime, cryptoContext, blockPath,
            expectedQuorumVotingWeight(genesisConfig, runtime.validatorSetHistory().setAt(height)),
            minFee
        );

        const ArtifactValidationResult validation =
            FinalizedArtifactValidator::validate(validationContext, artifact);
        if (!validation.accepted()) {
            return RuntimeStateLoadResult::rejected(
                statusForArtifactValidation(validation),
                validation.reason()
            );
        }

        const ArtifactValidationResult finalization =
            FinalityArtifactValidator::applyFinalization(validationContext, artifact);
        if (!finalization.accepted()) {
            return RuntimeStateLoadResult::rejected(
                statusForArtifactValidation(finalization),
                finalization.reason()
            );
        }

        if (artifact.isValid()) {
            const crypto::Hash256 firstDigest = artifact.artifactDigest();
            if (artifact.artifactDigest() != firstDigest) {
                return RuntimeStateLoadResult::rejected(
                    RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                    "Failed to reload Nodo runtime: non-deterministic artifact digest at block " +
                        std::to_string(height) + ". Storage integrity cannot be guaranteed."
                );
            }
        }

        try {
            if (validationContext.hasStatePreview() &&
                validationContext.hasPostExecutionState()) {
                replayState.accounts = validationContext.statePreview().accountState();
                replayState.execution = validationContext.postExecutionState();
                replayState.parentHeader = artifact.block().header();
                replayState.stateRoot = validationContext.statePreview().stateRoot();
                replayState.receiptsRoot = validationContext.statePreview().receiptsRoot();
                replayState.totalFee = validationContext.statePreview().totalFee();
            } else {
                replayState = ProtocolStateTransition::replayBlock(
                    genesisConfig, replayState, artifact.block(), minFee,
                    artifact.block().timestamp()
                );
            }
            if (replayState.execution.supply != artifact.supplyDelta().supplyAfter()) {
                throw std::logic_error("Replayed transaction supply differs from persisted delta.");
            }
            runtime.mutableSupplyState().applyFinalizedDelta(artifact.supplyDelta());
            ProtocolStateTransition::applyReplayDomainsToRuntime(runtime, replayState);
            runtime.setCachedAccountStateAtTip(replayState.accounts);

            const FinalizedSlashingEvidenceAuditResult slashingAudit =
                FinalizedSlashingEvidenceAudit::auditBlockEffects(
                    artifact.block(), runtime.validatorPenaltyLedger(),
                    runtime.validatorRegistry(), runtime.stakingRegistry()
                );
            if (!slashingAudit.passed()) {
                throw std::logic_error(slashingAudit.reason());
            }
        } catch (const std::exception& error) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Protocol state replay failed at block " +
                    std::to_string(artifact.block().index()) + ": " + error.what()
            );
        }

        if (!ValidatorSetSchedule::recordNext(
                artifact.block().index(), runtime.validatorRegistry(),
                runtime.mutableValidatorSetHistory(), &runtime.stakingRegistry())) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Validator set history conflict while replaying block " +
                    std::to_string(artifact.block().index())
            );
        }
        replayState.validatorSetHistory = runtime.validatorSetHistory();

        runtime.mutableStatePruner().recordStateRoot(
            artifact.block().index(), artifact.postStateRoot());
        runtime.mutableStatePruner().pruneHistory(artifact.block().index());

        lastArtifactFileHash = crypto::sha256(rawContents);
        if (height % 32 == 0 || height == targetHeight) {
            runtime.flushPersistentChainStoreOverlays();
            replayState.validatorSetHistory = runtime.validatorSetHistory();
        }
        ++replayedDeltaCount;
    }

    const std::uint64_t nextConsensusHeight =
        runtime.blockchain().nextHeight();
    if (runtime.consensusRoundManager().currentState().height() != nextConsensusHeight) {
        constexpr std::uint64_t nextRound = 1;
        const std::string proposer = consensus::ProposerSchedule::selectProposer(
            runtime.validatorSetHistory().setAt(nextConsensusHeight),
            genesisConfig.networkParameters().chainId(),
            nextConsensusHeight, nextRound);
        runtime.mutableConsensusRoundManager().advanceToHeight(
            nextConsensusHeight, nextRound, proposer,
            runtime.blockchain().tipTimestamp() + 1,
            genesisConfig.networkParameters().targetBlockTimeSeconds());
    }

    const std::optional<consensus::ConsensusRoundState> recoveredRound =
        consensus::ConsensusRecoveryStore::load(
            directoryConfig.consensusRecoveryPath());
    if (recoveredRound.has_value() &&
        recoveredRound->height() == nextConsensusHeight) {
        std::string proposerError;
        if (!validateRecoveredRoundProposer(
                runtime.validatorSetHistory(),
                genesisConfig.networkParameters().chainId(),
                *recoveredRound, &proposerError)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::MANIFEST_MISMATCH, proposerError);
        }
        runtime.mutableConsensusRoundManager().advanceToHeight(
            recoveredRound->height(), recoveredRound->round(),
            recoveredRound->proposerAddress(), recoveredRound->roundStartedAt(),
            genesisConfig.networkParameters().targetBlockTimeSeconds());
    }

    if (runtime.blockchain().tipHeight() != manifest.latestBlockHeight() ||
        runtime.blockchain().tipHash() != manifest.latestBlockHash()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Authenticated chain latest block does not match manifest.");
    }

    const core::AccountStateView tipAccountState = replayState.accounts;
    const std::optional<crypto::Hash256> computedStateRoot = replayState.stateRoot;
    if (!computedStateRoot.has_value() ||
        *computedStateRoot != manifest.latestStateRoot()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MANIFEST_MISMATCH,
            "Manifest latestStateRoot does not match authenticated protocol state.");
    }

    const std::uint64_t effectiveMinimumFeeRaw =
        runtime.effectiveMinimumFeeRawUnits();
    if (effectiveMinimumFeeRaw > static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max())) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED,
            "Governed minimum fee exceeds supported Amount range.");
    }

    const TransactionAdmissionContext admissionContext(tipAccountState, runtime);
    const PersistentMempoolLoadResult mempoolLoad =
        PersistentMempoolStore::loadIntoMempool(
            directoryConfig, runtime.mutableMempool(), cryptoContext.policy(),
            crypto::SecurityContext::USER_TRANSACTION,
            cryptoContext.userSignatureProvider(), admissionContext);
    if (!mempoolLoad.loaded()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::MEMPOOL_LOAD_FAILED, mempoolLoad.reason());
    }

    const ProtocolInvariantCheckResult invariantCheck =
        ProtocolInvariantChecker::checkRuntimeAgainstManifestAtTip(
            runtime, manifest);
    if (!invariantCheck.passed()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            "Authenticated runtime failed tip protocol invariant check: " +
                invariantCheck.reason());
    }

    if (!runtime.isValid()) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            "Authenticated runtime failed final tip validation.");
    }

    // File checksums establish local integrity only. A repaired index must
    // describe the entire chain linked to the authenticated tip and its
    // genesis or checkpoint. Keep clean restarts independent of history size.
    if (checkRecoveredHistory) {
        if (!runtime.blockchain().isValid()) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::MANIFEST_MISMATCH,
                "Recovered history does not link the authenticated base and tip.");
        }
        if (!chainStore->verifyLookupIndexes()) {
            chainStore->rebuildLookupIndexes();
        }
    }
    chainStore->setDurableSync(true);
    chainStore->sync();
    if (replayedDeltaCount > 0 || (baseHeight && !persistedTip->epochCursor)) {
        persistedTip = ProtocolStateTransition::buildPersistedTipState(runtime, lastArtifactFileHash);
        chainStore->putTipState(*persistedTip);
    }
    runtime.markEpochPublished();
    AuthenticatedAccountTip::bind(runtime, *persistedTip);
    return RuntimeStateLoadResult::loaded(
        runtime, manifest, static_cast<std::size_t>(targetHeight - anchorHeight),
        mempoolLoad.loadedTransactionCount(), {}, true, replayedDeltaCount);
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

    if (projection && manifest.checkpointHeight() != 0) {
        throw std::invalid_argument("Historical projection requires a complete genesis history.");
    }
    const auto anchor = AuthenticatedReplayBase::load(directoryConfig, genesisConfig, manifest);
    NodeRuntime runtime = anchor ? anchor->start(runtimeConfig) : start.runtime();

    std::shared_ptr<storage::PersistentChainStore> chainStore;
    if (projection == nullptr) {
        try {
            chainStore = std::make_shared<storage::PersistentChainStore>(
                directoryConfig.chainStoreDirectoryPath(), false,
                storage::PersistentChainStore::OpenMode::FULL_SCAN);
            const auto storedBase = chainStore->loadBlockByHeight(runtime.blockchain().baseHeight());
            if (anchor && storedBase) {
                throw std::runtime_error("A checkpoint height cannot contain a block body.");
            }
            if (!anchor && ((storedBase && (!storedBase->isGenesisBlock() ||
                             storedBase->hash() != runtime.blockchain().baseHash())) ||
                            (!storedBase && chainStore->storedBlockCount() != 0))) {
                throw std::runtime_error("Persistent history does not match the configured base.");
            }
            // The indices are independent. Other tables can have a pending
            // tail even if the first block write never completed.
            chainStore->recoverToCommittedHeight(manifest.latestBlockHeight(), /*deferSync=*/true);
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
    crypto::Hash256 lastArtifactFileHash;

    try {
        replayState = anchor ? anchor->state() : ProtocolStateTransition::initialReplayState(genesisConfig);
        replayState.validatorSetHistory = runtime.validatorSetHistory();
    } catch (const std::exception& error) {
        return RuntimeStateLoadResult::rejected(
            RuntimeStateLoadStatus::RUNTIME_START_FAILED,
            std::string("Unable to initialize canonical protocol replay: ") + error.what()
        );
    }

    for (auto height = runtime.blockchain().nextHeight(); height <= manifest.latestBlockHeight(); ++height) {
        const std::filesystem::path blockPath =
            FinalizedBlockStore::blockFilePath(directoryConfig, height);

        if (!std::filesystem::exists(blockPath)) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_MISSING,
                "Missing finalized block file: " + blockPath.string()
            );
        }

        std::string rawContents;
        FinalizedBlockArtifact artifact;

        try {
            rawContents = projection ? readHistoricalFile(blockPath)
                                     : storage::AtomicFile::readTextFile(blockPath);
            artifact = FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(
                rawContents);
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
            expectedQuorumVotingWeight(genesisConfig, runtime.validatorSetHistory().setAt(height)),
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
            if (validationContext.hasStatePreview() &&
                validationContext.hasPostExecutionState()) {
                replayState.accounts = validationContext.statePreview().accountState();
                replayState.execution = validationContext.postExecutionState();
                replayState.parentHeader = artifact.block().header();
                replayState.stateRoot = validationContext.statePreview().stateRoot();
                replayState.receiptsRoot = validationContext.statePreview().receiptsRoot();
                replayState.totalFee = validationContext.statePreview().totalFee();
            } else {
                replayState = ProtocolStateTransition::replayBlock(
                    genesisConfig,
                    replayState,
                    artifact.block(),
                    minFee,
                    artifact.block().timestamp()
                );
            }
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
                runtime.mutableValidatorSetHistory(), &runtime.stakingRegistry())) {
            return RuntimeStateLoadResult::rejected(
                RuntimeStateLoadStatus::BLOCK_FILE_INVALID,
                "Validator set history conflict while replaying block "
                    + std::to_string(artifact.block().index())
            );
        }

        replayState.validatorSetHistory = runtime.validatorSetHistory();
        runtime.mutableStatePruner().recordStateRoot(
            artifact.block().index(),
            artifact.postStateRoot()
        );
        runtime.mutableStatePruner().pruneHistory(artifact.block().index());

        lastArtifactFileHash = crypto::sha256(rawContents);
        if (projection) {
            projection->historyHash = appendHistoricalBlock(projection->historyHash, height,
                                                            lastArtifactFileHash);
        }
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
    }

    if (manifest.latestBlockHeight() > 0) {
        runtime.mutableStatePruner().pruneHistory(manifest.latestBlockHeight());
    }

    const std::uint64_t nextConsensusHeight =
        runtime.blockchain().nextHeight();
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
            runtime.blockchain().tipTimestamp() + 1,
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

    if (runtime.blockchain().tipHeight() != manifest.latestBlockHeight() ||
        runtime.blockchain().tipHash() != manifest.latestBlockHash()) {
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
        projection->historyHash = appendHistoricalEvidence(directoryConfig,
            replayState.execution.governance, projection->historyHash);
        buildHistoricalImages(runtime, manifest, replayState, lastArtifactFileHash, *projection);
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

    const TransactionAdmissionContext admissionContext(tipAccountState, runtime);
    const PersistentMempoolLoadResult mempoolLoad =
        PersistentMempoolStore::loadIntoMempool(
            directoryConfig,
            runtime.mutableMempool(),
            cryptoContext.policy(),
            crypto::SecurityContext::USER_TRANSACTION,
            cryptoContext.userSignatureProvider(),
            admissionContext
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

    if (!chainStore->verifyLookupIndexes()) {
        chainStore->rebuildLookupIndexes();
    }
    chainStore->setDurableSync(true);
    chainStore->sync();

    // Only a successfully validated canonical replay may repair a damaged
    // slot. A failed audit leaves both files available for diagnosis.
    const auto rebuiltTip = ProtocolStateTransition::buildPersistedTipState(runtime, lastArtifactFileHash);
    chainStore->repairTipStateAfterReplay(rebuiltTip);
    runtime.markEpochPublished();
    AuthenticatedAccountTip::bind(runtime, rebuiltTip);

    return RuntimeStateLoadResult::loaded(
        runtime, manifest,
        loadedBlockCount, mempoolLoad.loadedTransactionCount(),
        std::move(loadedArtifacts),
        false,
        loadedBlockCount
    );
}

} // namespace nodo::node
