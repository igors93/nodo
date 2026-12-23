#include "utils/SafeScalar.hpp"
#include "node/SnapshotCapacity.hpp"
#include "utils/Logger.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/CommittedEpochReports.hpp"
#include "node/V1ArtifactStream.hpp"

#include "config/GenesisDocumentCodec.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "core/GenesisVerifier.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/FastSyncSnapshotService.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include <array>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

constexpr const char* MANIFEST_VERSION =
    "NODO_RUNTIME_MANIFEST_V1";

bool isSafeScalar(
    const std::string& value
) {
  return utils::isSafeIdentifier(value, std::string::npos, "_-.:/#");
}

bool isSafePath(
    const std::filesystem::path& path
) {
    if (path.empty()) {
        return false;
    }

    for (const auto& part : path) {
        const std::string text =
            part.string();

        if (text == "..") {
            return false;
        }
    }

    return true;
}

std::uint64_t parseU64(
    const std::map<std::string, std::string>& fields,
    const std::string& key
) {
    const auto found =
        fields.find(key);

    if (found == fields.end()) {
        throw std::invalid_argument("Manifest field missing: " + key);
    }

    for (const char current : found->second) {
        if (current < '0' || current > '9') {
            throw std::invalid_argument("Manifest numeric field is malformed: " + key);
        }
    }

    std::size_t parsedSize = 0;
    const std::uint64_t parsed =
        static_cast<std::uint64_t>(
            std::stoull(
                found->second,
                &parsedSize
            )
        );

    if (parsedSize != found->second.size()) {
        throw std::invalid_argument("Manifest numeric field is malformed: " + key);
    }

    return parsed;
}

std::int64_t parseI64(
    const std::map<std::string, std::string>& fields,
    const std::string& key
) {
    const auto found =
        fields.find(key);

    if (found == fields.end()) {
        throw std::invalid_argument("Manifest field missing: " + key);
    }

    for (std::size_t index = 0; index < found->second.size(); ++index) {
        const char current =
            found->second[index];

        if (current == '-' && index == 0 && found->second.size() > 1) {
            continue;
        }

        if (current < '0' || current > '9') {
            throw std::invalid_argument("Manifest numeric field is malformed: " + key);
        }
    }

    std::size_t parsedSize = 0;
    const std::int64_t parsed =
        static_cast<std::int64_t>(
            std::stoll(
                found->second,
                &parsedSize
            )
        );

    if (parsedSize != found->second.size()) {
        throw std::invalid_argument("Manifest numeric field is malformed: " + key);
    }

    return parsed;
}

std::string parseString(
    const std::map<std::string, std::string>& fields,
    const std::string& key
) {
    const auto found =
        fields.find(key);

    if (found == fields.end()) {
        throw std::invalid_argument("Manifest field missing: " + key);
    }

    return found->second;
}

void requireSafeScalarField(
    const std::string& key,
    const std::string& value
) {
    if (!isSafeScalar(value)) {
        throw std::invalid_argument("Manifest field is malformed: " + key);
    }
}

crypto::Hash256 latestStateRootForRuntime(
    const NodeRuntime& runtime
) {
    std::optional<crypto::Hash256> stateRoot =
        runtime.blockchain().tipStateRoot();

    if (!stateRoot.has_value() && runtime.blockchain().tipHeight() == 0) {
        stateRoot = ProtocolStateTransition::initialReplayState(runtime.config().genesisConfig()).stateRoot;
    }

    if (!stateRoot.has_value()) {
        throw std::invalid_argument("Runtime protocol state root is absent.");
    }

    return *stateRoot;
}

std::optional<std::string> detectExistingInstallationWithoutManifest(
    const NodeDataDirectoryConfig& directoryConfig
) {
    std::error_code statusError;
    const std::filesystem::file_status rootStatus =
        std::filesystem::symlink_status(directoryConfig.rootPath(), statusError);
    if (statusError && rootStatus.type() != std::filesystem::file_type::not_found) {
        return "Failed to inspect node data directory '" +
               directoryConfig.rootPath().string() + "': " +
               statusError.message();
    }
    if (!std::filesystem::exists(rootStatus)) {
        return std::nullopt;
    }
    if (!std::filesystem::is_directory(rootStatus)) {
        return "Node data directory path exists and is not a directory: " +
               directoryConfig.rootPath().string();
    }

    std::error_code schemaStatusError;
    const std::filesystem::file_status schemaStatus =
        std::filesystem::symlink_status(
            directoryConfig.storageSchemaVersionPath(),
            schemaStatusError
        );
    if (schemaStatusError &&
        schemaStatus.type() != std::filesystem::file_type::not_found) {
        return "Failed to inspect storage schema marker: " +
               schemaStatusError.message();
    }
    if (std::filesystem::exists(schemaStatus)) {
        const storage::StorageSchemaValidationResult schemaValidation =
            storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
                directoryConfig.rootPath()
            );
        if (!schemaValidation.accepted()) {
            return "Existing node data directory is missing manifest.nodo and "
                   "has an invalid or unsupported storage schema: " +
                   schemaValidation.reason();
        }
        return "Existing node data directory is missing manifest.nodo but "
               "contains storage_schema.nodo; refusing to reinitialize.";
    }

    const std::array<std::filesystem::path, 6> installationArtifacts = {
        directoryConfig.genesisConfigPath(),
        directoryConfig.blocksDirectoryPath(),
        directoryConfig.peersDirectoryPath(),
        directoryConfig.mempoolDirectoryPath(),
        directoryConfig.runtimeDirectoryPath(),
        directoryConfig.historyDirectoryPath(),
    };
    for (const auto& artifactPath : installationArtifacts) {
        std::error_code artifactError;
        const std::filesystem::file_status artifactStatus =
            std::filesystem::symlink_status(artifactPath, artifactError);
        if (artifactError &&
            artifactStatus.type() != std::filesystem::file_type::not_found) {
            return "Failed to inspect existing node data path '" +
                   artifactPath.filename().string() + "': " +
                   artifactError.message();
        }
        if (std::filesystem::exists(artifactStatus)) {
            return "Existing node data directory is missing manifest.nodo and "
                   "already contains '" +
                   artifactPath.filename().string() +
                   "'; refusing to reinitialize existing data.";
        }
    }

    return std::nullopt;
}

} // namespace

NodeDataDirectoryConfig::NodeDataDirectoryConfig()
    : m_rootPath(".nodo") {}

NodeDataDirectoryConfig::NodeDataDirectoryConfig(
    std::filesystem::path rootPath
)
    : m_rootPath(std::move(rootPath)) {}

const std::filesystem::path& NodeDataDirectoryConfig::rootPath() const {
    return m_rootPath;
}

std::filesystem::path NodeDataDirectoryConfig::manifestPath() const {
    return m_rootPath / "manifest.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::storageSchemaVersionPath() const {
    return storage::StorageSchemaVersionFile::pathForRoot(m_rootPath);
}

std::filesystem::path NodeDataDirectoryConfig::genesisConfigPath() const {
    return m_rootPath / "genesis.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::localPeerPath() const {
    return m_rootPath / "peers" / "local_peer.nodo";
}

namespace {
// Readers select the immutable installation generation with the very same
// manifest that selects the chain store. Until publication the genesis
// round and its durable signing reservations must remain untouched.
std::filesystem::path activeHistoryRoot(const NodeDataDirectoryConfig &directory) {
    const auto &root = directory.rootPath();
    if (!std::filesystem::exists(root / "bootstrap") ||
        !std::filesystem::exists(directory.manifestPath())) return root;
    const auto published = NodeDataDirectory::loadManifest(directory);
    if (!published.loaded()) throw std::runtime_error("Cannot select active checkpoint history.");
    return published.manifest().checkpointHeight()
        ? directory.checkpointDirectoryPath(published.manifest().checkpointId()) : root;
}
} // namespace

std::filesystem::path NodeDataDirectoryConfig::runtimeSnapshotPath() const {
    return activeHistoryRoot(*this) / "runtime" / "runtime_snapshot.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::epochSnapshotManifestPath() const {
    return activeHistoryRoot(*this) / "runtime" / "epoch_snapshot_manifest.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::fastSyncSnapshotsDirectoryPath() const {
    return activeHistoryRoot(*this) / "runtime" / "fast_sync_snapshots";
}

std::filesystem::path NodeDataDirectoryConfig::pruningManifestPath() const {
    return m_rootPath / "runtime" / "pruning_manifest.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::prunedBlocksDirectoryPath() const {
    return m_rootPath / "runtime" / "pruned_blocks";
}

std::filesystem::path NodeDataDirectoryConfig::consensusRecoveryPath() const {
    return activeHistoryRoot(*this) / "runtime" / "consensus_round.nodo";
}

std::filesystem::path
NodeDataDirectoryConfig::pendingSlashingEvidenceDirectoryPath() const {
    return m_rootPath / "runtime" / "pending_slashing_evidence";
}

std::filesystem::path NodeDataDirectoryConfig::blocksDirectoryPath() const {
    return activeHistoryRoot(*this) / "blocks";
}

std::filesystem::path NodeDataDirectoryConfig::chainStoreDirectoryPath() const {
    if (std::filesystem::exists(manifestPath())) {
        const auto loaded = NodeDataDirectory::loadManifest(*this);
        if (!loaded.loaded()) {
            throw std::runtime_error("Cannot select the active history store: " + loaded.reason());
        }
        if (loaded.manifest().checkpointHeight() != 0) {
            return checkpointDirectoryPath(loaded.manifest().checkpointId()) / "store";
        }
    }
    return blocksDirectoryPath() / "store";
}

std::filesystem::path NodeDataDirectoryConfig::checkpointDirectoryPath(
    const crypto::Hash256& id) const {
    return rootPath() / "bootstrap" / id.toHex();
}

std::filesystem::path NodeDataDirectoryConfig::keysDirectoryPath() const {
    return m_rootPath / "keys";
}

std::filesystem::path NodeDataDirectoryConfig::peersDirectoryPath() const {
    return m_rootPath / "peers";
}

std::filesystem::path NodeDataDirectoryConfig::mempoolDirectoryPath() const {
    return m_rootPath / "mempool";
}

std::filesystem::path NodeDataDirectoryConfig::runtimeDirectoryPath() const {
    return m_rootPath / "runtime";
}

std::filesystem::path NodeDataDirectoryConfig::signingGuardPath() const {
    return runtimeDirectoryPath() / "signing_guard.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::governanceLifecycleDirectoryPath() const {
    return m_rootPath / "runtime" / "governance_lifecycle";
}

std::filesystem::path NodeDataDirectoryConfig::governanceLifecyclePath(
    const std::string& lifecycleId
) const {
    return governanceLifecycleDirectoryPath() / (lifecycleId + ".govlife");
}

std::filesystem::path NodeDataDirectoryConfig::epochMonetaryReportPath() const {
    return activeHistoryRoot(*this) / "runtime" / "epoch_monetary_report.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::epochTreasuryReportPath() const {
    return activeHistoryRoot(*this) / "runtime" / "epoch_treasury_report.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::runtimeSafetyStatePath() const {
    return m_rootPath / "runtime" / "safety_state.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::historyDirectoryPath() const {
    return m_rootPath / "history";
}

std::filesystem::path NodeDataDirectoryConfig::checkpointsDirectoryPath() const {
    return historyDirectoryPath() / "checkpoints";
}

std::filesystem::path
NodeDataDirectoryConfig::checkpointConflictsDirectoryPath() const {
    return checkpointsDirectoryPath() / "conflicts";
}

std::filesystem::path
NodeDataDirectoryConfig::checkpointSnapshotsDirectoryPath() const {
    return historyDirectoryPath() / "snapshots";
}

std::filesystem::path NodeDataDirectoryConfig::archiveDirectoryPath() const {
    return historyDirectoryPath() / "archive";
}

std::filesystem::path
NodeDataDirectoryConfig::archiveCommitmentsDirectoryPath() const {
    return archiveDirectoryPath() / "commitments";
}

std::filesystem::path NodeDataDirectoryConfig::archiveLedgerPath() const {
    return archiveDirectoryPath() / "ledger.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::historyPruningDirectoryPath() const {
    return historyDirectoryPath() / "pruning";
}

std::filesystem::path NodeDataDirectoryConfig::historyPruningManifestPath() const {
    return historyPruningDirectoryPath() / "manifest.nodo";
}

std::filesystem::path NodeDataDirectoryConfig::pruningJournalPath() const {
    return historyPruningDirectoryPath() / "journal.nodo";
}

bool NodeDataDirectoryConfig::isValid() const {
    return isSafePath(m_rootPath);
}

std::string NodeDataDirectoryConfig::serialize() const {
    std::ostringstream oss;

    oss << "NodeDataDirectoryConfig{"
        << "rootPath=" << m_rootPath.string()
        << "}";

    return oss.str();
}

NodeRuntimeManifest::NodeRuntimeManifest()
    : m_chainId(""),
      m_networkName(""),
      m_protocolVersion(""),
      m_genesisConfigId(),
      m_latestBlockHeight(0),
      m_latestBlockHash(),
      m_latestStateRoot(),
      m_validatorCount(0),
      m_peerCount(0),
      m_createdAt(0),
      m_updatedAt(0) {}

NodeRuntimeManifest::NodeRuntimeManifest(
    std::string chainId,
    std::string networkName,
    std::string protocolVersion,
    crypto::Hash256 genesisConfigId,
    std::uint64_t latestBlockHeight,
    crypto::Hash256 latestBlockHash,
    crypto::Hash256 latestStateRoot,
    std::size_t validatorCount,
    std::size_t peerCount,
    std::int64_t createdAt,
    std::int64_t updatedAt
)
    : m_chainId(std::move(chainId)),
      m_networkName(std::move(networkName)),
      m_protocolVersion(std::move(protocolVersion)),
      m_genesisConfigId(std::move(genesisConfigId)),
      m_latestBlockHeight(latestBlockHeight),
      m_latestBlockHash(latestBlockHash),
      m_latestStateRoot(latestStateRoot),
      m_validatorCount(validatorCount),
      m_peerCount(peerCount),
      m_createdAt(createdAt),
      m_updatedAt(updatedAt) {}

const std::string& NodeRuntimeManifest::chainId() const {
    return m_chainId;
}

const std::string& NodeRuntimeManifest::networkName() const {
    return m_networkName;
}

const std::string& NodeRuntimeManifest::protocolVersion() const {
    return m_protocolVersion;
}

const crypto::Hash256& NodeRuntimeManifest::genesisConfigId() const {
    return m_genesisConfigId;
}

std::uint64_t NodeRuntimeManifest::latestBlockHeight() const {
    return m_latestBlockHeight;
}

const crypto::Hash256& NodeRuntimeManifest::latestBlockHash() const {
    return m_latestBlockHash;
}

const crypto::Hash256& NodeRuntimeManifest::latestStateRoot() const {
    return m_latestStateRoot;
}

std::size_t NodeRuntimeManifest::validatorCount() const {
    return m_validatorCount;
}

std::size_t NodeRuntimeManifest::peerCount() const {
    return m_peerCount;
}

std::int64_t NodeRuntimeManifest::createdAt() const {
    return m_createdAt;
}

std::int64_t NodeRuntimeManifest::updatedAt() const {
    return m_updatedAt;
}

bool NodeRuntimeManifest::isValid() const {
    return isSafeScalar(m_chainId) &&
           isSafeScalar(m_networkName) &&
           isSafeScalar(m_protocolVersion) &&
           !m_genesisConfigId.isZero() &&
           !m_latestBlockHash.isZero() &&
           !m_latestStateRoot.isZero() &&
           m_validatorCount > 0 &&
           m_createdAt > 0 &&
           m_updatedAt >= m_createdAt &&
           (m_checkpointHeight == 0
                ? m_checkpointId.isZero() && m_checkpointProofHash.isZero() &&
                  m_checkpointAcceptedAt == 0
                : m_checkpointHeight <= m_latestBlockHeight &&
                  !m_checkpointId.isZero() && !m_checkpointProofHash.isZero() &&
                  m_checkpointAcceptedAt >= m_createdAt && m_checkpointAcceptedAt <= m_updatedAt);
}

std::string NodeRuntimeManifest::serialize() const {
    std::ostringstream oss;

    oss << "NodeRuntimeManifest{"
        << "chainId=" << m_chainId
        << ";networkName=" << m_networkName
        << ";protocolVersion=" << m_protocolVersion
        << ";genesisConfigId=" << m_genesisConfigId.toHex()
        << ";latestBlockHeight=" << m_latestBlockHeight
        << ";latestBlockHash=" << m_latestBlockHash.toHex()
        << ";latestStateRoot=" << m_latestStateRoot.toHex()
        << ";validatorCount=" << m_validatorCount
        << ";peerCount=" << m_peerCount
        << ";createdAt=" << m_createdAt
        << ";updatedAt=" << m_updatedAt
        << "}";

    return oss.str();
}

std::string NodeRuntimeManifest::toFileContents() const {
    std::vector<std::pair<std::string, std::string>> fields{
            {"chainId", m_chainId},
            {"networkName", m_networkName},
            {"protocolVersion", m_protocolVersion},
            {"genesisConfigId", m_genesisConfigId.toHex()},
            {"latestBlockHeight", std::to_string(m_latestBlockHeight)},
            {"latestBlockHash", m_latestBlockHash.toHex()},
            {"latestStateRoot", m_latestStateRoot.toHex()},
            {"validatorCount", std::to_string(m_validatorCount)},
            {"peerCount", std::to_string(m_peerCount)},
            {"createdAt", std::to_string(m_createdAt)},
            {"updatedAt", std::to_string(m_updatedAt)}
    };
    if (m_checkpointHeight != 0) {
        fields.emplace_back("checkpointHeight", std::to_string(m_checkpointHeight));
        fields.emplace_back("checkpointId", m_checkpointId.toHex());
        fields.emplace_back("checkpointProofHash", m_checkpointProofHash.toHex());
        fields.emplace_back("checkpointAcceptedAt", std::to_string(m_checkpointAcceptedAt));
    }
    return serialization::KeyValueFileCodec::serialize(MANIFEST_VERSION, fields);
}

NodeRuntimeManifest NodeRuntimeManifest::fromFileContents(
    const std::string& contents
) {
    const serialization::KeyValueFileDocument document =
        serialization::KeyValueFileCodec::parse(
            contents,
            MANIFEST_VERSION
        );

    document.requireOnlyFields(
        {
            "chainId",
            "networkName",
            "protocolVersion",
            "genesisConfigId",
            "latestBlockHeight",
            "latestBlockHash",
            "latestStateRoot",
            "validatorCount",
            "peerCount",
            "createdAt",
            "updatedAt",
            "checkpointHeight",
            "checkpointId",
            "checkpointProofHash",
            "checkpointAcceptedAt"
        }
    );

    const std::map<std::string, std::string> fields =
        document.fields();

    const std::string chainId = parseString(fields, "chainId");
    const std::string networkName = parseString(fields, "networkName");
    const std::string protocolVersion = parseString(fields, "protocolVersion");
    const crypto::Hash256 genesisConfigId = document.requireHash("genesisConfigId");
    const std::uint64_t latestBlockHeight = parseU64(fields, "latestBlockHeight");
    const crypto::Hash256 latestBlockHash = document.requireHash("latestBlockHash");
    const crypto::Hash256 latestStateRoot = document.requireHash("latestStateRoot");
    const std::uint64_t validatorCount = parseU64(fields, "validatorCount");
    const std::uint64_t peerCount = parseU64(fields, "peerCount");
    const std::int64_t createdAt = parseI64(fields, "createdAt");
    const std::int64_t updatedAt = parseI64(fields, "updatedAt");

    requireSafeScalarField("chainId", chainId);
    requireSafeScalarField("networkName", networkName);
    requireSafeScalarField("protocolVersion", protocolVersion);

    if (validatorCount == 0) {
        throw std::invalid_argument("Manifest numeric field must be positive: validatorCount");
    }

    if (createdAt <= 0) {
        throw std::invalid_argument("Manifest numeric field must be positive: createdAt");
    }

    if (updatedAt < createdAt) {
        throw std::invalid_argument("Manifest numeric field is inconsistent: updatedAt");
    }

    NodeRuntimeManifest manifest(
        chainId,
        networkName,
        protocolVersion,
        genesisConfigId,
        latestBlockHeight,
        latestBlockHash,
        latestStateRoot,
        static_cast<std::size_t>(validatorCount),
        static_cast<std::size_t>(peerCount),
        createdAt,
        updatedAt
    );

    if (fields.contains("checkpointHeight")) {
        manifest.m_checkpointHeight = parseU64(fields, "checkpointHeight");
        manifest.m_checkpointId = document.requireHash("checkpointId");
        manifest.m_checkpointProofHash = document.requireHash("checkpointProofHash");
        manifest.m_checkpointAcceptedAt = parseI64(fields, "checkpointAcceptedAt");
    }
    if (!manifest.isValid()) {
        throw std::invalid_argument("Parsed manifest is invalid.");
    }

    if (contents != manifest.toFileContents()) {
        throw std::invalid_argument("Manifest file is not canonical.");
    }

    return manifest;
}

NodeRuntimeManifest NodeRuntimeManifest::fromRuntime(
    const NodeRuntime& runtime,
    std::int64_t createdAt,
    std::int64_t updatedAt
) {
    const config::GenesisConfig& genesisConfig =
        runtime.config().genesisConfig();

    NodeRuntimeManifest result(
        genesisConfig.networkParameters().chainId(),
        genesisConfig.networkParameters().networkName(),
        genesisConfig.networkParameters().protocolVersion(),
        genesisConfig.deterministicId(),
        runtime.blockchain().tipHeight(),
        runtime.blockchain().tipHash(),
        latestStateRootForRuntime(runtime),
        runtime.validatorRegistry().activeCount(),
        runtime.peerManager().size(),
        createdAt,
        updatedAt
    );
    if (const auto base = runtime.blockchain().replayBase()) {
        base->requireMatch(genesisConfig, runtime.blockchain());
        result.m_checkpointHeight = base->checkpoint().height();
        result.m_checkpointId = base->checkpointId();
        result.m_checkpointProofHash = base->proofHash();
        result.m_checkpointAcceptedAt = base->acceptedAt();
    }
    return result;
}

std::string nodeDataDirectoryInitStatusToString(
    NodeDataDirectoryInitStatus status
) {
    switch (status) {
        case NodeDataDirectoryInitStatus::INITIALIZED:
            return "INITIALIZED";
        case NodeDataDirectoryInitStatus::ALREADY_INITIALIZED:
            return "ALREADY_INITIALIZED";
        case NodeDataDirectoryInitStatus::INVALID_CONFIG:
            return "INVALID_CONFIG";
        case NodeDataDirectoryInitStatus::INVALID_GENESIS_CONFIG:
            return "INVALID_GENESIS_CONFIG";
        case NodeDataDirectoryInitStatus::INVALID_LOCAL_PEER:
            return "INVALID_LOCAL_PEER";
        case NodeDataDirectoryInitStatus::GENESIS_BUILD_FAILED:
            return "GENESIS_BUILD_FAILED";
        case NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS:
            return "EXISTS_WITH_DIFFERENT_GENESIS";
        case NodeDataDirectoryInitStatus::IO_ERROR:
            return "IO_ERROR";
        default:
            return "IO_ERROR";
    }
}

NodeDataDirectoryInitResult::NodeDataDirectoryInitResult()
    : m_status(NodeDataDirectoryInitStatus::IO_ERROR),
      m_reason("Uninitialized node data directory init result."),
      m_manifest() {}

NodeDataDirectoryInitResult NodeDataDirectoryInitResult::initialized(
    NodeRuntimeManifest manifest
) {
    NodeDataDirectoryInitResult result;
    result.m_status = NodeDataDirectoryInitStatus::INITIALIZED;
    result.m_reason = "";
    result.m_manifest = std::move(manifest);
    return result;
}

NodeDataDirectoryInitResult NodeDataDirectoryInitResult::alreadyInitialized(
    NodeRuntimeManifest manifest
) {
    NodeDataDirectoryInitResult result;
    result.m_status = NodeDataDirectoryInitStatus::ALREADY_INITIALIZED;
    result.m_reason = "Node data directory is already initialized for this genesis.";
    result.m_manifest = std::move(manifest);
    return result;
}

NodeDataDirectoryInitResult NodeDataDirectoryInitResult::rejected(
    NodeDataDirectoryInitStatus status,
    std::string reason
) {
    NodeDataDirectoryInitResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

NodeDataDirectoryInitStatus NodeDataDirectoryInitResult::status() const {
    return m_status;
}

const std::string& NodeDataDirectoryInitResult::reason() const {
    return m_reason;
}

const NodeRuntimeManifest& NodeDataDirectoryInitResult::manifest() const {
    return m_manifest;
}

bool NodeDataDirectoryInitResult::success() const {
    return initialized() || alreadyInitialized();
}

bool NodeDataDirectoryInitResult::initialized() const {
    return m_status == NodeDataDirectoryInitStatus::INITIALIZED &&
           m_manifest.isValid();
}

bool NodeDataDirectoryInitResult::alreadyInitialized() const {
    return m_status == NodeDataDirectoryInitStatus::ALREADY_INITIALIZED &&
           m_manifest.isValid();
}

std::string NodeDataDirectoryInitResult::serialize() const {
    std::ostringstream oss;

    oss << "NodeDataDirectoryInitResult{"
        << "status=" << nodeDataDirectoryInitStatusToString(m_status)
        << ";reason=" << m_reason
        << ";manifest=" << (m_manifest.isValid() ? m_manifest.serialize() : "NONE")
        << "}";

    return oss.str();
}

std::string nodeDataDirectoryReadStatusToString(
    NodeDataDirectoryReadStatus status
) {
    switch (status) {
        case NodeDataDirectoryReadStatus::LOADED:
            return "LOADED";
        case NodeDataDirectoryReadStatus::INVALID_CONFIG:
            return "INVALID_CONFIG";
        case NodeDataDirectoryReadStatus::NOT_INITIALIZED:
            return "NOT_INITIALIZED";
        case NodeDataDirectoryReadStatus::INVALID_MANIFEST:
            return "INVALID_MANIFEST";
        case NodeDataDirectoryReadStatus::IO_ERROR:
            return "IO_ERROR";
        default:
            return "IO_ERROR";
    }
}

NodeDataDirectoryReadResult::NodeDataDirectoryReadResult()
    : m_status(NodeDataDirectoryReadStatus::IO_ERROR),
      m_reason("Uninitialized node data directory read result."),
      m_manifest() {}

NodeDataDirectoryReadResult NodeDataDirectoryReadResult::loaded(
    NodeRuntimeManifest manifest
) {
    NodeDataDirectoryReadResult result;
    result.m_status = NodeDataDirectoryReadStatus::LOADED;
    result.m_reason = "";
    result.m_manifest = std::move(manifest);
    return result;
}

NodeDataDirectoryReadResult NodeDataDirectoryReadResult::rejected(
    NodeDataDirectoryReadStatus status,
    std::string reason
) {
    NodeDataDirectoryReadResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

NodeDataDirectoryReadStatus NodeDataDirectoryReadResult::status() const {
    return m_status;
}

const std::string& NodeDataDirectoryReadResult::reason() const {
    return m_reason;
}

const NodeRuntimeManifest& NodeDataDirectoryReadResult::manifest() const {
    return m_manifest;
}

bool NodeDataDirectoryReadResult::loaded() const {
    return m_status == NodeDataDirectoryReadStatus::LOADED &&
           m_manifest.isValid();
}

std::string NodeDataDirectoryReadResult::serialize() const {
    std::ostringstream oss;

    oss << "NodeDataDirectoryReadResult{"
        << "status=" << nodeDataDirectoryReadStatusToString(m_status)
        << ";reason=" << m_reason
        << ";manifest=" << (m_manifest.isValid() ? m_manifest.serialize() : "NONE")
        << "}";

    return oss.str();
}

NodeDataDirectoryInitResult NodeDataDirectory::initialize(
    const NodeDataDirectoryConfig& directoryConfig,
    const config::GenesisConfig& genesisConfig,
    const p2p::PeerInfo& localPeer,
    std::int64_t createdAt
) {
    if (!directoryConfig.isValid()) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_CONFIG,
            "Node data directory config is invalid."
        );
    }

    if (std::filesystem::exists(std::filesystem::symlink_status(directoryConfig.rootPath() / "migrations"))) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_CONFIG,
            "Migration images cannot authorize a live development node."
        );
    }

    if (hasV1History(directoryConfig.rootPath())) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_CONFIG,
            "V1 verification data cannot initialize a development node."
        );
    }

    const core::GenesisVerificationResult genesisVerification =
        core::GenesisVerifier::verify(genesisConfig);

    if (!genesisVerification.isValid()) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_GENESIS_CONFIG,
            "Genesis verification failed: " +
                core::genesisVerificationStatusToString(
                    genesisVerification.status()
                ) +
                ": " +
                genesisVerification.reason()
        );
    }

    if (!genesisConfig.isValid() || genesisConfig.networkParameters().isHistoricalReplay()) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_GENESIS_CONFIG,
            "Genesis config is invalid."
        );
    }

    if (!localPeer.isValid()) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_LOCAL_PEER,
            "Local peer metadata is invalid."
        );
    }

    if (createdAt <= 0) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::INVALID_CONFIG,
            "Initialization timestamp must be positive."
        );
    }

    std::error_code manifestStatusError;
    const std::filesystem::file_status manifestStatus =
        std::filesystem::symlink_status(
            directoryConfig.manifestPath(),
            manifestStatusError
        );
    if (manifestStatusError &&
        manifestStatus.type() != std::filesystem::file_type::not_found) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::IO_ERROR,
            "Failed to inspect manifest path: " + manifestStatusError.message()
        );
    }

    if (std::filesystem::exists(manifestStatus)) {
        const NodeDataDirectoryReadResult loaded =
            loadManifest(directoryConfig);

        if (!loaded.loaded()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::IO_ERROR,
                loaded.reason()
            );
        }

        if (loaded.manifest().genesisConfigId() !=
            genesisConfig.deterministicId()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
                "Existing manifest belongs to a different genesis config."
            );
        }

        const auto& expectedParams = genesisConfig.networkParameters();
        if (loaded.manifest().chainId() != expectedParams.chainId()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
                "Existing manifest chainId '" + loaded.manifest().chainId() +
                    "' does not match expected chainId '" +
                    expectedParams.chainId() + "'."
            );
        }

        if (loaded.manifest().networkName() != expectedParams.networkName()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
                "Existing manifest networkName '" +
                    loaded.manifest().networkName() +
                    "' does not match expected networkName '" +
                    expectedParams.networkName() + "'."
            );
        }

        if (loaded.manifest().protocolVersion() !=
            expectedParams.protocolVersion()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
                "Existing manifest protocolVersion '" +
                    loaded.manifest().protocolVersion() +
                    "' does not match expected protocolVersion '" +
                    expectedParams.protocolVersion() + "'."
            );
        }

        return NodeDataDirectoryInitResult::alreadyInitialized(
            loaded.manifest()
        );
    }

    if (const std::optional<std::string> existingInstallation =
            detectExistingInstallationWithoutManifest(directoryConfig);
        existingInstallation.has_value()) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::IO_ERROR,
            *existingInstallation
        );
    }

    try {
        std::filesystem::create_directories(directoryConfig.rootPath());
        const storage::HistoryWriteLock historyLock(directoryConfig.rootPath());
        CertifiedBlockAlarm::requireClear(directoryConfig);
        if (std::filesystem::exists(directoryConfig.manifestPath()) ||
            hasV1History(directoryConfig.rootPath()) ||
            std::filesystem::exists(std::filesystem::symlink_status(directoryConfig.rootPath() / "migrations")) ||
            detectExistingInstallationWithoutManifest(directoryConfig)) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::IO_ERROR,
                "The data directory changed during initialization."
            );
        }
        ensureDirectoryTree(directoryConfig);

        storage::StorageSchemaVersion::writeCurrentNodeDataDirectoryVersionFile(
            directoryConfig.rootPath()
        );

        const NodeRuntimeConfig runtimeConfig(
            genesisConfig,
            localPeer,
            genesisConfig.networkParameters().maxPeerCount()
        );

        const NodeRuntimeStartResult runtimeStart =
            NodeRuntimeFactory::startFromGenesis(runtimeConfig);

        if (!runtimeStart.started()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::GENESIS_BUILD_FAILED,
                runtimeStart.reason()
            );
        }

        const NodeRuntimeManifest manifest =
            NodeRuntimeManifest::fromRuntime(
                runtimeStart.runtime(),
                createdAt,
                createdAt
            );

        if (!manifest.isValid()) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::GENESIS_BUILD_FAILED,
                "Generated runtime manifest is invalid."
            );
        }

        // Later commands read the installed genesis document. Publish the
        // manifest containing its ID last, after saving the recovery round.
        writeTextFile(
            directoryConfig.genesisConfigPath(),
            config::GenesisDocumentCodec::encode(genesisConfig)
        );

        writeTextFile(
            directoryConfig.localPeerPath(),
            "peerId=" + localPeer.peerId() + "\nendpoint=" +
                localPeer.endpoint() + "\nprotocolVersion=" +
                localPeer.protocolVersion() + "\n"
        );

        writeTextFile(
            directoryConfig.runtimeSnapshotPath(),
            runtimeStart.runtime().serialize() + "\n"
        );

        {
            storage::PersistentChainStore chainStore(
                directoryConfig.chainStoreDirectoryPath()
            );
            chainStore.putBlock(runtimeStart.runtime().blockchain().genesisBlock());
            if (runtimeStart.runtime().validatorSetHistory().hasSet(1)) {
                chainStore.putValidatorSetChange(
                    1, runtimeStart.runtime().validatorSetHistory().setAt(1)
                );
            }
            chainStore.putTipState(
                ProtocolStateTransition::buildPersistedTipState(
                    runtimeStart.runtime()
                )
            );
            chainStore.sync();
        }

        if (!consensus::ConsensusRecoveryStore::save(
                directoryConfig.consensusRecoveryPath(),
                runtimeStart.runtime().consensusRoundManager().currentState())) {
            return NodeDataDirectoryInitResult::rejected(
                NodeDataDirectoryInitStatus::IO_ERROR,
                "Failed to persist consensus recovery state."
            );
        }

        writeTextFile(
            directoryConfig.manifestPath(),
            manifest.toFileContents()
        );

        return NodeDataDirectoryInitResult::initialized(
            manifest
        );
    } catch (const std::exception& error) {
        return NodeDataDirectoryInitResult::rejected(
            NodeDataDirectoryInitStatus::IO_ERROR,
            error.what()
        );
    }
}

NodeDataDirectoryReadResult NodeDataDirectory::loadManifest(
    const NodeDataDirectoryConfig& directoryConfig
) {
    if (!directoryConfig.isValid()) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_CONFIG,
            "Node data directory config is invalid."
        );
    }

    if (std::filesystem::exists(std::filesystem::symlink_status(directoryConfig.rootPath() / "migrations"))) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_CONFIG,
            "Migration images cannot authorize a live development node."
        );
    }

    if (hasV1History(directoryConfig.rootPath())) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_CONFIG,
            "V1 verification data cannot be read as a development node."
        );
    }

    std::error_code manifestStatusError;
    const std::filesystem::file_status manifestStatus =
        std::filesystem::symlink_status(
            directoryConfig.manifestPath(),
            manifestStatusError
        );
    if (manifestStatusError &&
        manifestStatus.type() != std::filesystem::file_type::not_found) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::IO_ERROR,
            "Failed to inspect manifest path: " + manifestStatusError.message()
        );
    }

    if (!std::filesystem::exists(manifestStatus)) {
        if (const std::optional<std::string> existingInstallation =
                detectExistingInstallationWithoutManifest(directoryConfig);
            existingInstallation.has_value()) {
            return NodeDataDirectoryReadResult::rejected(
                NodeDataDirectoryReadStatus::INVALID_MANIFEST,
                *existingInstallation
            );
        }
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::NOT_INITIALIZED,
            "Node data directory is not initialized."
        );
    }

    const storage::StorageSchemaValidationResult schemaValidation =
        storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
            directoryConfig.rootPath()
        );

    if (!schemaValidation.accepted()) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_MANIFEST,
            "Invalid node data directory storage schema: " +
                schemaValidation.reason()
        );
    }

    try {
        const NodeRuntimeManifest manifest =
            NodeRuntimeManifest::fromFileContents(
                readTextFile(directoryConfig.manifestPath())
            );

        return NodeDataDirectoryReadResult::loaded(manifest);
    } catch (const std::exception& error) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_MANIFEST,
            "Invalid manifest file "
            + directoryConfig.manifestPath().string()
            + ": "
            + error.what()
        );
    }
}

NodeDataDirectoryReadResult NodeDataDirectory::publishStagedRuntime(
    const NodeDataDirectoryConfig& directoryConfig, NodeRuntime& staged,
    std::int64_t updatedAt, const crypto::Hash256& tipArtifactFileHash
) {
    const auto before = loadManifest(directoryConfig);
    if (!before.loaded()) {
        return before;
    }
    const auto reject = [](std::string reason) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::IO_ERROR, std::move(reason));
    };
    if (updatedAt <= 0 || !staged.isValid() ||
        before.manifest().genesisConfigId() != staged.config().genesisConfig().deterministicId()) {
        return reject("Staged runtime does not match this data directory.");
    }
    const auto& chain = staged.blockchain();
    const auto height = before.manifest().latestBlockHeight();
    if (chain.tipHeight() < height ||
        (chain.tipHeight() == height && chain.tipHash() != before.manifest().latestBlockHash())) {
        return reject("Staged history conflicts with the published tip.");
    }

    auto store = staged.persistentChainStore();
    bool writing = false;
    std::string reason;
    try {
        const auto base = staged.blockchain().replayBase();
        const auto& previous = before.manifest();
        // Reject another logical history before flushing any shared index.
        if (previous.checkpointHeight()) {
            if (!base || previous.checkpointHeight() != staged.blockchain().baseHeight() ||
                previous.checkpointId() != base->checkpointId() ||
                previous.checkpointProofHash() != base->proofHash() ||
                previous.checkpointAcceptedAt() != base->acceptedAt()) {
                return reject("Staged history does not extend the installed checkpoint.");
            }
        } else if (base && height != 0) {
            return reject("Checkpoint installation requires a genesis directory.");
        }
        const auto directory = base
            ? directoryConfig.checkpointDirectoryPath(base->checkpoint().checkpointId()) / "store"
            : directoryConfig.chainStoreDirectoryPath();
        if (!store) {
            store = std::make_shared<storage::PersistentChainStore>(directory);
        } else if (!std::filesystem::equivalent(store->directory(), directory)) {
            return reject("Staged history belongs to another data directory.");
        }
        if (!staged.isDiskBacked()) {
            staged.attachPersistentChainStore(store, staged.storageCacheConfig());
        }

        const storage::PersistedTipState persistedTip =
            ProtocolStateTransition::buildPersistedTipState(
                staged, tipArtifactFileHash);

        // All five indices and the authenticated tip state refer to the same
        // staged version. A single sync covers the batch before the manifest
        // can advertise its height.
        writing = true;
        store->setDurableSync(false);
        staged.flushPersistentChainStoreOverlays();
        store->putTipState(persistedTip);
        store->setDurableSync(true);
        store->sync();
        if (base && !previous.checkpointHeight()) {
            const auto restored = store->loadTipState(chain.tipHeight());
            if (!restored || !restored->sameCommitments(persistedTip))
                throw std::runtime_error("Checkpoint tip failed durable readback.");
            ProtocolStateTransition::authenticatePersistedTipState(
                staged.config().genesisConfig(), *restored, chain, &staged.validatorSetHistory());
        }
        storage::AtomicFile::notifyFaultHookForTesting("bootstrap.store", directory);
        const auto result = writeRuntimeSnapshot(directoryConfig, staged, updatedAt);
        if (result.loaded()) {
            return result;
        }
        reason = result.reason();
    } catch (const std::exception& error) {
        reason = error.what();
    }
    if (writing) {
        try {
            store->setDurableSync(true);
            // A failed directory sync may follow a successful rename. Never
            // truncate a tip that the current manifest already references.
            const auto actual = loadManifest(directoryConfig);
            if (!actual.loaded()) {
                return reject(reason + " Cannot determine the published history height.");
            }
            if (chain.tipHeight() > height && actual.manifest().latestBlockHeight() == chain.tipHeight() &&
                actual.manifest().latestBlockHash() == chain.tipHash() &&
                actual.manifest().latestStateRoot() == chain.tipStateRoot()) {
                const auto expected = NodeRuntimeManifest::fromRuntime(
                    staged, before.manifest().createdAt(), updatedAt);
                if (actual.manifest().toFileContents() != expected.toFileContents())
                    return reject(reason + " The published checkpoint proof differs from staging.");
                storage::AtomicFile::syncParent(directoryConfig.manifestPath());
                return actual;
            }
            store->recoverToCommittedHeight(actual.manifest().latestBlockHeight());
        } catch (const std::exception& error) {
            reason += std::string(" History recovery failed: ") + error.what();
        }
    }
    return reject(std::move(reason));
}

NodeDataDirectoryReadResult NodeDataDirectory::writeRuntimeSnapshot(
    const NodeDataDirectoryConfig& directoryConfig,
    const NodeRuntime& runtime,
    std::int64_t updatedAt
) {
    if (!runtime.isValid()) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::INVALID_MANIFEST,
            "Runtime is invalid."
        );
    }

    const NodeDataDirectoryReadResult loaded =
        loadManifest(directoryConfig);

    if (!loaded.loaded()) {
        return loaded;
    }

    try {
        const NodeRuntimeManifest manifest =
            NodeRuntimeManifest::fromRuntime(
                runtime,
                loaded.manifest().createdAt(),
                updatedAt
            );

        const auto& previous = loaded.manifest();
        if (previous.checkpointId() != manifest.checkpointId() ||
            previous.checkpointProofHash() != manifest.checkpointProofHash() ||
            previous.checkpointHeight() != manifest.checkpointHeight() ||
            previous.checkpointAcceptedAt() != manifest.checkpointAcceptedAt()) {
            if (previous.latestBlockHeight() != 0 || !runtime.blockchain().replayBase() ||
                manifest.latestBlockHeight() < manifest.checkpointHeight()) {
                throw std::invalid_argument("Cannot change the published checkpoint base.");
            }
            // The pin must be independently recoverable before publication.
            AuthenticatedReplayBase::load(directoryConfig, runtime.config().genesisConfig(), manifest);
        }
        const NodeDataDirectoryConfig generation = manifest.checkpointHeight()
            ? NodeDataDirectoryConfig(directoryConfig.checkpointDirectoryPath(manifest.checkpointId()))
            : directoryConfig;
        writeTextFile(
            generation.runtimeSnapshotPath(),
            runtime.serialize() + "\n"
        );

        // Only epoch boundaries advertise a full snapshot. Its bytes must
        // match the pipeline commitment even if persistence happens later.
        const auto& chain = runtime.blockchain();
        if (!chain.tipIsCheckpoint() && ValidatorSetSchedule::isBoundary(chain.tipHeight())) {
            try {
                const FastSyncSnapshot snapshot =
                    FastSyncSnapshotService::buildSnapshot(runtime, chain.tipTimestamp());
                // Classify the complete size before the bool-returning store.
                (void)snapshot.digest();
                if (!FastSyncSnapshotService::persistSnapshot(generation, snapshot)) {
                    return NodeDataDirectoryReadResult::rejected(
                        NodeDataDirectoryReadStatus::IO_ERROR,
                        "Failed to persist fast-sync snapshot."
                    );
                }
            } catch (const SnapshotCapacityExceeded& error) {
                utils::log(utils::LogLevel::WARN, "NodeDataDirectory")
                    << "Epoch snapshot deferred. " << error.what() << std::endl;
            } catch (const std::exception& error) {
                return NodeDataDirectoryReadResult::rejected(
                    NodeDataDirectoryReadStatus::IO_ERROR,
                    std::string("Failed to build fast-sync snapshot: ") + error.what()
                );
            }
        }

        if (!consensus::ConsensusRecoveryStore::save(
                generation.consensusRecoveryPath(),
                runtime.consensusRoundManager().currentState())) {
            return NodeDataDirectoryReadResult::rejected(
                NodeDataDirectoryReadStatus::IO_ERROR,
                "Failed to persist consensus recovery state."
            );
        }

        if (!previous.checkpointHeight() && manifest.checkpointHeight() &&
            manifest.latestBlockHeight() > manifest.checkpointHeight()) {
            CommittedEpochReports::project(generation, runtime, manifest);
        }
        storage::AtomicFile::notifyFaultHookForTesting("bootstrap.before-manifest", directoryConfig.manifestPath());
        writeTextFile(
            directoryConfig.manifestPath(),
            manifest.toFileContents()
        );
        storage::AtomicFile::notifyFaultHookForTesting("bootstrap.after-manifest", directoryConfig.manifestPath());

        return NodeDataDirectoryReadResult::loaded(manifest);
    } catch (const std::exception& error) {
        return NodeDataDirectoryReadResult::rejected(
            NodeDataDirectoryReadStatus::IO_ERROR,
            error.what()
        );
    }
}

bool NodeDataDirectory::isInitialized(
    const NodeDataDirectoryConfig& directoryConfig
) {
    return loadManifest(directoryConfig).loaded();
}

std::optional<PersistentSnapshotSyncManifest>
NodeDataDirectory::loadEpochSnapshotManifest(
    const NodeDataDirectoryConfig& directoryConfig
) {
    if (!directoryConfig.isValid()) {
        return std::nullopt;
    }

    const std::filesystem::path manifestPath =
        directoryConfig.epochSnapshotManifestPath();

    if (!std::filesystem::exists(manifestPath)) {
        return std::nullopt;
    }

    try {
        const std::string contents = storage::AtomicFile::readTextFile(manifestPath);
        if (contents.empty()) {
            return std::nullopt;
        }
        PersistentSnapshotSyncManifest manifest =
            PersistentSnapshotSyncManifest::deserialize(contents);
        if (!manifest.isValid()) {
            return std::nullopt;
        }
        return manifest;
    } catch (...) {
        return std::nullopt;
    }
}

void NodeDataDirectory::ensureDirectoryTree(
    const NodeDataDirectoryConfig& directoryConfig
) {
    std::filesystem::create_directories(directoryConfig.rootPath());
    std::filesystem::create_directories(directoryConfig.blocksDirectoryPath());
    std::filesystem::create_directories(directoryConfig.keysDirectoryPath());
    std::filesystem::create_directories(directoryConfig.peersDirectoryPath());
    std::filesystem::create_directories(directoryConfig.mempoolDirectoryPath());
    std::filesystem::create_directories(directoryConfig.runtimeDirectoryPath());
    std::filesystem::create_directories(
        directoryConfig.pendingSlashingEvidenceDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.governanceLifecycleDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.fastSyncSnapshotsDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.prunedBlocksDirectoryPath()
    );
    ensureHistoryDirectoryTree(directoryConfig);
}

void NodeDataDirectory::ensureHistoryDirectoryTree(
    const NodeDataDirectoryConfig& directoryConfig
) {
    std::filesystem::create_directories(
        directoryConfig.checkpointsDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.checkpointSnapshotsDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.archiveCommitmentsDirectoryPath()
    );
    std::filesystem::create_directories(
        directoryConfig.historyPruningDirectoryPath()
    );
}

void NodeDataDirectory::writeTextFile(
    const std::filesystem::path& path,
    const std::string& contents
) {
    storage::AtomicFile::writeTextFile(
        path,
        contents
    );
}

std::string NodeDataDirectory::readTextFile(
    const std::filesystem::path& path
) {
    return storage::AtomicFile::readTextFile(path);
}

} // namespace nodo::node
