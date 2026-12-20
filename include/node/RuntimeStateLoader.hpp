#ifndef NODO_NODE_RUNTIME_STATE_LOADER_HPP
#define NODO_NODE_RUNTIME_STATE_LOADER_HPP

#include "config/NetworkParameters.hpp"
#include "node/FinalizedBlockArtifact.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "p2p/PeerMessage.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::node {

enum class RuntimeStateLoadMode {
    // Hot path: hydrate from the authenticated persisted tip state in
    // PersistentChainStore, applying only incremental delta blocks if the
    // persisted state lags the manifest.
    AUTHENTICATED_TIP,
    // Audit / independent verification / controlled recovery: replay every
    // finalized block artifact from genesis through the manifest tip.
    FULL_REPLAY_AUDIT
};

enum class RuntimeStateLoadStatus {
    LOADED,
    INVALID_CONFIG,
    NOT_INITIALIZED,
    GENESIS_MISMATCH,
    RUNTIME_START_FAILED,
    BLOCK_FILE_MISSING,
    BLOCK_FILE_INVALID,
    BLOCK_APPEND_FAILED,
    MANIFEST_MISMATCH,
    MEMPOOL_LOAD_FAILED
};

std::string runtimeStateLoadStatusToString(
    RuntimeStateLoadStatus status
);

class RuntimeStateLoadResult {
public:
    RuntimeStateLoadResult();

    static RuntimeStateLoadResult loaded(
        NodeRuntime runtime,
        NodeRuntimeManifest manifest,
        std::size_t loadedBlockCount,
        std::size_t loadedMempoolTransactionCount,
        std::vector<FinalizedBlockArtifact> loadedArtifacts = {},
        bool restoredFromPersistedTipState = false,
        std::size_t replayedBlockCount = 0
    );

    static RuntimeStateLoadResult rejected(
        RuntimeStateLoadStatus status,
        std::string reason
    );

    RuntimeStateLoadStatus status() const;
    const std::string& reason() const;
    bool loaded() const;

    const NodeRuntime& runtime() const;
    const NodeRuntimeManifest& manifest() const;
    // Number of finalized bodies after the base, independent of cache hits.
    std::size_t loadedBlockCount() const;
    std::size_t loadedMempoolTransactionCount() const;
    const std::vector<FinalizedBlockArtifact>& loadedArtifacts() const;
    bool restoredFromPersistedTipState() const;
    std::size_t replayedBlockCount() const;

    std::string serialize() const;

private:
    RuntimeStateLoadStatus m_status;
    std::string m_reason;
    NodeRuntime m_runtime;
    NodeRuntimeManifest m_manifest;
    std::size_t m_loadedBlockCount;
    std::size_t m_loadedMempoolTransactionCount;
    std::vector<FinalizedBlockArtifact> m_loadedArtifacts;
    bool m_restoredFromPersistedTipState = false;
    std::size_t m_replayedBlockCount = 0;
};

class RuntimeStateLoader {
public:
    struct HistoricalProjection {
        std::uint64_t height = 0;
        crypto::Hash256 historicalRoot;
        crypto::Hash256 typedRoot;
        crypto::Hash256 historyHash;
        std::uint64_t supplyRaw = 0;
        std::string chainId;
        // Canonical PersistedTipState images. Only historicalRoot is bound
        // to the original certificate. typedRoot is an offline projection.
        std::string historicalState;
        std::string typedState;
    };
    // Read-only audit. No runtime is released for production or signing.
    static HistoricalProjection verifyHistorical(
        const NodeDataDirectoryConfig& directory,
        const crypto::Hash256& genesis, const crypto::Hash256& tip);

    // Normal loads verify the persisted state and apply only its missing
    // suffix. Legacy directories without a saved state require a full replay.
    // Full audit callers (retainLoadedArtifacts == true) run full replay from
    // the authenticated base and retain only the verified suffix artifacts.
    static RuntimeStateLoadResult loadFromDataDirectory(
        const NodeDataDirectoryConfig& directoryConfig,
        const config::GenesisConfig& genesisConfig,
        const p2p::PeerInfo& localPeer,
        bool retainLoadedArtifacts = false,
        RuntimeStorageCacheConfig cacheConfig = {}
    );

    // Explicit load mode entry point for audits, independent verification, and
    // controlled full-replay recovery.
    static RuntimeStateLoadResult loadFromDataDirectoryWithMode(
        const NodeDataDirectoryConfig& directoryConfig,
        const config::GenesisConfig& genesisConfig,
        const p2p::PeerInfo& localPeer,
        RuntimeStateLoadMode mode,
        bool retainLoadedArtifacts = false,
        RuntimeStorageCacheConfig cacheConfig = {}
    );

    static bool validateRecoveredRoundProposer(
        const core::ValidatorSetHistory& validatorSetHistory,
        const std::string& chainId,
        const consensus::ConsensusRoundState& recoveredRound,
        std::string* reason = nullptr
    );
private:
    friend class CertifiedBlockAlarm;
    // Alarm investigation alone may replay while the signing barrier is up.
    static RuntimeStateLoadResult loadUnderLock(
        const NodeDataDirectoryConfig& directoryConfig, const config::GenesisConfig& genesisConfig,
        const p2p::PeerInfo& localPeer, RuntimeStateLoadMode mode, bool retainLoadedArtifacts,
        RuntimeStorageCacheConfig cacheConfig);
    static RuntimeStateLoadResult loadAuthenticatedTip(
        const NodeDataDirectoryConfig& directory,
        const config::GenesisConfig& genesis,
        const p2p::PeerInfo& peer,
        const NodeRuntimeManifest& manifest,
        RuntimeStorageCacheConfig cacheConfig
    );

    static RuntimeStateLoadResult replay(const NodeDataDirectoryConfig& directory,
        const config::GenesisConfig& genesis, const p2p::PeerInfo& peer,
        const NodeRuntimeManifest& manifest, HistoricalProjection* projection,
        bool retainLoadedArtifacts = false,
        RuntimeStorageCacheConfig cacheConfig = {});
};

} // namespace nodo::node

#endif
