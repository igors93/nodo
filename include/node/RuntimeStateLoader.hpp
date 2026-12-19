#ifndef NODO_NODE_RUNTIME_STATE_LOADER_HPP
#define NODO_NODE_RUNTIME_STATE_LOADER_HPP

#include "config/NetworkParameters.hpp"
#include "node/FinalizedBlockArtifact.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "p2p/PeerMessage.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace nodo::node {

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
        std::vector<FinalizedBlockArtifact> loadedArtifacts = {}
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
    std::size_t loadedBlockCount() const;
    std::size_t loadedMempoolTransactionCount() const;
    const std::vector<FinalizedBlockArtifact>& loadedArtifacts() const;

    std::string serialize() const;

private:
    RuntimeStateLoadStatus m_status;
    std::string m_reason;
    NodeRuntime m_runtime;
    NodeRuntimeManifest m_manifest;
    std::size_t m_loadedBlockCount;
    std::size_t m_loadedMempoolTransactionCount;
    std::vector<FinalizedBlockArtifact> m_loadedArtifacts;
};

class RuntimeStateLoader {
public:
    struct HistoricalProjection {
        std::uint64_t height = 0;
        crypto::Hash256 historicalRoot;
        crypto::Hash256 typedRoot;
    };
    // Returns commitments only. No historical runtime or migrated directory
    // is released for production, voting, P2P or transaction submission.
    static HistoricalProjection verifyHistorical(
        const NodeDataDirectoryConfig& directory,
        const crypto::Hash256& genesis, const crypto::Hash256& tip);

    // Normal loads verify artifacts as a stream. Full audit and reporting
    // callers can explicitly retain the verified artifacts for a second pass.
    static RuntimeStateLoadResult loadFromDataDirectory(
        const NodeDataDirectoryConfig& directoryConfig,
        const config::GenesisConfig& genesisConfig,
        const p2p::PeerInfo& localPeer,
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
    static RuntimeStateLoadResult replay(const NodeDataDirectoryConfig& directory,
        const config::GenesisConfig& genesis, const p2p::PeerInfo& peer,
        const NodeRuntimeManifest& manifest, HistoricalProjection* projection,
        bool retainLoadedArtifacts = false,
        RuntimeStorageCacheConfig cacheConfig = {});
};

} // namespace nodo::node

#endif
