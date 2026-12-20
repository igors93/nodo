#ifndef NODO_NODE_RUNTIME_STATE_VERIFIER_HPP
#define NODO_NODE_RUNTIME_STATE_VERIFIER_HPP

#include "config/NetworkParameters.hpp"
#include "core/Blockchain.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"

#include <optional>
#include <string>

namespace nodo::node {

class RuntimeStateVerificationResult {
public:
    RuntimeStateVerificationResult();

    static RuntimeStateVerificationResult passed(
        crypto::Hash256 latestStateRoot
    );

    static RuntimeStateVerificationResult failed(
        std::string reason
    );

    bool verified() const;
    const std::string& reason() const;
    // Set only for verified results.
    const std::optional<crypto::Hash256>& latestStateRoot() const;

private:
    bool m_verified;
    std::string m_reason;
    std::optional<crypto::Hash256> m_latestStateRoot;
};

class RuntimeStateVerifier {
public:
    // Hot path: verifies manifest identity, tip block, tip finality, and the
    // recomputed cryptographic protocol state root from the runtime's
    // authenticated tip state without walking the block history.
    static RuntimeStateVerificationResult verifyManifestMatchesRuntime(
        const NodeRuntimeManifest& manifest,
        const NodeRuntime& runtime
    );

    // Explicit full-history audit: validates full runtime history and replays
    // from genesis to verify the manifest state root independently.
    static RuntimeStateVerificationResult verifyManifestMatchesRuntimeFromGenesis(
        const NodeRuntimeManifest& manifest,
        const NodeRuntime& runtime
    );

    // Hot path: verifies expectedLatestStateRoot against the runtime's
    // authenticated tip state (accounts + protocol domains) without full replay.
    static RuntimeStateVerificationResult verifyLatestStateRoot(
        const NodeRuntime& runtime,
        const crypto::Hash256& expectedLatestStateRoot
    );

    // Uses persisted authenticated tip state + incremental delta blocks when
    // `blockchain` is disk-backed; falls back to full replay only for
    // standalone in-memory chains.
    static RuntimeStateVerificationResult verifyLatestStateRoot(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        const crypto::Hash256& expectedLatestStateRoot
    );

    // Explicit full-history replay from genesis for audits and verification.
    static RuntimeStateVerificationResult verifyLatestStateRootFromGenesis(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        const crypto::Hash256& expectedLatestStateRoot
    );

    // Hot path: computes and authenticates the protocol state root directly
    // from the live accounts and protocol domains at the tip.
    static std::optional<crypto::Hash256> calculateLatestStateRoot(
        const NodeRuntime& runtime
    );

    // Uses persisted authenticated tip state + incremental delta blocks when
    // `blockchain` is disk-backed; falls back to full replay only for
    // standalone in-memory chains.
    static std::optional<crypto::Hash256> calculateLatestStateRoot(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain
    );

    // Explicit full-history replay from genesis for audits and verification.
    static std::optional<crypto::Hash256> calculateLatestStateRootFromGenesis(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain
    );

private:
    friend class ProtocolInvariantChecker;
    // A full replay must establish the live commitments independently of
    // any damaged tip cache before it is allowed to repair the cache.
    static RuntimeStateVerificationResult verifyLiveManifest(
        const NodeRuntimeManifest& manifest,
        const NodeRuntime& runtime
    );
};

} // namespace nodo::node

#endif
