#include "node/RuntimeStateVerifier.hpp"

#include "core/StateRootCalculator.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "storage/PersistentChainStore.hpp"

#include <cstdint>
#include <exception>
#include <limits>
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

} // namespace

RuntimeStateVerificationResult::RuntimeStateVerificationResult()
    : m_verified(false),
      m_reason("Uninitialized runtime state verification result."),
      m_latestStateRoot() {}

RuntimeStateVerificationResult RuntimeStateVerificationResult::passed(
    crypto::Hash256 latestStateRoot
) {
    RuntimeStateVerificationResult result;
    result.m_verified = true;
    result.m_reason = "";
    result.m_latestStateRoot = latestStateRoot;
    return result;
}

RuntimeStateVerificationResult RuntimeStateVerificationResult::failed(
    std::string reason
) {
    RuntimeStateVerificationResult result;
    result.m_verified = false;
    result.m_reason = std::move(reason);
    result.m_latestStateRoot.reset();
    return result;
}

bool RuntimeStateVerificationResult::verified() const {
    return m_verified;
}

const std::string& RuntimeStateVerificationResult::reason() const {
    return m_reason;
}

const std::optional<crypto::Hash256>& RuntimeStateVerificationResult::latestStateRoot() const {
    return m_latestStateRoot;
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyLiveManifest(
    const NodeRuntimeManifest& manifest,
    const NodeRuntime& runtime
) {
    if (manifest.chainId().empty()) {
        return RuntimeStateVerificationResult::failed("manifest chainId is empty");
    }

    if (manifest.networkName().empty()) {
        return RuntimeStateVerificationResult::failed("manifest networkName is empty");
    }

    if (manifest.genesisConfigId().isZero()) {
        return RuntimeStateVerificationResult::failed("manifest genesisConfigId is empty");
    }

    if (!runtime.isValid()) {
        return RuntimeStateVerificationResult::failed("rebuilt runtime is invalid");
    }

    if (!runtime.blockchain().isTipValid()) {
        return RuntimeStateVerificationResult::failed("rebuilt blockchain tip is invalid");
    }

    if (runtime.config().genesisConfig().networkParameters().chainId() != manifest.chainId()) {
        return RuntimeStateVerificationResult::failed("manifest chainId does not match runtime network parameters");
    }

    if (runtime.config().genesisConfig().networkParameters().networkName() != manifest.networkName()) {
        return RuntimeStateVerificationResult::failed("manifest networkName does not match runtime network parameters");
    }

    if (runtime.config().genesisConfig().deterministicId() != manifest.genesisConfigId()) {
        return RuntimeStateVerificationResult::failed("manifest genesisConfigId does not match runtime genesis config");
    }

    const core::Block& tipBlock = runtime.blockchain().latestBlock();
    if (tipBlock.index() != manifest.latestBlockHeight()) {
        return RuntimeStateVerificationResult::failed("manifest latestBlockHeight does not match rebuilt blockchain");
    }

    if (tipBlock.hash() != manifest.latestBlockHash()) {
        return RuntimeStateVerificationResult::failed("manifest latestBlockHash does not match rebuilt blockchain");
    }

    const auto& chain = runtime.blockchain();
    const auto& finality = runtime.finalizationRegistry();
    const auto base = chain.replayBase();
    if (chain.hasSnapshotBase() != static_cast<bool>(base) ||
        manifest.checkpointHeight() != chain.baseHeight() ||
        manifest.checkpointId() != (base ? base->checkpoint().checkpointId() : crypto::Hash256{}) ||
        manifest.checkpointAcceptedAt() != (base ? base->acceptedAt() : 0)) {
        return RuntimeStateVerificationResult::failed(
            "manifest checkpoint does not match the authenticated chain base"
        );
    }
    if (base) {
        try {
            base->requireMatch(runtime.config().genesisConfig(), chain.baseBlock());
        } catch (const std::exception& error) {
            return RuntimeStateVerificationResult::failed(error.what());
        }
    }
    if (finality.baseHeight() != chain.baseHeight() ||
        finality.highestFinalizedHeight() != chain.tipHeight()) {
        return RuntimeStateVerificationResult::failed(
            "manifest requires an authenticated chain through the finalized tip"
        );
    }
    if (tipBlock.index() > chain.baseHeight()) {
        const auto tipFinality =
            runtime.finalizationRegistry().findRecordForHeight(tipBlock.index());
        if (!tipFinality.has_value() || !tipFinality->isStructurallyValid() ||
            !tipFinality->matchesBlock(tipBlock)) {
            return RuntimeStateVerificationResult::failed(
                "latest finalized block record is missing or does not match tip block"
            );
        }
    }

    std::optional<crypto::Hash256> latestStateRoot;
    try {
        latestStateRoot = calculateLatestStateRoot(runtime);
    } catch (const std::exception& error) {
        return RuntimeStateVerificationResult::failed(error.what());
    }

    if (!latestStateRoot.has_value()) {
        return RuntimeStateVerificationResult::failed("rebuilt latestStateRoot is absent");
    }

    if (manifest.latestStateRoot() != *latestStateRoot) {
        return RuntimeStateVerificationResult::failed("manifest latestStateRoot does not match rebuilt protocol state");
    }

    return RuntimeStateVerificationResult::passed(*latestStateRoot);
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyManifestMatchesRuntime(
    const NodeRuntimeManifest& manifest, const NodeRuntime& runtime
) {
    const auto verified = verifyLiveManifest(manifest, runtime);
    if (!verified.verified()) {
        return verified;
    }
    if (const auto store = runtime.persistentChainStore()) {
        try {
            if (const auto persisted = store->loadTipState(manifest.latestBlockHeight());
                persisted.has_value()) {
                if (persisted->genesisConfigId != manifest.genesisConfigId() ||
                    persisted->blockHash != manifest.latestBlockHash() ||
                    persisted->stateRoot != manifest.latestStateRoot()) {
                    return RuntimeStateVerificationResult::failed(
                        "persisted tip state does not match manifest and authenticated runtime"
                    );
                }
            }
        } catch (const std::exception& error) {
            return RuntimeStateVerificationResult::failed(error.what());
        }
    }

    return verified;
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyManifestMatchesRuntimeFromGenesis(
    const NodeRuntimeManifest& manifest,
    const NodeRuntime& runtime
) {
    if (runtime.blockchain().hasSnapshotBase()) {
        return RuntimeStateVerificationResult::failed(
            "Full replay from genesis requires the history preceding the snapshot."
        );
    }
    const RuntimeStateVerificationResult tipCheck =
        verifyManifestMatchesRuntime(manifest, runtime);
    if (!tipCheck.verified()) {
        return tipCheck;
    }

    if (!runtime.isHistoryValid()) {
        return RuntimeStateVerificationResult::failed("rebuilt runtime history is invalid");
    }

    if (!runtime.blockchain().isValid()) {
        return RuntimeStateVerificationResult::failed("rebuilt blockchain is invalid");
    }

    return verifyLatestStateRootFromGenesis(
        runtime.config().genesisConfig(),
        runtime.blockchain(),
        manifest.latestStateRoot()
    );
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyLatestStateRoot(
    const NodeRuntime& runtime,
    const crypto::Hash256& expectedLatestStateRoot
) {
    try {
        const std::optional<crypto::Hash256> latestStateRoot =
            calculateLatestStateRoot(runtime);

        if (!latestStateRoot.has_value()) {
            return RuntimeStateVerificationResult::failed("rebuilt latestStateRoot is absent");
        }

        if (*latestStateRoot != expectedLatestStateRoot) {
            return RuntimeStateVerificationResult::failed("Manifest latestStateRoot does not match rebuilt protocol state.");
        }

        return RuntimeStateVerificationResult::passed(*latestStateRoot);
    } catch (const std::exception& error) {
        return RuntimeStateVerificationResult::failed(error.what());
    }
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyLatestStateRoot(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    const crypto::Hash256& expectedLatestStateRoot
) {
    try {
        const std::optional<crypto::Hash256> latestStateRoot =
            calculateLatestStateRoot(
                genesisConfig,
                blockchain
            );

        if (!latestStateRoot.has_value()) {
            return RuntimeStateVerificationResult::failed("rebuilt latestStateRoot is absent");
        }

        if (*latestStateRoot != expectedLatestStateRoot) {
            return RuntimeStateVerificationResult::failed("Manifest latestStateRoot does not match rebuilt protocol state.");
        }

        return RuntimeStateVerificationResult::passed(*latestStateRoot);
    } catch (const std::exception& error) {
        return RuntimeStateVerificationResult::failed(error.what());
    }
}

RuntimeStateVerificationResult RuntimeStateVerifier::verifyLatestStateRootFromGenesis(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    const crypto::Hash256& expectedLatestStateRoot
) {
    try {
        const std::optional<crypto::Hash256> latestStateRoot =
            calculateLatestStateRootFromGenesis(
                genesisConfig,
                blockchain
            );

        if (!latestStateRoot.has_value()) {
            return RuntimeStateVerificationResult::failed("rebuilt latestStateRoot is absent");
        }

        if (*latestStateRoot != expectedLatestStateRoot) {
            return RuntimeStateVerificationResult::failed("Manifest latestStateRoot does not match rebuilt protocol state.");
        }

        return RuntimeStateVerificationResult::passed(*latestStateRoot);
    } catch (const std::exception& error) {
        return RuntimeStateVerificationResult::failed(error.what());
    }
}

std::optional<crypto::Hash256> RuntimeStateVerifier::calculateLatestStateRoot(
    const NodeRuntime& runtime
) {
    if (!runtime.isValid()) {
        return std::nullopt;
    }

    const config::GenesisConfig& genesisConfig = runtime.config().genesisConfig();
    const core::Block& tipBlock = runtime.blockchain().latestBlock();
    if (!tipBlock.stateRoot().has_value() && tipBlock.isGenesisBlock()) {
        return ProtocolStateTransition::initialReplayState(genesisConfig).stateRoot;
    }

    ProtocolReplayState tip = ProtocolStateTransition::replayStateFromRuntime(
        runtime,
        minimumFeeRawUnits(genesisConfig)
    );
    const core::StateDomains& domains = encodeChangedDomains(tip.execution);
    const std::optional<crypto::Hash256> computedRoot =
        core::StateRootCalculator::calculateProtocolStateRoot(
            tip.accounts,
            domains
        );
    if (!computedRoot.has_value()) {
        return std::nullopt;
    }

    if (tipBlock.stateRoot().has_value() && *tipBlock.stateRoot() != *computedRoot) {
        throw std::logic_error(
            "Authenticated tip state root differs from latest block header stateRoot."
        );
    }
    return computedRoot;
}

std::optional<crypto::Hash256> RuntimeStateVerifier::calculateLatestStateRoot(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain
) {
    if (const auto persisted =
            ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
                genesisConfig,
                blockchain,
                minimumFeeRawUnits(genesisConfig)
            );
        persisted.has_value()) {
        return persisted->stateRoot;
    }

    if (!blockchain.empty() && blockchain.latestBlock().isGenesisBlock()) {
        return ProtocolStateTransition::initialReplayState(genesisConfig).stateRoot;
    }
    return ProtocolStateTransition::replayToTip(
        genesisConfig, blockchain, minimumFeeRawUnits(genesisConfig)
    ).stateRoot;
}

std::optional<crypto::Hash256> RuntimeStateVerifier::calculateLatestStateRootFromGenesis(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain
) {
    if (blockchain.hasSnapshotBase()) {
        throw std::logic_error(
            "Full replay from genesis requires the history preceding the snapshot."
        );
    }
    return ProtocolStateTransition::replayToTip(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits(genesisConfig)
    ).stateRoot;
}

} // namespace nodo::node
