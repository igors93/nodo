#include "node/RuntimeAccountStateBuilder.hpp"

#include "node/NodeRuntime.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <memory>
#include <stdexcept>

namespace nodo::node {

core::AccountStateView RuntimeAccountStateBuilder::initialAccountStateView(
    const config::GenesisConfig& genesisConfig
) {
    return ProtocolStateTransition::initialAccountStateView(genesisConfig);
}

core::AccountStateView RuntimeAccountStateBuilder::accountStateViewAtTip(
    const NodeRuntime& runtime,
    std::int64_t minimumFeeRawUnits
) {
    return runtime.cachedAccountStateAtTip(minimumFeeRawUnits);
}

core::AccountStateView RuntimeAccountStateBuilder::accountStateViewAtTip(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    std::int64_t minimumFeeRawUnits
) {
    if (const auto persisted =
            ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
                genesisConfig, blockchain, minimumFeeRawUnits);
        persisted.has_value()) {
        return persisted->accounts;
    }
    if (!blockchain.empty() && blockchain.size() == 1 &&
        blockchain.latestBlock().isGenesisBlock()) {
        return initialAccountStateView(genesisConfig);
    }
    return replayAccountStateViewFromGenesis(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits
    );
}

core::AccountStateView RuntimeAccountStateBuilder::replayAccountStateViewFromGenesis(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    std::int64_t minimumFeeRawUnits
) {
    return ProtocolStateTransition::replayToTip(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits
    ).accounts;
}

core::AccountStateView RuntimeAccountStateBuilder::accountStateViewFromReplayState(
    const config::GenesisConfig& genesisConfig,
    const ProtocolReplayState& baseState,
    const core::Blockchain& blockchain,
    std::uint64_t baseHeight,
    std::int64_t minimumFeeRawUnits
) {
    return ProtocolStateTransition::replayFromState(
        genesisConfig,
        baseState,
        blockchain,
        baseHeight,
        minimumFeeRawUnits
    ).accounts;
}

core::AccountStateView RuntimeAccountStateBuilder::accountStateViewFromSnapshot(
    const config::GenesisConfig& genesisConfig,
    const core::AccountStateView& snapshotView,
    const core::Blockchain& blockchain,
    std::uint64_t snapshotHeight,
    std::int64_t minimumFeeRawUnits
) {
    if (const auto persisted =
            ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
                genesisConfig, blockchain, minimumFeeRawUnits);
        persisted.has_value()) {
        return persisted->accounts;
    }
    if (snapshotHeight == 0 && !blockchain.empty() && blockchain.size() == 1 &&
        blockchain.latestBlock().isGenesisBlock()) {
        const core::AccountStateView genesisView =
            initialAccountStateView(genesisConfig);
        if (snapshotView.isConsistent() &&
            snapshotView.stateRoot() == genesisView.stateRoot()) {
            return snapshotView;
        }
    }

    // Account-only snapshots do not carry non-account protocol domains
    // (governance, staking, validators, supply, slashing, burns). When no
    // authenticated persisted tip state exists in a backing store, rebuild
    // through the unified protocol transition path.
    return accountStateViewAtTip(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits
    );
}

core::StateTransitionPreviewContext RuntimeAccountStateBuilder::previewContextAtTip(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    std::int64_t minimumFeeRawUnits,
    std::int64_t wallClockNow
) {
    if (auto persisted =
            ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
                genesisConfig, blockchain, minimumFeeRawUnits);
        persisted.has_value()) {
        auto tracker =
            std::make_shared<ProtocolExecutionState>(persisted->execution);
        return ProtocolStateTransition::contextFromReplayState(
            genesisConfig,
            *persisted,
            minimumFeeRawUnits,
            tracker,
            wallClockNow
        );
    }
    return replayPreviewContextFromGenesis(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits,
        wallClockNow
    );
}

core::StateTransitionPreviewContext RuntimeAccountStateBuilder::replayPreviewContextFromGenesis(
    const config::GenesisConfig& genesisConfig,
    const core::Blockchain& blockchain,
    std::int64_t minimumFeeRawUnits,
    std::int64_t wallClockNow
) {
    auto replayState = ProtocolStateTransition::replayToTip(
        genesisConfig,
        blockchain,
        minimumFeeRawUnits
    );
    auto tracker = std::make_shared<ProtocolExecutionState>(replayState.execution);
    return ProtocolStateTransition::contextFromReplayState(
        genesisConfig,
        replayState,
        minimumFeeRawUnits,
        tracker,
        wallClockNow
    );
}

core::StateTransitionPreviewContext RuntimeAccountStateBuilder::previewContextAtTip(
    const NodeRuntime& runtime,
    std::int64_t minimumFeeRawUnits,
    std::int64_t wallClockNow
) {
    return ProtocolStateTransition::contextForNextBlock(
        runtime, minimumFeeRawUnits, wallClockNow
    );
}

} // namespace nodo::node
