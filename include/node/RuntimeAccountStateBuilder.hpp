#ifndef NODO_NODE_RUNTIME_ACCOUNT_STATE_BUILDER_HPP
#define NODO_NODE_RUNTIME_ACCOUNT_STATE_BUILDER_HPP

#include "config/NetworkParameters.hpp"
#include "core/AccountStateView.hpp"
#include "core/Blockchain.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include "utils/Amount.hpp"

#include <cstdint>

namespace nodo::node {

class NodeRuntime;
struct ProtocolReplayState;

class RuntimeAccountStateBuilder {
public:
    static core::AccountStateView initialAccountStateView(
        const config::GenesisConfig& genesisConfig
    );

    // Hot path: return the authenticated tip account state directly from the
    // runtime (cache or persisted authenticated tip state, applying only
    // incremental blocks above the persisted height if needed).
    static core::AccountStateView accountStateViewAtTip(
        const NodeRuntime& runtime,
        std::int64_t minimumFeeRawUnits
    );

    // Uses the persisted authenticated tip state from a disk-backed blockchain
    // when available (applying only blocks above the persisted height),
    // falling back to full replay only for standalone in-memory chains.
    static core::AccountStateView accountStateViewAtTip(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits
    );

    // Explicit full-history replay from genesis for audits, independent
    // verification, and controlled recovery.
    static core::AccountStateView replayAccountStateViewFromGenesis(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits
    );

    // Incrementally advance from an already authenticated ProtocolReplayState
    // at `baseHeight` through only blocks strictly above `baseHeight`.
    static core::AccountStateView accountStateViewFromReplayState(
        const config::GenesisConfig& genesisConfig,
        const ProtocolReplayState& baseState,
        const core::Blockchain& blockchain,
        std::uint64_t baseHeight,
        std::int64_t minimumFeeRawUnits
    );

    // Replay only blocks with index > snapshotHeight when an authenticated
    // base state is available (persisted tip state in a disk-backed chain, or
    // verified genesis snapshot at height 0).
    static core::AccountStateView accountStateViewFromSnapshot(
        const config::GenesisConfig& genesisConfig,
        const core::AccountStateView& snapshotView,
        const core::Blockchain& blockchain,
        std::uint64_t snapshotHeight,
        std::int64_t minimumFeeRawUnits
    );

    // Uses persisted authenticated tip state + incremental delta blocks when
    // `blockchain` is disk-backed; falls back to full replay only for
    // standalone in-memory chains.
    static core::StateTransitionPreviewContext previewContextAtTip(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    // Explicit full-history replay from genesis for audit/verification callers.
    static core::StateTransitionPreviewContext replayPreviewContextFromGenesis(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    static core::StateTransitionPreviewContext previewContextAtTip(
        const NodeRuntime& runtime,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );
};

} // namespace nodo::node

#endif
