#ifndef NODO_NODE_PROTOCOL_STATE_TRANSITION_HPP
#define NODO_NODE_PROTOCOL_STATE_TRANSITION_HPP

#include "config/NetworkParameters.hpp"
#include "core/AccountStateView.hpp"
#include "core/Block.hpp"
#include "core/TransactionReceipt.hpp"
#include "core/Blockchain.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include "core/ValidatorRegistry.hpp"
#include "node/StakingRegistry.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "storage/PersistedTipState.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace nodo::node {

class NodeRuntime;

/*
 * Complete deterministic protocol state at a replay boundary.
 *
 * The account view and all consensus/economic domains are advanced together by
 * StateTransitionEngine.  Runtime reload, manifest verification, block import
 * and block production use this shape so a finalized block never has separate
 * account-only and domain-only replay paths.
 */
struct ProtocolReplayState {
    core::AccountStateView accounts;
    ProtocolExecutionState execution;
    core::ValidatorSetHistory validatorSetHistory;
    // Absent until computed (or when the tip block carries no commitment).
    std::optional<crypto::Hash256> stateRoot;
    std::optional<crypto::Hash256> receiptsRoot;
    utils::Amount totalFee;
    std::optional<core::BlockHeader> parentHeader;
    std::vector<core::TransactionReceipt> receipts;
};

/*
 * Builds the complete deterministic post-block state used by block production,
 * validation, finalization, replay and manifest verification.
 */
class ProtocolStateTransition {
public:
    static core::AccountStateView initialAccountStateView(
        const config::GenesisConfig& genesisConfig
    );

    static ProtocolExecutionState initialExecutionState(
        const config::GenesisConfig& genesisConfig
    );

    static ProtocolReplayState initialReplayState(
        const config::GenesisConfig& genesisConfig
    );

    static ProtocolReplayState replayBlock(
        const config::GenesisConfig& genesisConfig,
        const ProtocolReplayState& previousState,
        const core::Block& block,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    static ProtocolReplayState replayToTip(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits
    );

    // Apply only blocks strictly above `baseHeight` onto an already
    // authenticated protocol state. When `baseHeight` equals the chain tip,
    // zero blocks are replayed.
    static ProtocolReplayState replayFromState(
        const config::GenesisConfig& genesisConfig,
        ProtocolReplayState baseState,
        const core::Blockchain& blockchain,
        std::uint64_t baseHeight,
        std::int64_t minimumFeeRawUnits
    );

    // Cryptographically authenticate a PersistedTipState against genesis and
    // its committed block header (recomputing account SMT root, decoding all 7
    // protocol domains, and verifying the full protocol state root).
    static ProtocolReplayState authenticatePersistedTipState(
        const config::GenesisConfig& genesisConfig,
        const storage::PersistedTipState& persisted,
        const core::Blockchain& blockchain,
        const core::ValidatorSetHistory* validatorSetHistory = nullptr
    );

    // If `blockchain` is backed by a PersistentChainStore carrying an
    // authenticated tip state at height S <= tipHeight, authenticate it and
    // apply only blocks (S+1)..tipHeight. Returns std::nullopt when no
    // persisted tip state exists. Throws if stored tip state is corrupt or
    // fails cryptographic authentication.
    static std::optional<ProtocolReplayState> tryReplayStateFromPersistedChainStore(
        const config::GenesisConfig& genesisConfig,
        const core::Blockchain& blockchain,
        std::int64_t minimumFeeRawUnits
    );

    // Snapshot the runtime's current authenticated tip state into a
    // PersistedTipState suitable for PersistentChainStore::putTipState().
    static storage::PersistedTipState buildPersistedTipState(
        const NodeRuntime& runtime,
        const crypto::Hash256& tipArtifactFileHash = {}
    );

    static ProtocolReplayState replayNextBlock(
        const NodeRuntime& runtime,
        const core::Block& block,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    static core::StateTransitionPreviewContext contextFromReplayState(
        const config::GenesisConfig& genesisConfig,
        const ProtocolReplayState& state,
        std::int64_t minimumFeeRawUnits,
        std::shared_ptr<ProtocolExecutionState> resultTracker,
        std::int64_t wallClockNow = 0
    );

    // Returns the preview context together with a tracker for every protocol
    // domain changed by canonical transaction execution.
    static std::pair<core::StateTransitionPreviewContext, std::shared_ptr<ProtocolExecutionState>>
    contextForNextBlockWithState(
        const NodeRuntime& runtime,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    static core::StateTransitionPreviewContext contextForNextBlock(
        const NodeRuntime& runtime,
        std::int64_t minimumFeeRawUnits,
        std::int64_t wallClockNow = 0
    );

    static void applyReplayDomainsToRuntime(
        NodeRuntime& runtime,
        const ProtocolReplayState& state
    );

    static ProtocolReplayState replayStateFromRuntime(
        const NodeRuntime& runtime,
        std::int64_t minimumFeeRawUnits
    );

    // Historical fee split only. Current fees are burned in the domain executor.
    static core::AccountStateView settleFees(
        const core::AccountStateView& accounts,
        std::uint64_t blockHeight,
        utils::Amount totalFee
    );

    static void applyValidatorEpochTransition(
        core::ValidatorRegistry& validators,
        std::uint64_t blockHeight,
        std::int64_t blockTimestamp
    );
};

} // namespace nodo::node

#endif
