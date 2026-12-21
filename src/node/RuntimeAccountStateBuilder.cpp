#include "node/RuntimeAccountStateBuilder.hpp"

#include "AuthenticatedAccountTip.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/PersistentChainStore.hpp"

#include <memory>
#include <stdexcept>
#include <utility>

namespace nodo::node {
namespace {

// The directory metadata commits to the genesis, height, block, artifact,
// account SMT and protocol summaries. Bind every physical tree's logical root
// as well, including auxiliary indexes such as @coin_live. Never encode the
// portable image here, since it traverses every historical monetary event.
crypto::Hash256 accountTipId(const storage::PersistedTipState &state,
                             const consensus::FinalizedBlockRecord &record,
                             const crypto::Hash256 &nextSetRoot) {
    auto metadata = state;
    metadata.trees.clear();
    serialization::CanonicalWriter writer;
    writer.writeString(metadata.encode());
    writer.writeUInt64(state.trees.size());
    for (const auto &[name, tree] : state.trees) {
        writer.writeString(name);
        writer.writeHash(tree.root());
    }
    writer.writeString(record.encode());
    writer.writeHash(nextSetRoot);
    return crypto::taggedHash("LOCAL/ACCOUNT_TIP", writer.byteString());
}

} // namespace

void AuthenticatedAccountTip::bind(NodeRuntime &runtime, const storage::PersistedTipState &state) {
    auto &chain = runtime.mutableBlockchain();
    chain.m_authenticatedAccountTip.reset();
    if (state.trees.empty() || !state.height || chain.tipIsCheckpoint()) return;
    const auto record = runtime.finalizationRegistry().findRecordForHeight(state.height);
    if (state.height != chain.tipHeight() || state.blockHash != chain.tipHash() ||
        state.stateRoot != chain.tipStateRoot() || !record || !record->matchesBlock(chain.latestBlock()))
        throw std::logic_error("Cannot bind accounts to a different finalized tip.");
    // Verification already bound the signing registry to this exact QC.
    // Only a different next set needs to be encoded at publication time.
    const auto &history = runtime.validatorSetHistory();
    const auto next = history.setAt(chain.nextHeight());
    const auto nextRoot = next.sharesWith(history.setAt(state.height))
        ? record->quorumCertificate().validatorSetRoot() : next.validatorSetRoot();
    chain.m_authenticatedAccountTip = accountTipId(state, *record, nextRoot);
}

std::optional<core::AccountStateView> AuthenticatedAccountTip::read(
    const config::GenesisConfig &genesis, const core::Blockchain &chain) {
    if (!chain.m_authenticatedAccountTip || chain.uncommittedBlockCount() ||
        genesis.networkParameters().isHistoricalReplay())
        return std::nullopt;
    const auto store = std::dynamic_pointer_cast<storage::PersistentChainStore>(chain.backingStore());
    if (!store) return std::nullopt;
    const auto height = chain.tipHeight();
    // Select the same A/B slot as the restart and incremental replay paths.
    const auto state = store->loadLatestTipState(height);
    if (!state || state->height != height) return std::nullopt;

    const auto anchor = chain.replayBase();
    if (anchor) anchor->requireMatch(genesis, chain);
    const auto history = core::ValidatorSetHistory::openFromBackingStore(
        store, chain.nextHeight(), core::ValidatorSetHistory::DEFAULT_CACHE_CAPACITY,
        anchor ? anchor->state().validatorSetHistory.firstRecordedHeight() : 1);
    const auto record = store->loadFinalizationRecord(height);
    if (!genesis.isValid() || state->genesisConfigId != genesis.deterministicId() ||
        state->blockHash != chain.tipHash() || state->stateRoot != chain.tipStateRoot() ||
        !history || !record)
        throw std::runtime_error("Stored accounts have no matching finalized tip.");
    const auto current = history->setAt(height);
    const auto next = history->setAt(chain.nextHeight());
    const auto setRoot = current.validatorSetRoot();
    const auto nextRoot = next.sharesWith(current) ? setRoot : next.validatorSetRoot();
    if (setRoot != record->quorumCertificate().validatorSetRoot() ||
        accountTipId(*state, *record, nextRoot) != *chain.m_authenticatedAccountTip)
        throw std::runtime_error("Stored account directory differs from the authenticated tip.");

    // Reconstruct the account bytes and independently check the account
    // SMT and its contribution to the certified protocol state root.
    auto accounts = core::AccountStateView::fromTree(state->trees.at("accounts"));
    if (accounts.stateRoot() != state->accountRoot ||
        core::StateRootCalculator::calculateProtocolStateRoot(accounts, state->protocolDomains) !=
            state->stateRoot)
        throw std::runtime_error("Stored accounts differ from the certified state root.");
    return accounts;
}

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
    if (auto accounts = AuthenticatedAccountTip::read(genesisConfig, blockchain)) {
        return std::move(*accounts);
    }
    if (const auto persisted =
            ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
                genesisConfig, blockchain, minimumFeeRawUnits);
        persisted.has_value()) {
        return persisted->accounts;
    }
    if (!blockchain.empty() &&
        blockchain.tipHeight() == 0) {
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
    if (snapshotHeight == 0 && !blockchain.isDiskBacked() && !blockchain.empty() &&
        blockchain.tipHeight() == 0) {
        const core::AccountStateView genesisView =
            initialAccountStateView(genesisConfig);
        if (snapshotView.isConsistent() &&
            snapshotView.stateRoot() == genesisView.stateRoot()) {
            return snapshotView;
        }
    }

    // Account-only snapshots do not carry non-account protocol domains
    // (coin lots, governance, staking, validators, supply, slashing, burns). When no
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
