#include "node/AuthenticatedReplayBase.hpp"
#include "node/ProtocolStateTransition.hpp"

#include "config/NetworkParameters.hpp"
#include "core/BlockCapacity.hpp"
#include "core/State.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/StateTransitionEngine.hpp"
#include "core/Transaction.hpp"
#include "economics/StakeAccount.hpp"
#include "node/FeeEconomics.hpp"
#include "node/EpochParticipation.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/StakeBacking.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/ValidatorStakeWeightUpdater.hpp"
#include "storage/PersistentChainStore.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

// Receipts and fees describe the last transition. Recover them from the
// finalized block alone, including after a restart or a cache miss.
void restoreTipOutcome(ProtocolReplayState &state, const core::Block &block,
                       core::BlockCapacity *capacity = nullptr) {
  state.parentHeader = block.header();
  state.receiptsRoot = block.receiptsRoot();
  state.totalFee = utils::Amount::fromRawUnits(0);
  if (block.isGenesisBlock()) return;
  for (const auto &record : block.records()) {
    if (record.sourceTransactionId()) {
      const auto transaction = core::Transaction::decode(record.payload());
      if (capacity && (!capacity->chargeCached(transaction, block.metered()) ||
          (block.metered() && !core::BlockCapacity::feeCovered(
              transaction, capacity->lastUnits(), block.baseFeePerUnit(), block.resources().feeBase)))) {
        throw std::runtime_error("Block capacity exceeded by a cached transaction.");
      }
      state.totalFee = state.totalFee + transaction.fee();
    }
  }
}

core::AccountStateView credit(core::AccountStateView accounts,
                              const std::string &address,
                              utils::Amount amount) {
  if (amount.isZero())
    return accounts;
  const core::AccountState current = accounts.accountOrDefault(address);
  if (!accounts.putAccount(core::AccountState(
          address, current.balance() + amount, current.nonce()))) {
    throw std::logic_error("Fee settlement produced an invalid account.");
  }
  return accounts;
}

core::ValidatorSetHistory
initialValidatorSetHistory(const core::ValidatorRegistry &validators) {
  core::ValidatorSetHistory history;
  if (!history.recordSet(1, validators)) {
    throw std::logic_error(
        "Unable to record genesis validator set for replay.");
  }
  return history;
}

} // namespace

core::AccountStateView ProtocolStateTransition::initialAccountStateView(
    const config::GenesisConfig &genesisConfig) {
  core::AccountStateView view;

  if (!genesisConfig.isValid()) {
    throw std::invalid_argument(
        "Cannot build account state from invalid genesis config.");
  }

  for (const config::GenesisAccountConfig &account :
       genesisConfig.genesisAccounts()) {
    if (!view.putAccount(core::AccountState(
            account.address(), account.balance(), account.nonce()))) {
      throw std::logic_error(
          "Genesis account allocation produced invalid account state.");
    }
  }

  return view;
}

ProtocolExecutionState ProtocolStateTransition::initialExecutionState(
    const config::GenesisConfig &genesisConfig) {
  const config::GenesisBuildResult genesis =
      config::GenesisBuilder::build(genesisConfig);
  if (!genesis.built()) {
    throw std::invalid_argument(
        "Cannot build protocol replay state from invalid genesis: " +
        genesis.reason());
  }

  const bool historical = genesisConfig.networkParameters().isHistoricalReplay();
  auto staking = StakeBacking::initial(genesisConfig, genesis.validatorRegistry());

  return ProtocolExecutionState{historical ? GovernanceExecutor::historical() : GovernanceExecutor(),
                                genesis.validatorRegistry(),
                                consensus::ValidatorPenaltyLedger(),
                                staking,
                                MonetaryFirewall::genesisSupply(genesisConfig),
                                {},
                                nullptr,
                                historical ? MonetaryLots{} : MonetaryLots::genesis(genesisConfig)};
}

ProtocolReplayState ProtocolStateTransition::initialReplayState(
    const config::GenesisConfig &genesisConfig) {
  const ProtocolExecutionState execution = initialExecutionState(genesisConfig);
  ProtocolReplayState state;
  state.accounts = initialAccountStateView(genesisConfig);
  state.execution = execution;
  state.validatorSetHistory = initialValidatorSetHistory(execution.validators);
  StakeBacking::verify(state.accounts, execution, 0, &genesisConfig);
  state.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
      state.accounts, protocolExecutionDomains(state.execution));
  if (!state.stateRoot.has_value()) {
    throw std::logic_error(
        "Genesis protocol replay produced no state root.");
  }
  return state;
}

void ProtocolStateTransition::applyValidatorEpochTransition(
    core::ValidatorRegistry &validators, std::uint64_t blockHeight,
    std::int64_t blockTimestamp) {
  if (blockHeight == 0 || blockHeight % NODO_VALIDATOR_EPOCH_BLOCKS != 0)
    return;
  const std::uint64_t effectiveEpoch =
      ValidatorStakeWeightUpdater::effectiveEpochForBoundary(blockHeight);
  for (const std::string &address : validators.pendingValidatorAddresses()) {
    const auto *entry = validators.entryForAddress(address);
    if (entry != nullptr &&
        entry->registrationRecord().activationEpoch() <= effectiveEpoch &&
        entry->stakeAmount() >=
            core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS &&
        entry->consensusWeight() > 0) {
      const auto result =
          validators.activateValidator(address, effectiveEpoch, blockTimestamp);
      if (!result.success())
        throw std::logic_error("Projected validator activation failed.");
    }
  }
  for (const std::string &address :
       validators.exitRequestedValidatorAddresses()) {
    const auto *entry = validators.entryForAddress(address);
    if (entry != nullptr &&
        entry->exitRequestHeight() + NODO_VALIDATOR_EPOCH_BLOCKS <=
            blockHeight) {
      const auto result = validators.completeExit(address, blockTimestamp);
      if (!result.success())
        throw std::logic_error("Projected validator exit failed.");
    }
  }
}

core::AccountStateView
ProtocolStateTransition::settleFees(const core::AccountStateView &accounts,
                                    std::uint64_t blockHeight,
                                    utils::Amount totalFee) {
  const FeeEconomicBalance balance =
      FeeEconomics::buildFeeEconomicBalance(blockHeight, totalFee, false);
  core::AccountStateView settled = credit(
      accounts, core::State::feePoolAddress(), balance.validatorRewardAmount());
  return credit(std::move(settled), ProtectionTreasury::TREASURY_ADDRESS,
                balance.treasuryAmount());
}

core::StateTransitionPreviewContext
ProtocolStateTransition::contextFromReplayState(
    const config::GenesisConfig &genesisConfig,
    const ProtocolReplayState &state, std::int64_t minimumFeeRawUnits,
    std::shared_ptr<ProtocolExecutionState> resultTracker,
    std::int64_t wallClockNow) {
  if (minimumFeeRawUnits < 0) {
    throw std::invalid_argument(
        "Minimum fee cannot be negative in protocol replay context.");
  }
  if (!genesisConfig.isValid()) {
    throw std::invalid_argument(
        "Cannot build protocol replay context from invalid genesis config.");
  }
  if (!state.accounts.isConsistent()) {
    throw std::invalid_argument(
        "Cannot build protocol replay context from invalid account state.");
  }
  const bool historical = genesisConfig.networkParameters().isHistoricalReplay();
  if (state.execution.governance.isHistorical() != historical ||
      state.execution.staking.isHistorical() != historical ||
      state.execution.lots.initialized() == historical ||
      !state.execution.validators.isValid() ||
      !state.execution.penaltyLedger.isConsistent() ||
      !state.validatorSetHistory.isLatestChangeValid(
          NODO_VALIDATOR_EPOCH_BLOCKS)) {
    throw std::invalid_argument(
        "Cannot build protocol replay context from invalid protocol domains.");
  }
  if (!resultTracker) {
    throw std::invalid_argument(
        "Protocol replay context requires a result tracker.");
  }

  const auto height = state.validatorSetHistory.highestRecordedHeight();
  if (!height) throw std::invalid_argument("Missing finalized validator set.");
  StakeBacking::verify(state.accounts, state.execution, height - 1, &genesisConfig);
  if (!historical)
    StakeBacking::verifySelection(state.execution, state.validatorSetHistory.setAt(height), height);

  const auto &params = genesisConfig.networkParameters();
  std::uint64_t price = 0;
  if (params.metered()) {
    // The parent's governance state is authenticated by its state root.
    // Neither a current operator setting nor a future governance action
    // may change the price of the block being replayed.
    const auto feeBase = state.execution.governance.currentNumberForTarget(
        GovernanceParameterTarget::MINIMUM_FEE_RAW).value_or(params.minimumFeeRawUnits());
    minimumFeeRawUnits = utils::Amount(feeBase).signedRawUnits();
    price = state.parentHeader ? core::BlockCapacity::nextPrice(*state.parentHeader)
                               : core::BlockCapacity::limits.feePerUnitFloor;
  }
  ProtocolExecutionState execution = state.execution;
  const core::StateDomains domains = encodeChangedDomains(execution);
  if (!historical) {
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(state.accounts, domains);
    if (!root || (state.stateRoot && root != state.stateRoot) ||
        (state.parentHeader && state.parentHeader->height != height - 1) ||
        (height > 1 && (!state.parentHeader || state.parentHeader->stateRoot != root))) {
      throw std::invalid_argument("Protocol domains do not match the finalized parent.");
    }
  }
  return core::StateTransitionPreviewContext(
      minimumFeeRawUnits, state.accounts, false, true, "", wallClockNow,
      params.chainId(), params.networkName(),
      domains, {},
      makeProtocolDomainExecutorFactory(std::move(execution),
                                        state.validatorSetHistory, params,
                                        genesisConfig.deterministicId(),
                                        std::move(resultTracker)),
      true, price);
}

ProtocolReplayState ProtocolStateTransition::replayBlock(
    const config::GenesisConfig &genesisConfig,
    const ProtocolReplayState &previousState, const core::Block &block,
    std::int64_t minimumFeeRawUnits, std::int64_t wallClockNow) {
  if (block.isGenesisBlock() || !block.isValid()) {
    throw std::invalid_argument("Protocol replayBlock requires a committed non-genesis block.");
  }

  auto tracker =
      std::make_shared<ProtocolExecutionState>(previousState.execution);
  if (genesisConfig.networkParameters().metered() &&
      (block.index() - 1 != (previousState.parentHeader ? previousState.parentHeader->height : 0) ||
       (previousState.parentHeader && !block.parent().references(previousState.parentHeader->blockId())))) {
    throw std::invalid_argument("Missing or mismatched resource price parent.");
  }
  const core::StateTransitionPreviewContext context = contextFromReplayState(
      genesisConfig, previousState, minimumFeeRawUnits, tracker, wallClockNow);

  const core::StateTransitionPreviewResult execution =
      core::StateTransitionEngine::executeBlock(block, context);
  if (!execution.accepted()) {
    throw std::logic_error("Canonical protocol replay rejected block " +
                           std::to_string(block.index()) + ": " +
                           execution.reason());
  }
  if (execution.stateRoot().isZero() || execution.receiptsRoot().isZero()) {
    throw std::logic_error(
        "Canonical protocol replay produced empty commitments.");
  }

  ProtocolReplayState next;
  next.accounts = execution.accountState();
  next.execution = *tracker;
  next.validatorSetHistory = previousState.validatorSetHistory;
  if (!ValidatorSetSchedule::recordNext(block.index(),
                                        next.execution.validators,
                                        next.validatorSetHistory, &next.execution.staking)) {
    throw std::logic_error(
        "Validator set history conflict after replaying block " +
        std::to_string(block.index()));
  }
  next.stateRoot = execution.stateRoot();
  next.receiptsRoot = execution.receiptsRoot();
  next.totalFee = execution.totalFee();
  next.parentHeader = block.header();
  next.receipts = execution.receipts();
  return next;
}

ProtocolReplayState
ProtocolStateTransition::replayToTip(const config::GenesisConfig &genesisConfig,
                                     const core::Blockchain &blockchain,
                                     std::int64_t minimumFeeRawUnits) {
  if (minimumFeeRawUnits < 0) {
    throw std::invalid_argument(
        "Minimum fee cannot be negative when replaying protocol state.");
  }
  if (!genesisConfig.isValid()) {
    throw std::invalid_argument(
        "Cannot replay protocol state from invalid genesis config.");
  }
  if (blockchain.empty() || !blockchain.isValid(false)) {
    throw std::invalid_argument(
        "Cannot replay protocol state from invalid blockchain.");
  }

  if (blockchain.hasSnapshotBase()) {
    const auto base = blockchain.replayBase();
    if (!base) {
      throw std::invalid_argument("Replay requires a verified checkpoint and its full state.");
    }
    base->requireMatch(genesisConfig, blockchain);
    return replayFromState(genesisConfig, base->state(), blockchain,
                           blockchain.baseHeight(), minimumFeeRawUnits);
  }

  const config::GenesisBuildResult genesis =
      config::GenesisBuilder::build(genesisConfig);
  if (!genesis.built()) {
    throw std::invalid_argument("Cannot verify replay genesis chain: " +
                                genesis.reason());
  }
  if (genesis.blockchain().tipHash() !=
      blockchain.genesisBlock().hash()) {
    throw std::invalid_argument(
        "Blockchain genesis block does not match genesis config.");
  }

  return replayFromState(genesisConfig, initialReplayState(genesisConfig),
                         blockchain, 0, minimumFeeRawUnits);
}

ProtocolReplayState ProtocolStateTransition::replayFromState(
    const config::GenesisConfig &genesisConfig, ProtocolReplayState baseState,
    const core::Blockchain &blockchain, std::uint64_t baseHeight,
    std::int64_t minimumFeeRawUnits) {
  if (minimumFeeRawUnits < 0) {
    throw std::invalid_argument(
        "Minimum fee cannot be negative when replaying incremental state.");
  }
  if (!genesisConfig.isValid()) {
    throw std::invalid_argument(
        "Cannot replay incremental state from invalid genesis config.");
  }
  if (blockchain.empty() || !blockchain.isTipValid()) {
    throw std::invalid_argument(
        "Cannot replay incremental state from invalid blockchain.");
  }
  const std::uint64_t tipHeight = blockchain.tipHeight();
  if (baseHeight < blockchain.baseHeight() || baseHeight > tipHeight) {
    throw std::invalid_argument("Incremental replay starts outside retained history.");
  }
  // Validate even an empty suffix. A caller cannot supply the right root
  // alongside an unrelated set of spendable IDs or altered domain bytes.
  StakeBacking::verify(baseState.accounts, baseState.execution, baseHeight, &genesisConfig);
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
      baseState.accounts, encodeChangedDomains(baseState.execution));
  if (!root || root != baseState.stateRoot)
    throw std::invalid_argument("Incremental replay state does not reproduce its root.");
  if (blockchain.hasSnapshotBase()) {
    const auto base = blockchain.replayBase();
    if (!base) {
      throw std::invalid_argument("Incremental replay requires an authenticated base.");
    }
    base->requireMatch(genesisConfig, blockchain);
    if (baseHeight == blockchain.baseHeight()) {
      if (root != base->state().stateRoot) {
        throw std::invalid_argument("Incremental replay state differs from the checkpoint.");
      }
      baseState = base->state();
    }
  } else if (!baseHeight && root != initialReplayState(genesisConfig).stateRoot) {
    throw std::invalid_argument("Incremental replay state differs from genesis.");
  }
  if (baseHeight && !(blockchain.hasSnapshotBase() && baseHeight == blockchain.baseHeight())) {
    const auto base = blockchain.blockByHeight(baseHeight);
    if (!base || base->stateRoot() != baseState.stateRoot)
      throw std::invalid_argument("Incremental replay lacks the authenticated parent.");
    baseState.parentHeader = base->header();
  }
  if (baseHeight == tipHeight) {
    return baseState;
  }

  ProtocolReplayState state = std::move(baseState);
  auto previousHeight = baseHeight;
  auto previousHash = blockchain.hashAtHeight(baseHeight);
  blockchain.forEachBlock(
      [&](const core::Block &block) {
        if (!previousHash || block.index() != previousHeight + 1 ||
            block.previousHash() != *previousHash) {
          throw std::runtime_error("Gap or parent mismatch in replay history.");
        }
        previousHeight = block.index();
        previousHash = block.hash();
        state = replayBlock(genesisConfig, state, block, minimumFeeRawUnits,
                            block.timestamp());
        if ((block.stateRoot() && block.stateRoot() != state.stateRoot) ||
            (block.receiptsRoot() && block.receiptsRoot() != state.receiptsRoot)) {
          throw std::runtime_error("Replay commitments differ at height " +
                                   std::to_string(block.index()));
        }
        return true;
      },
      baseHeight + 1);
  if (previousHeight != tipHeight) {
    throw std::runtime_error("Replay stopped before the declared tip.");
  }
  return state;
}

ProtocolReplayState ProtocolStateTransition::authenticatePersistedTipState(
    const config::GenesisConfig &genesisConfig,
    const storage::PersistedTipState &persisted,
    const core::Blockchain &blockchain,
    const core::ValidatorSetHistory *validatorSetHistory) {
  if (!genesisConfig.isValid()) {
    throw std::invalid_argument(
        "Cannot authenticate persisted tip state against invalid genesis.");
  }
  if (persisted.genesisConfigId != genesisConfig.deterministicId()) {
    throw std::runtime_error(
        "Persisted tip state genesisConfigId does not match configured genesis.");
  }
  const auto *checkpoint = blockchain.checkpointHeader();
  const bool pinned = checkpoint && persisted.height == checkpoint->height();
  if (checkpoint) {
    checkpoint->replayBase()->requireMatch(genesisConfig, blockchain);
  }
  const auto expectedBlock = blockchain.blockByHeight(persisted.height);
  if (pinned) {
    if (expectedBlock || !persisted.tipArtifactFileHash.isZero() ||
        persisted.blockHash != checkpoint->hash() ||
        persisted.stateRoot != checkpoint->stateRoot()) {
      throw std::runtime_error("Cached checkpoint differs from the authenticated header.");
    }
  } else if (!expectedBlock || expectedBlock->index() != persisted.height ||
             expectedBlock->hash() != persisted.blockHash) {
    throw std::runtime_error(
        "Persisted tip state does not match the committed block.");
  }

  const bool historical = genesisConfig.networkParameters().isHistoricalReplay();
  if (historical != persisted.trees.empty() || (!historical && !persisted.accounts.empty()))
    throw std::invalid_argument("Unexpected persisted state profile.");
  // Reject an unbound directory before reading any subordinate pages.
  core::AccountStateView accounts;
  if (!historical) accounts = core::AccountStateView::fromTree(persisted.trees.at("accounts"));
  for (const core::AccountState &account : persisted.accounts) {
    if (!accounts.putAccount(account)) {
      throw std::runtime_error(
          "Persisted tip state contains an invalid account.");
    }
  }
  if (accounts.stateRoot() != persisted.accountRoot) {
    throw std::runtime_error(
        "Persisted tip state accountRoot does not match reconstructed SMT root.");
  }

  if (!historical &&
      core::StateRootCalculator::calculateProtocolStateRoot(accounts, persisted.protocolDomains) !=
          persisted.stateRoot)
    throw std::runtime_error("Persisted state summaries differ from the committed root.");
  ProtocolExecutionState execution =
      historical ? ProtocolDomainCodec::decodeHistorical(persisted.protocolDomains)
                 : restoreExecutionTrees(accounts, persisted.trees, persisted.protocolDomains);
  StakeBacking::verify(accounts, execution, persisted.height, &genesisConfig);
  const core::StateDomains &domains = encodeChangedDomains(execution);

  const std::optional<crypto::Hash256> recomputedRoot =
      core::StateRootCalculator::calculateProtocolStateRoot(accounts, domains);
  if (!recomputedRoot.has_value() || *recomputedRoot != persisted.stateRoot) {
    throw std::runtime_error(
        "Persisted tip state does not reproduce its committed stateRoot.");
  }

  if (pinned) {
    // A cache can reproduce the commitment but cannot replace the pinned
    // execution state, validator window or receipts at the checkpoint.
    return checkpoint->replayBase()->state();
  }
  if (expectedBlock->stateRoot().has_value()) {
    if (*expectedBlock->stateRoot() != persisted.stateRoot) {
      throw std::runtime_error(
          "Persisted tip stateRoot does not match committed block header stateRoot.");
    }
  } else if (expectedBlock->isGenesisBlock()) {
    const ProtocolReplayState genesisReplay = initialReplayState(genesisConfig);
    if (!genesisReplay.stateRoot.has_value() ||
        *genesisReplay.stateRoot != persisted.stateRoot) {
      throw std::runtime_error(
          "Persisted genesis tip stateRoot does not match genesis state.");
    }
  } else {
    throw std::runtime_error(
        "Committed non-genesis block is missing its protocol stateRoot.");
  }

  ProtocolReplayState state;
  state.accounts = std::move(accounts);
  state.execution = std::move(execution);
  if (validatorSetHistory != nullptr) {
    state.validatorSetHistory = *validatorSetHistory;
  } else if (persisted.height == 0) {
    state.validatorSetHistory =
        initialValidatorSetHistory(state.execution.validators);
  }
  if (!historical) {
    if (state.validatorSetHistory.highestRecordedHeight() != persisted.height + 1)
      throw std::runtime_error("Persisted voting history does not end at the next height.");
    StakeBacking::verifyWindow(state.execution, state.validatorSetHistory, genesisConfig);
  }
  state.stateRoot = *recomputedRoot;
  if (!expectedBlock->isGenesisBlock()) {
    const auto error = core::BlockCapacity::checkBody(
        *expectedBlock, genesisConfig.networkParameters().maxTransactionsPerBlock());
    if (!error.empty()) throw std::runtime_error(error);
    core::BlockCapacity capacity;
    restoreTipOutcome(state, *expectedBlock, &capacity);
    const auto current = state.validatorSetHistory.setAt(persisted.height);
    const auto next = ValidatorSetSchedule::isBoundary(persisted.height)
        ? ValidatorSetSchedule::project(current, state.execution.validators,
                                       persisted.height / NODO_VALIDATOR_EPOCH_BLOCKS + 1, &state.execution.staking)
        : current;
    if (state.validatorSetHistory.setAt(persisted.height + 1).encode() != next.encode())
      throw std::runtime_error("Persisted voting power differs from the finalized projection.");
    const auto measured = capacity.finish(*expectedBlock, std::max(current.size(), next.size()));
    if (genesisConfig.networkParameters().metered()) {
      const auto parentHeight = persisted.height - 1;
      core::BlockHeader parent;
      if (blockchain.hasSnapshotBase() && parentHeight == blockchain.baseHeight()) {
        parent = blockchain.checkpointHeader()->blockHeader();
      } else {
        const auto previous = blockchain.blockByHeight(parentHeight);
        if (!previous) throw std::runtime_error("Missing fee parent for cached block.");
        parent = previous->header();
      }
      // Governance has already advanced to height + 1 on this snapshot.
      // Look up the last activation that could price the cached block itself.
      const auto fixed = state.execution.governance.numberForTargetAtHeight(
          GovernanceParameterTarget::MINIMUM_FEE_RAW, persisted.height)
              .value_or(genesisConfig.networkParameters().minimumFeeRawUnits());
      if (!expectedBlock->parent().references(parent.blockId()) ||
          expectedBlock->resources().feeBase != fixed ||
          expectedBlock->baseFeePerUnit() != core::BlockCapacity::nextPrice(parent) ||
          measured != expectedBlock->resourceUnits())
        throw std::runtime_error("Invalid resource commitments at cached tip.");
    }
    if (!measured) {
      throw std::runtime_error("Block capacity exceeded by the persisted tip.");
    }
  } else {
    restoreTipOutcome(state, *expectedBlock);
  }
  return state;
}

std::optional<ProtocolReplayState>
ProtocolStateTransition::tryReplayStateFromPersistedChainStore(
    const config::GenesisConfig &genesisConfig,
    const core::Blockchain &blockchain, std::int64_t minimumFeeRawUnits) {
  if (!blockchain.isDiskBacked() || blockchain.empty()) {
    return std::nullopt;
  }
  const auto chainStore = std::dynamic_pointer_cast<storage::PersistentChainStore>(
      blockchain.backingStore());
  if (!chainStore) {
    return std::nullopt;
  }
  const std::uint64_t tipHeight = blockchain.tipHeight();
  const std::optional<storage::PersistedTipState> persisted =
      chainStore->loadLatestTipState(tipHeight);
  if (!persisted.has_value()) {
    return std::nullopt;
  }

  const auto anchor = blockchain.replayBase();
  if (blockchain.hasSnapshotBase()) {
    if (!anchor) {
      return std::nullopt;
    }
    anchor->requireMatch(genesisConfig, blockchain);
    if (persisted->height < blockchain.baseHeight()) {
      throw std::runtime_error("Persisted tip precedes the authenticated checkpoint.");
    }
  }
  std::optional<core::ValidatorSetHistory> valSetHistory;
  if (persisted->height < tipHeight ||
      chainStore->storedValidatorSetChangeCount() > 0) {
    valSetHistory = core::ValidatorSetHistory::openFromBackingStore(
        chainStore, persisted->height + 1,
        core::ValidatorSetHistory::DEFAULT_CACHE_CAPACITY,
        anchor ? anchor->state().validatorSetHistory.firstRecordedHeight() : 1);
  }
  if (persisted->height > 0 && !valSetHistory && !anchor && persisted->height == tipHeight) {
    return std::nullopt; // Require replay if the cache lacks the historical set.
  }
  if ((anchor || persisted->height < tipHeight) && !valSetHistory.has_value()) {
    throw std::runtime_error(
        "Validator set history is unavailable for incremental replay from "
        "persisted tip state.");
  }

  ProtocolReplayState baseState = authenticatePersistedTipState(
      genesisConfig, *persisted, blockchain,
      valSetHistory.has_value() ? &*valSetHistory : nullptr);

  if (persisted->height == tipHeight) {
    return baseState;
  }
  return replayFromState(genesisConfig, std::move(baseState), blockchain,
                         persisted->height, minimumFeeRawUnits);
}

storage::PersistedTipState ProtocolStateTransition::buildPersistedTipState(
    const NodeRuntime &runtime, const crypto::Hash256 &tipArtifactFileHash) {
  if (!runtime.isValid()) {
    throw std::invalid_argument(
        "Cannot build persisted tip state from invalid runtime.");
  }
  const auto &genesisConfig = runtime.config().genesisConfig();
  const std::uint64_t rawMinFee =
      genesisConfig.networkParameters().minimumFeeRawUnits();
  if (rawMinFee >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::overflow_error("Genesis minimum fee exceeds Amount range.");
  }

  ProtocolReplayState tip =
      replayStateFromRuntime(runtime, static_cast<std::int64_t>(rawMinFee));
  StakeBacking::verify(tip.accounts, tip.execution, runtime.blockchain().tipHeight(), &genesisConfig);
  if (!genesisConfig.networkParameters().isHistoricalReplay()) {
    const auto selected = runtime.blockchain().nextHeight();
    StakeBacking::verifySelection(tip.execution, tip.validatorSetHistory.setAt(selected), selected);
  }
  const core::StateDomains &domains = encodeChangedDomains(tip.execution);
  const std::optional<crypto::Hash256> computedRoot =
      core::StateRootCalculator::calculateProtocolStateRoot(tip.accounts,
                                                            domains);
  if (!computedRoot.has_value()) {
    throw std::logic_error(
        "Unable to compute protocol state root for persisted tip state.");
  }

  const auto &chain = runtime.blockchain();
  const auto tipRoot = chain.tipStateRoot();
  if (chain.tipIsCheckpoint() && !tipArtifactFileHash.isZero()) {
    throw std::logic_error("A checkpoint cannot have a local block artifact.");
  }
  if (tipRoot && *tipRoot != *computedRoot) {
    throw std::logic_error(
        "Runtime live tip state root does not match latest block stateRoot.");
  }

  storage::PersistedTipState persisted;
  persisted.genesisConfigId = genesisConfig.deterministicId();
  persisted.height = chain.tipHeight();
  persisted.blockHash = chain.tipHash();
  persisted.stateRoot = *computedRoot;
  persisted.accountRoot = tip.accounts.stateRoot();
  persisted.tipArtifactFileHash = tipArtifactFileHash;
  if (genesisConfig.networkParameters().isHistoricalReplay()) {
    persisted.accounts = tip.accounts.accounts();
  } else {
    persisted.trees = executionTrees(tip.execution);
    persisted.trees.emplace("accounts", tip.accounts.storageTree());
    if (persisted.height) persisted.epochCursor = runtime.epochAt(persisted.height).cursor();
  }
  for (const auto &[name, entry] : domains.entries()) {
    if (!entry.bytes) {
      throw std::logic_error("Missing encoded domain bytes for " + name);
    }
    persisted.protocolDomains.emplace(name, *entry.bytes);
  }
  return persisted;
}

ProtocolReplayState ProtocolStateTransition::replayNextBlock(
    const NodeRuntime &runtime, const core::Block &block,
    std::int64_t minimumFeeRawUnits, std::int64_t wallClockNow) {
  ProtocolReplayState tip = replayStateFromRuntime(runtime, minimumFeeRawUnits);
  if (!tip.stateRoot.has_value()) {
    const core::StateDomains &domains = encodeChangedDomains(tip.execution);
    tip.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
        tip.accounts, domains);
  }
  if (!runtime.blockchain().empty() && !runtime.blockchain().tipIsCheckpoint() &&
      block.index() == runtime.blockchain().tipHeight() && block.isValid() &&
      block.hash() == runtime.blockchain().tipHash()) {
    return tip;
  }
  if (!block.isValid() || !runtime.blockchain().canAppendBlock(block)) {
    throw std::invalid_argument("Incremental replay requires a committed direct successor.");
  }
  auto next = replayBlock(runtime.config().genesisConfig(), tip, block,
                          minimumFeeRawUnits, wallClockNow);
  if (next.stateRoot != block.stateRoot() || next.receiptsRoot != block.receiptsRoot()) {
    throw std::invalid_argument("Successor commitments do not match the replayed transition.");
  }
  return next;
}

std::pair<core::StateTransitionPreviewContext,
          std::shared_ptr<ProtocolExecutionState>>
ProtocolStateTransition::contextForNextBlockWithState(
    const NodeRuntime &runtime, std::int64_t minimumFeeRawUnits,
    std::int64_t wallClockNow) {
  if (!runtime.isValid()) {
    throw std::invalid_argument(
        "Cannot build protocol transition from invalid runtime.");
  }
  if (minimumFeeRawUnits < 0) {
    throw std::invalid_argument(
        "Minimum fee cannot be negative in protocol transition.");
  }

  ProtocolReplayState tip;
  tip.stateRoot = runtime.blockchain().tipStateRoot();
  tip.parentHeader = runtime.blockchain().tipIsCheckpoint()
      ? runtime.blockchain().checkpointHeader()->blockHeader()
      : runtime.blockchain().latestBlock().header();
  tip.accounts = runtime.cachedAccountStateAtTip(minimumFeeRawUnits);
  tip.execution.validators = runtime.validatorRegistry();
  tip.execution.penaltyLedger = runtime.validatorPenaltyLedger();
  tip.execution.staking = runtime.stakingRegistry();
  tip.execution.lots = runtime.monetaryLots();
  tip.execution.governance = runtime.governanceExecutor();
  tip.execution.supply = runtime.supplyState().latestSupply();
  tip.execution.burns = runtime.burnRecords();
  tip.execution.encoded = runtime.encodedState();
  tip.validatorSetHistory = runtime.validatorSetHistory();

  auto tracker = std::make_shared<ProtocolExecutionState>(tip.execution);
  core::StateTransitionPreviewContext context =
      contextFromReplayState(runtime.config().genesisConfig(), tip,
                             minimumFeeRawUnits, tracker, wallClockNow);
  return {std::move(context), std::move(tracker)};
}

core::StateTransitionPreviewContext
ProtocolStateTransition::contextForNextBlock(const NodeRuntime &runtime,
                                             std::int64_t minimumFeeRawUnits,
                                             std::int64_t wallClockNow) {
  return contextForNextBlockWithState(runtime, minimumFeeRawUnits, wallClockNow)
      .first;
}

ProtocolReplayState ProtocolStateTransition::replayStateFromRuntime(
    const NodeRuntime &runtime, std::int64_t minimumFeeRawUnits) {
  ProtocolReplayState tip;
  const auto &chain = runtime.blockchain();
  tip.stateRoot = chain.tipStateRoot();
  if (chain.tipIsCheckpoint()) {
    tip.parentHeader = chain.checkpointHeader()->blockHeader();
    tip.receiptsRoot = tip.parentHeader->receiptsRoot;
  } else {
    restoreTipOutcome(tip, chain.latestBlock());
  }
  tip.accounts = runtime.cachedAccountStateAtTip(minimumFeeRawUnits);
  tip.execution.validators = runtime.validatorRegistry();
  tip.execution.penaltyLedger = runtime.validatorPenaltyLedger();
  tip.execution.staking = runtime.stakingRegistry();
  tip.execution.lots = runtime.monetaryLots();
  tip.execution.governance = runtime.governanceExecutor();
  tip.execution.supply = runtime.supplyState().latestSupply();
  tip.execution.burns = runtime.burnRecords();
  tip.execution.encoded = runtime.encodedState();
  tip.validatorSetHistory = runtime.validatorSetHistory();
  return tip;
}

void ProtocolStateTransition::applyReplayDomainsToRuntime(
    NodeRuntime &runtime, const ProtocolReplayState &state) {
  const auto historical =
      runtime.config().genesisConfig().networkParameters().isHistoricalReplay();
  if (state.execution.governance.isHistorical() != historical ||
      state.execution.staking.isHistorical() != historical ||
      state.execution.lots.initialized() == historical) {
    throw std::invalid_argument("Replay domains do not match the runtime profile.");
  }
  if (!historical) {
    // The block and supply delta are already appended. In the preview
    // path the runtime records the next consensus set immediately afterwards.
    const auto height = runtime.blockchain().tipHeight();
    StakeBacking::verify(state.accounts, state.execution, height, &runtime.config().genesisConfig());
    if (runtime.supplyState().latestSupply() != state.execution.supply)
      throw std::invalid_argument("Replay supply disagrees with the finalized ledger.");
    auto checked = state.execution;
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
        state.accounts, encodeChangedDomains(checked));
    if (!root || state.stateRoot != root || runtime.blockchain().tipStateRoot() != root)
      throw std::invalid_argument("Replayed monetary ledger is not committed by the finalized block.");
  }
  runtime.mutableGovernanceExecutor() = state.execution.governance;
  runtime.mutableValidatorRegistry() = state.execution.validators;
  runtime.mutableValidatorPenaltyLedger() = state.execution.penaltyLedger;
  runtime.mutableStakingRegistry() = state.execution.staking;
  runtime.mutableMonetaryLots() = state.execution.lots;
  runtime.mutableBurnRecords() = state.execution.burns;
  runtime.setEncodedState(state.execution.encoded);
  runtime.invalidateAccountStateCache();
  // Import first removes every nonce spent by the committed batch, then
  // reprices in FinalizationTransaction. Repricing here could evict a valid
  // suffix behind a now-spent, underpriced local replacement. Reload uses
  // the same parent price when it reconstructs the pending queues.
}

} // namespace nodo::node
