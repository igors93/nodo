#include "node/NodeRuntime.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/StakeBacking.hpp"
#include "core/BlockCapacity.hpp"

#include "node/CanonicalSlashingTransition.hpp"
#include "node/EpochParticipation.hpp"
#include "node/consensus/ConsensusHeight.hpp"

#include "consensus/ProposerSchedule.hpp"
#include "core/GenesisVerifier.hpp"
#include "core/LedgerRecord.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionType.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "economics/StakeAccount.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/ProtocolInvariantChecker.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "storage/PersistentChainStore.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

void initializeConsensusRound(
    consensus::ConsensusRoundManager &manager,
    const config::GenesisConfig &genesisConfig,
    const core::Blockchain &blockchain,
    const core::ValidatorRegistry &validatorRegistry) {
  const std::uint64_t nextHeight = blockchain.nextHeight();

  constexpr std::uint64_t initialRound = 1;

  const std::string proposer = consensus::ProposerSchedule::selectProposer(
      validatorRegistry, genesisConfig.networkParameters().chainId(),
      nextHeight, initialRound);

  manager.advanceToHeight(
      nextHeight, initialRound, proposer, genesisConfig.genesisTimestamp(),
      genesisConfig.networkParameters().targetBlockTimeSeconds());
}

} // namespace

std::string peerUpdateStatusToString(PeerUpdateStatus status) {
  switch (status) {
  case PeerUpdateStatus::ACCEPTED:
    return "ACCEPTED";
  case PeerUpdateStatus::UPDATED:
    return "UPDATED";
  case PeerUpdateStatus::DUPLICATE:
    return "DUPLICATE";
  case PeerUpdateStatus::REJECTED:
    return "REJECTED";
  case PeerUpdateStatus::CAPACITY_REACHED:
    return "CAPACITY_REACHED";
  default:
    return "REJECTED";
  }
}

PeerUpdateResult::PeerUpdateResult()
    : m_status(PeerUpdateStatus::REJECTED),
      m_reason("Uninitialized peer update result."), m_peer() {}

PeerUpdateResult PeerUpdateResult::accepted(p2p::PeerInfo peer) {
  PeerUpdateResult result;
  result.m_status = PeerUpdateStatus::ACCEPTED;
  result.m_reason = "";
  result.m_peer = std::move(peer);
  return result;
}

PeerUpdateResult PeerUpdateResult::updated(p2p::PeerInfo peer) {
  PeerUpdateResult result;
  result.m_status = PeerUpdateStatus::UPDATED;
  result.m_reason = "";
  result.m_peer = std::move(peer);
  return result;
}

PeerUpdateResult PeerUpdateResult::duplicate(p2p::PeerInfo peer) {
  PeerUpdateResult result;
  result.m_status = PeerUpdateStatus::DUPLICATE;
  result.m_reason = "Peer already exists with the same metadata.";
  result.m_peer = std::move(peer);
  return result;
}

PeerUpdateResult PeerUpdateResult::rejected(PeerUpdateStatus status,
                                            std::string reason) {
  PeerUpdateResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

PeerUpdateStatus PeerUpdateResult::status() const { return m_status; }

const std::string &PeerUpdateResult::reason() const { return m_reason; }

const p2p::PeerInfo &PeerUpdateResult::peer() const { return m_peer; }

bool PeerUpdateResult::success() const {
  return m_status == PeerUpdateStatus::ACCEPTED ||
         m_status == PeerUpdateStatus::UPDATED ||
         m_status == PeerUpdateStatus::DUPLICATE;
}

std::string PeerUpdateResult::serialize() const {
  std::ostringstream oss;

  oss << "PeerUpdateResult{"
      << "status=" << peerUpdateStatusToString(m_status)
      << ";reason=" << m_reason
      << ";peer=" << (m_peer.isValid() ? m_peer.peerId() : "NONE") << "}";

  return oss.str();
}

LocalPeerManager::LocalPeerManager(std::size_t maxPeers)
    : m_maxPeers(maxPeers), m_peersById() {}

PeerUpdateResult LocalPeerManager::addOrUpdatePeer(const p2p::PeerInfo &peer) {
  if (m_maxPeers == 0) {
    return PeerUpdateResult::rejected(PeerUpdateStatus::REJECTED,
                                      "Local peer manager maxPeers is zero.");
  }

  if (!peer.isValid()) {
    return PeerUpdateResult::rejected(PeerUpdateStatus::REJECTED,
                                      "Peer metadata is invalid.");
  }

  const auto existing = m_peersById.find(peer.peerId());

  if (existing != m_peersById.end()) {
    if (existing->second.encode() == peer.encode()) {
      return PeerUpdateResult::duplicate(existing->second);
    }

    existing->second = peer;
    return PeerUpdateResult::updated(peer);
  }

  if (m_peersById.size() >= m_maxPeers) {
    return PeerUpdateResult::rejected(PeerUpdateStatus::CAPACITY_REACHED,
                                      "Peer manager capacity reached.");
  }

  m_peersById.emplace(peer.peerId(), peer);
  return PeerUpdateResult::accepted(peer);
}

bool LocalPeerManager::removePeer(const std::string &peerId) {
  return m_peersById.erase(peerId) > 0;
}

bool LocalPeerManager::hasPeer(const std::string &peerId) const {
  return m_peersById.find(peerId) != m_peersById.end();
}

const p2p::PeerInfo *LocalPeerManager::peer(const std::string &peerId) const {
  const auto found = m_peersById.find(peerId);

  if (found == m_peersById.end()) {
    return nullptr;
  }

  return &found->second;
}

const p2p::PeerInfo *
LocalPeerManager::bestSyncPeer(std::uint64_t localHeight) const {
  const p2p::PeerInfo *bestPeer = nullptr;

  for (const auto &[_, peerInfo] : m_peersById) {
    if (!peerInfo.isValid() || peerInfo.latestKnownHeight() <= localHeight) {
      continue;
    }

    if (bestPeer == nullptr ||
        peerInfo.latestKnownHeight() > bestPeer->latestKnownHeight() ||
        (peerInfo.latestKnownHeight() == bestPeer->latestKnownHeight() &&
         peerInfo.peerId() < bestPeer->peerId())) {
      bestPeer = &peerInfo;
    }
  }

  return bestPeer;
}

std::vector<p2p::PeerInfo> LocalPeerManager::peers() const {
  std::vector<p2p::PeerInfo> result;
  result.reserve(m_peersById.size());

  for (const auto &[_, peerInfo] : m_peersById) {
    result.push_back(peerInfo);
  }

  return result;
}

std::size_t LocalPeerManager::size() const { return m_peersById.size(); }

std::size_t LocalPeerManager::maxPeers() const { return m_maxPeers; }

bool LocalPeerManager::isValid() const {
  if (m_maxPeers == 0 || m_peersById.size() > m_maxPeers) {
    return false;
  }

  for (const auto &[peerId, peerInfo] : m_peersById) {
    if (peerId != peerInfo.peerId() || !peerInfo.isValid()) {
      return false;
    }
  }

  return true;
}

std::string LocalPeerManager::serialize() const {
  std::ostringstream oss;

  oss << "LocalPeerManager{"
      << "maxPeers=" << m_maxPeers << ";size=" << m_peersById.size()
      << ";peers=[";

  bool first = true;

  for (const auto &[_, peerInfo] : m_peersById) {
    if (!first) {
      oss << ",";
    }

    oss << peerInfo.peerId();
    first = false;
  }

  oss << "]}";

  return oss.str();
}

std::string nodeRuntimeStatusToString(NodeRuntimeStatus status) {
  switch (status) {
  case NodeRuntimeStatus::RUNNING:
    return "RUNNING";
  case NodeRuntimeStatus::HALTED:
    return "HALTED";
  case NodeRuntimeStatus::STOPPED:
  default:
    return "STOPPED";
  }
}

NodeRuntimeConfig::NodeRuntimeConfig()
    : m_genesisConfig(), m_localPeer(), m_maxPeers(0) {}

NodeRuntimeConfig::NodeRuntimeConfig(config::GenesisConfig genesisConfig,
                                     p2p::PeerInfo localPeer,
                                     std::size_t maxPeers)
    : m_genesisConfig(std::move(genesisConfig)),
      m_localPeer(std::move(localPeer)), m_maxPeers(maxPeers) {}

const config::GenesisConfig &NodeRuntimeConfig::genesisConfig() const {
  return m_genesisConfig;
}

const p2p::PeerInfo &NodeRuntimeConfig::localPeer() const {
  return m_localPeer;
}

std::size_t NodeRuntimeConfig::maxPeers() const { return m_maxPeers; }

bool NodeRuntimeConfig::isValid() const {
  return m_historicalVerification == m_genesisConfig.networkParameters().isHistoricalReplay() &&
         m_genesisConfig.isValid() && m_localPeer.isValid() && m_maxPeers > 0 &&
         m_maxPeers <= m_genesisConfig.networkParameters().maxPeerCount();
}

std::string NodeRuntimeConfig::serialize() const {
  std::ostringstream oss;

  oss << "NodeRuntimeConfig{"
      << "localPeer="
      << (m_localPeer.isValid() ? m_localPeer.peerId() : "INVALID")
      << ";maxPeers=" << m_maxPeers
      << ";genesisConfigId=" << m_genesisConfig.deterministicId().toHex() << "}";

  return oss.str();
}

NodeRuntime::NodeRuntime()
    : m_config(), m_status(NodeRuntimeStatus::STOPPED), m_blockchain(),
      m_validatorRegistry(), m_validatorSetHistory(), m_finalizationRegistry(),
      m_consensusRoundManager(), m_mempool(), m_peerManager(1),
      m_validatorPenaltyLedger() {}

NodeRuntime::NodeRuntime(NodeRuntimeConfig config, core::Blockchain blockchain,
                         core::ValidatorRegistry validatorRegistry)
    : m_config(std::move(config)), m_status(NodeRuntimeStatus::RUNNING),
      m_blockchain(std::move(blockchain)),
      m_validatorRegistry(std::move(validatorRegistry)),
      m_validatorSetHistory(), m_finalizationRegistry(),
      m_consensusRoundManager(), m_mempool(),
      m_peerManager(m_config.maxPeers()), m_validatorPenaltyLedger() {
  if (m_config.genesisConfig().networkParameters().isHistoricalReplay()) {
    m_stakingRegistry = StakingRegistry::historical();
    m_governanceExecutor = GovernanceExecutor::historical();
  }
  if (m_config.genesisConfig().isValid() && !m_blockchain.empty() &&
      m_validatorRegistry.isValid()) {
    m_stakingRegistry = StakeBacking::initial(m_config.genesisConfig(), m_validatorRegistry);
    if (!m_config.genesisConfig().networkParameters().isHistoricalReplay()) {
      m_lots = MonetaryLots::genesis(m_config.genesisConfig());
    }
    initializeConsensusRound(m_consensusRoundManager, m_config.genesisConfig(),
                             m_blockchain, m_validatorRegistry);
    m_validatorSetHistory.recordSet(1, m_validatorRegistry);
    if (m_blockchain.tipHeight() == 0) {
      m_accountStateCache = ProtocolStateTransition::initialAccountStateView(
          m_config.genesisConfig());
      m_accountStateCacheHeight = 0;
      if (m_config.genesisConfig().networkParameters().metered())
        m_mempool.reprice(effectiveMinimumFeeRawUnits(), nextBaseFeePerUnit());
    }
  }
}

const NodeRuntimeConfig &NodeRuntime::config() const { return m_config; }

NodeRuntimeStatus NodeRuntime::status() const { return m_status; }

const core::Blockchain &NodeRuntime::blockchain() const { return m_blockchain; }

core::Blockchain &NodeRuntime::mutableBlockchain() { return m_blockchain; }

const core::ValidatorRegistry &NodeRuntime::validatorRegistry() const {
  return m_validatorRegistry;
}

core::ValidatorRegistry &NodeRuntime::mutableValidatorRegistry() {
  return m_validatorRegistry;
}

const core::ValidatorSetHistory &NodeRuntime::validatorSetHistory() const {
  return m_validatorSetHistory;
}

core::ValidatorSetHistory &NodeRuntime::mutableValidatorSetHistory() {
  return m_validatorSetHistory;
}

const consensus::BlockFinalizationRegistry &
NodeRuntime::finalizationRegistry() const {
  return m_finalizationRegistry;
}

consensus::BlockFinalizationRegistry &
NodeRuntime::mutableFinalizationRegistry() {
  return m_finalizationRegistry;
}

EpochCheckpoint NodeRuntime::epochAt(std::uint64_t height) const {
  const auto &chain = m_blockchain;
  if (!height && !chain.baseHeight()) return {};
  const auto *staged = m_stagedEpochs.get(height);
  const auto &epoch = staged ? *staged :
      (m_epoch && m_epoch->height() == height ? m_epoch : m_publishedEpoch);
  if (epoch && epoch->height() == height) {
    const auto hash = chain.hashAtHeight(height);
    const auto record = m_finalizationRegistry.findRecordForHeight(height);
    const auto *qc = record ? &record->quorumCertificate()
        : (height == chain.baseHeight() && chain.checkpointHeader()
               ? &chain.checkpointHeader()->quorumCertificate() : nullptr);
    if (!hash || !qc || !epoch->matchesTip(height, *hash, *qc))
      throw std::logic_error("Epoch participation disagrees with the finalized tip.");
    return *epoch;
  }
  // Recovery may have only the post-batch slot. Older checkpoints and
  // historical profiles must be reconstructed from their own evidence.
  if (m_epoch && height == chain.tipHeight())
    throw std::logic_error("Missing participation for the finalized tip.");
  const auto &params = m_config.genesisConfig().networkParameters();
  const auto context = crypto::ProtocolCryptoContext::fromNetworkName(params.networkName());
  return EpochCheckpoint::capture(params.chainId(), chain, m_validatorSetHistory,
                                  m_finalizationRegistry, height,
                                  params.isHistoricalReplay() ? nullptr : &context);
}

void NodeRuntime::appendFinalizedParticipation(
    const core::Block &block, const core::ValidatorRegistry &validators,
    const consensus::FinalizedBlockRecord &record) {
  const auto &params = m_config.genesisConfig().networkParameters();
  if (params.isHistoricalReplay()) return;
  if (!block.index() || block.index() != m_blockchain.tipHeight() ||
      block.hash() != m_blockchain.tipHash() || !record.matchesBlock(block) ||
      block.index() != m_finalizationRegistry.highestFinalizedHeight() ||
      (m_epoch && m_epoch->height() != block.index() - 1))
    throw std::logic_error("Invalid finalized participation sequence.");
  auto next = m_epoch ? *m_epoch : epochAt(block.index() - 1);
  next.append(params.chainId(), block, validators, record.quorumCertificate());
  m_epoch = std::make_shared<const EpochCheckpoint>(std::move(next));
}

bool NodeRuntime::hasStagedEpoch(std::uint64_t height) const {
  return m_stagedEpochs.contains(height);
}

void NodeRuntime::markEpochPublished() noexcept {
  m_publishedEpoch = m_epoch;
  m_stagedEpochs.clear();
}

const consensus::ConsensusRoundManager &
NodeRuntime::consensusRoundManager() const {
  return m_consensusRoundManager;
}

consensus::ConsensusRoundManager &NodeRuntime::mutableConsensusRoundManager() {
  return m_consensusRoundManager;
}

const mempool::Mempool &NodeRuntime::mempool() const { return m_mempool; }

mempool::Mempool &NodeRuntime::mutableMempool() { return m_mempool; }

const LocalPeerManager &NodeRuntime::peerManager() const {
  return m_peerManager;
}

const RuntimeSupplyState &NodeRuntime::supplyState() const {
  return m_supplyState;
}

RuntimeSupplyState &NodeRuntime::mutableSupplyState() { return m_supplyState; }

const core::StatePruner &NodeRuntime::statePruner() const {
  return m_statePruner;
}

core::StatePruner &NodeRuntime::mutableStatePruner() { return m_statePruner; }

const consensus::ValidatorPenaltyLedger &
NodeRuntime::validatorPenaltyLedger() const {
  return m_validatorPenaltyLedger;
}

consensus::ValidatorPenaltyLedger &
NodeRuntime::mutableValidatorPenaltyLedger() {
  return m_validatorPenaltyLedger;
}

const StakingRegistry &NodeRuntime::stakingRegistry() const {
  return m_stakingRegistry;
}

StakingRegistry &NodeRuntime::mutableStakingRegistry() {
  return m_stakingRegistry;
}

const MonetaryLots &NodeRuntime::monetaryLots() const { return m_lots; }

MonetaryLots &NodeRuntime::mutableMonetaryLots() { return m_lots; }

const economics::BurnHistory &NodeRuntime::burnRecords() const {
  return m_burns;
}

economics::BurnHistory &NodeRuntime::mutableBurnRecords() {
  return m_burns;
}

const core::AccountStateView &
NodeRuntime::cachedAccountStateAtTip(std::int64_t minimumFeeRawUnits) const {
  (void)minimumFeeRawUnits;
  const std::uint64_t tipHeight =
      m_blockchain.empty() ? 0 : m_blockchain.tipHeight();

  if (m_accountStateCache.has_value() &&
      m_accountStateCacheHeight == tipHeight) {
    return *m_accountStateCache;
  }

  if (tipHeight == 0) {
    m_accountStateCache = ProtocolStateTransition::initialAccountStateView(
        m_config.genesisConfig());
    m_accountStateCacheHeight = tipHeight;
    return *m_accountStateCache;
  }

  const std::uint64_t genesisMinimumFee =
      m_config.genesisConfig().networkParameters().minimumFeeRawUnits();
  if (genesisMinimumFee >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::overflow_error(
        "Genesis minimum fee exceeds supported Amount range.");
  }

  // The builder checks the authenticated tip cache before replaying from
  // the configured base. A missing slot needs only one lookup.
  m_accountStateCache = RuntimeAccountStateBuilder::accountStateViewAtTip(
      m_config.genesisConfig(), m_blockchain,
      static_cast<std::int64_t>(genesisMinimumFee));
  m_accountStateCacheHeight = tipHeight;
  return *m_accountStateCache;
}

void NodeRuntime::invalidateAccountStateCache() {
  m_accountStateCache = std::nullopt;
}

void NodeRuntime::setCachedAccountStateAtTip(core::AccountStateView view) {
  m_accountStateCache = std::move(view);
  m_accountStateCacheHeight =
      m_blockchain.empty() ? 0 : m_blockchain.tipHeight();
}

const std::shared_ptr<const EncodedProtocolState> &
NodeRuntime::encodedState() const {
  return m_encodedState;
}

void NodeRuntime::setEncodedState(
    std::shared_ptr<const EncodedProtocolState> state) {
  m_encodedState = std::move(state);
}

NodeRuntime NodeRuntime::openAuthenticatedFromStore(
    NodeRuntimeConfig config,
    core::Blockchain blockchain,
    consensus::BlockFinalizationRegistry finalizationRegistry,
    core::ValidatorSetHistory validatorSetHistory,
    core::StatePruner statePruner,
    RuntimeSupplyState supplyState,
    core::AccountStateView tipAccountState,
    core::ValidatorRegistry validatorRegistry,
    consensus::ValidatorPenaltyLedger penaltyLedger,
    StakingRegistry stakingRegistry,
    MonetaryLots lots,
    GovernanceExecutor governanceExecutor,
    economics::BurnHistory burns,
    std::shared_ptr<const EncodedProtocolState> encodedState,
    std::shared_ptr<storage::PersistentChainStore> store,
    RuntimeStorageCacheConfig cacheConfig, std::optional<storage::EpochCursor> epochCursor) {
  NodeRuntime runtime;
  runtime.m_config = std::move(config);
  runtime.m_status = NodeRuntimeStatus::RUNNING;
  runtime.m_blockchain = std::move(blockchain);
  runtime.m_finalizationRegistry = std::move(finalizationRegistry);
  runtime.m_validatorSetHistory = std::move(validatorSetHistory);
  runtime.m_statePruner = std::move(statePruner);
  runtime.m_supplyState = std::move(supplyState);
  runtime.m_validatorRegistry = std::move(validatorRegistry);
  runtime.m_validatorPenaltyLedger = std::move(penaltyLedger);
  runtime.m_stakingRegistry = std::move(stakingRegistry);
  runtime.m_lots = std::move(lots);
  runtime.m_governanceExecutor = std::move(governanceExecutor);
  runtime.m_burns = std::move(burns);
  runtime.m_encodedState = std::move(encodedState);
  runtime.m_peerManager = LocalPeerManager(runtime.m_config.maxPeers());
  runtime.m_chainStore = std::move(store);
  runtime.m_storageCacheConfig = cacheConfig;

  const std::uint64_t tipHeight = runtime.m_blockchain.empty()
                                      ? 0
                                      : runtime.m_blockchain.tipHeight();
  runtime.m_accountStateCache = std::move(tipAccountState);
  runtime.m_accountStateCacheHeight = tipHeight;

  // Callers supply independently reconstructed tables. Bind the supplied
  // accounts, lots and economic domains to the same confirmed chain tip
  // before exposing a signing runtime or a read view.
  if (runtime.m_blockchain.empty() || runtime.m_config.genesisConfig().networkParameters().isHistoricalReplay())
    throw std::invalid_argument("A live persisted runtime requires a current authenticated tip.");
  auto state = ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
  const auto &genesis = runtime.m_config.genesisConfig();
  StakeBacking::verify(state.accounts, state.execution, tipHeight, &genesis);
  const auto root = core::StateRootCalculator::calculateProtocolStateRoot(
      state.accounts, encodeChangedDomains(state.execution));
  const auto expected = tipHeight ? runtime.m_blockchain.tipStateRoot()
                                  : ProtocolStateTransition::initialReplayState(genesis).stateRoot;
  if (!root || root != expected)
    throw std::invalid_argument("Persisted runtime domains disagree with the authenticated tip.");
  runtime.m_encodedState = std::move(state.execution.encoded);
  const auto &params = genesis.networkParameters();
  runtime.m_epoch = std::make_shared<const EpochCheckpoint>(EpochCheckpoint::resume(
      params.chainId(), params.networkName(), runtime.m_blockchain,
      runtime.m_validatorSetHistory, runtime.m_finalizationRegistry, epochCursor));
  runtime.markEpochPublished();

  if (!runtime.m_blockchain.empty() &&
      runtime.m_validatorSetHistory.hasSet(runtime.m_blockchain.nextHeight())) {
    const std::uint64_t nextHeight = runtime.m_blockchain.nextHeight();
    constexpr std::uint64_t initialRound = 1;
    const std::string proposer = consensus::ProposerSchedule::selectProposer(
        runtime.m_validatorSetHistory.setAt(nextHeight),
        runtime.m_config.genesisConfig().networkParameters().chainId(),
        nextHeight, initialRound);
    const std::int64_t roundStart =
        tipHeight == 0 ? runtime.m_config.genesisConfig().genesisTimestamp()
                       : runtime.m_blockchain.tipTimestamp() + 1;
    runtime.m_consensusRoundManager.advanceToHeight(
        nextHeight, initialRound, proposer, roundStart,
        runtime.m_config.genesisConfig()
            .networkParameters()
            .targetBlockTimeSeconds());
  }
  return runtime;
}

void NodeRuntime::attachPersistentChainStore(
    std::shared_ptr<storage::PersistentChainStore> store,
    RuntimeStorageCacheConfig cacheConfig) {
  if (!store) {
    throw std::invalid_argument("A runtime history store is required.");
  }
  if (m_chainStore && m_chainStore != store) {
    throw std::invalid_argument("Cannot switch a running node to another history store.");
  }
  if (m_blockchain.replayBase()) {
    // Replay can reuse rows beyond its cursor. Check the *start* of each
    // table before any writes, since replay cannot remove a foreign prefix.
    const auto base = m_blockchain.baseHeight();
    const auto startsElsewhere = [](std::optional<std::uint64_t> first,
                                    std::uint64_t expected) {
      return first && *first != expected;
    };
    const auto savedRoot = store->loadStateRoot(base);
    if (!m_finalizationRegistry.matchesBase(m_blockchain) ||
        (savedRoot && *savedRoot != m_blockchain.checkpointHeader()->stateRoot()) ||
        m_supplyState.baseHeight() != base ||
        startsElsewhere(store->lowestStoredBlockHeight(), base + 1) ||
        startsElsewhere(store->lowestStoredStateRootHeight(), base) ||
        startsElsewhere(store->lowestStoredFinalizationHeight(), base + 1) ||
        startsElsewhere(store->lowestStoredSupplyHeight(), base + 1) ||
        startsElsewhere(store->findNextValidatorSetChangeHeight(0),
                        m_validatorSetHistory.firstRecordedHeight())) {
      throw std::invalid_argument("Persistent history does not match the checkpoint window.");
    }
  }
  // Prepare all views together. A failed attachment must leave the old
  // runtime and its caches usable.
  auto chain = m_blockchain;
  auto finality = m_finalizationRegistry;
  auto sets = m_validatorSetHistory;
  auto roots = m_statePruner;
  auto supply = m_supplyState;
  chain.attachBackingStore(store, cacheConfig.maxCachedBlocks,
                           cacheConfig.maxCachedBlockHashes);
  finality.attachBackingStore(store, cacheConfig.maxCachedFinalizationRecords);
  sets.attachBackingStore(store, cacheConfig.maxCachedValidatorSets);
  roots.attachBackingStore(store, cacheConfig.maxCachedStateRoots);
  if (!m_statePruner.isDiskBacked()) {
    // A formerly in-memory runtime may have already pruned old roots.
    // Reconstruct the cold index from its finalized blocks on first attachment.
    if (const auto *checkpoint = m_blockchain.checkpointHeader()) {
      roots.recordStateRoot(checkpoint->height(), checkpoint->stateRoot());
    }
    m_blockchain.forEachBlock([&](const core::Block &block) {
      if (block.stateRoot()) {
        roots.recordStateRoot(block.index(), *block.stateRoot());
      }
      return true;
    }, 1);
  }
  supply.attachBackingStore(store, cacheConfig.maxCachedSupplyDeltas);
  m_blockchain = std::move(chain);
  m_finalizationRegistry = std::move(finality);
  m_validatorSetHistory = std::move(sets);
  m_statePruner = std::move(roots);
  m_supplyState = std::move(supply);
  m_chainStore = std::move(store);
  m_storageCacheConfig = cacheConfig;
}

void NodeRuntime::flushPersistentChainStoreOverlays() {
  if (!m_chainStore) {
    return;
  }
  m_blockchain.flushToBackingStore();
  m_finalizationRegistry.flushToBackingStore();
  m_validatorSetHistory.flushToBackingStore();
  m_statePruner.flushToBackingStore();
  m_supplyState.flushToBackingStore();
}

std::shared_ptr<storage::PersistentChainStore>
NodeRuntime::persistentChainStore() const {
  return m_chainStore;
}

bool NodeRuntime::isDiskBacked() const {
  return m_chainStore && m_blockchain.isDiskBacked() &&
         m_finalizationRegistry.isDiskBacked() &&
         m_validatorSetHistory.isDiskBacked() && m_statePruner.isDiskBacked() &&
         m_supplyState.isDiskBacked();
}

const RuntimeStorageCacheConfig &NodeRuntime::storageCacheConfig() const {
  return m_storageCacheConfig;
}

RuntimeStorageMemoryStats NodeRuntime::storageMemoryStats() const {
  RuntimeStorageMemoryStats stats;
  stats.diskBacked = isDiskBacked();
  stats.cachedBlocks = m_blockchain.cachedBlockCount();
  stats.maxCachedBlocks = m_blockchain.maxCachedBlocks();
  stats.uncommittedBlocks = m_blockchain.uncommittedBlockCount();
  stats.cachedHashes = m_blockchain.cachedHashCount();
  stats.maxCachedHashes = m_blockchain.maxCachedHashes();
  stats.cachedFinalizationRecords = m_finalizationRegistry.cachedRecordCount();
  stats.maxCachedFinalizationRecords = m_finalizationRegistry.maxCachedRecords();
  stats.uncommittedFinalizationRecords =
      m_finalizationRegistry.uncommittedRecordCount();
  stats.cachedValidatorSets = m_validatorSetHistory.cachedSetCount();
  stats.maxCachedValidatorSets = m_validatorSetHistory.maxCachedSets();
  stats.uncommittedValidatorSets =
      m_validatorSetHistory.uncommittedChangeCount();
  stats.statePrunerWindowSize = m_statePruner.cachedWindowSize();
  stats.cachedHistoricalStateRoots = m_statePruner.historicalCacheSize();
  stats.maxCachedHistoricalStateRoots = m_statePruner.maxHistoricalCacheSize();
  stats.uncommittedStateRoots = m_statePruner.uncommittedCount();
  stats.cachedSupplyDeltas = m_supplyState.cachedDeltaCount();
  stats.maxCachedSupplyDeltas = m_supplyState.maxCachedDeltas();
  stats.uncommittedSupplyDeltas = m_supplyState.uncommittedDeltaCount();
  return stats;
}

const GovernanceExecutor &NodeRuntime::governanceExecutor() const {
  return m_governanceExecutor;
}

GovernanceExecutor &NodeRuntime::mutableGovernanceExecutor() {
  return m_governanceExecutor;
}

std::uint64_t NodeRuntime::nextBaseFeePerUnit() const {
  if (!m_config.genesisConfig().networkParameters().metered()) return 0;
  return core::BlockCapacity::nextPrice(m_blockchain.tipIsCheckpoint()
      ? m_blockchain.checkpointHeader()->blockHeader()
      : m_blockchain.latestBlock().header());
}

std::uint64_t NodeRuntime::effectiveMinimumFeeRawUnits() const {
  if (const auto governed = m_governanceExecutor.currentNumberForTarget(
          GovernanceParameterTarget::MINIMUM_FEE_RAW)) {
    return *governed;
  }
  return m_config.genesisConfig().networkParameters().minimumFeeRawUnits();
}

LocalPeerManager &NodeRuntime::mutablePeerManager() { return m_peerManager; }

bool NodeRuntime::isRunning() const {
  return m_status == NodeRuntimeStatus::RUNNING;
}

bool NodeRuntime::isHalted() const {
  return m_status == NodeRuntimeStatus::HALTED;
}

bool NodeRuntime::isValid() const {
  const auto *checkpoint = m_blockchain.checkpointHeader();
  return isRunning() && m_config.isValid() && !m_blockchain.empty() &&
         (!checkpoint || checkpoint->genesisConfigId() ==
                             m_config.genesisConfig().deterministicId()) &&
         (m_lots.initialized() != m_config.genesisConfig().networkParameters().isHistoricalReplay()) &&
         m_blockchain.isTipValid() && m_validatorRegistry.isValid() &&
         m_validatorPenaltyLedger.isConsistent() &&
         m_validatorSetHistory.isLatestChangeValid(
             NODO_VALIDATOR_EPOCH_BLOCKS) &&
         m_validatorSetHistory.hasSet(
             m_consensusRoundManager.currentState().height()) &&
         m_finalizationRegistry.matchesBase(m_blockchain) &&
         m_finalizationRegistry.isTipValid() &&
         m_consensusRoundManager.currentState().isValid() &&
         m_peerManager.isValid();
}

bool NodeRuntime::isHistoryValid() const {
  try {
    if (!isValid() || !m_blockchain.isValid(false) ||
        !m_validatorPenaltyLedger.isValid() || !m_finalizationRegistry.isValid() ||
        !m_validatorSetHistory.changesOnlyAtBoundaries(NODO_VALIDATOR_EPOCH_BLOCKS) ||
        !m_supplyState.forEachFinalizedDelta(
            [](const economics::SupplyDelta &) { return true; })) {
      return false;
    }
    // A full audit must also reach the persisted roots behind the warm window.
    if (isDiskBacked() && m_statePruner.uncommittedCount() == 0) {
      if (const auto *checkpoint = m_blockchain.checkpointHeader();
          checkpoint && m_chainStore->loadStateRoot(checkpoint->height()) !=
                            checkpoint->stateRoot()) {
        return false;
      }
      return m_blockchain.forEachBlock([&](const core::Block &block) {
        return block.stateRoot() &&
               m_chainStore->loadStateRoot(block.index()) == block.stateRoot();
      }, 1);
    }
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

void NodeRuntime::halt() { m_status = NodeRuntimeStatus::HALTED; }

consensus::ChainForkSummary NodeRuntime::chainSummary() const {
  return consensus::ForkChoicePolicy::summarizeChain(m_blockchain,
                                                     m_finalizationRegistry);
}

consensus::VoteCollectResult
NodeRuntime::submitConsensusVote(const consensus::ValidatorVoteRecord &vote) {
  if (!consensus::isActiveConsensusHeight(*this, vote.blockIndex())) {
    return {consensus::VoteCollectStatus::REJECTED_INVALID,
            "Vote must target the active height above a verified finalized tip."};
  }
  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(
          m_config.genesisConfig().networkParameters().networkName());
  return m_consensusRoundManager.submitVote(
      vote, cryptoContext.policy(), cryptoContext.validatorSignatureProvider());
}

bool NodeRuntime::advanceConsensusRoundIfTimedOut(std::int64_t now) {
  const auto &params = m_config.genesisConfig().networkParameters();
  const std::uint64_t phaseTimeoutSecs =
      (params.proposalTimeoutMs() + params.prevoteTimeoutMs() +
       params.precommitTimeoutMs()) /
      1000;

  const std::int64_t elapsedSecs =
      now - m_consensusRoundManager.currentState().roundStartedAt();

  if (elapsedSecs < static_cast<std::int64_t>(phaseTimeoutSecs)) {
    return false;
  }
  return advanceConsensusRound(now);
}

bool NodeRuntime::advanceConsensusRound(std::int64_t now) {
  const auto &params = m_config.genesisConfig().networkParameters();
  const std::uint64_t phaseTimeoutSecs =
      (params.proposalTimeoutMs() + params.prevoteTimeoutMs() +
       params.precommitTimeoutMs()) /
      1000;
  if (now <= 0 ||
      m_consensusRoundManager.currentState().round() ==
          std::numeric_limits<std::uint64_t>::max()) {
    return false;
  }

  const std::uint64_t newRound =
      m_consensusRoundManager.currentState().round() + 1;

  // A timeout changes only the round. Stake and key changes in the live
  // registry cannot change the electorate frozen for this height.
  const std::string proposer = consensus::ProposerSchedule::selectProposer(
      m_validatorSetHistory.setAt(m_consensusRoundManager.currentState().height()),
      m_config.genesisConfig().networkParameters().chainId(),
      m_consensusRoundManager.currentState().height(), newRound);

  m_consensusRoundManager.advanceRound(newRound, proposer, now,
                                       phaseTimeoutSecs);

  return true;
}

p2p::PeerMessage
NodeRuntime::localChainSummaryMessage(const std::string &toPeerId,
                                      std::int64_t createdAt) const {
  return p2p::PeerMessageFactory::chainSummary(m_config.localPeer(), toPeerId,
                                               chainSummary(), createdAt);
}

p2p::LocalSyncPlan NodeRuntime::evaluatePeerForSync(
    const p2p::PeerInfo &remotePeer,
    const consensus::ChainForkSummary &remoteSummary,
    std::int64_t createdAt) const {
  return p2p::LocalNodeSynchronizer::evaluatePeerSummary(
      m_config.localPeer(), remotePeer, m_blockchain, m_finalizationRegistry,
      remoteSummary, createdAt);
}

std::string NodeRuntime::serialize() const {
  std::ostringstream oss;

  oss << "NodeRuntime{"
      << "status=" << nodeRuntimeStatusToString(m_status)
      << ";config=" << m_config.serialize()
      << ";blockchainSize=" << m_blockchain.size()
      << ";validatorRegistrySize=" << m_validatorRegistry.size()
      << ";validatorSetHistory=" << m_validatorSetHistory.summary()
      << ";validatorPenaltyCount=" << m_validatorPenaltyLedger.size()
      << ";finalizationRegistrySize=" << m_finalizationRegistry.size()
      << ";consensusRound="
      << m_consensusRoundManager.currentState().serialize()
      << ";peerManager=" << m_peerManager.serialize() << "}";

  return oss.str();
}

std::string nodeRuntimeStartStatusToString(NodeRuntimeStartStatus status) {
  switch (status) {
  case NodeRuntimeStartStatus::STARTED:
    return "STARTED";
  case NodeRuntimeStartStatus::INVALID_CONFIG:
    return "INVALID_CONFIG";
  case NodeRuntimeStartStatus::GENESIS_BUILD_FAILED:
    return "GENESIS_BUILD_FAILED";
  default:
    return "INVALID_CONFIG";
  }
}

NodeRuntimeStartResult::NodeRuntimeStartResult()
    : m_status(NodeRuntimeStartStatus::INVALID_CONFIG),
      m_reason("Uninitialized node runtime start result."), m_runtime() {}

NodeRuntimeStartResult NodeRuntimeStartResult::started(NodeRuntime runtime) {
  NodeRuntimeStartResult result;
  result.m_status = NodeRuntimeStartStatus::STARTED;
  result.m_reason = "";
  result.m_runtime = std::move(runtime);
  return result;
}

NodeRuntimeStartResult
NodeRuntimeStartResult::rejected(NodeRuntimeStartStatus status,
                                 std::string reason) {
  NodeRuntimeStartResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

NodeRuntimeStartStatus NodeRuntimeStartResult::status() const {
  return m_status;
}

const std::string &NodeRuntimeStartResult::reason() const { return m_reason; }

bool NodeRuntimeStartResult::started() const {
  return m_status == NodeRuntimeStartStatus::STARTED && m_runtime.isValid();
}

const NodeRuntime &NodeRuntimeStartResult::runtime() const { return m_runtime; }

std::string NodeRuntimeStartResult::serialize() const {
  std::ostringstream oss;

  oss << "NodeRuntimeStartResult{"
      << "status=" << nodeRuntimeStartStatusToString(m_status)
      << ";reason=" << m_reason
      << ";runtime=" << (m_runtime.isValid() ? m_runtime.serialize() : "NONE")
      << "}";

  return oss.str();
}

NodeRuntimeStartResult
NodeRuntimeFactory::startFromGenesis(const NodeRuntimeConfig &config) {
  const core::GenesisVerificationResult genesisVerification =
      core::GenesisVerifier::verify(config.genesisConfig());

  if (!genesisVerification.isValid()) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::INVALID_CONFIG,
        "Genesis verification failed: " +
            core::genesisVerificationStatusToString(
                genesisVerification.status()) +
            ": " + genesisVerification.reason());
  }

  if (!config.isValid()) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::INVALID_CONFIG,
        "Node runtime config is invalid.");
  }

  const config::GenesisBuildResult genesis =
      config::GenesisBuilder::build(config.genesisConfig());

  if (!genesis.built()) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::GENESIS_BUILD_FAILED, genesis.reason());
  }

  NodeRuntime runtime(config, genesis.blockchain(),
                      genesis.validatorRegistry());

  // Initialize the supply state with genesis supply.
  try {
    const utils::Amount genesisSupply =
        MonetaryFirewall::genesisSupply(config.genesisConfig());
    runtime.mutableSupplyState() = RuntimeSupplyState(genesisSupply);
  } catch (const std::exception &error) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::GENESIS_BUILD_FAILED, error.what());
  }

  if (!runtime.isHistoryValid()) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::GENESIS_BUILD_FAILED,
        "Started runtime failed audit.");
  }

  const ProtocolInvariantCheckResult invariantCheck =
      ProtocolInvariantChecker::checkRuntime(runtime);

  if (!invariantCheck.passed()) {
    return NodeRuntimeStartResult::rejected(
        NodeRuntimeStartStatus::GENESIS_BUILD_FAILED,
        "Started runtime failed protocol invariant audit: " +
            invariantCheck.reason());
  }

  return NodeRuntimeStartResult::started(runtime);
}

} // namespace nodo::node
