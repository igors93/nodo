#ifndef NODO_NODE_NODE_RUNTIME_HPP
#define NODO_NODE_NODE_RUNTIME_HPP

#include "config/NetworkParameters.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "consensus/ConsensusRoundManager.hpp"
#include "consensus/ForkChoice.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"
#include "core/AccountStateView.hpp"
#include "core/Blockchain.hpp"
#include "core/StatePruner.hpp"
#include "core/ValidatorRegistry.hpp"
#include "mempool/Mempool.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/RuntimeSupplyState.hpp"
#include "node/StakingRegistry.hpp"
#include "node/MonetaryLots.hpp"
#include "economics/BurnHistory.hpp"
#include "p2p/LocalNodeSync.hpp"
#include "p2p/PeerMessage.hpp"
#include "storage/EpochCursor.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace nodo::storage {
class PersistentChainStore;
}

namespace nodo::node {

struct CertifiedAlarmReport;
class EpochCheckpoint;

struct EncodedProtocolState;

struct RuntimeStorageCacheConfig {
  std::size_t maxCachedBlocks = core::Blockchain::DEFAULT_BLOCK_CACHE_CAPACITY;
  std::size_t maxCachedBlockHashes =
      core::Blockchain::DEFAULT_HASH_CACHE_CAPACITY;
  std::size_t maxCachedFinalizationRecords =
      consensus::BlockFinalizationRegistry::DEFAULT_CACHE_CAPACITY;
  std::size_t maxCachedValidatorSets =
      core::ValidatorSetHistory::DEFAULT_CACHE_CAPACITY;
  std::size_t maxCachedStateRoots =
      core::StatePruner::DEFAULT_HISTORICAL_CACHE_CAPACITY;
  std::size_t maxCachedSupplyDeltas =
      RuntimeSupplyState::DEFAULT_CACHE_CAPACITY;
};

struct RuntimeStorageMemoryStats {
  bool diskBacked = false;
  std::size_t cachedBlocks = 0;
  std::size_t maxCachedBlocks = 0;
  std::size_t uncommittedBlocks = 0;
  std::size_t cachedHashes = 0;
  std::size_t maxCachedHashes = 0;
  std::size_t cachedFinalizationRecords = 0;
  std::size_t maxCachedFinalizationRecords = 0;
  std::size_t uncommittedFinalizationRecords = 0;
  std::size_t cachedValidatorSets = 0;
  std::size_t maxCachedValidatorSets = 0;
  std::size_t uncommittedValidatorSets = 0;
  std::size_t statePrunerWindowSize = 0;
  std::size_t cachedHistoricalStateRoots = 0;
  std::size_t maxCachedHistoricalStateRoots = 0;
  std::size_t uncommittedStateRoots = 0;
  std::size_t cachedSupplyDeltas = 0;
  std::size_t maxCachedSupplyDeltas = 0;
  std::size_t uncommittedSupplyDeltas = 0;
};

enum class PeerUpdateStatus {
  ACCEPTED,
  UPDATED,
  DUPLICATE,
  REJECTED,
  CAPACITY_REACHED
};

std::string peerUpdateStatusToString(PeerUpdateStatus status);

class PeerUpdateResult {
public:
  PeerUpdateResult();

  static PeerUpdateResult accepted(p2p::PeerInfo peer);

  static PeerUpdateResult updated(p2p::PeerInfo peer);

  static PeerUpdateResult duplicate(p2p::PeerInfo peer);

  static PeerUpdateResult rejected(PeerUpdateStatus status, std::string reason);

  PeerUpdateStatus status() const;
  const std::string &reason() const;
  const p2p::PeerInfo &peer() const;

  bool success() const;
  std::string serialize() const;

private:
  PeerUpdateStatus m_status;
  std::string m_reason;
  p2p::PeerInfo m_peer;
};

class LocalPeerManager {
public:
  explicit LocalPeerManager(std::size_t maxPeers = 128);

  PeerUpdateResult addOrUpdatePeer(const p2p::PeerInfo &peer);

  bool removePeer(const std::string &peerId);

  bool hasPeer(const std::string &peerId) const;

  const p2p::PeerInfo *peer(const std::string &peerId) const;

  const p2p::PeerInfo *bestSyncPeer(std::uint64_t localHeight) const;

  std::vector<p2p::PeerInfo> peers() const;

  std::size_t size() const;
  std::size_t maxPeers() const;

  bool isValid() const;
  std::string serialize() const;

private:
  std::size_t m_maxPeers;
  std::map<std::string, p2p::PeerInfo> m_peersById;
};

enum class NodeRuntimeStatus { STOPPED, RUNNING, HALTED };

std::string nodeRuntimeStatusToString(NodeRuntimeStatus status);

class NodeRuntimeConfig {
public:
  NodeRuntimeConfig();

  NodeRuntimeConfig(config::GenesisConfig genesisConfig,
                    p2p::PeerInfo localPeer, std::size_t maxPeers);

  const config::GenesisConfig &genesisConfig() const;
  const p2p::PeerInfo &localPeer() const;
  std::size_t maxPeers() const;

  bool isValid() const;
  std::string serialize() const;

private:
  friend class RuntimeStateLoader;
  bool m_historicalVerification = false;
  config::GenesisConfig m_genesisConfig;
  p2p::PeerInfo m_localPeer;
  std::size_t m_maxPeers;
};

class NodeRuntime {
public:
  NodeRuntime();

  NodeRuntime(NodeRuntimeConfig config, core::Blockchain blockchain,
              core::ValidatorRegistry validatorRegistry);

  const NodeRuntimeConfig &config() const;
  NodeRuntimeStatus status() const;
  const core::Blockchain &blockchain() const;
  core::Blockchain &mutableBlockchain();
  const core::ValidatorRegistry &validatorRegistry() const;
  core::ValidatorRegistry &mutableValidatorRegistry();
  const core::ValidatorSetHistory &validatorSetHistory() const;
  core::ValidatorSetHistory &mutableValidatorSetHistory();
  const consensus::BlockFinalizationRegistry &finalizationRegistry() const;
  consensus::BlockFinalizationRegistry &mutableFinalizationRegistry();
  EpochCheckpoint epochAt(std::uint64_t height) const;
  // Called on the staged runtime only, after settlement and finality checks.
  void appendFinalizedParticipation(const core::Block &block,
      const core::ValidatorRegistry &validators, const consensus::FinalizedBlockRecord &record);
  void markEpochPublished() noexcept;
  bool hasStagedEpoch(std::uint64_t height) const;
  const consensus::ConsensusRoundManager &consensusRoundManager() const;
  consensus::ConsensusRoundManager &mutableConsensusRoundManager();
  const mempool::Mempool &mempool() const;
  mempool::Mempool &mutableMempool();
  const LocalPeerManager &peerManager() const;
  LocalPeerManager &mutablePeerManager();
  const RuntimeSupplyState &supplyState() const;
  RuntimeSupplyState &mutableSupplyState();
  const core::StatePruner &statePruner() const;
  core::StatePruner &mutableStatePruner();
  const consensus::ValidatorPenaltyLedger &validatorPenaltyLedger() const;
  consensus::ValidatorPenaltyLedger &mutableValidatorPenaltyLedger();
  const StakingRegistry &stakingRegistry() const;
  StakingRegistry &mutableStakingRegistry();
  const MonetaryLots &monetaryLots() const;
  MonetaryLots &mutableMonetaryLots();
  const economics::BurnHistory &burnRecords() const;
  economics::BurnHistory &mutableBurnRecords();

  // Return a lazily-built account state view for the current chain tip.
  // The view is cached by tip height; adding a block via mutableBlockchain()
  // must be followed by invalidateAccountStateCache() to force a rebuild.
  // minimumFeeRawUnits is only used on a cache miss (rebuild).
  const core::AccountStateView &
  cachedAccountStateAtTip(std::int64_t minimumFeeRawUnits) const;

  // Discard the cached account state so the next call to
  // cachedAccountStateAtTip() rebuilds from the updated chain.
  void invalidateAccountStateCache();

  // Directly set the cached account state for the current chain tip.
  // This allows maintaining the cache without replaying from genesis.
  void setCachedAccountStateAtTip(core::AccountStateView view);

  // The last encoding of the protocol domains, if any. Only a hint: a domain
  // that changed since then no longer shares its storage and is encoded again.
  const std::shared_ptr<const EncodedProtocolState> &encodedState() const;
  void setEncodedState(std::shared_ptr<const EncodedProtocolState> state);

  // Hydrate a running disk-backed NodeRuntime directly from an authenticated
  // PersistentChainStore and tip state without replaying from genesis.
  static NodeRuntime openAuthenticatedFromStore(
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
      RuntimeStorageCacheConfig cacheConfig,
      std::optional<storage::EpochCursor> epochCursor = std::nullopt);

  // Attach a persistent indexed disk store and bounded caches across
  // blockchain, finalization registry, validator-set history, state pruner,
  // and supply state. Mutations remain in transactional overlays until
  // flushPersistentChainStoreOverlays() is invoked on durable commit.
  void attachPersistentChainStore(
      std::shared_ptr<storage::PersistentChainStore> store,
      RuntimeStorageCacheConfig cacheConfig = {});
  void flushPersistentChainStoreOverlays();
  std::shared_ptr<storage::PersistentChainStore> persistentChainStore() const;
  bool isDiskBacked() const;
  const RuntimeStorageCacheConfig &storageCacheConfig() const;
  RuntimeStorageMemoryStats storageMemoryStats() const;

  // Access the governance executor that tracks applied parameter changes.
  const GovernanceExecutor &governanceExecutor() const;
  GovernanceExecutor &mutableGovernanceExecutor();

  // Return the effective minimum fee raw units, accounting for any applied
  // governance overrides on top of the genesis network parameters.
  std::uint64_t effectiveMinimumFeeRawUnits() const;
  std::uint64_t nextBaseFeePerUnit() const;

  bool isRunning() const;
  bool isHalted() const;
  // Checks every component at the tip. Each history only accepts entries that
  // it verifies, so this covers the runtime at a cost that does not depend on
  // the chain length.
  bool isValid() const;
  // Also audits every stored block, finality record and validator set again.
  // Startup and chain audits use it.
  bool isHistoryValid() const;
  void halt();
  const std::shared_ptr<const CertifiedAlarmReport> &certifiedBlockAlarm() const {
    return m_certifiedBlockAlarm;
  }
  void haltForCertifiedBlock(std::shared_ptr<const CertifiedAlarmReport> alarm) {
    halt();
    if (!m_certifiedBlockAlarm) m_certifiedBlockAlarm = std::move(alarm);
  }

  consensus::ChainForkSummary chainSummary() const;

  consensus::VoteCollectResult
  submitConsensusVote(const consensus::ValidatorVoteRecord &vote);

  bool advanceConsensusRoundIfTimedOut(std::int64_t now);
  // Start the next round now, as after a PRECOMMIT quorum's timeout.
  bool advanceConsensusRound(std::int64_t now);

  p2p::PeerMessage localChainSummaryMessage(const std::string &toPeerId,
                                            std::int64_t createdAt) const;

  p2p::LocalSyncPlan
  evaluatePeerForSync(const p2p::PeerInfo &remotePeer,
                      const consensus::ChainForkSummary &remoteSummary,
                      std::int64_t createdAt) const;

  std::string serialize() const;

private:
  NodeRuntimeConfig m_config;
  NodeRuntimeStatus m_status;
  std::shared_ptr<const CertifiedAlarmReport> m_certifiedBlockAlarm;
  core::Blockchain m_blockchain;
  core::ValidatorRegistry m_validatorRegistry;
  core::ValidatorSetHistory m_validatorSetHistory;
  consensus::BlockFinalizationRegistry m_finalizationRegistry;
  std::shared_ptr<const EpochCheckpoint> m_epoch;
  std::shared_ptr<const EpochCheckpoint> m_publishedEpoch;
  // Only a private sync batch retains intermediate checkpoint and
  // settlement boundaries. Copies share the already finalized pages.
  friend class RuntimeBlockPipeline;
  utils::PersistentMap<std::uint64_t, std::shared_ptr<const EpochCheckpoint>> m_stagedEpochs;
  consensus::ConsensusRoundManager m_consensusRoundManager;
  mempool::Mempool m_mempool;
  LocalPeerManager m_peerManager;
  RuntimeSupplyState m_supplyState;
  core::StatePruner m_statePruner;
  GovernanceExecutor m_governanceExecutor;
  consensus::ValidatorPenaltyLedger m_validatorPenaltyLedger;
  StakingRegistry m_stakingRegistry;
  MonetaryLots m_lots;
  economics::BurnHistory m_burns;
  std::shared_ptr<const EncodedProtocolState> m_encodedState;

  // Account-state cache: rebuilt lazily when the chain tip advances.
  mutable std::optional<core::AccountStateView> m_accountStateCache;
  mutable std::uint64_t m_accountStateCacheHeight = 0;

  std::shared_ptr<storage::PersistentChainStore> m_chainStore;
  RuntimeStorageCacheConfig m_storageCacheConfig;
};

enum class NodeRuntimeStartStatus {
  STARTED,
  INVALID_CONFIG,
  GENESIS_BUILD_FAILED
};

std::string nodeRuntimeStartStatusToString(NodeRuntimeStartStatus status);

class NodeRuntimeStartResult {
public:
  NodeRuntimeStartResult();

  static NodeRuntimeStartResult started(NodeRuntime runtime);

  static NodeRuntimeStartResult rejected(NodeRuntimeStartStatus status,
                                         std::string reason);

  NodeRuntimeStartStatus status() const;
  const std::string &reason() const;
  bool started() const;
  const NodeRuntime &runtime() const;

  std::string serialize() const;

private:
  NodeRuntimeStartStatus m_status;
  std::string m_reason;
  NodeRuntime m_runtime;
};

class NodeRuntimeFactory {
public:
  static NodeRuntimeStartResult
  startFromGenesis(const NodeRuntimeConfig &config);
};

} // namespace nodo::node

#endif
