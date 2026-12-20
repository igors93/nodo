#include "node/NodeMetrics.hpp"

#include "node/history/StorageStatus.hpp"

#include "utils/JsonText.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <utility>

namespace nodo::node {
namespace {

using utils::jsonString;

} // namespace

bool NodeMetricsSnapshot::isValid() const {
  return collectedAt >= 0 && !networkName.empty() && !chainId.empty() &&
         !genesisConfigId.isZero() && !localPeerId.empty() &&
         !runtimeStatus.empty() && finalizedHeight <= height &&
         finalityLag == height - finalizedHeight;
}

std::string NodeMetricsSnapshot::serializeJson() const {
  std::ostringstream oss;
  oss << "{"
      << "\"collectedAt\":" << collectedAt
      << ",\"networkName\":" << jsonString(networkName)
      << ",\"chainId\":" << jsonString(chainId)
      << ",\"genesisConfigId\":" << jsonString(genesisConfigId.toHex())
      << ",\"localPeerId\":" << jsonString(localPeerId)
      << ",\"runtimeStatus\":" << jsonString(runtimeStatus)
      << ",\"height\":" << height << ",\"finalizedHeight\":" << finalizedHeight
      << ",\"finalityLag\":" << finalityLag
      << ",\"latestHash\":" << jsonString(latestHash)
      << ",\"latestStateRoot\":" << jsonString(latestStateRoot)
      << ",\"peerCount\":" << peerCount
      << ",\"validatorCount\":" << validatorCount
      << ",\"mempoolSize\":" << mempoolSize
      << ",\"blockCandidateTransactionCount\":"
      << blockCandidateTransactionCount << ",\"governance\":{"
      << "\"activeProposalCount\":" << governanceActiveProposalCount
      << ",\"approvedProposalCount\":" << governanceApprovedProposalCount
      << ",\"executableProposalCount\":" << governanceExecutableProposalCount
      << ",\"executedProposalCount\":" << governanceExecutedProposalCount << "}"
      << ",\"events\":{"
      << "\"latestSequence\":" << eventLatestSequence
      << ",\"retainedCount\":" << eventRetainedCount
      << ",\"maxRetainedCount\":" << eventMaxRetainedCount << "}"
      << ",\"sync\":{"
      << "\"status\":" << jsonString(syncStatus)
      << ",\"healthy\":" << (syncHealthy ? "true" : "false")
      << ",\"totalSynced\":" << syncTotalSynced
      << ",\"totalFailures\":" << syncTotalFailures
      << ",\"lastFailureAt\":" << syncLastFailureAt
      << ",\"lastFailureReason\":" << jsonString(syncLastFailureReason) << "}"
      << ",\"rpc\":{"
      << "\"running\":" << (rpcRunning ? "true" : "false")
      << ",\"startError\":" << jsonString(rpcStartError) << "}"
      << ",\"runtime\":{"
      << "\"valid\":" << (runtimeValid ? "true" : "false")
      << ",\"running\":" << (runtimeRunning ? "true" : "false")
      << ",\"halted\":" << (runtimeHalted ? "true" : "false")
      << ",\"certifiedBlockAlarm\":" << (certifiedBlockAlarm ? "true" : "false") << "}";
  if (storageCollected) {
    oss << ",\"history\":{"
        << "\"checkpointHeight\":" << checkpointHeight
        << ",\"checkpointAgeBlocks\":" << checkpointAgeBlocks
        << ",\"checkpointAgeSeconds\":" << checkpointAgeSeconds
        << ",\"prunedHeight\":" << prunedHeight
        << ",\"storageBytes\":" << storageBytes
        << ",\"archiveSegments\":" << archiveSegments
        << ",\"archiveBytes\":" << archiveBytes
        << ",\"archivalChallengesTotal\":" << archivalChallengesTotal
        << ",\"archivalChallengesSuccess\":" << archivalChallengesSuccess
        << ",\"archivalChallengesFailed\":" << archivalChallengesFailed
        << ",\"archiveReplicationMin\":" << archiveReplicationMin
        << ",\"archiveReplicationAvgBasisPoints\":"
        << archiveReplicationAvgBasisPoints << "}";
  }
  oss << "}";
  return oss.str();
}

NodeMetricsSnapshot NodeMetricsCollector::collect(const NodeRuntime &runtime,
                                                  const SyncHealth *syncHealth,
                                                  const NodeEventBus *eventBus,
                                                  bool rpcRunning,
                                                  std::string rpcStartError,
                                                  std::int64_t now,
                                                  const mempool::Mempool *publishedPool) {
  NodeMetricsSnapshot snapshot;
  snapshot.collectedAt = now;

  const config::GenesisConfig &genesis = runtime.config().genesisConfig();
  const config::NetworkParameters &network = genesis.networkParameters();

  snapshot.networkName = network.networkName();
  snapshot.chainId = network.chainId();
  snapshot.genesisConfigId = genesis.deterministicId();
  snapshot.localPeerId = runtime.config().localPeer().peerId();
  snapshot.runtimeStatus = nodeRuntimeStatusToString(runtime.status());

  if (!runtime.blockchain().empty()) {
    const auto &chain = runtime.blockchain();
    snapshot.height = chain.tipHeight();
    snapshot.latestHash = chain.tipHash().toHex();
    snapshot.latestStateRoot = core::optionalRootToText(chain.tipStateRoot());
  }

  snapshot.finalizedHeight = std::min<std::uint64_t>(
      runtime.finalizationRegistry().highestFinalizedHeight(), snapshot.height);
  snapshot.finalityLag = snapshot.height - snapshot.finalizedHeight;

  snapshot.peerCount = runtime.peerManager().size();
  snapshot.validatorCount = runtime.validatorRegistry().activeCount();
  const auto &pool = publishedPool ? *publishedPool : runtime.mempool();
  snapshot.mempoolSize = pool.size();
  // The unfiltered preview takes the first 20 entries. Its size needs no
  // priority sort or copies of signed transactions.
  snapshot.blockCandidateTransactionCount = std::min<std::size_t>(pool.size(), 20);

  const GovernanceExecutor &governance = runtime.governanceExecutor();
  snapshot.governanceActiveProposalCount = governance.activeProposalCount();
  snapshot.governanceApprovedProposalCount = governance.approvedProposalCount();
  snapshot.governanceExecutableProposalCount =
      runtime.blockchain().empty() ||
              snapshot.height == std::numeric_limits<std::uint64_t>::max()
          ? 0
          : governance.executableProposalCount(runtime.blockchain().nextHeight());
  snapshot.governanceExecutedProposalCount = governance.executedProposalCount();

  if (eventBus != nullptr) {
    snapshot.eventLatestSequence = eventBus->latestSequence();
    snapshot.eventRetainedCount = eventBus->retainedCount();
    snapshot.eventMaxRetainedCount = eventBus->maxRetainedEvents();
  }

  if (syncHealth != nullptr) {
    snapshot.syncStatus = syncHealthStatusToString(syncHealth->status());
    snapshot.syncHealthy = syncHealth->isHealthy();
    snapshot.syncTotalSynced = syncHealth->totalSynced();
    snapshot.syncTotalFailures = syncHealth->totalFailures();
    snapshot.syncLastFailureAt = syncHealth->lastFailureAt();
    snapshot.syncLastFailureReason = syncHealth->lastFailureReason();
  }

  snapshot.rpcRunning = rpcRunning;
  snapshot.rpcStartError = std::move(rpcStartError);
  snapshot.runtimeValid = runtime.isValid();
  snapshot.runtimeRunning = runtime.isRunning();
  snapshot.runtimeHalted = runtime.isHalted();
  snapshot.certifiedBlockAlarm = runtime.certifiedBlockAlarm() != nullptr;

  return snapshot;
}

void NodeMetricsCollector::applyStorage(NodeMetricsSnapshot &snapshot,
                                        const StorageStatusReport &report) {
  snapshot.storageCollected = true;
  snapshot.checkpointHeight = report.latestCheckpointHeight;
  snapshot.checkpointAgeBlocks = report.checkpointAgeBlocks;
  snapshot.checkpointAgeSeconds =
      report.latestCheckpointTimestamp > 0 &&
              snapshot.collectedAt > report.latestCheckpointTimestamp
          ? snapshot.collectedAt - report.latestCheckpointTimestamp
          : 0;
  snapshot.prunedHeight = report.prunedHeight;
  snapshot.storageBytes = report.totalBytes;
  snapshot.archiveSegments = report.archiveSegments;
  snapshot.archiveBytes = report.archiveBytes;
  snapshot.archivalChallengesTotal = report.selfAudit.challenges;
  snapshot.archivalChallengesSuccess = report.selfAudit.passed;
  snapshot.archivalChallengesFailed = report.selfAudit.failed;
}

} // namespace nodo::node
