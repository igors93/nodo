#include "node/history/PruningRehearsal.hpp"

#include "archive/ArchiveAssignment.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/NodeRuntime.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/history/HistoryStore.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>

namespace nodo::node {
namespace {
void check(bool condition, const char *message) {
  if (!condition) throw std::invalid_argument(message);
}

// Derive activation from signed registrations and finalized hashes. Never
// consume a caller-constructed active registry, slot table or replica count.
archive::ArchiveProviderRegistry providersAt(
    const RehearsalInputs &input, const config::HistoryParameters &parameters,
    const NodeRuntime &runtime, std::uint64_t seedHeight) {
  const auto &chain = runtime.blockchain();
  archive::ArchiveProviderRegistry registry(runtime.config().genesisConfig().networkParameters().chainId());
  std::set<std::uint64_t> activations;
  for (const auto &registration : input.registrations) {
    check(registry.registerProvider(registration, parameters) ==
              archive::ArchiveRegistrationStatus::REGISTERED,
          "Invalid or duplicate archival registration.");
    const auto height = registry.find(registration.fields().providerId)->activationHeight;
    check(height < seedHeight, "Registration was not active before challenge selection.");
    activations.insert(height);
  }
  for (const auto height : activations) {
    const auto hash = chain.hashAtHeight(height);
    check(hash && registry.activateAt(height, *hash), "Missing finalized provider activation.");
  }
  return registry;
}

void requireStableStore(const HistoryStore &store, const NodeRuntime &runtime) {
  const auto &chain = runtime.blockchain();
  const auto &genesis = runtime.config().genesisConfig();
  const auto &directory = store.directory();
  namespace fs = std::filesystem;
  check(!fs::exists(fs::symlink_status(directory.pruningJournalPath())) &&
            !fs::exists(fs::symlink_status(FinalizedBlockStore::commitJournalPath(directory))),
        "Retention must wait for pending recovery.");
  CertifiedBlockAlarm::requireClear(directory);
  const auto loaded = NodeDataDirectory::loadManifest(directory);
  check(loaded.loaded() && loaded.manifest().genesisConfigId() == genesis.deterministicId() &&
            loaded.manifest().latestBlockHeight() == chain.tipHeight() &&
            loaded.manifest().latestBlockHash() == chain.tipHash() &&
            loaded.manifest().checkpointHeight() == chain.baseHeight() &&
            runtime.finalizationRegistry().highestFinalizedHeight() == chain.tipHeight() &&
            !store.conflictCount(), "Unsettled, conflicting or mismatched pruning store.");
}

void inspectSegments(const HistoryStore &store, const NodeRuntime &runtime,
                     const FinalizedStateCheckpoint &checkpoint,
                     const config::HistoryParameters &parameters,
                     const RehearsalInputs &input, RehearsalResult &result) {
  const auto &chain = runtime.blockchain();
  const auto &fields = checkpoint.fields();
  const auto tip = chain.tipHeight();
  // Require the most recent completed round. The checkpoint must already
  // have committed every challenged segment before the seed was known.
  const auto responseBlocks = parameters.archiveChallengeResponseBlocks();
  check(tip > responseBlocks, "No completed challenge round.");
  const auto round = (tip - responseBlocks - 1) / parameters.archiveChallengeIntervalBlocks();
  const auto seedHeight = parameters.challengeSeedHeight(round);
  const auto seedHash = chain.hashAtHeight(seedHeight);
  check(seedHeight > checkpoint.height() && seedHash && parameters.challengeDeadlineHeight(round) <= tip,
        "No completed post-checkpoint challenge round.");
  const auto registry = providersAt(input, parameters, runtime, seedHeight);
  archive::ArchiveAssignmentCursor cursor(parameters, registry);
  // Development profiles have no live pruning minimum. Rehearse at their
  // full replication target. A zero value is never proof of availability.
  const auto required = parameters.archiveMinProvenReplicasBeforePrune()
                            ? parameters.archiveMinProvenReplicasBeforePrune()
                            : parameters.archiveReplicationTarget();
  check(required >= 2 && input.membership && input.response, "Missing independent archival proofs.");
  const auto last = parameters.segmentIndexForHeight(result.candidateBelowHeight - 1);
  check(last < fields.archiveSealedSegmentCount, "Candidate extends beyond the sealed archive.");
  for (std::uint64_t index = 0; index <= last; ++index) {
    const auto segment = store.loadSegmentCommitment(index);
    const auto path = input.membership(index);
    check(segment && segment->segmentIndex() == index && segment->matchesParameters(parameters) &&
              segment->chainId() == fields.chainId && segment->lastBlockHash() ==
                  chain.hashAtHeight(segment->lastHeight()) &&
              path && path->treeSize == fields.archiveSealedSegmentCount &&
              archive::ArchiveIndex::verifyMembership(fields.archiveIndexRoot, *segment, *path),
          "Segment was not committed by the pinned checkpoint.");

    // A challenge binds its segment and round. Once this segment has been
    // checked, no subsequent challenge can reuse an answer to it.
    archive::ArchivalReplayGuard guard;
    std::set<std::string> operators;
    for (const auto &slot : cursor.next(*segment)) {
      const auto challenge = archive::ArchivalChallenge::derive(
          parameters, slot.providerId, *segment, round, *seedHash);
      const auto response = input.response(challenge);
      if (!response) continue;
      const auto verdict = archive::ArchivalProofVerifier::verify(
          parameters, challenge, *segment, registry, response->proof, guard,
          response->observedHeight);
      check(verdict.accepted() && verdict.proofId, "Invalid, stale or replayed archival answer.");
      guard.record(challenge.challengeId(), *verdict.proofId);
      const auto *provider = registry.find(slot.providerId);
      check(provider && operators.insert(provider->registration.fields().operatorId).second,
            "An operator was counted more than once.");
      ++result.verifiedResponses;
    }
    check(operators.size() >= required, "Too few proven distinct archive operators.");
    ++result.verifiedSegments;
  }
}
} // namespace

RehearsalResult PruningRehearsal::evaluate(
    const HistoryStore &store, const NodeRuntime &runtime,
    const TrustedCheckpointAnchor &anchor, std::int64_t now,
    const RehearsalInputs &experiment) {
  RehearsalResult result;
  try {
    const auto &genesis = runtime.config().genesisConfig();
    const auto parameters = config::HistoryParameters::forNetwork(genesis.networkParameters().networkName());
    const auto &chain = runtime.blockchain();
    const auto tip = chain.tipHeight();
    requireStableStore(store, runtime);
    const auto cadence = parameters.checkpointIntervalBlocks();
    check(anchor.isValid() && parameters.isCheckpointHeight(anchor.height) &&
              anchor.height > chain.baseHeight() && tip >= anchor.height &&
              tip - anchor.height >= parameters.checkpointConfirmationBlocks(),
          "Missing or insufficiently confirmed checkpoint.");
    const auto confirmed = tip - parameters.checkpointConfirmationBlocks();
    check(anchor.height == confirmed - confirmed % cadence,
          "Retention requires the latest confirmed checkpoint.");
    const auto checkpoint = store.loadCheckpoint(anchor.height);
    const auto snapshot = store.loadSnapshotBytes(anchor.height, parameters.maxSnapshotBytes());
    check(checkpoint && snapshot, "Missing recovery checkpoint or snapshot.");
    const auto recovered = AuthenticatedReplayBase::verifyRecovery(runtime, anchor, *checkpoint, *snapshot, now);
    check(recovered && recovered->checkpointId() == anchor.checkpointId, "Checkpoint recovery failed.");

    RetentionInputs inputs;
    inputs.mode = experiment.mode;
    inputs.tipHeight = tip;
    inputs.retentionBlocks = experiment.retentionBlocks;
    inputs.installedCheckpointHeight = chain.baseHeight();
    inputs.verifiedCheckpointHeights = {anchor.height};
    inputs.checkpointSnapshotHeights = {anchor.height};
    inputs.holdGovernance(recovered->state().execution.governance);
    const auto keep = std::max(experiment.retainedSnapshots,
                               parameters.minimumRetainedCheckpointSnapshots());
    auto height = tip - tip % cadence;
    for (std::uint32_t i = 0; i < keep; ++i) {
      check(height && height >= chain.baseHeight() &&
                CheckpointService::verifyStored(store.directory(), genesis, height).isAccepted(),
            "Missing or invalid retained recovery snapshot.");
      const auto retained = store.loadCheckpoint(height);
      check(retained && retained->fields().blockHash == chain.hashAtHeight(height),
            "Retained checkpoint belongs to another history.");
      height -= cadence;
    }
    const auto interval = experiment.experimentalEpochBlocks
                              ? experiment.experimentalEpochBlocks : NODO_VALIDATOR_EPOCH_BLOCKS;
    check(interval <= NODO_VALIDATOR_EPOCH_BLOCKS, "Invalid rehearsal epoch length.");
    const auto plan = HistoryRetentionPolicy::project(parameters, inputs, interval);
    result.candidateBelowHeight = plan.blockBodyCandidateBelowHeight;
    check(result.candidateBelowHeight > chain.baseHeight() + 1,
          "No local bodies are below all retention floors.");
    inspectSegments(store, runtime, *checkpoint, parameters, experiment, result);
    // A proof source can be slow. Discard the calculation if finality
    // advanced, a conflict appeared or a local transaction is pending.
    requireStableStore(store, runtime);
    result.coveredBelowHeight = result.candidateBelowHeight;
  } catch (const std::exception &error) {
    result.reason = error.what();
  }
  return result;
}
} // namespace nodo::node
