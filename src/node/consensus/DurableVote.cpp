#include "node/consensus/DurableVote.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteBuilder.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/RuntimeStateVerifier.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/consensus/ConsensusHeight.hpp"
#include "node/consensus/BlockSigningValidation.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"

#include <stdexcept>

namespace nodo::consensus {

void requirePublishedTip(const node::NodeRuntime &runtime,
                         const node::NodeDataDirectoryConfig &directory) {
  // Bind the gate to the active store. A second directory with the same
  // tip can have different vote slots and different unresolved alarms.
  if (const auto store = runtime.persistentChainStore();
      store && !std::filesystem::equivalent(store->directory(), directory.chainStoreDirectoryPath())) {
    throw std::runtime_error("Signing directory does not own this runtime's history.");
  }
  node::CertifiedBlockAlarm::requireClear(directory);
  if (!runtime.isRunning() ||
      std::filesystem::exists(std::filesystem::symlink_status(directory.pruningJournalPath())) ||
      std::filesystem::exists(std::filesystem::symlink_status(
          node::FinalizedBlockStore::commitJournalPath(directory)))) {
    throw std::runtime_error("Finalization recovery is required before signing.");
  }
  const auto loaded = node::NodeDataDirectory::loadManifest(directory);
  if (!loaded.loaded()) {
    throw std::runtime_error("Cannot read the published chain before signing.");
  }
  const auto verified = node::RuntimeStateVerifier::verifyManifestMatchesRuntime(
      loaded.manifest(), runtime);
  if (!verified.verified()) {
    throw std::runtime_error("Signing tip differs from durable history: " +
                             verified.reason());
  }
}

namespace {

bool sameRound(const ConsensusRoundState &state, const node::NodeRuntime &runtime) {
  const auto &active = runtime.consensusRoundManager().currentState();
  return state.isValid() && isActiveConsensusHeight(runtime, state.height()) &&
         state.round() == active.round() &&
         state.roundStartedAt() == active.roundStartedAt() &&
         state.proposerAddress() == active.proposerAddress();
}

// The caller serializes the read, reservation, signature and replacement with
// the same directory lock as the finalization transaction. Never sign a new
// digest after an uncertain write or a crash in the signer.
std::optional<ConsensusRoundState> signLocked(
    const node::NodeRuntime &runtime, const std::optional<std::filesystem::path> &path,
    const ConsensusRoundState &prior, const core::Block *target,
    ValidatorVoteDecision decision, std::int64_t now, const crypto::Signer &signer,
    const std::optional<ConsensusRecoveryStore::VoteIntent> &pending,
    const ValidValue *learned) {
  const auto step = prior.votedPrevote() ? ValidatorVoteDecision::PRECOMMIT
                                         : ValidatorVoteDecision::PREVOTE;
  if (!sameRound(prior, runtime) || prior.votedPrecommit() || decision != step ||
      now <= 0 || (target && (!target->isValid() ||
                              !runtime.blockchain().canAppendBlock(*target)))) {
    throw std::runtime_error("Vote does not match the active round and chain.");
  }
  const auto &set = runtime.validatorSetHistory().setAt(prior.height());
  if (!set.isEligibleForConsensus(signer.address()) ||
      !set.verifyValidatorIdentity(signer.address(), signer.keyPair().publicKey())) {
    throw std::runtime_error("Signer identity differs from the frozen validator set.");
  }

  const bool precommit = decision == ValidatorVoteDecision::PRECOMMIT;
  if (precommit &&
      (prior.persistedPrevote()->validatorAddress() != signer.address() ||
       (target && (prior.persistedPrevote()->blockHash() != target->hash() ||
                   prior.persistedPrevote()->previousHash() != target->previousHash())))) {
    throw std::runtime_error("PRECOMMIT conflicts with the persisted PREVOTE.");
  }

  const auto timestamp = pending ? pending->createdAt : now;
  const crypto::ValidatorVoteRequest request{
      prior.height(), target ? VoteBlockHash(target->hash()) : std::nullopt,
      target ? VoteBlockHash(target->previousHash()) : std::nullopt,
      prior.round(), decision, timestamp};
  const auto digest = crypto::sha256(request.signingPayload(signer.keyPair().publicKey()));
  if (pending && pending->digest != digest) {
    return std::nullopt;
  }
  const auto lock = precommit && target ? request.blockHash : prior.lockedBlockHash();
  const auto lockRound = precommit && target ? prior.round() : prior.lockedRound();
  auto valid = prior.validValue();
  if (learned) {
    if (!precommit || !target || learned->round != prior.round() ||
        learned->block.hash() != target->hash() || !learned->isConsistent()) {
      throw std::runtime_error("Valid value does not match the PRECOMMIT.");
    }
    // The proof file is complete before the reservation names it.
    valid = path ? ConsensusRecoveryStore::saveValidValue(*path, prior.height(), *learned)
                 : ValidValueReference{learned->round, target->hash(),
                                       ConsensusRecoveryStore::validValueDigest(
                                           prior.height(), *learned)};
  }
  const ConsensusRoundState reserved(
      prior.height(), prior.round(), prior.proposerAddress(), prior.roundStartedAt(),
      lock, lockRound, prior.votedPrevote(), false, prior.persistedPrevote(),
      std::nullopt, valid);
  if (path && !ConsensusRecoveryStore::reserve(*path, reserved, {digest, timestamp})) {
    throw std::runtime_error("Cannot persist vote intent. Signing stopped.");
  }

  const auto vote = !target
      ? signer.signValidatorVote(prior.height(), std::nullopt, std::nullopt,
                                 prior.round(), decision, timestamp)
      : precommit
          ? ValidatorVoteBuilder::buildPrecommit(set, *target, prior.round(), timestamp, signer)
          : ValidatorVoteBuilder::buildPrevote(set, *target, prior.round(), timestamp, signer);
  const ConsensusRoundState completed(
      prior.height(), prior.round(), prior.proposerAddress(), prior.roundStartedAt(),
      lock, lockRound, true, precommit,
      precommit ? prior.persistedPrevote() : std::optional(vote),
      precommit ? std::optional(vote) : std::nullopt, valid);
  if (!completed.isValid() || crypto::sha256(vote.signingPayload()) != digest ||
      (path && !ConsensusRecoveryStore::save(*path, completed))) {
    throw std::runtime_error("Cannot persist the reserved vote. Signing stopped.");
  }
  if (path && learned) {
    try {
      ConsensusRecoveryStore::pruneValidValues(*path, valid->proofDigest);
    } catch (const std::exception &) {
      // An unreferenced proof file is removed on a later save or restart.
    }
  }
  return completed;
}

} // namespace

std::optional<ConsensusRoundState> signRoundVote(
    node::NodeRuntime &runtime, const node::NodeDataDirectoryConfig *directory,
    const std::optional<std::filesystem::path> &path,
    const ConsensusRoundState &expected, const core::Block *target,
    ValidatorVoteDecision decision, std::int64_t now, const crypto::Signer &signer,
    const ValidValue *learned) {
  // Peer input is rejected before reserving a slot. It cannot cause a
  // persistence halt by failing the capacity or commitment checks.
  if (target) requireSignableBlock(runtime, *target);
  else (void)node::ProtocolStateTransition::contextForNextBlock(runtime, 0);
  try {
    std::optional<storage::HistoryWriteLock> writer;
    if (directory) {
      writer.emplace(directory->rootPath());
      requirePublishedTip(runtime, *directory);
      if (!path || *path != directory->consensusRecoveryPath()) {
        throw std::runtime_error("Consensus recovery path does not belong to this directory.");
      }
    } else if (runtime.persistentChainStore()) {
      throw std::runtime_error("Persistent signing requires the active data directory.");
    }
    std::optional<ConsensusRecoveryStore::VoteIntent> pending;
    if (path && (directory || std::filesystem::exists(std::filesystem::symlink_status(*path)))) {
      const auto stored = ConsensusRecoveryStore::load(*path, &pending);
      if (!stored || stored->serialize() != expected.serialize()) {
        throw std::runtime_error("Persisted vote slots changed. Restart before signing.");
      }
    }
    return signLocked(runtime, path, expected, target, decision, now, signer, pending,
                      learned);
  } catch (...) {
    runtime.halt();
    throw;
  }
}

ValidatorVoteRecord signLocalFinalityVote(
    node::NodeRuntime &runtime, const node::NodeDataDirectoryConfig &directory,
    const core::Block &target, std::int64_t now, const crypto::Signer &signer) {
  requireSignableBlock(runtime, target);
  try {
    const storage::HistoryWriteLock writer(directory.rootPath());
    requirePublishedTip(runtime, directory);
    const auto path = directory.consensusRecoveryPath();
    std::optional<ConsensusRecoveryStore::VoteIntent> pending;
    auto state = ConsensusRecoveryStore::load(path, &pending);
    if (!state || !sameRound(*state, runtime) ||
        (state->lockedBlockHash() && state->lockedBlockHash() != target.hash())) {
      throw std::runtime_error("Local proposal conflicts with durable consensus state.");
    }
    const auto &params = runtime.config().genesisConfig().networkParameters();
    const auto &set = runtime.validatorSetHistory().setAt(target.index());
    const auto crypto = crypto::ProtocolCryptoContext::fromNetworkName(params.networkName());
    const auto required = QuorumCertificateBuilder::requiredVotingWeight(
        set.totalConsensusWeight(), params.quorumThresholdNumerator(),
        params.quorumThresholdDenominator());
    if (!crypto.isValid() || set.consensusWeightFor(signer.address()) < required) {
      throw std::runtime_error("Local validator alone does not have a PREVOTE quorum.");
    }
    for (const auto decision : {ValidatorVoteDecision::PREVOTE,
                                ValidatorVoteDecision::PRECOMMIT}) {
      const auto &existing = decision == ValidatorVoteDecision::PREVOTE
                                 ? state->persistedPrevote() : state->persistedPrecommit();
      if (existing) {
        if (existing->validatorAddress() != signer.address() ||
            existing->blockHash() != target.hash() ||
            existing->previousHash() != target.previousHash() ||
            !existing->verify(crypto.policy(), crypto.validatorSignatureProvider())) {
          throw std::runtime_error("An incompatible vote already occupies this slot.");
        }
        continue;
      }
      state = signLocked(runtime, path, *state, &target, decision, now, signer, pending,
                         nullptr);
      if (!state) {
        throw std::runtime_error("A different vote is reserved for this round.");
      }
      pending.reset();
    }
    return *state->persistedPrecommit();
  } catch (...) {
    runtime.halt();
    throw;
  }
}

} // namespace nodo::consensus
