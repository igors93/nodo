#ifndef NODO_TESTS_COMMON_AUTHENTICATED_CHECKPOINT_FIXTURE_HPP
#define NODO_TESTS_COMMON_AUTHENTICATED_CHECKPOINT_FIXTURE_HPP

#include "HashTestSupport.hpp"
#include "config/GenesisRegistry.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"

#include <stdexcept>

namespace nodo::test {

// A signed localnet checkpoint fixture for tests that exercise a large
// absolute height without materializing the preceding chain. It goes through
// the same proof, header and snapshot verification as local installation.
inline core::AuthenticatedCheckpointHeader authenticatedHeader(std::uint64_t height) {
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto parameters = config::HistoryParameters::developmentLocal();
  if (!parameters.isCheckpointHeight(height)) {
    throw std::invalid_argument("Fixture height must match the localnet checkpoint schedule.");
  }
  const auto &network = genesis.networkParameters();
  auto state = node::ProtocolStateTransition::initialReplayState(genesis);
  const auto validators = state.validatorSetHistory.setAt(1);
  const auto first = node::FullProtocolStateSnapshot::consensusWindowStart(height);
  state.validatorSetHistory = core::ValidatorSetHistory::restore(
      first, height + 1, {{first, validators}}).value();
  const core::BlockHeader header{height, testHash("checkpoint-parent"), 1900000000,
      1, testHash("checkpoint-records"), state.stateRoot, testHash("checkpoint-receipts"), {1, 2762, 0}};
  const auto snapshot = node::FullProtocolStateSnapshot::fromReplayState(
      genesis, height, header.blockId(), header.timestamp, state);
  node::FinalizedStateCheckpointFields fields;
  fields.networkName = network.networkName();
  fields.chainId = network.chainId();
  fields.genesisConfigId = genesis.deterministicId();
  fields.protocolVersion = network.protocolVersion();
  fields.historyParametersId = parameters.deterministicId();
  fields.height = height;
  fields.epoch = node::ValidatorLifecycle::epochIndexForBlock(height);
  fields.blockHash = header.blockId();
  fields.blockHeader = header;
  fields.previousBlockHash = header.parentId;
  fields.blockTimestamp = header.timestamp;
  fields.stateRoot = snapshot.state().stateRoot();
  fields.accountsRoot = snapshot.state().accountRoot();
  fields.validatorSetRoot = validators.validatorSetRoot();
  fields.nextValidatorSetRoot = validators.validatorSetRoot();
  fields.consensusContextDigest = snapshot.consensusContextDigest();
  fields.snapshotDigest = snapshot.digest(parameters.snapshotChunkBytes());
  fields.archiveSealedSegmentCount = parameters.sealedSegmentCount(height);
  fields.archiveIndexRoot = testHash("checkpoint-archive");
  if (height > parameters.checkpointIntervalBlocks()) {
    fields.previousCheckpointHeight = height - parameters.checkpointIntervalBlocks();
    fields.previousCheckpointId = testHash("previous-checkpoint");
  }
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const crypto::Bls12381SignatureProvider provider;
  const auto vote = crypto::Signer(key, provider).signValidatorVote(
      height, fields.blockHash, fields.previousBlockHash, 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, fields.blockTimestamp);
  const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
      height, fields.blockHash, fields.previousBlockHash, 1, {vote}, validators,
      crypto::CryptoPolicy::developmentPolicy(), provider);
  if (!qc.certified()) {
    throw std::runtime_error(qc.reason());
  }
  const node::FinalizedStateCheckpoint checkpoint(fields, qc.certificate());
  return node::AuthenticatedReplayBase::verify(
      genesis, {height, checkpoint.checkpointId()}, checkpoint, snapshot.encode(),
      header.timestamp, header)->header();
}

} // namespace nodo::test

#endif
