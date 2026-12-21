#ifndef NODO_TESTS_COMMON_AUTHENTICATED_CHECKPOINT_FIXTURE_HPP
#define NODO_TESTS_COMMON_AUTHENTICATED_CHECKPOINT_FIXTURE_HPP

#include "HashTestSupport.hpp"
#include "config/GenesisRegistry.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"

#include "serialization/ObjectCodec.hpp"
#include <stdexcept>
#include <bit>

namespace nodo::test {

// Only for manually pinned single-validator fixtures. No archive provider
// or removal authorization is constructed from these subtree commitments.
inline node::ArchiveFrontier fixtureArchive(std::uint64_t count) {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(count);
  for (auto n = std::popcount(count); n > 0; --n)
    writer.writeHash(testHash("archive-subtree-" + std::to_string(n)));
  return node::ArchiveFrontier::decode(writer.byteString());
}

inline node::EpochCheckpoint fixtureEpoch(const core::BlockHeader &header,
                                           const std::string &address) {
  serialization::CanonicalWriter writer;
  writer.writeUInt8(1);
  writer.writeUInt64(header.height);
  const auto prior = (header.height - 1) / node::NODO_VALIDATOR_EPOCH_BLOCKS;
  writer.writeUInt32(prior ? 1 : 0);
  if (prior) {
    serialization::writeAccount(writer, address);
    writer.writeUInt8(72);
    writer.writeUInt64(prior);
  }
  const auto first = prior * node::NODO_VALIDATOR_EPOCH_BLOCKS + 1;
  writer.writeUInt32(static_cast<std::uint32_t>(header.height - first + 1));
  for (auto h = first; h <= header.height; ++h) {
    writer.writeHash(h == header.height ? header.blockId() :
                     h + 1 == header.height ? header.parentId : testHash(std::to_string(h)));
    writer.writeUInt64(1);
    writer.writeBytes({1});
  }
  return node::EpochCheckpoint::decode(writer.byteString());
}

// A signed localnet checkpoint fixture for tests that exercise a large
// absolute height without materializing the preceding chain. It goes through
// the same proof, header and snapshot verification as local installation.
inline core::AuthenticatedCheckpointHeader authenticatedHeader(
    std::uint64_t height, const config::GenesisConfig &genesis) {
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
      genesis, height, header.blockId(), header.timestamp, state,
      fixtureEpoch(header, validators.eligibleValidatorAddresses().at(0)),
      fixtureArchive(parameters.sealedSegmentCount(height)));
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
  fields.archiveIndexRoot = snapshot.archive().root();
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

inline core::AuthenticatedCheckpointHeader authenticatedHeader(std::uint64_t height) {
  return authenticatedHeader(height, config::GenesisRegistry::get("localnet").genesis());
}

} // namespace nodo::test

#endif
