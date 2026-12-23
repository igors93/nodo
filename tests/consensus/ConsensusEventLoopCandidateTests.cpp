#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/ProposerEquivocationFixtures.hpp"
#include "config/NetworkParameters.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/ConsensusEventLoop.hpp"
#include "node/consensus/DurableVote.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/ProtocolLimits.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/Signer.hpp"
#include "crypto/SigningGuard.hpp"
#include "node/NodeRuntime.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "storage/AtomicFile.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/SlashingEvidenceMessages.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900500000;
using nodo::test::require;

const crypto::CryptoPolicy &developmentPolicy() {
  static const crypto::CryptoPolicy policy =
      crypto::CryptoPolicy::developmentPolicy();
  return policy;
}

crypto::KeyPair userKey() {
  return test::consensusTestUserKey("consensus-event-loop-user");
}

struct ValidatorFixture {
  crypto::KeyPair keyPair;
};

std::vector<ValidatorFixture> makeValidators(std::size_t count) {
  std::vector<ValidatorFixture> validators;
  validators.reserve(count);
  for (std::size_t index = 0; index < count; ++index) {
    validators.push_back({crypto::KeyPair::createDeterministicBls12381KeyPair(
        "consensus-event-loop-validator-" + std::to_string(index))});
  }
  return validators;
}

config::GenesisConfig
makeGenesis(const std::vector<ValidatorFixture> &validators,
            const std::string &seed) {
  std::vector<config::BootstrapValidatorConfig> bootstrap;
  bootstrap.reserve(validators.size());
  for (std::size_t index = 0; index < validators.size(); ++index) {
    bootstrap.push_back(config::BootstrapValidatorConfig::funded(validators[index].keyPair, 1, 1'000'000,
                           "candidate-validator-" + std::to_string(index)));
  }

  return config::GenesisConfig(
      config::NetworkParameters::developmentLocal(), kTimestamp, bootstrap,
      {test::fundedConsensusTestAccount(userKey())}, seed);
}

node::NodeRuntime startRuntime(const config::GenesisConfig &genesis) {
  const p2p::PeerInfo peer("candidate-test-node", "127.0.0.1:29995",
                           "nodo/test", 0, kTimestamp);
  const auto result = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peer, 16));
  if (!result.started()) {
    throw std::runtime_error("Runtime start failed: " + result.reason());
  }
  return result.runtime();
}

p2p::PeerMetadata peerMetadata(const std::string &nodeId, std::uint16_t port) {
  return p2p::PeerMetadata(nodeId, p2p::PeerEndpoint("127.0.0.1", port),
                           nodo::test::testHash(nodeId + "-identity"), kTimestamp, kTimestamp, 0,
                           false);
}

class TestNetwork {
private:
  std::shared_ptr<p2p::LoopbackTransportBus> m_bus;
  p2p::LoopbackTransport m_transport;

public:
  explicit TestNetwork(const config::GenesisConfig &genesis)
      : m_bus(std::make_shared<p2p::LoopbackTransportBus>()),
        m_transport(m_bus),
        mesh(p2p::GossipMeshConfig("candidate-test-node",
                                   genesis.networkParameters().networkName(),
                                   genesis.networkParameters().chainId(),
                                   "nodo/test", genesis.deterministicId(), 60,
                                   3, 100, 50),
             m_transport) {}

  p2p::GossipMesh mesh;
  p2p::GossipInbox validatedInbox;

  void routeMessages() {
    for (const auto &msg : mesh.drainAllInbox()) {
      validatedInbox.add(msg);
    }
  }
};

class TwoPeerConsensusNetwork {
private:
  std::shared_ptr<p2p::LoopbackTransportBus> m_bus;
  p2p::LoopbackTransport m_consensusTransport;
  p2p::LoopbackTransport m_peerTransport;

public:
  explicit TwoPeerConsensusNetwork(const config::GenesisConfig &genesis)
      : m_bus(std::make_shared<p2p::LoopbackTransportBus>()),
        m_consensusTransport(m_bus), m_peerTransport(m_bus),
        consensusMesh(p2p::GossipMeshConfig(
                          "candidate-test-node",
                          genesis.networkParameters().networkName(),
                          genesis.networkParameters().chainId(), "nodo/test",
                          genesis.deterministicId(), 60, 3, 100, 50),
                      m_consensusTransport),
        peerMesh(p2p::GossipMeshConfig(
                     "vote-conflict-peer",
                     genesis.networkParameters().networkName(),
                     genesis.networkParameters().chainId(), "nodo/test",
                     genesis.deterministicId(), 60, 3, 100, 50),
                 m_peerTransport) {
    require(
        consensusMesh.registerPeer(peerMetadata("vote-conflict-peer", 31902))
            .success(),
        "Consensus mesh must register the remote peer.");
    require(peerMesh.registerPeer(peerMetadata("candidate-test-node", 31901))
                .success(),
            "Remote peer must register the consensus mesh.");
    require(consensusMesh.connectPeer("vote-conflict-peer").success(),
            "Consensus mesh must connect to the remote peer.");
    require(peerMesh.connectPeer("candidate-test-node").success(),
            "Remote peer must connect to the consensus mesh.");
  }

  p2p::GossipMesh consensusMesh;
  p2p::GossipMesh peerMesh;
  p2p::GossipInbox validatedInbox;

  void routeMessages() {
    for (const auto &msg : consensusMesh.drainAllInbox()) {
      validatedInbox.add(msg);
    }
  }
};

const ValidatorFixture &
proposerFixture(const std::vector<ValidatorFixture> &validators,
                const node::NodeRuntime &runtime) {
  const auto &state = runtime.consensusRoundManager().currentState();
  const std::string expected = consensus::ProposerSchedule::selectProposer(
      runtime.validatorRegistry(),
      runtime.config().genesisConfig().networkParameters().chainId(),
      state.height(), state.round());

  for (const auto &validator : validators) {
    if (validator.keyPair.address().value() == expected)
      return validator;
  }
  throw std::runtime_error("Scheduled proposer key was not found.");
}

#include "node/consensus/BlockProposalPhase.hpp"

void injectProposal(node::NodeRuntime &runtime, p2p::GossipMesh &mesh,
                    const crypto::Signer &signer, std::int64_t now) {
  const std::uint64_t round = 1;
  const consensus::BlockCandidateResult candidate =
      consensus::BlockProductionPhase::produce(
          runtime, node::RuntimeBlockPipelineConfig(16, 1, round, now));
  require(candidate.produced(),
          "Candidate block must be produced for test injection.");

  static const crypto::Bls12381SignatureProvider provider;
  const consensus::BlockProposalResult proposal =
      consensus::BlockProposalPhase::propose(runtime, candidate.block(),
                                             signer.address(), round, now,
                                             signer, mesh, provider);
  require(proposal.proposed(), "Block proposal must be successful.");

  mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                          proposal.serializedProposal(), now);
}

void configureProducer(consensus::ConsensusEventLoop &loop,
                       const crypto::Signer &signer) {
  loop.setLocalValidatorAddress(signer.address());
  loop.setLocalSigner(&signer);
}

void sendVoteToConsensusPeer(TwoPeerConsensusNetwork &network,
                             const consensus::ValidatorVoteRecord &vote,
                             std::int64_t now) {
  require(network.peerMesh
                  .broadcast(p2p::NetworkMessageType::VALIDATOR_VOTE,
                             vote.encode(), now)
                  .acceptedCount() == 1,
          "Remote peer must enqueue validator vote for the consensus mesh.");
  require(network.peerMesh.flushOutbound(now).acceptedCount() == 1,
          "Remote peer must flush outbound validator vote.");
  require(network.consensusMesh.receiveAvailable(now).acceptedCount() == 1,
          "Consensus mesh must receive validator vote.");
}

consensus::ValidatorVoteRecord
makeSignedConsensusVote(const ValidatorFixture &validator,
                        const std::string &blockHash, std::int64_t createdAt,
                        const crypto::Bls12381SignatureProvider &provider) {
  return consensus::ValidatorVoteRecord::createVote(
      validator.keyPair.address().value(), validator.keyPair.publicKey(),
      validator.keyPair.privateKeyForSigningOnly(), 1,
      nodo::test::testHash(blockHash),
      nodo::test::testHash("candidate-previous-hash"), 1,
      consensus::ValidatorVoteDecision::PRECOMMIT, createdAt, provider);
}

void testConflictingVoteCreatesEvidenceImmediately() {
  const auto validators = makeValidators(1);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "candidate-immediate-conflict-evidence");
  node::NodeRuntime runtime = startRuntime(genesis);
  TwoPeerConsensusNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  consensus::EvidencePool evidencePool;

  consensus::ConsensusEventLoop loop(runtime, network.consensusMesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setEvidencePool(&evidencePool);

  const consensus::ValidatorVoteRecord first = makeSignedConsensusVote(
      validators.front(), "conflict-block-hash-a", kTimestamp + 1, provider);
  const consensus::ValidatorVoteRecord second = makeSignedConsensusVote(
      validators.front(), "conflict-block-hash-b", kTimestamp + 2, provider);

  sendVoteToConsensusPeer(network, first, kTimestamp + 3);
  sendVoteToConsensusPeer(network, second, kTimestamp + 4);

  network.routeMessages();
  const consensus::ConsensusTickResult result = loop.tick(kTimestamp + 5);

  require(result.votesCollected == 1,
          "Only the first vote should be admitted to the vote pool.");
  require(result.evidenceAccepted == 1,
          "The conflicting vote must create slashing evidence during the same "
          "tick.");
  require(evidencePool.size() == 1,
          "Evidence pool must contain the immediate double-vote evidence.");

  const std::vector<consensus::DoubleVoteEvidence> stored =
      evidencePool.allDoubleVoteEvidence();
  require(
      stored.size() == 1 &&
          ((stored.front().firstVote().blockHash() ==
                nodo::test::testHash("conflict-block-hash-a") &&
            stored.front().secondVote().blockHash() ==
                nodo::test::testHash("conflict-block-hash-b")) ||
           (stored.front().firstVote().blockHash() ==
                nodo::test::testHash("conflict-block-hash-b") &&
            stored.front().secondVote().blockHash() ==
                nodo::test::testHash("conflict-block-hash-a"))) &&
          stored.front().detectedAt() == kTimestamp + 5,
      "Stored evidence must bind the original vote, conflicting vote and "
      "detection time.");

  network.consensusMesh.flushOutbound(kTimestamp + 6);
  network.peerMesh.receiveAvailable(kTimestamp + 6);
  const auto evidenceMessages = network.peerMesh.drainInbox(
      p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE);
  require(evidenceMessages.size() == 1,
          "Accepted conflict evidence must be gossiped immediately.");
  const node::SlashingEvidenceAnnouncement announcement =
      node::SlashingEvidenceAnnouncement::decode(
          evidenceMessages.front().payload());
  require(announcement.evidence().evidenceId() == stored.front().evidenceId(),
          "Gossiped evidence must match the stored double-vote evidence.");
}

// Roadmap 4.10: an honest nil PREVOTE and nil PRECOMMIT in one round are
// pooled per step and never form evidence. A nil vote and a block vote in
// the same step are distinct targets and do.
void testNilStepsInPoolAndEvidence() {
  using Decision = consensus::ValidatorVoteDecision;
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "candidate-nil-evidence");
  node::NodeRuntime runtime = startRuntime(genesis);
  TwoPeerConsensusNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  consensus::EvidencePool evidencePool;
  consensus::ConsensusEventLoop loop(runtime, network.consensusMesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setEvidencePool(&evidencePool);
  const crypto::Signer voter(validators.front().keyPair, provider);

  for (const auto step : {Decision::PREVOTE, Decision::PRECOMMIT}) {
    sendVoteToConsensusPeer(
        network, voter.signValidatorVote(1, std::nullopt, std::nullopt, 1, step, kTimestamp + 1),
        kTimestamp + 1);
  }
  network.routeMessages();
  const auto honest = loop.tick(kTimestamp + 2);
  const auto &pool = runtime.consensusRoundManager().voteCollector().votePool();
  const auto nil = pool.votesForBlock(1, std::nullopt, 1);
  require(honest.votesCollected == 2 && honest.evidenceAccepted == 0 && evidencePool.size() == 0 &&
              nil.size() == 2 && nil.front().decision() != nil.back().decision(),
          "Both honest nil steps must be pooled without evidence");

  sendVoteToConsensusPeer(
      network, voter.signValidatorVote(1, test::testHash("nil-conflict-block"),
                                       runtime.blockchain().tipHash(), 1, Decision::PREVOTE,
                                       kTimestamp + 2),
      kTimestamp + 3);
  network.routeMessages();
  const auto conflict = loop.tick(kTimestamp + 3);
  const auto stored = evidencePool.allDoubleVoteEvidence();
  require(conflict.evidenceAccepted == 1 && stored.size() == 1 &&
              stored.front().firstVote().decision() == Decision::PREVOTE &&
              stored.front().firstVote().isNil() != stored.front().secondVote().isNil(),
          "A nil and a block PREVOTE in one round must form evidence");
}

void testMaximumProposalsProduceCompactGossipEvidence() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "maximum-proposal-evidence");
  auto runtime = startRuntime(genesis);
  TwoPeerConsensusNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  consensus::EvidencePool pool;
  consensus::ConsensusEventLoop loop(runtime, network.consensusMesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setEvidencePool(&pool);

  const auto &key = proposerFixture(validators, runtime).keyPair;
  const auto &parent = runtime.blockchain().latestBlock().hash();
  const auto a = test::maxSizeProposalBlock(parent, kTimestamp + 1, 'a');
  const auto b = test::maxSizeProposalBlock(parent, kTimestamp + 1, 'b');
  require(a.encode().size() == core::Block::MAX_SERIALIZED_BYTES &&
              b.encode().size() == core::Block::MAX_SERIALIZED_BYTES,
          "both signed blocks must reach the wire limit");
  const auto sign = [&](const core::Block &block, std::int64_t proposedAt) {
    return node::SignedBlockProposalMessage::sign(
        block, key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
        1, proposedAt, provider, genesis.deterministicId());
  };
  const auto first = sign(a, kTimestamp + 1);
  const auto second = sign(b, kTimestamp + 1);
  const auto send = [&](const std::string &payload, std::int64_t now) {
    auto type = p2p::NetworkMessageType::BLOCK_PROPOSAL;
    require(network.peerMesh.broadcast(type, payload, now).acceptedCount() == 1 &&
                network.peerMesh.flushOutbound(now).acceptedCount() == 1 &&
                network.consensusMesh.receiveAvailable(now).acceptedCount() == 1,
            "the maximum-size proposal must cross the normal transport");
    network.routeMessages();
    return loop.tick(now);
  };

  auto corruptSignature = second.encode();
  corruptSignature[8 + consensus::SignedProposalHeader::kEncodedBytes - 1] ^= 1;
  auto substitutedBlock = first.encode();
  const auto secondBlockBytes = second.blockBytes();
  substitutedBlock.replace(substitutedBlock.size() - secondBlockBytes.size(),
                           secondBlockBytes.size(), secondBlockBytes);
  const auto future = sign(b, kTimestamp + 1000);
  require(send(future.encode(), kTimestamp + 1).evidenceAccepted == 0 &&
              send(first.encode(), kTimestamp + 2).evidenceAccepted == 0 &&
              send(corruptSignature, kTimestamp + 3).evidenceAccepted == 0 &&
              send(substitutedBlock, kTimestamp + 4).evidenceAccepted == 0 &&
              pool.size() == 0,
          "tampering cannot create proposer evidence");
  const auto accepted = send(second.encode(), kTimestamp + 5);
  const auto proofs = pool.allProposerEquivocationEvidence();
  require(accepted.evidenceAccepted == 1 && proofs.size() == 1 &&
              proofs.front().encode().size() == consensus::ProposerEquivocationEvidence::kEncodedBytes,
          "maximum-size conflicting proposals must yield compact evidence");

  network.consensusMesh.flushOutbound(kTimestamp + 6);
  network.peerMesh.receiveAvailable(kTimestamp + 6);
  const auto messages = network.peerMesh.drainInbox(
      p2p::NetworkMessageType::SLASHING_EVIDENCE_ANNOUNCE);
  require(messages.size() == 1 &&
              node::SlashingEvidenceAnnouncement::decode(messages.front().payload())
                  .proposerEquivocationEvidence().evidenceId() == proofs.front().evidenceId(),
          "the compact proof must be gossiped to peers");
}

void testHeaderObservationWithoutCompleteBodies() {
  using Proposal = node::SignedBlockProposalMessage;
  using Evidence = consensus::ProposerEquivocationEvidence;
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "incomplete-proposal-evidence");
  auto runtime = startRuntime(genesis);
  TwoPeerConsensusNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  consensus::EvidencePool pool;
  consensus::ConsensusEventLoop loop(runtime, network.consensusMesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setEvidencePool(&pool);
  const auto &key = proposerFixture(validators, runtime).keyPair;
  test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(16, 1, 1, kTimestamp + 2));
  require(candidate.produced(), "Expected a valid candidate before truncation");
  const auto &block = candidate.block();
  const core::Block other(block.index(), block.parent(), block.records(),
                          block.timestamp() + 1, block.stateRoot(),
                          block.receiptsRoot());
  const auto sign = [&](const core::Block &value) {
    return Proposal::sign(value, key.address().value(), key.publicKey(),
                          key.privateKeyForSigningOnly(), 1, kTimestamp + 3,
                          provider, genesis.deterministicId());
  };
  const auto a = sign(block);
  const auto b = sign(other);
  constexpr auto size = 8 + consensus::SignedProposalHeader::kEncodedBytes;
  const auto headerOnly = a.encode().substr(0, size);
  auto truncated = b.encode();
  truncated.pop_back();
  const auto rejectsHeader = [](const std::string &bytes) {
    try {
      (void)Proposal::decodeHeader(bytes);
      return false;
    } catch (const std::invalid_argument &) {
      return true;
    }
  };
  auto padded = headerOnly;
  padded.resize(core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES, '\0');
  require(Proposal::decodeHeader(padded).encode() == a.signedHeader().encode() &&
              rejectsHeader(padded + 'x') &&
              rejectsHeader(headerOnly.substr(0, size - 1)) &&
              rejectsHeader("x" + headerOnly.substr(1)),
          "Isolated header decoding must enforce prefix, length and network cap");

  const auto send = [&](const std::string &bytes, const Proposal &original) {
    const auto header = Proposal::decodeHeader(bytes);
    require(header.encode() == original.signedHeader().encode() &&
                header.verify(key.address().value(),
                              runtime.validatorSetHistory().setAt(1),
                              developmentPolicy(), provider),
            "The complete signed header must remain independently authentic");
    bool truncatedPayload = false;
    try {
      (void)Proposal::decode(bytes);
    } catch (const std::runtime_error &) {
      truncatedPayload = true;
    }
    require(truncatedPayload, "Incomplete proposal accepted for voting");
    constexpr auto now = kTimestamp + 4;
    constexpr auto type = p2p::NetworkMessageType::BLOCK_PROPOSAL;
    require(network.peerMesh.broadcast(type, bytes, now).acceptedCount() == 1 &&
                network.peerMesh.flushOutbound(now).acceptedCount() == 1 &&
                network.consensusMesh.receiveAvailable(now).acceptedCount() == 1,
            "Incomplete payload must reach the consensus inbox");
    network.routeMessages();
    const auto result = loop.tick(now);
    require(!result.hasError() && !result.blockFinalized &&
                result.proposalsRelayed == 0 && runtime.blockchain().size() == 1,
            "Incomplete bodies cannot be relayed or finalized");
    return result.evidenceAccepted;
  };
  require(send(headerOnly, a) == 0 && send(truncated, b) == 1,
          "Conflicting signed headers alone must trigger one observation");
  const auto proofs = pool.allProposerEquivocationEvidence();
  require(proofs.size() == 1, "Missing body-independent evidence");
  const auto bytes = proofs.front().encode();
  const Evidence expected(a.signedHeader(), b.signedHeader(), kTimestamp + 4);
  require(bytes.size() == Evidence::kEncodedBytes && bytes == expected.encode() &&
              Evidence::decode(bytes).encode() == bytes,
          "The resulting evidence must be canonical and contain only headers");
}

void testCandidateDoesNotEnterChainWithoutQuorum() {
  const auto validators = makeValidators(2);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "candidate-no-quorum");
  node::NodeRuntime runtime = startRuntime(genesis);
  test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(proposerFixture(validators, runtime).keyPair,
                              provider);

  consensus::ConsensusEventLoop loop(runtime, network.mesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  configureProducer(loop, signer);
  injectProposal(runtime, network.mesh, signer, kTimestamp + 2);

  network.routeMessages();
  const consensus::ConsensusTickResult result = loop.tick(kTimestamp + 3);

  require(!result.blockFinalized,
          "One of two validators must not finalize without peer votes.");
  require(runtime.blockchain().size() == 1,
          "An unfinalized candidate must remain outside the canonical chain.");
  require(!runtime.finalizationRegistry().hasFinalizedHeight(1),
          "The candidate height must remain unfinalized without quorum.");
}

void testSingleValidatorCandidateAppendsOnlyDuringFinalization() {
  const auto validators = makeValidators(1);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "candidate-finalization-append");
  node::NodeRuntime runtime = startRuntime(genesis);
  test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);

  consensus::ConsensusEventLoop loop(runtime, network.mesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  configureProducer(loop, signer);

  require(runtime.blockchain().size() == 1,
          "The test must begin with genesis only.");

  injectProposal(runtime, network.mesh, signer, kTimestamp + 2);
  network.routeMessages();
  const consensus::ConsensusTickResult result = loop.tick(kTimestamp + 3);

  require(result.blockFinalized,
          "A single-validator development chain must finalize its own quorum.");
  require(runtime.blockchain().size() == 2,
          "The finalized candidate must be appended exactly once.");
  require(runtime.finalizationRegistry().hasFinalizedHeight(1),
          "Finalization must be recorded in the runtime registry.");
}

void testMissingProposalStillAdvancesRound() {
  const auto validators = makeValidators(2);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "candidate-proposer-timeout");
  node::NodeRuntime runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;

  consensus::ConsensusEventLoop loop(runtime, network.mesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);

  const auto timeout =
      runtime.consensusRoundManager().roundTimeout().expiresAt();
  network.routeMessages();
  const consensus::ConsensusTickResult result = loop.tick(timeout);

  require(result.roundAdvanced,
          "Consensus must advance when the scheduled proposer sends no block.");
  require(runtime.consensusRoundManager().currentState().round() == 2,
          "The proposer timeout must move consensus to round 2.");
  require(runtime.blockchain().size() == 1,
          "A timeout without a proposal must not modify the blockchain.");
}

void testConsensusLoopPersistsSignedPrevoteBeforeBroadcast() {
  const auto validators = makeValidators(2);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "candidate-signed-prevote-recovery");
  node::NodeRuntime runtime = startRuntime(genesis);
  test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(proposerFixture(validators, runtime).keyPair,
                              provider);

  const std::filesystem::path recoveryPath =
      std::filesystem::temp_directory_path() /
      "nodo-consensus-event-loop-signed-prevote.state";
  std::error_code cleanupError;
  std::filesystem::remove(recoveryPath, cleanupError);

  consensus::ConsensusEventLoop loop(runtime, network.mesh,
                                     network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  configureProducer(loop, signer);

  injectProposal(runtime, network.mesh, signer, kTimestamp + 2);
  network.routeMessages();
  const consensus::ConsensusTickResult result = loop.tick(kTimestamp + 3);

  require(!result.blockFinalized,
          "Two validators should not finalize with only the local prevote.");

  const auto stored = consensus::ConsensusRecoveryStore::load(recoveryPath);
  require(stored.has_value(),
          "Consensus loop must persist recovery state after local PREVOTE.");
  require(stored->votedPrevote(),
          "Recovery state must record that the local validator prevoted.");
  require(
      stored->persistedPrevote().has_value(),
      "Recovery state must contain the exact signed PREVOTE for rebroadcast.");
  require(stored->persistedPrevote()->decision() ==
              consensus::ValidatorVoteDecision::PREVOTE,
          "Persisted vote must be a PREVOTE.");
  require(
      stored->persistedPrevote()->verify(developmentPolicy(), provider),
      "Persisted PREVOTE must be a valid signed vote, not a boolean marker.");

  std::filesystem::remove(recoveryPath, cleanupError);
}

struct RecoveryDirectory {
  std::filesystem::path root = std::filesystem::temp_directory_path() /
      ("nodo-vote-recovery-" + std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count()));
  ~RecoveryDirectory() {
    storage::AtomicFile::setFaultHookForTesting(nullptr);
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
  }
};

void testCertifiedPreviewRejection(bool votesFirst, bool repeatsParentTime = false,
                                   bool completeProof = false) {
  using Decision = consensus::ValidatorVoteDecision;
  const auto validators = makeValidators(4);
  const auto genesis = makeGenesis(validators, "certified-preview-rejection");
  const crypto::Bls12381SignatureProvider provider;
  RecoveryDirectory guard;
  const node::NodeDataDirectoryConfig directory(guard.root);
  const p2p::PeerInfo peer("candidate-test-node", "127.0.0.1:29995",
                           genesis.networkParameters().protocolVersion(), 0, kTimestamp);
  const auto init = node::NodeDataDirectory::initialize(directory, genesis, peer, kTimestamp);
  require(init.initialized(), init.reason());
  const auto loaded = node::RuntimeStateLoader::loadFromDataDirectory(directory, genesis, peer);
  require(loaded.loaded(), loaded.reason());
  auto runtime = loaded.runtime();
  TestNetwork network(genesis);
  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setDataDirectoryConfig(&directory);
  loop.setRecoveryPath(directory.consensusRecoveryPath());
  const auto &key = proposerFixture(validators, runtime).keyPair;
  const crypto::Signer proposer(key, provider);
  const auto now = kTimestamp + 2;
  test::admitConsensusTestTransfer(runtime, userKey(), 1, now - 1);
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(16, 1, 1, now));
  require(candidate.produced(), candidate.reason());
  const auto &good = candidate.block();
  const core::Block bad(good.index(), good.parent(), good.records(),
                        repeatsParentTime ? kTimestamp : now,
                        repeatsParentTime ? good.stateRoot() : test::testHash("wrong-state"),
                        good.receiptsRoot(), good.resources());
  const auto proposal = node::SignedBlockProposalMessage::sign(
      bad, key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
      1, now, provider, genesis.deterministicId());
  auto stale = runtime;
  const auto before = storage::AtomicFile::readTextFile(directory.consensusRecoveryPath());
  const auto sendProposal = [&] {
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
  };
  const auto sendVote = [&](unsigned index, Decision decision, const crypto::Hash256 &parent) {
    const auto vote = crypto::Signer(validators[index].keyPair, provider)
                          .signValidatorVote(1, bad.hash(), parent, 1, decision, now);
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::VALIDATOR_VOTE, vote.encode(), now);
  };
  const auto sendProof = [&] {
    std::vector<consensus::ValidatorVoteRecord> votes;
    for (unsigned i = 0; i < 3; ++i)
      votes.push_back(crypto::Signer(validators[i].keyPair, provider)
          .signValidatorVote(1, bad.hash(), bad.previousHash(), 1, Decision::PRECOMMIT, now));
    const auto built = consensus::QuorumCertificateBuilder::buildFromVotes(
        1, bad.hash(), bad.previousHash(), 1, votes, runtime.validatorSetHistory().setAt(1),
        developmentPolicy(), provider);
    require(built.certified(), built.reason());
    const auto proof = [&](std::int64_t time) {
      return consensus::FinalizedBlockRecord(1, bad.hash(), bad.previousHash(), 1,
                                             time, built.certificate());
    };
    require(!loop.observeFinality(proof(now + 301), now), "Untrusted future gossip accepted");
    require(loop.observeFinality(proof(now), now), "Complete gossip proof rejected");
  };
  if (!votesFirst) sendProposal();
  if (votesFirst && completeProof) sendProof();
  for (unsigned i = 0; i < 3; ++i) sendVote(i, Decision::PREVOTE, good.previousHash());
  for (unsigned i = 0; i < 2; ++i) sendVote(i, Decision::PRECOMMIT, good.previousHash());
  sendVote(3, Decision::PRECOMMIT, test::testHash("wrong-parent"));
  network.routeMessages();
  const auto first = loop.tick(now);
  require(!first.hasError() && runtime.isRunning() && !first.blockFinalized &&
              first.proposalsRelayed == 0 && !node::CertifiedBlockAlarm::pending(directory),
          "A preview failure, PREVOTEs or a wrong-parent minority halted consensus");
  if (!completeProof) sendVote(2, Decision::PRECOMMIT, good.previousHash());
  else if (!votesFirst) sendProof();
  if (votesFirst) sendProposal();
  network.routeMessages();
  const auto last = loop.tick(now);
  const auto alarm = node::CertifiedBlockAlarm::inspect(directory);
  require(last.hasError() && !last.blockFinalized && runtime.isHalted() &&
              runtime.blockchain().tipHeight() == 0 && alarm.success && alarm.pending &&
              alarm.blockHash == bad.hash() && alarm.height == 1 &&
              alarm.category == "EXECUTION_DIVERGENCE",
          "A complete PRECOMMIT group on a rejected proposal escaped the alarm: " +
              last.errorMessage + " " + alarm.reason);

  // A second runtime loaded before the failure still has a matching parent.
  // No request through an older view may ask for a fresh signature.
  const auto blocked = consensus::BlockProposalPhase::propose(
      stale, good, proposer.address(), 1, now, proposer, network.mesh, provider);
  require(!blocked.proposed() && blocked.recoveryRequired(),
          "Embedded proposal signing bypassed the durable gate");
  bool refused = false;
  try {
    (void)consensus::signRoundVote(stale, &directory, directory.consensusRecoveryPath(),
                                   stale.consensusRoundManager().currentState(), nullptr,
                                   Decision::PREVOTE, now, proposer);
  } catch (const std::exception &) {
    refused = true;
  }
  require(refused && stale.isHalted() &&
              storage::AtomicFile::readTextFile(directory.consensusRecoveryPath()) == before,
          "Stale runtime signed a nil vote or modified the durable slots");
}

void testInterruptedVoteWrites() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "interrupted-vote");
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);
  constexpr auto now = kTimestamp + 6;
  static unsigned writes;
  static unsigned stop;
  static std::string_view stage;
  const auto interrupt = [](std::string_view step, const auto &path) {
    if (step == stage && path.filename() == "vote.state" && ++writes == stop) {
      throw std::runtime_error("Interrupted vote write");
    }
  };

  // Each of the two steps has an intent write and a signed-result write.
  // Fail both before replacement and after the new file becomes visible.
  for (const bool nil : {false, true}) {
    for (const auto fault : {"atomic.write", "atomic.rename"}) {
      for (unsigned slot = 1; slot <= 4; ++slot) {
        RecoveryDirectory guard;
        const auto path = guard.root / "vote.state";
        auto runtime = startRuntime(genesis);
        require(consensus::ConsensusRecoveryStore::save(
                    path, runtime.consensusRoundManager().currentState()),
                "Cannot initialize vote fixture");
        TestNetwork network(genesis);
        consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                           developmentPolicy(), provider);
        loop.setRecoveryPath(path);
        configureProducer(loop, signer);
        if (!nil) {
          test::admitConsensusTestTransfer(runtime, userKey(), 1, kTimestamp + 1);
          injectProposal(runtime, network.mesh, signer, kTimestamp + 2);
          network.routeMessages();
        }
        writes = 0;
        stop = slot;
        stage = fault;
        storage::AtomicFile::setFaultHookForTesting(interrupt);
        const auto failed = loop.tick(now);
        storage::AtomicFile::setFaultHookForTesting(nullptr);
        const auto &pool = runtime.consensusRoundManager().voteCollector().votePool();
        require(failed.hasError() && !failed.blockFinalized && runtime.isHalted() &&
                    writes == slot && pool.totalVoteCount() == (slot < 3 ? 0U : 1U),
                "Failed vote write exposed a signature or failed to fence the signer");
        const auto before = storage::AtomicFile::readTextFile(path);
        require(loop.tick(now + 20).hasError() &&
                    storage::AtomicFile::readTextFile(path) == before &&
                    runtime.consensusRoundManager().currentState().round() == 1,
                "Halted loop changed a vote or round");

        std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
        const auto saved = consensus::ConsensusRecoveryStore::load(path, &intent);
        const auto completed = slot - (stage == "atomic.write" ? 1 : 0);
        require(saved && saved->votedPrevote() == (completed >= 2) &&
                    saved->votedPrecommit() == (completed >= 4) &&
                    saved->lockedBlockHash().has_value() == (!nil && completed >= 3) &&
                    intent.has_value() == (completed % 2 != 0),
                "Interrupted write published an inconsistent reservation or lock");

        auto recovered = startRuntime(genesis);
        TestNetwork peer(genesis);
        consensus::ConsensusEventLoop resumed(recovered, peer.mesh, peer.validatedInbox,
                                              developmentPolicy(), provider);
        resumed.setRecoveryPath(path);
        resumed.loadFromRecoveryState(*saved);
        configureProducer(resumed, signer);
        if (!nil) {
          test::admitConsensusTestTransfer(recovered, userKey(), 1, kTimestamp + 1);
          injectProposal(recovered, peer.mesh, signer, kTimestamp + 2);
          peer.routeMessages();
        }
        const auto retried = resumed.tick(now + 1);
        const auto current = consensus::ConsensusRecoveryStore::load(path, &intent);
        require(!retried.hasError() && current && !intent && recovered.isRunning(),
                "Failed to resume reserved vote: " + retried.errorMessage);
        const auto commitTime = completed >= 3 ? now : now + 1;
        if (nil) {
          require(!retried.blockFinalized && current->votedPrecommit() &&
                      current->persistedPrevote()->isNil() &&
                      current->persistedPrecommit()->isNil() &&
                      current->persistedPrevote()->createdAt() == (completed ? now : now + 1) &&
                      current->persistedPrecommit()->createdAt() == commitTime &&
                      recovered.consensusRoundManager().voteCollector().votePool().totalVoteCount() == 2,
                  "Nil vote restart changed a digest or failed to restore both votes");
        } else {
          const auto record = recovered.finalizationRegistry().findRecordForHeight(1);
          require(retried.blockFinalized && record &&
                      record->quorumCertificate().voteTimestamps() ==
                          std::vector<std::int64_t>{commitTime} &&
                      current->height() == 2 && !current->votedPrevote() &&
                      !current->votedPrecommit() && !current->lockedBlockHash(),
                  "Restart did not finalize once with the reserved PRECOMMIT");
        }
      }
    }
  }
}

void testConsecutiveDurableHeightsAndJournalFence() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "consecutive-durable-heights");
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);
  RecoveryDirectory guard;
  const node::NodeDataDirectoryConfig directory(guard.root);
  const p2p::PeerInfo peer("candidate-test-node", "127.0.0.1:29995",
                           genesis.networkParameters().protocolVersion(), 0, kTimestamp);
  const auto initialized = node::NodeDataDirectory::initialize(directory, genesis, peer, kTimestamp);
  require(initialized.initialized(), initialized.reason());
  const auto started = node::RuntimeStateLoader::loadFromDataDirectory(directory, genesis, peer);
  require(started.loaded(), started.reason());
  auto runtime = started.runtime();
  TestNetwork network(genesis);
  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setDataDirectoryConfig(&directory);
  loop.setRecoveryPath(directory.consensusRecoveryPath());
  loop.setFinalizedCallback([](const auto &) {
    throw std::runtime_error("Test a failed notification after publication");
  });
  configureProducer(loop, signer);

  for (std::uint64_t height = 1; height <= 2; ++height) {
    const auto now = kTimestamp + 4 * static_cast<std::int64_t>(height);
    test::admitConsensusTestTransfer(runtime, userKey(), height, now - 3);
    injectProposal(runtime, network.mesh, signer, now - 2);
    network.routeMessages();
    const auto tick = loop.tick(now - 1);
    require(tick.blockFinalized && tick.finalizedHeight == height && tick.hasError() &&
                tick.errorMessage.find("notification") != std::string::npos &&
                runtime.isRunning() && runtime.mempool().empty(),
            "Notification failed before publication or stale vote slots stopped finality: " +
                tick.errorMessage);
    const auto stored = consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath());
    require(stored && stored->height() == height + 1 && stored->round() == 1 &&
                !stored->votedPrevote() && !stored->votedPrecommit() &&
                !stored->lockedBlockHash() && runtime.finalizationRegistry().size() == height,
            "Committed height retained previous signed slots");
  }

  const auto before = storage::AtomicFile::readTextFile(directory.consensusRecoveryPath());
  const auto journal = node::FinalizedBlockStore::commitJournalPath(directory);
  storage::AtomicFile::writeTextFile(journal, "unresolved");
  const auto blocked = loop.tick(kTimestamp + 15);
  require(blocked.hasError() && runtime.isHalted() &&
              storage::AtomicFile::readTextFile(directory.consensusRecoveryPath()) == before &&
              runtime.consensusRoundManager().voteCollector().votePool().totalVoteCount() == 0,
          "An unresolved finality journal permitted signing");
}


// ---------------------------------------------------------------------------
// Roadmap 4.2: restart at each durable transition, external signer failures,
// lost signer replies and competing proposals. Each validator runs on a data
// directory and restarts through RuntimeStateLoader, which restores the
// round coordinates before the loop restores its slots.
// ---------------------------------------------------------------------------

const crypto::Bls12381SignatureProvider &sharedProvider() {
  static const crypto::Bls12381SignatureProvider provider;
  return provider;
}

class DurableNode {
public:
  DurableNode(const config::GenesisConfig &genesis, const std::filesystem::path &root,
              const crypto::Signer &signer)
      : m_genesis(genesis), m_signer(&signer), directory(root),
        m_peer("candidate-test-node", "127.0.0.1:29995",
               genesis.networkParameters().protocolVersion(), 0, kTimestamp) {
    const auto initialized =
        node::NodeDataDirectory::initialize(directory, genesis, m_peer, kTimestamp);
    require(initialized.initialized(), initialized.reason());
    start();
  }

  void start() {
    const auto loaded =
        node::RuntimeStateLoader::loadFromDataDirectory(directory, m_genesis, m_peer);
    require(loaded.loaded(), "Restart failed: " + loaded.reason());
    m_runtime = std::make_unique<node::NodeRuntime>(loaded.runtime());
    m_network = std::make_unique<TestNetwork>(m_genesis);
    m_loop = std::make_unique<consensus::ConsensusEventLoop>(
        *m_runtime, m_network->mesh, m_network->validatedInbox, developmentPolicy(),
        sharedProvider());
    m_loop->setDataDirectoryConfig(&directory);
    m_loop->setRecoveryPath(directory.consensusRecoveryPath());
    configureProducer(*m_loop, *m_signer);
    const auto stored = consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath());
    require(stored.has_value(), "Durable round is unreadable after restart");
    m_loop->loadFromRecoveryState(*stored);
  }

  // A different signer models failover to another signer instance.
  void restart(const crypto::Signer *signer = nullptr) {
    m_loop.reset();
    m_network.reset();
    m_runtime.reset();
    if (signer) m_signer = signer;
    start();
  }

  void send(p2p::NetworkMessageType type, const std::string &payload, std::int64_t now) {
    m_network->mesh.injectLocalMessage(type, payload, now);
    m_network->routeMessages();
  }

  consensus::ConsensusTickResult tick(std::int64_t now) { return m_loop->tick(now); }

  std::string durableBytes() const {
    return storage::AtomicFile::readTextFile(directory.consensusRecoveryPath());
  }

  consensus::ConsensusRoundState durable(
      std::optional<consensus::ConsensusRecoveryStore::VoteIntent> *intent = nullptr) const {
    const auto stored =
        consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath(), intent);
    require(stored.has_value(), "Durable round is unreadable");
    return *stored;
  }

  std::size_t proofFiles() const {
    std::size_t count = 0;
    const auto prefix = directory.consensusRecoveryPath().filename().string() + ".valid-";
    for (const auto &entry :
         std::filesystem::directory_iterator(directory.consensusRecoveryPath().parent_path())) {
      count += entry.path().filename().string().starts_with(prefix) ? 1 : 0;
    }
    return count;
  }

  std::int64_t roundStart() const {
    return m_runtime->consensusRoundManager().currentState().roundStartedAt();
  }

  node::NodeRuntime &runtime() { return *m_runtime; }
  consensus::ConsensusEventLoop &loop() { return *m_loop; }
  p2p::GossipMesh &mesh() { return m_network->mesh; }

private:
  const config::GenesisConfig &m_genesis;
  const crypto::Signer *m_signer;

public:
  const node::NodeDataDirectoryConfig directory;

private:
  const p2p::PeerInfo m_peer;
  std::unique_ptr<node::NodeRuntime> m_runtime;
  std::unique_ptr<TestNetwork> m_network;
  std::unique_ptr<consensus::ConsensusEventLoop> m_loop;
};

// A transfer, the block that includes it and a proposal signed by the
// scheduled round-one proposer. A different timestamp gives a competing
// block for the same round.
node::SignedBlockProposalMessage signedProposal(
    node::NodeRuntime &runtime, const std::vector<ValidatorFixture> &validators,
    std::int64_t blockTime, bool admit = true) {
  if (admit) test::admitConsensusTestTransfer(runtime, userKey(), 1, blockTime - 1);
  const auto candidate = consensus::BlockProductionPhase::produce(
      runtime, node::RuntimeBlockPipelineConfig(16, 1, 1, blockTime));
  require(candidate.produced(), candidate.reason());
  const auto &key = proposerFixture(validators, runtime).keyPair;
  return node::SignedBlockProposalMessage::sign(
      candidate.block(), key.address().value(), key.publicKey(),
      key.privateKeyForSigningOnly(), 1, blockTime, sharedProvider(),
      runtime.config().genesisConfig().deterministicId());
}

// One fault hook for every durable file in these tests. It fails the n-th
// matching write at one stage, where a file matches by path or by prefix.
struct WriteFault {
  static inline std::filesystem::path path;
  static inline std::string prefix;
  static inline std::string stage;
  static inline unsigned writes = 0;
  static inline unsigned stop = 0;

  static void arm(std::filesystem::path file, std::string nameprefix, std::string step,
                  unsigned failAt) {
    path = std::move(file);
    prefix = std::move(nameprefix);
    stage = std::move(step);
    writes = 0;
    stop = failAt;
    storage::AtomicFile::setFaultHookForTesting(&hook);
  }

  static void disarm() { storage::AtomicFile::setFaultHookForTesting(nullptr); }

  static void hook(std::string_view step, const std::filesystem::path &target) {
    const bool matches = prefix.empty()
        ? target == path
        : target.parent_path() == path && target.filename().string().starts_with(prefix);
    if (step == stage && matches && ++writes == stop) {
      throw std::runtime_error("Interrupted durable write");
    }
  }
};

void requireHalted(DurableNode &node, std::int64_t now, const std::string &what) {
  const auto before = node.durableBytes();
  require(node.runtime().isHalted() && node.tick(now).hasError() &&
              node.durableBytes() == before,
          what + ": the halted validator changed a durable slot");
}

// A failed proof file write stops the PRECOMMIT before its reservation. A
// visible but uncertain file is never named. Restart signs the same votes.
void testInterruptedProofFileWrite() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "interrupted-proof-file");
  const crypto::Signer signer(validators.front().keyPair, sharedProvider());
  for (const auto *stage : {"atomic.write", "atomic.rename"}) {
    RecoveryDirectory guard;
    DurableNode node(genesis, guard.root, signer);
    const auto now = node.roundStart() + 2;
    const auto proposal = signedProposal(node.runtime(), validators, now - 1);
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
    WriteFault::arm(node.directory.consensusRecoveryPath().parent_path(),
                    "consensus_round.nodo.valid-", stage, 1);
    const auto failed = node.tick(now);
    WriteFault::disarm();
    std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
    const auto stored = node.durable(&intent);
    require(failed.hasError() && !failed.blockFinalized && stored.votedPrevote() &&
                !stored.votedPrecommit() && !intent && !stored.lockedBlockHash() &&
                !stored.validValue(),
            "A failed proof file write reserved a PRECOMMIT or a lock");
    requireHalted(node, now + 1, "proof file");
    const auto prevote = *stored.persistedPrevote();
    require(prevote.blockHash() == proposal.blockHash(), "Unexpected durable PREVOTE");

    node.restart();
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now + 1);
    const auto resumed = node.tick(now + 1);
    const auto record = node.runtime().finalizationRegistry().findRecordForHeight(1);
    require(resumed.blockFinalized && record && record->blockHash() == proposal.blockHash() &&
                node.proofFiles() <= 1,
            "Restart after a failed proof file did not finalize: " + resumed.errorMessage);
    const auto &signers = record->quorumCertificate().voteTimestamps();
    require(signers.size() == 1, "Expected one PRECOMMIT signer");
  }
}

// The new round is saved after the runtime advances. A failure halts the
// validator. Restart resumes from whichever round file is durable.
void testInterruptedRoundAdvance() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "interrupted-round-advance");
  const crypto::Signer signer(validators.front().keyPair, sharedProvider());
  for (const auto *stage : {"atomic.write", "atomic.rename"}) {
    RecoveryDirectory guard;
    DurableNode node(genesis, guard.root, signer);
    const auto start = node.roundStart();
    const auto timeout = start + 9;
    // Nil PREVOTE and PRECOMMIT use writes 1 to 4. Write 5 saves round two.
    WriteFault::arm(node.directory.consensusRecoveryPath(), "", stage, 5);
    const auto failed = node.tick(timeout);
    WriteFault::disarm();
    const auto rename = std::string(stage) == "atomic.rename";
    const auto stored = node.durable();
    require(failed.hasError() && stored.round() == (rename ? 2U : 1U) &&
                (rename || (stored.persistedPrevote()->isNil() &&
                            stored.persistedPrecommit()->isNil())),
            "An interrupted round advance left an unexpected round file");
    requireHalted(node, timeout + 1, "round advance");

    node.restart();
    require(node.runtime().consensusRoundManager().currentState().round() == stored.round(),
            "Restart did not resume the durable round");
    if (!rename) {
      require(!node.tick(timeout).hasError() && node.durable().round() == 2,
              "Restart did not advance the round again");
    }
    const auto now = node.roundStart() + 2;
    test::admitConsensusTestTransfer(node.runtime(), userKey(), 1, now - 1);
    const auto candidate = consensus::BlockProductionPhase::produce(
        node.runtime(), node::RuntimeBlockPipelineConfig(16, 1, 2, now));
    require(candidate.produced(), candidate.reason());
    const auto proposed = consensus::BlockProposalPhase::propose(
        node.runtime(), candidate.block(), signer.address(), 2, now, signer, node.mesh(),
        sharedProvider(), consensus::ProposalJustification::none(), &node.directory);
    require(proposed.proposed(), "Round-two proposal failed: " + proposed.reason());
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposed.serializedProposal(), now);
    const auto decided = node.tick(now);
    require(decided.blockFinalized &&
                node.runtime().finalizationRegistry().findRecordForHeight(1)->round() == 2,
            "Restart after an interrupted round advance did not finalize: " +
                decided.errorMessage);
  }
}

// A valid value learned without a matching PREVOTE is saved on its own: the
// proof file first, then the round file. A failure halts the validator and
// leaves either the old round or one that names a complete proof file.
void testInterruptedValidValueWrite() {
  const auto validators = makeValidators(4);
  const auto genesis = makeGenesis(validators, "interrupted-valid-value");
  for (const auto *stage : {"atomic.write", "atomic.rename"}) {
    RecoveryDirectory guard;
    const ValidatorFixture *local = nullptr;
    {
      const auto probe = startRuntime(genesis);
      const auto &proposer = proposerFixture(validators, probe);
      for (const auto &validator : validators) {
        if (&validator != &proposer) local = &validator;
      }
    }
    const crypto::Signer signer(local->keyPair, sharedProvider());
    DurableNode node(genesis, guard.root, signer);
    const auto start = node.roundStart();
    // The proposal is late: the validator has already signed a nil PREVOTE.
    require(!node.tick(start + 3).hasError() && node.durable().persistedPrevote()->isNil(),
            "Expected a nil PREVOTE at the proposal timeout");
    const auto now = start + 4;
    const auto proposal = signedProposal(node.runtime(), validators, start + 1);
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
    for (const auto &validator : validators) {
      if (&validator == local) continue;
      const auto vote = crypto::Signer(validator.keyPair, sharedProvider())
                            .signValidatorVote(1, proposal.blockHash(),
                                               proposal.block().previousHash(), 1,
                                               consensus::ValidatorVoteDecision::PREVOTE, now);
      node.send(p2p::NetworkMessageType::VALIDATOR_VOTE, vote.encode(), now);
    }
    WriteFault::arm(node.directory.consensusRecoveryPath(), "", stage, 1);
    const auto failed = node.tick(now);
    WriteFault::disarm();
    const auto rename = std::string(stage) == "atomic.rename";
    const auto stored = node.durable();
    require(failed.hasError() && !stored.lockedBlockHash() && !stored.votedPrecommit() &&
                stored.validValue().has_value() == rename && node.proofFiles() == 1,
            "An interrupted valid-value save left an unexpected round file");
    requireHalted(node, now + 1, "valid value");
    node.restart();
    require(node.loop().validValue().has_value() == rename &&
                (!rename || node.loop().validValue()->block.hash() == proposal.blockHash()),
            "Restart did not restore exactly the durable valid value");
  }
}

// The external signer of 2.12 checks its own watermark. Every failure halts
// the validator with its reservation intact, and a retry of the same digest
// after a lost reply returns the same signature.
std::string signerEnvelope(const crypto::KeyPair &key) {
  return crypto::KeyEncryptionService::encrypt(
      "validator", key.privateKeyForSigningOnly().hexForKeyStorageOnly().view(),
      "event loop signer password");
}

void testExternalSignerFailuresAndLostReplies() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "external-signer-recovery");
  const auto &key = validators.front().keyPair;
  const auto envelope = signerEnvelope(key);
  constexpr std::string_view password = "event loop signer password";

  enum class Case { LOST_REPLY, SIGNER_STORAGE, CONFLICTING_WATERMARK };
  for (const auto scenario : {Case::LOST_REPLY, Case::SIGNER_STORAGE, Case::CONFLICTING_WATERMARK}) {
    RecoveryDirectory guard;
    const auto statePath = guard.root / "external-signer.state";
    std::filesystem::create_directories(guard.root);
    auto external = std::make_unique<crypto::OutofProcessSigner>("validator", envelope, password,
                                                                 statePath);
    crypto::Signer signer(key, sharedProvider());
    signer.setOutofProcessSigner(external.get());
    DurableNode node(genesis, guard.root / "node", signer);
    const auto now = node.roundStart() + 2;
    const auto proposal = signedProposal(node.runtime(), validators, now - 1);

    if (scenario == Case::CONFLICTING_WATERMARK) {
      // Another instance with the same key signed a different PREVOTE here.
      crypto::SignatureBundle other;
      require(external->signVote({1, test::testHash("other-block"), proposal.block().previousHash(),
                                  1, consensus::ValidatorVoteDecision::PREVOTE, now},
                                 other),
              "Cannot advance the external watermark");
    }
    if (scenario == Case::LOST_REPLY) {
      // The signer persists its watermark, then the signed vote never
      // becomes durable on the node.
      WriteFault::arm(node.directory.consensusRecoveryPath(), "", "atomic.write", 2);
    } else if (scenario == Case::SIGNER_STORAGE) {
      WriteFault::arm(statePath, "", "atomic.write", 1);
    }
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
    const auto failed = node.tick(now);
    WriteFault::disarm();
    std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
    const auto reserved = node.durable(&intent);
    require(failed.hasError() && intent && !reserved.votedPrevote() &&
                node.runtime().consensusRoundManager().voteCollector().votePool()
                        .totalVoteCount() == 0,
            "A signer failure exposed a vote or lost the reservation");
    requireHalted(node, now + 1, "external signer");

    if (scenario == Case::SIGNER_STORAGE) {
      // The fenced signer refuses everything until its state is reopened.
      external = std::make_unique<crypto::OutofProcessSigner>("validator", envelope, password,
                                                              statePath);
      signer.setOutofProcessSigner(external.get());
    }
    node.restart();
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now + 1);
    const auto resumed = node.tick(now + 1);
    if (scenario == Case::CONFLICTING_WATERMARK) {
      std::optional<consensus::ConsensusRecoveryStore::VoteIntent> still;
      const auto unchanged = node.durable(&still);
      require(resumed.hasError() && node.runtime().isHalted() && still &&
                  still->digest == intent->digest && !unchanged.votedPrevote(),
              "A conflicting external watermark must keep the validator halted");
      continue;
    }
    const auto record = node.runtime().finalizationRegistry().findRecordForHeight(1);
    require(resumed.blockFinalized && record && record->blockHash() == proposal.blockHash() &&
                record->quorumCertificate().voteTimestamps().front() >= intent->createdAt,
            "The validator did not resume its reservation after a signer failure: " +
                resumed.errorMessage);
    const auto watermarks =
        crypto::SignerWatermarks::fromFileContents(storage::AtomicFile::readTextFile(statePath));
    require(watermarks.prevote.height == 1 && watermarks.prevote.round == 1 &&
                watermarks.prevote.target == proposal.blockHash() &&
                watermarks.precommit.target == proposal.blockHash(),
            "The external watermark does not match the durable votes");
  }
}

// Two proposals from the scheduled proposer in one round. Neither a
// completed PREVOTE nor a bare reservation may be followed by a vote for
// the other block, before or after a restart.
void testCompetingProposalsAcrossRestart() {
  const auto validators = makeValidators(4);
  const auto genesis = makeGenesis(validators, "competing-proposals-restart");
  for (const bool reservedOnly : {false, true}) {
    RecoveryDirectory guard;
    const ValidatorFixture *local = nullptr;
    {
      const auto probe = startRuntime(genesis);
      const auto &proposer = proposerFixture(validators, probe);
      for (const auto &validator : validators) {
        if (&validator != &proposer) local = &validator;
      }
    }
    const crypto::Signer signer(local->keyPair, sharedProvider());
    DurableNode node(genesis, guard.root, signer);
    const auto start = node.roundStart();
    const auto now = start + 2;
    const auto first = signedProposal(node.runtime(), validators, start + 1);
    const auto second = signedProposal(node.runtime(), validators, start + 2, false);
    require(first.blockHash() != second.blockHash(), "Expected two competing blocks");

    if (reservedOnly) WriteFault::arm(node.directory.consensusRecoveryPath(), "", "atomic.write", 2);
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, first.encode(), now);
    const auto voted = node.tick(now);
    WriteFault::disarm();
    std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
    const auto stored = node.durable(&intent);
    require(voted.hasError() == reservedOnly && intent.has_value() == reservedOnly &&
                stored.votedPrevote() == !reservedOnly &&
                (reservedOnly || stored.persistedPrevote()->blockHash() == first.blockHash()),
            "Unexpected durable state after the first proposal");
    const auto before = node.durableBytes();

    // After a restart the competing block arrives first and is retained.
    node.restart();
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, second.encode(), now);
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, first.encode(), now);
    for (const auto time : {now, start + 3}) {
      const auto result = node.tick(time);
      require(!result.hasError() && node.runtime().isRunning(),
              "A competing proposal halted the validator: " + result.errorMessage);
    }
    const auto &pool = node.runtime().consensusRoundManager().voteCollector().votePool();
    const auto *own = pool.firstVoteForValidator(signer.address(), 1, 1,
                                                 consensus::ValidatorVoteDecision::PREVOTE);
    // The durable PREVOTE is resent only with its own block as candidate.
    require(node.durableBytes() == before &&
                (own == nullptr || (!reservedOnly && own->blockHash() == first.blockHash())),
            "A restart let the validator vote for a competing block");

    // Only a new round frees the slots.
    require(!node.tick(start + 9).hasError() && node.durable().round() == 2,
            "The bound validator could not leave the round");
  }
}

// ---------------------------------------------------------------------------
// Roadmap 4.3: the signing guard inside every signer. Signers of one key
// share one guard file, which records every signed coordinate and digest.
// ---------------------------------------------------------------------------

std::shared_ptr<crypto::SigningGuard> sharedGuard(const crypto::KeyPair &key,
                                                  const std::filesystem::path &file,
                                                  const config::GenesisConfig &genesis) {
  return std::make_shared<crypto::SigningGuard>(
      file, key.publicKey(),
      crypto::SigningNetwork{genesis.networkParameters().chainId(), genesis.deterministicId()});
}

crypto::Signer guardedSigner(const crypto::KeyPair &key, const std::filesystem::path &file,
                             const config::GenesisConfig &genesis) {
  crypto::Signer signer(key, sharedProvider());
  signer.setSigningGuard(sharedGuard(key, file, genesis));
  return signer;
}

// The node loses the reply after the guard recorded its PREVOTE. A stale
// replica of the key cannot sign another PREVOTE there. The node restarts
// with a different signer instance, which repeats the exact signature.
void testSignerFailoverAfterLostReply() {
  using Decision = consensus::ValidatorVoteDecision;
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "guarded-signer-failover");
  const auto &key = validators.front().keyPair;
  RecoveryDirectory guard;
  std::filesystem::create_directories(guard.root);
  const auto guardFile = guard.root / "shared-signing-guard.nodo";
  const auto primary = guardedSigner(key, guardFile, genesis);
  DurableNode node(genesis, guard.root / "node", primary);
  const auto now = node.roundStart() + 2;
  const auto proposal = signedProposal(node.runtime(), validators, now - 1);
  node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
  WriteFault::arm(node.directory.consensusRecoveryPath(), "", "atomic.write", 2);
  const auto failed = node.tick(now);
  WriteFault::disarm();
  std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
  (void)node.durable(&intent);
  const auto marks = primary.signingGuard()->watermarks();
  require(failed.hasError() && intent && marks.prevote.height == 1 && marks.prevote.round == 1 &&
              marks.prevote.target == proposal.blockHash(),
          "The guard must hold the signed PREVOTE whose reply was lost");

  const auto stale = guardedSigner(key, guardFile, genesis);
  bool refused = false;
  try {
    (void)stale.signValidatorVote(1, test::testHash("stale-target"), proposal.block().previousHash(),
                                  1, Decision::PREVOTE, now + 5);
  } catch (const crypto::SigningGuardRefusal &) {
    refused = true;
  }
  require(refused, "A stale replica signed a conflicting PREVOTE");

  const auto standby = guardedSigner(key, guardFile, genesis);
  node.restart(&standby);
  node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now + 1);
  const auto resumed = node.tick(now + 1);
  const auto record = node.runtime().finalizationRegistry().findRecordForHeight(1);
  require(resumed.blockFinalized && record && record->blockHash() == proposal.blockHash(),
          "Failover to another signer did not finalize: " + resumed.errorMessage);
  const auto after = standby.signingGuard()->watermarks();
  require(after.prevote.digest == marks.prevote.digest && after.precommit.height == 1,
          "The standby changed the PREVOTE digest or skipped its PRECOMMIT watermark");
}

// A failed guard write halts the validator with its reservation intact. A
// reopened guard lets the restart sign the same digest and finalize.
void testGuardWriteFailureHaltsValidator() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "guard-write-failure");
  const auto &key = validators.front().keyPair;
  for (const auto *stage : {"atomic.write", "atomic.rename"}) {
    RecoveryDirectory guard;
    std::filesystem::create_directories(guard.root);
    const auto guardFile = guard.root / "signing-guard.nodo";
    auto signer = guardedSigner(key, guardFile, genesis);
    DurableNode node(genesis, guard.root / "node", signer);
    const auto now = node.roundStart() + 2;
    const auto proposal = signedProposal(node.runtime(), validators, now - 1);
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now);
    WriteFault::arm(guardFile, "", stage, 1);
    const auto failed = node.tick(now);
    WriteFault::disarm();
    std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
    const auto reserved = node.durable(&intent);
    require(failed.hasError() && intent && !reserved.votedPrevote() &&
                signer.signingGuard()->fenced() &&
                node.runtime().consensusRoundManager().voteCollector().votePool()
                        .totalVoteCount() == 0,
            "A failed guard write released a vote or kept the guard open");
    requireHalted(node, now + 1, "guard write");
    signer.setSigningGuard(sharedGuard(key, guardFile, genesis));
    node.restart();
    node.send(p2p::NetworkMessageType::BLOCK_PROPOSAL, proposal.encode(), now + 1);
    const auto resumed = node.tick(now + 1);
    require(resumed.blockFinalized,
            "A reopened guard did not let the reservation finish: " + resumed.errorMessage);
  }
}

// The unsigned proposal is journaled before signing. Another request in
// the same round signs the journaled header again. Without the journal the
// guard still refuses a substitute, and an unreadable journal blocks.
void testProposalJournalAndGuard() {
  const auto validators = makeValidators(1);
  const auto genesis = makeGenesis(validators, "proposal-journal-guard");
  const auto &key = validators.front().keyPair;
  RecoveryDirectory guard;
  std::filesystem::create_directories(guard.root);
  const auto signer = guardedSigner(key, guard.root / "signing-guard.nodo", genesis);
  DurableNode node(genesis, guard.root / "node", signer);
  const auto start = node.roundStart();
  const auto produce = [&](std::int64_t time, bool admit) {
    if (admit) test::admitConsensusTestTransfer(node.runtime(), userKey(), 1, time - 1);
    const auto candidate = consensus::BlockProductionPhase::produce(
        node.runtime(), node::RuntimeBlockPipelineConfig(16, 1, 1, time));
    require(candidate.produced(), candidate.reason());
    return candidate.block();
  };
  const auto blockA = produce(start + 1, true);
  const auto blockB = produce(start + 2, false);
  require(blockA.hash() != blockB.hash(), "Expected two candidate blocks");
  const auto propose = [&](const core::Block &block, std::int64_t time) {
    return consensus::BlockProposalPhase::propose(node.runtime(), block, signer.address(), 1, time,
                                                  signer, node.mesh(), sharedProvider(),
                                                  consensus::ProposalJustification::none(),
                                                  &node.directory);
  };
  const auto first = propose(blockA, start + 2);
  const auto journal = consensus::BlockProposalPhase::loadOwnProposal(node.directory);
  require(first.proposed() && journal && journal->block.hash() == blockA.hash() &&
              journal->round == 1 && journal->proposedAt == start + 2,
          "The proposal must be journaled before it is signed: " + first.reason());

  const auto repeated = propose(blockB, start + 3);
  require(repeated.proposed() && repeated.serializedProposal() == first.serializedProposal(),
          "A second request in the round must sign the journaled proposal again");

  std::filesystem::remove(consensus::BlockProposalPhase::ownProposalPath(node.directory));
  const auto substitute = propose(blockB, start + 3);
  require(!substitute.proposed() && substitute.recoveryRequired(),
          "Without its journal the guard must still refuse a second proposal");

  storage::AtomicFile::writeTextFile(consensus::BlockProposalPhase::ownProposalPath(node.directory),
                                     "not a proposal journal");
  const auto unreadable = propose(blockA, start + 3);
  require(!unreadable.proposed() && unreadable.recoveryRequired(),
          "An unreadable proposal journal must block signing");
}

} // namespace

int main() {
  try {
    testCandidateDoesNotEnterChainWithoutQuorum();
    testSingleValidatorCandidateAppendsOnlyDuringFinalization();
    testConflictingVoteCreatesEvidenceImmediately();
    testNilStepsInPoolAndEvidence();
    testMaximumProposalsProduceCompactGossipEvidence();
    testHeaderObservationWithoutCompleteBodies();
    testMissingProposalStillAdvancesRound();
    testConsensusLoopPersistsSignedPrevoteBeforeBroadcast();
    testInterruptedVoteWrites();
    testCertifiedPreviewRejection(false);
    testCertifiedPreviewRejection(true);
    testCertifiedPreviewRejection(false, true);
    testCertifiedPreviewRejection(false, false, true);
    testCertifiedPreviewRejection(true, false, true);
    testConsecutiveDurableHeightsAndJournalFence();
    testInterruptedProofFileWrite();
    testInterruptedRoundAdvance();
    testInterruptedValidValueWrite();
    testExternalSignerFailuresAndLostReplies();
    testCompetingProposalsAcrossRestart();
    testSignerFailoverAfterLostReply();
    testGuardWriteFailureHaltsValidator();
    testProposalJournalAndGuard();
    std::cout << "Consensus event loop candidate tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Consensus event loop candidate tests FAILED: " << error.what()
              << "\n";
    return 1;
  }
}
