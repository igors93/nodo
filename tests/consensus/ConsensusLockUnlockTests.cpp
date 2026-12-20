// Real tests for the BFT lock/unlock (Proof-of-Lock) safety rule implemented
// in ConsensusEventLoop::tick() and factored out into
// ProposalJustification::permitsUnlock (see include/consensus/ProposalJustification.hpp).
//
// The rule: a validator that already PRECOMMITted (locked) on a block may
// only PREVOTE for a different block in a later round if the proposal
// carries a justification — a real QuorumCertificate proving 2/3+ voting
// weight already prevoted for that exact block in a round at least as
// recent as the lock. Without this, two conflicting blocks could each
// gather enough votes to finalize at the same height.
//
// Covers, with a real ConsensusEventLoop/NodeRuntime (no mock consensus):
//   1. The permitsUnlock rule itself, table-tested in isolation.
//   2. A locked validator does not vote for a different block with no
//      justification at all.
//   3. A locked validator rejects an invalid justification (QC that
//      certifies the wrong block).
//   4. A locked validator accepts a safe justification (QC proving quorum
//      already prevoted for the new block).
//   5. Two conflicting blocks are never both finalized at the same height,
//      even when the second is independently backed by its own valid QC.

#include "../common/TestFramework.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "config/NetworkParameters.hpp"
#include "consensus/BlockFinalizer.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockProposalPhase.hpp"
#include "node/consensus/ConsensusEventLoop.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ProposalJustification.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"
#include "../common/HashTestSupport.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1901000000;
using nodo::test::require;

const crypto::CryptoPolicy &developmentPolicy() {
  static const crypto::CryptoPolicy policy =
      crypto::CryptoPolicy::developmentPolicy();
  return policy;
}

crypto::KeyPair userKey() {
  return test::consensusTestUserKey("consensus-lock-unlock-user");
}

struct ValidatorFixture {
  crypto::KeyPair keyPair;
};

std::vector<ValidatorFixture> makeValidators(std::size_t count) {
  std::vector<ValidatorFixture> validators;
  validators.reserve(count);
  for (std::size_t index = 0; index < count; ++index) {
    validators.push_back({crypto::KeyPair::createDeterministicBls12381KeyPair(
        "consensus-lock-unlock-validator-" + std::to_string(index))});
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
                           "lock-unlock-validator-" + std::to_string(index)));
  }
  return config::GenesisConfig(
      config::NetworkParameters::developmentLocal(), kTimestamp, bootstrap,
      {test::fundedConsensusTestAccount(userKey())}, seed);
}

node::NodeRuntime startRuntime(const config::GenesisConfig &genesis) {
  const p2p::PeerInfo peer("lock-unlock-test-node", "127.0.0.1:29994",
                           "nodo/test", 0, kTimestamp);
  const auto result = node::NodeRuntimeFactory::startFromGenesis(
      node::NodeRuntimeConfig(genesis, peer, 16));
  require(result.started(), "Runtime start failed: " + result.reason());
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
        mesh(p2p::GossipMeshConfig("lock-unlock-test-node",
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

void configureProducer(consensus::ConsensusEventLoop &loop,
                       const crypto::Signer &signer) {
  loop.setLocalValidatorAddress(signer.address());
  loop.setLocalSigner(&signer);
}

std::size_t indexOfValidator(const std::vector<ValidatorFixture> &validators,
                             const std::string &address) {
  for (std::size_t index = 0; index < validators.size(); ++index) {
    if (validators[index].keyPair.address().value() == address) {
      return index;
    }
  }
  throw std::runtime_error("Scheduled validator key was not found: " + address);
}

consensus::ValidatorVoteRecord
voteFor(const ValidatorFixture &validator, const core::Block &block,
       std::uint64_t round, consensus::ValidatorVoteDecision decision,
       std::int64_t timestamp, const crypto::Bls12381SignatureProvider &provider) {
  return consensus::ValidatorVoteRecord::createVote(
      validator.keyPair.address().value(), validator.keyPair.publicKey(),
      validator.keyPair.privateKeyForSigningOnly(), block.index(), block.hash(),
      block.previousHash(), round, decision, timestamp, provider);
}

// A vote that *claims* to be `validator` (correct, self-consistent address +
// public key) but whose signature bytes were genuinely produced by a
// different signer over a different payload, then relabeled.
// Bls12381SignatureProvider refuses to sign with a mismatched public/private
// keypair, so this is the realistic forgery shape: a real signature,
// reattributed. Only cryptographic verification (QuorumCertificate::verify,
// via ProposalJustification::permitsUnlock) can catch it.
consensus::ValidatorVoteRecord
forgedVoteFor(const ValidatorFixture &validator, const core::Block &block,
             std::uint64_t round, std::int64_t timestamp,
             const crypto::Bls12381SignatureProvider &provider) {
  const crypto::KeyPair decoy = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "consensus-lock-unlock-forged-decoy");
  const consensus::ValidatorVoteRecord decoyVote =
      consensus::ValidatorVoteRecord::createVote(
          decoy.address().value(), decoy.publicKey(),
          decoy.privateKeyForSigningOnly(), block.index(), block.hash(),
          block.previousHash(), round, consensus::ValidatorVoteDecision::PREVOTE, timestamp, provider);
  return consensus::ValidatorVoteRecord(
      validator.keyPair.address().value(), validator.keyPair.publicKey(),
      block.index(), block.hash(), block.previousHash(), round,
      consensus::ValidatorVoteDecision::PREVOTE, nodo::consensus::VoteReason::prevote(), timestamp,
      decoyVote.signatureBundle());
}

consensus::QuorumCertificate buildQCForTarget(
    const std::vector<ValidatorFixture> &validators, std::uint64_t height,
    const crypto::Hash256 &hash, const crypto::Hash256 &parent,
    std::uint64_t round, std::int64_t voteTimestamp,
    const node::NodeRuntime &runtime,
    const crypto::Bls12381SignatureProvider &provider,
    consensus::ValidatorVoteDecision decision) {
  std::vector<consensus::ValidatorVoteRecord> votes;
  votes.reserve(validators.size());
  for (const ValidatorFixture &validator : validators) {
    const auto &key = validator.keyPair;
    votes.push_back(consensus::ValidatorVoteRecord::createVote(
        key.address().value(), key.publicKey(), key.privateKeyForSigningOnly(),
        height, hash, parent, round, decision, voteTimestamp, provider));
  }
  const auto result = consensus::QuorumCertificateBuilder::buildFromVotes(
      height, hash, parent, round, votes,
      runtime.validatorRegistry(), developmentPolicy(), provider, 2, 3, decision);
  require(result.certified(), "QC fixture must certify: " + result.reason());
  return result.certificate();
}

consensus::QuorumCertificate buildQC(
    const std::vector<ValidatorFixture> &validators,
    const core::Block &block, std::uint64_t round, std::int64_t voteTimestamp,
    const node::NodeRuntime &runtime,
    const crypto::Bls12381SignatureProvider &provider,
    consensus::ValidatorVoteDecision decision = consensus::ValidatorVoteDecision::PREVOTE) {
  return buildQCForTarget(validators, block.index(), block.hash(),
                          block.previousHash(), round, voteTimestamp, runtime,
                          provider, decision);
}

core::Block produceBlock(node::NodeRuntime &runtime, std::uint64_t round,
                         std::uint64_t txNonce, std::int64_t txTimestamp,
                         std::int64_t produceTimestamp) {
  test::admitConsensusTestTransfer(runtime, userKey(), txNonce, txTimestamp);
  const consensus::BlockCandidateResult candidate =
      consensus::BlockProductionPhase::produce(
          runtime, node::RuntimeBlockPipelineConfig(16, 1, round, produceTimestamp));
  require(candidate.produced(), "Candidate block must be produced.");
  return candidate.block();
}

// ---------------------------------------------------------------------------
// Group 1: ProposalJustification::permitsUnlock, table-tested in isolation.
// ---------------------------------------------------------------------------

void testPermitsUnlockTable() {
  const auto validators = makeValidators(4);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "permits-unlock-table");
  node::NodeRuntime runtime = startRuntime(genesis);
  const crypto::Bls12381SignatureProvider provider;

  const core::Block blockA =
      produceBlock(runtime, 1, 1, kTimestamp + 1, kTimestamp + 2);
  const core::ValidatorRegistry &registry = runtime.validatorRegistry();
  std::string reason;

  // Positive: a real QC at round 2 (> lockedRound 1) certifying the exact
  // candidate block, in a round strictly greater than the lock.
  const consensus::QuorumCertificate qcAtRound2 =
      buildQC(validators, blockA, 2, kTimestamp + 3, runtime, provider);
  const consensus::ProposalJustification justificationRound2 =
      consensus::ProposalJustification::unlockQuorumCertificate(qcAtRound2);
  require(consensus::ProposalJustification::permitsUnlock(
              justificationRound2, /*lockedRound=*/1, blockA.header(),
              /*round=*/3, registry, developmentPolicy(), provider, &reason),
          "a safe QC (round > lockedRound, correct block) must permit "
          "unlock: " +
              reason);

  const auto &proposer = validators.front().keyPair;
  const auto original = node::SignedBlockProposalMessage::sign(
      blockA, proposer.address().value(), proposer.publicKey(),
      proposer.privateKeyForSigningOnly(), 3, kTimestamp + 7, provider, genesis.deterministicId(),
      justificationRound2);
  const auto restored = node::SignedBlockProposalMessage::decode(original.encode());
  require(restored.signedHeader().validRound == 2 &&
              restored.signedHeader().prevoteQcHash == qcAtRound2.certificateHash() &&
              restored.verify(proposer.address().value(), registry, developmentPolicy(), provider),
          "the proposal must commit to the attached PREVOTE QC and its valid round");
  require(!qcAtRound2.verify(registry, developmentPolicy(), provider),
          "a PREVOTE certificate must not authorize finality");
  const consensus::FinalizedBlockRecord prevoteRecord(
      blockA.index(), blockA.hash(), blockA.previousHash(),
      qcAtRound2.round(), kTimestamp + 7, qcAtRound2);
  require(!prevoteRecord.isStructurallyValid() &&
              !runtime.finalizationRegistry().canRegister(prevoteRecord),
          "a PREVOTE must never be stored as a finality record");

  auto adulterated = restored.signedHeader();
  adulterated.validRound = 1;
  require(!adulterated.verify(proposer.address().value(), registry, developmentPolicy(), provider),
          "changing valid_round must invalidate the proposer signature");
  adulterated = restored.signedHeader();
  adulterated.prevoteQcHash = test::testHash("substituted-prevote-qc");
  require(!adulterated.verify(proposer.address().value(), registry, developmentPolicy(), provider),
          "changing the PREVOTE QC hash must invalidate the proposer signature");

  const auto alternateQC = buildQC(validators, blockA, 2, kTimestamp + 4, runtime, provider);
  const auto alternateJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(alternateQC).encode();
  const auto originalJustification = justificationRound2.encode();
  auto substitutedQC = original.encode();
  const auto at = substitutedQC.find(originalJustification);
  require(at != std::string::npos && alternateJustification.size() == originalJustification.size(),
          "the substitution must preserve the proposal framing");
  substitutedQC.replace(at, originalJustification.size(), alternateJustification);
  bool rejected = false;
  try {
    (void)node::SignedBlockProposalMessage::decode(substitutedQC);
  } catch (const std::invalid_argument &) {
    rejected = true;
  }
  require(rejected, "a different certifying QC for the same round invalidates the attachment");

  // Negative: no justification at all.
  require(!consensus::ProposalJustification::permitsUnlock(
              consensus::ProposalJustification::none(), 1, blockA.header(), 3,
              registry, developmentPolicy(), provider, &reason),
          "an absent justification must never permit unlock");

  // Negative: round does not exceed the lock's round, even with an
  // otherwise-valid QC.
  require(!consensus::ProposalJustification::permitsUnlock(
              justificationRound2, /*lockedRound=*/3, blockA.header(),
              /*round=*/3, registry, developmentPolicy(), provider, &reason),
          "a proposal round that does not exceed the lock's round must "
          "never permit unlock");

  auto other = blockA.header();
  other.timestamp++;
  // Negative: the QC certifies a different block than the one being voted
  // for.
  require(!consensus::ProposalJustification::permitsUnlock(
              justificationRound2, 1,
              other,
              3,
              registry, developmentPolicy(), provider, &reason),
          "a QC certifying a different block must never permit unlock");

  require(!consensus::ProposalJustification::permitsUnlock(
              justificationRound2, 2, blockA.header(), 3, registry,
              developmentPolicy(), provider),
          "A proof from the lock round cannot authorize a conflicting value.");
  // Negative: the QC's own round is older than the current lock.
  const consensus::QuorumCertificate qcAtRound1 =
      buildQC(validators, blockA, 1, kTimestamp + 4, runtime, provider);
  const consensus::ProposalJustification justificationRound1 =
      consensus::ProposalJustification::unlockQuorumCertificate(qcAtRound1);
  require(!consensus::ProposalJustification::permitsUnlock(
              justificationRound1, /*lockedRound=*/2, blockA.header(),
              /*round=*/3, registry, developmentPolicy(), provider, &reason),
          "a QC round older than the current lock must never permit unlock");

  // Negative: a hand-built QC (bypassing QuorumCertificateBuilder's own
  // safety checks, since a malicious proposer is not bound by them) with
  // signed weight below the required threshold.
  const consensus::ValidatorVoteRecord singleVote =
      voteFor(validators.front(), blockA, 2,
             consensus::ValidatorVoteDecision::PREVOTE, kTimestamp + 5,
             provider);
  const std::uint64_t totalWeight = registry.totalConsensusWeight();
  const std::uint64_t requiredWeight =
      consensus::QuorumCertificateBuilder::requiredVotingWeight(totalWeight, 2,
                                                                 3);
  const std::uint64_t oneVoterWeight =
      registry.consensusWeightFor(singleVote.validatorAddress());
  require(oneVoterWeight < requiredWeight,
          "one validator's weight must be below quorum for this fixture to "
          "be meaningful");
  const consensus::QuorumCertificate underweightQc(
      blockA.index(), blockA.hash(), blockA.previousHash(), 2, requiredWeight,
      totalWeight, oneVoterWeight, registry.validatorSetRoot(),
      {0x01}, {singleVote.createdAt()}, singleVote.reason(),
      singleVote.signatureBundle().signatures().front().signatureHex(),
      consensus::ValidatorVoteDecision::PREVOTE);
  require(!underweightQc.isStructurallyValid(),
          "an underweight QC must already be structurally invalid");
  const consensus::ProposalJustification underweightJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(underweightQc);
  require(!consensus::ProposalJustification::permitsUnlock(
              underweightJustification, 1, blockA.header(), 3, registry,
              developmentPolicy(), provider, &reason),
          "a QC with insufficient signed weight must never permit unlock");

  // Negative: a QC whose aggregate signature includes a forged vote signature
  // (signed over a decoy block hash). Weight accounting and structure checks
  // alone cannot tell it apart — only aggregate BLS verification can.
  std::vector<crypto::Signature> forgedSigs;
  std::vector<std::string> forgedPops;
  std::vector<std::int64_t> forgedTimes;
  const auto eligible = registry.eligibleValidatorAddresses();
  std::vector<std::uint8_t> allBitmap(
      consensus::QuorumCertificate::bitmapByteLength(eligible.size()), 0U);
  const crypto::KeyPair decoy = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "consensus-lock-unlock-forged-decoy");
  const std::string decoyPop =
      crypto::Bls12381SignatureProvider::createProofOfPossession(
          decoy.publicKey(), decoy.privateKeyForSigningOnly());
  for (std::size_t idx = 0; idx < eligible.size(); ++idx) {
    allBitmap[idx / 8U] |= static_cast<std::uint8_t>(1U << (idx % 8U));
    const auto it = std::find_if(
        validators.begin(), validators.end(), [&](const auto &v) {
          return v.keyPair.address().value() == eligible[idx];
        });
    require(it != validators.end(), "fixture validator must match eligible set");
    const auto v = (idx == 0)
                       ? forgedVoteFor(*it, blockA, 2, kTimestamp + 6, provider)
                       : voteFor(*it, blockA, 2,
                                 consensus::ValidatorVoteDecision::PREVOTE,
                                 kTimestamp + 6, provider);
    forgedSigs.push_back(v.signatureBundle().signatures().front());
    forgedPops.push_back(
        idx == 0
            ? decoyPop
            : registry.entryForAddress(eligible[idx])
                  ->registrationRecord()
                  .proofOfPossession());
    forgedTimes.push_back(v.createdAt());
  }
  const std::string forgedAggSig =
      crypto::Bls12381SignatureProvider::aggregateSignatureHex(forgedSigs,
                                                               forgedPops);
  const consensus::QuorumCertificate forgedQc(
      blockA.index(), blockA.hash(), blockA.previousHash(), 2, requiredWeight,
      totalWeight, totalWeight, registry.validatorSetRoot(), allBitmap,
      forgedTimes, nodo::consensus::VoteReason::prevote(), forgedAggSig, consensus::ValidatorVoteDecision::PREVOTE);
  require(forgedQc.isStructurallyValid(),
          "a QC with a forged-but-consistent aggregate signature must still be "
          "structurally well-formed");
  const consensus::ProposalJustification forgedJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(forgedQc);
  require(!consensus::ProposalJustification::permitsUnlock(
              forgedJustification, 1, blockA.header(), 3, registry,
              developmentPolicy(), provider, &reason),
          "a QC containing a forged vote signature must never permit "
          "unlock");
}

// ---------------------------------------------------------------------------
// Shared fixture for groups 2-5: lock the local validator on block A at
// round 1, then advance to round 2.
// ---------------------------------------------------------------------------

struct LockedFixture {
  core::Block blockA;
  std::size_t proposerBIndex;
};

LockedFixture lockLocalValidatorOnBlockA(
    node::NodeRuntime &runtime, TestNetwork &network,
    consensus::ConsensusEventLoop &loop,
    const std::vector<ValidatorFixture> &validators,
    const crypto::Bls12381SignatureProvider &provider) {
  const std::uint64_t round1 = 1;
  const std::string chainId =
      runtime.config().genesisConfig().networkParameters().chainId();

  const std::string expectedProposerA = consensus::ProposerSchedule::selectProposer(
      runtime.validatorRegistry(), chainId, 1, round1);
  const std::size_t proposerAIndex = indexOfValidator(validators, expectedProposerA);

  const core::Block blockA =
      produceBlock(runtime, round1, 1, kTimestamp + 1, kTimestamp + 2);

  const consensus::BlockProposalResult proposalA = consensus::BlockProposalPhase::propose(
      runtime, blockA, validators[proposerAIndex].keyPair.address().value(), round1,
      kTimestamp + 3, crypto::Signer(validators[proposerAIndex].keyPair, provider),
      network.mesh, provider);
  require(proposalA.proposed(), "Proposal A must succeed.");

  network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                  proposalA.serializedProposal(), kTimestamp + 3);
  network.routeMessages();
  const consensus::ConsensusTickResult resultA = loop.tick(kTimestamp + 4);
  require(!resultA.hasError(), "No error expected on tick A: " + resultA.errorMessage);

  // Enough PREVOTEs for block A to reach quorum, so the local validator
  // PRECOMMITs and locks on it.
  for (const ValidatorFixture &validator : validators) {
    const consensus::ValidatorVoteRecord vote =
        voteFor(validator, blockA, round1, consensus::ValidatorVoteDecision::PREVOTE,
               kTimestamp + 5, provider);
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::VALIDATOR_VOTE,
                                    vote.encode(), kTimestamp + 5);
  }
  network.routeMessages();
  loop.tick(kTimestamp + 6);

  const auto timeout = runtime.consensusRoundManager().roundTimeout().expiresAt();
  loop.tick(timeout + 1);
  require(runtime.consensusRoundManager().currentState().round() == 2,
          "Round must advance to 2 after the round-1 proposer timeout.");

  const std::string expectedProposerB = consensus::ProposerSchedule::selectProposer(
      runtime.validatorRegistry(), chainId, 1, 2);
  const std::size_t proposerBIndex = indexOfValidator(validators, expectedProposerB);

  return LockedFixture{blockA, proposerBIndex};
}

bool persistedPrevoteMatches(const std::filesystem::path &recoveryPath,
                             const crypto::Hash256 &blockHash) {
  const auto stored = consensus::ConsensusRecoveryStore::load(recoveryPath);
  return stored.has_value() && stored->persistedPrevote().has_value() &&
        stored->persistedPrevote()->blockHash() == blockHash;
}

// Even without a lock change, consensus must check the signed attachment
// before retaining the first candidate and signing a vote for the round.
void testAttachedPrevoteAtIngress(bool locked) {
  using Proposal = node::SignedBlockProposalMessage;
  using QC = consensus::QuorumCertificate;
  constexpr auto step = consensus::ValidatorVoteDecision::PREVOTE;
  const auto validators = makeValidators(4);
  const std::string id = locked ? "qc-same-lock" : "qc-unlocked";
  const auto genesis = makeGenesis(validators, id);
  auto runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);
  const auto recoveryPath = std::filesystem::temp_directory_path() /
                            ("nodo-consensus-" + id + ".state");
  std::filesystem::remove(recoveryPath);
  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  const auto block = [&] {
    if (locked) {
      configureProducer(loop, signer);
      return lockLocalValidatorOnBlockA(runtime, network, loop, validators,
                                        provider).blockA;
    }
    auto candidate = produceBlock(runtime, 1, 1, kTimestamp + 1, kTimestamp + 2);
    const auto expires = runtime.consensusRoundManager().roundTimeout().expiresAt();
    require(loop.tick(expires + 1).roundAdvanced, "Expected a second round");
    configureProducer(loop, signer);
    return candidate;
  }();
  const auto &state = runtime.consensusRoundManager().currentState();
  require(state.round() == 2, "The test must start at round two");
  const auto now = state.roundStartedAt();
  const auto &registry = runtime.validatorSetHistory().setAt(block.index());
  const auto address = consensus::ProposerSchedule::selectProposer(
      registry, genesis.networkParameters().chainId(), block.index(), 2);
  const auto &key = validators[indexOfValidator(validators, address)].keyPair;
  const auto certify = [&](std::uint64_t height, const crypto::Hash256 &hash,
                           const crypto::Hash256 &parent) {
    return buildQCForTarget(validators, height, hash, parent, 1, kTimestamp + 4,
                            runtime, provider, step);
  };
  const auto valid = certify(block.index(), block.hash(), block.previousHash());
  const auto wrongValue = certify(block.index(), test::testHash("other-value"),
                                  block.previousHash());
  const auto wrongHeight = certify(block.index() + 1, block.hash(),
                                   block.previousHash());
  const auto wrongParent = certify(block.index(), block.hash(),
                                   test::testHash("other-parent"));
  const QC badAggregate(
      valid.blockIndex(), valid.blockHash(), valid.previousHash(), valid.round(),
      valid.requiredVotingWeight(), valid.totalVotingWeight(),
      valid.signedVotingWeight(), valid.validatorSetRoot(), valid.signerBitmap(),
      valid.voteTimestamps(), valid.voteReason(),
      wrongValue.aggregateSignature(), step);
  // A PRECOMMIT certificate is not even encodable as a proposal attachment.
  const auto precommits = buildQC(validators, block, 1, kTimestamp + 4, runtime,
                                  provider, consensus::ValidatorVoteDecision::PRECOMMIT);
  bool refused = false;
  try {
    (void)Proposal::sign(block, address, key.publicKey(), key.privateKeyForSigningOnly(),
                         2, now, provider, genesis.deterministicId(),
                         consensus::ProposalJustification::unlockQuorumCertificate(precommits));
  } catch (const std::invalid_argument &) {
    refused = true;
  }
  require(refused, "A PRECOMMIT certificate cannot justify a proposal");
  // A genuine quorum of another electorate, as before a membership change.
  // Claiming the active set root instead does not make it applicable.
  core::ValidatorRegistry otherSet;
  std::vector<consensus::ValidatorVoteRecord> otherVotes;
  for (std::size_t index = 0; index + 1 < validators.size(); ++index) {
    const auto &voter = validators[index];
    const auto *entry = registry.entryForAddress(voter.keyPair.address().value());
    require(entry && otherSet.registerValidator(entry->registrationRecord()).success(),
            "Build another validator set");
    otherVotes.push_back(voteFor(voter, block, 1, step, kTimestamp + 4, provider));
  }
  const auto otherBuild = consensus::QuorumCertificateBuilder::buildFromVotes(
      block.index(), block.hash(), block.previousHash(), 1, otherVotes, otherSet,
      developmentPolicy(), provider, 2, 3, step);
  require(otherBuild.certified(), otherBuild.reason());
  const auto &wrongSet = otherBuild.certificate();
  require(wrongSet.verify(otherSet, developmentPolicy(), provider, step),
          "The other set must genuinely certify the same block");
  const QC relabeledSet(
      wrongSet.blockIndex(), wrongSet.blockHash(), wrongSet.previousHash(),
      wrongSet.round(), wrongSet.requiredVotingWeight(),
      wrongSet.totalVotingWeight(), wrongSet.signedVotingWeight(),
      registry.validatorSetRoot(), wrongSet.signerBitmap(),
      wrongSet.voteTimestamps(), wrongSet.voteReason(),
      wrongSet.aggregateSignature(), step);
  // The certified round must precede the round that proposes the value again.
  const auto justified = [&](std::uint64_t certified, std::uint64_t proposed) {
    return consensus::ProposalJustification::unlockQuorumCertificate(
               buildQC(validators, block, certified, kTimestamp + 4, runtime, provider))
        .validFor(block.header(), proposed, registry, developmentPolicy(), provider);
  };
  require(justified(1, 2) && justified(2, 3) && !justified(2, 2) && !justified(3, 2),
          "A PREVOTE certificate cannot come from the current or a later round");

  const auto submit = [&](const QC &qc, bool accept) {
    const auto proposal = Proposal::sign(
        block, address, key.publicKey(), key.privateKeyForSigningOnly(), 2,
        now, provider, genesis.deterministicId(),
        consensus::ProposalJustification::unlockQuorumCertificate(qc));
    const auto bytes = proposal.encode();
    const auto header = Proposal::decodeHeader(bytes);
    require(header.verify(address, registry, developmentPolicy(), provider) &&
                header.validRound == 1 && header.prevoteQcHash == qc.certificateHash(),
            "Each independently signed header must commit to its actual QC");
    const auto decoded = Proposal::decode(bytes);
    require(decoded.encode() == bytes &&
                decoded.verify(address, registry, developmentPolicy(), provider) == accept,
            "Only a genuine PREVOTE for the exact candidate is admissible");
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                    bytes, now);
    network.routeMessages();
    const auto result = loop.tick(now);
    require(!result.hasError() && !result.roundAdvanced && !result.blockFinalized,
            "Processing a proposal must leave the same round open");
    const auto stored = consensus::ConsensusRecoveryStore::load(recoveryPath);
    const bool voted = stored && stored->persistedPrevote() &&
                       stored->persistedPrevote()->round() == 2;
    require(voted == accept, "Invalid attachments cannot trigger a local vote");
    if (voted) {
      require(stored->persistedPrevote()->decision() == step &&
                  stored->persistedPrevote()->blockHash() == block.hash(),
              "A valid proposal after rejected attachments must still get a PREVOTE");
    }
  };
  submit(wrongValue, false);
  submit(wrongHeight, false);
  submit(wrongParent, false);
  submit(badAggregate, false);
  submit(wrongSet, false);
  submit(relabeledSet, false);
  submit(valid, true);
  std::filesystem::remove(recoveryPath);
}

// ---------------------------------------------------------------------------
// Group 2: locked validator does not vote for a different block without any
// justification.
// ---------------------------------------------------------------------------

void testLockedValidatorDoesNotVoteForDifferentBlockWithoutJustification() {
  const auto validators = makeValidators(4);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "lock-unlock-no-justification");
  node::NodeRuntime runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);

  const std::filesystem::path recoveryPath =
      std::filesystem::temp_directory_path() /
      "nodo-consensus-lock-unlock-no-justification.state";
  std::error_code cleanupError;
  std::filesystem::remove(recoveryPath, cleanupError);

  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  configureProducer(loop, signer);

  const LockedFixture locked =
      lockLocalValidatorOnBlockA(runtime, network, loop, validators, provider);

  const core::Block blockB =
      produceBlock(runtime, 2, 2, kTimestamp + 10, kTimestamp + 11);
  require(locked.blockA.hash() != blockB.hash(),
          "Block B must differ from block A.");

  const node::SignedBlockProposalMessage proposalB = node::SignedBlockProposalMessage::sign(
      blockB, validators[locked.proposerBIndex].keyPair.address().value(),
      validators[locked.proposerBIndex].keyPair.publicKey(),
      validators[locked.proposerBIndex].keyPair.privateKeyForSigningOnly(), 2,
      kTimestamp + 13, provider, genesis.deterministicId()); // default justification = none()

  network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                  proposalB.encode(), kTimestamp + 14);
  network.mesh.drainInbox(p2p::NetworkMessageType::VALIDATOR_VOTE);
  network.routeMessages();
  const consensus::ConsensusTickResult resultB = loop.tick(kTimestamp + 15);
  require(!resultB.hasError(), "No error expected on tick B: " + resultB.errorMessage);

  require(!persistedPrevoteMatches(recoveryPath, blockB.hash()),
          "A locked validator must not prevote for a conflicting block with "
          "no unlock justification.");

  std::filesystem::remove(recoveryPath, cleanupError);
}

// ---------------------------------------------------------------------------
// Group 3: locked validator rejects an invalid justification (a real QC
// that certifies the wrong block).
// ---------------------------------------------------------------------------

void testLockedValidatorRejectsInvalidQCJustification() {
  const auto validators = makeValidators(4);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "lock-unlock-invalid-justification");
  node::NodeRuntime runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);

  const std::filesystem::path recoveryPath =
      std::filesystem::temp_directory_path() /
      "nodo-consensus-lock-unlock-invalid-justification.state";
  std::error_code cleanupError;
  std::filesystem::remove(recoveryPath, cleanupError);

  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  configureProducer(loop, signer);

  const LockedFixture locked =
      lockLocalValidatorOnBlockA(runtime, network, loop, validators, provider);

  const core::Block blockB =
      produceBlock(runtime, 2, 2, kTimestamp + 10, kTimestamp + 11);
  require(locked.blockA.hash() != blockB.hash(),
          "Block B must differ from block A.");

  // A real, cryptographically valid QC — but it certifies block A, not the
  // block actually being proposed. An honest unlock justification for block
  // B can never be built from a QC that certifies a different block.
  const consensus::QuorumCertificate qcForWrongBlock =
      buildQC(validators, locked.blockA, 1, kTimestamp + 12, runtime,
                       provider);
  const consensus::ProposalJustification invalidJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(qcForWrongBlock);

  const node::SignedBlockProposalMessage proposalB = node::SignedBlockProposalMessage::sign(
      blockB, validators[locked.proposerBIndex].keyPair.address().value(),
      validators[locked.proposerBIndex].keyPair.publicKey(),
      validators[locked.proposerBIndex].keyPair.privateKeyForSigningOnly(), 2,
      kTimestamp + 13, provider, genesis.deterministicId(), invalidJustification);

  network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                  proposalB.encode(), kTimestamp + 14);
  network.mesh.drainInbox(p2p::NetworkMessageType::VALIDATOR_VOTE);
  network.routeMessages();
  const consensus::ConsensusTickResult resultB = loop.tick(kTimestamp + 15);
  require(!resultB.hasError(), "No error expected on tick B: " + resultB.errorMessage);

  require(!persistedPrevoteMatches(recoveryPath, blockB.hash()),
          "A locked validator must not prevote for a conflicting block "
          "justified by a QC that certifies a different block.");

  std::filesystem::remove(recoveryPath, cleanupError);
}

// ---------------------------------------------------------------------------
// Group 4: locked validator accepts a safe justification.
// ---------------------------------------------------------------------------

void testLockedValidatorAcceptsSafeQCJustification() {
  const auto validators = makeValidators(4);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "lock-unlock-safe-justification");
  node::NodeRuntime runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);

  const std::filesystem::path recoveryPath =
      std::filesystem::temp_directory_path() /
      "nodo-consensus-lock-unlock-safe-justification.state";
  std::error_code cleanupError;
  std::filesystem::remove(recoveryPath, cleanupError);

  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  configureProducer(loop, signer);

  LockedFixture locked =
      lockLocalValidatorOnBlockA(runtime, network, loop, validators, provider);

  const auto secondStart = runtime.consensusRoundManager().currentState().roundStartedAt();
  const core::Block blockB =
      produceBlock(runtime, 2, 2, secondStart + 1, secondStart + 2);
  // Advance past round two so its certificate strictly supersedes the lock.
  const auto timeout = runtime.consensusRoundManager().roundTimeout().expiresAt();
  require(loop.tick(timeout + 1).roundAdvanced, "Expected round three");
  const auto later = runtime.consensusRoundManager().currentState().roundStartedAt();
  locked.proposerBIndex = indexOfValidator(validators, consensus::ProposerSchedule::selectProposer(
      runtime.validatorSetHistory().setAt(1), genesis.networkParameters().chainId(), 1, 3));
  require(locked.blockA.hash() != blockB.hash(),
          "Block B must differ from block A.");

  // A real QC proving 2/3+ prevoted for block B at round 2 (after the lock).
  const consensus::QuorumCertificate qcForBlockB =
      buildQC(validators, blockB, 2, secondStart + 3, runtime, provider);
  const consensus::ProposalJustification safeJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(qcForBlockB);

  const node::SignedBlockProposalMessage proposalB = node::SignedBlockProposalMessage::sign(
      blockB, validators[locked.proposerBIndex].keyPair.address().value(),
      validators[locked.proposerBIndex].keyPair.publicKey(),
      validators[locked.proposerBIndex].keyPair.privateKeyForSigningOnly(), 3,
      later + 4, provider, genesis.deterministicId(), safeJustification);

  network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                  proposalB.encode(), later + 5);
  network.mesh.drainInbox(p2p::NetworkMessageType::VALIDATOR_VOTE);
  network.routeMessages();
  const consensus::ConsensusTickResult resultB = loop.tick(later + 6);
  require(!resultB.hasError(), "No error expected on tick B: " + resultB.errorMessage);

  require(persistedPrevoteMatches(recoveryPath, blockB.hash()),
          "A locked validator must prevote for a conflicting block when a "
          "safe unlock QC is provided.");

  std::filesystem::remove(recoveryPath, cleanupError);
}

// ---------------------------------------------------------------------------
// Group 5: two conflicting blocks are never both finalized at the same
// height.
// ---------------------------------------------------------------------------

void testNeverFinalizesConflictingBlocksAtSameHeight() {
  const auto validators = makeValidators(4);
  const config::GenesisConfig genesis =
      makeGenesis(validators, "lock-unlock-no-double-finalize");
  node::NodeRuntime runtime = startRuntime(genesis);
  TestNetwork network(genesis);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(validators.front().keyPair, provider);

  const std::filesystem::path recoveryPath =
      std::filesystem::temp_directory_path() /
      "nodo-consensus-lock-unlock-no-double-finalize.state";
  std::error_code cleanupError;
  std::filesystem::remove(recoveryPath, cleanupError);

  consensus::ConsensusEventLoop loop(runtime, network.mesh, network.validatedInbox,
                                     developmentPolicy(), provider);
  loop.setRecoveryPath(recoveryPath);
  configureProducer(loop, signer);

  LockedFixture locked =
      lockLocalValidatorOnBlockA(runtime, network, loop, validators, provider);

  const auto secondStart = runtime.consensusRoundManager().currentState().roundStartedAt();
  const core::Block blockB =
      produceBlock(runtime, 2, 2, secondStart + 1, secondStart + 2);
  // Advance past round two so its certificate strictly supersedes the lock.
  const auto timeout = runtime.consensusRoundManager().roundTimeout().expiresAt();
  require(loop.tick(timeout + 1).roundAdvanced, "Expected round three");
  const auto later = runtime.consensusRoundManager().currentState().roundStartedAt();
  locked.proposerBIndex = indexOfValidator(validators, consensus::ProposerSchedule::selectProposer(
      runtime.validatorSetHistory().setAt(1), genesis.networkParameters().chainId(), 1, 3));

  const consensus::QuorumCertificate qcForBlockB =
      buildQC(validators, blockB, 2, secondStart + 3, runtime, provider);
  const consensus::ProposalJustification safeJustification =
      consensus::ProposalJustification::unlockQuorumCertificate(qcForBlockB);

  const node::SignedBlockProposalMessage proposalB = node::SignedBlockProposalMessage::sign(
      blockB, validators[locked.proposerBIndex].keyPair.address().value(),
      validators[locked.proposerBIndex].keyPair.publicKey(),
      validators[locked.proposerBIndex].keyPair.privateKeyForSigningOnly(), 3,
      later + 4, provider, genesis.deterministicId(), safeJustification);

  network.mesh.injectLocalMessage(p2p::NetworkMessageType::BLOCK_PROPOSAL,
                                  proposalB.encode(), later + 5);
  network.mesh.drainInbox(p2p::NetworkMessageType::VALIDATOR_VOTE);
  network.routeMessages();
  loop.tick(later + 6); // local validator unlocks and PREVOTEs for B

  for (const ValidatorFixture &validator : validators) {
    const consensus::ValidatorVoteRecord vote =
        voteFor(validator, blockB, 3, consensus::ValidatorVoteDecision::PREVOTE,
               later + 7, provider);
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::VALIDATOR_VOTE,
                                    vote.encode(), later + 7);
  }
  network.routeMessages();
  loop.tick(later + 8); // local validator PRECOMMITs for B

  for (const ValidatorFixture &validator : validators) {
    const consensus::ValidatorVoteRecord vote =
        voteFor(validator, blockB, 3, consensus::ValidatorVoteDecision::PRECOMMIT,
               later + 9, provider);
    network.mesh.injectLocalMessage(p2p::NetworkMessageType::VALIDATOR_VOTE,
                                    vote.encode(), later + 9);
  }
  network.routeMessages();
  const consensus::ConsensusTickResult finalizeResult = loop.tick(later + 10);

  require(finalizeResult.blockFinalized,
          "Block B must finalize honestly via the unlock flow: " +
              finalizeResult.errorMessage);
  require(runtime.finalizationRegistry().hasFinalizedHeight(1),
          "Height 1 must be finalized.");
  require(runtime.finalizationRegistry().isFinalizedBlock(1, blockB.hash()),
          "Block B must be the finalized block at height 1.");

  // Now attempt to also finalize a THIRD, conflicting block C at the same
  // height, independently backed by its own genuinely valid quorum
  // certificate — this is exactly the situation the lock/unlock rule exists
  // to make unreachable for honest validators. Assert the finalization
  // machinery itself refuses it as defense in depth, using the very same
  // runtime the honest flow just finalized B on.
  const crypto::Hash256 genesisHash =
      runtime.blockchain().blockByHeight(0)->hash();
  const core::Block blockC(
      1, genesisHash,
      {core::LedgerRecord::fromValidationWorkRecord(
          economics::ValidationWorkRecord(
              "bootstrap", 1, economics::ValidationWorkType::VALIDATE_BLOCK,
              economics::ValidationWorkResult::ACCEPTED,
              nodo::test::testHash("lock-unlock-conflicting-block-c"), nodo::test::testHash("conflicting-evidence-c"), 1,
              kTimestamp),
          kTimestamp + 20)},
      kTimestamp + 20);
  require(blockC.hash() != blockB.hash() && blockC.hash() != locked.blockA.hash(),
          "Block C must be a genuinely distinct third block.");

  const consensus::QuorumCertificate qcForBlockC =
      buildQC(validators, blockC, 3, kTimestamp + 21, runtime, provider,
              consensus::ValidatorVoteDecision::PRECOMMIT);

  const consensus::BlockFinalizationResult conflictResult =
      consensus::BlockFinalizer::finalizeBlock(
          runtime.mutableBlockchain(), blockC, qcForBlockC,
          runtime.validatorRegistry(), runtime.mutableFinalizationRegistry(),
          developmentPolicy(), provider, kTimestamp + 22);

  require(!conflictResult.finalized(),
          "A conflicting block at an already-finalized height must never "
          "finalize, even with its own valid quorum certificate.");
  require(runtime.blockchain().size() == 2,
          "The conflicting block must never be appended to the chain.");
  require(runtime.finalizationRegistry().isFinalizedBlock(1, blockB.hash()),
          "Height 1 must still resolve to block B only.");
  require(!runtime.finalizationRegistry().isFinalizedBlock(1, blockC.hash()),
          "Block C must never be recorded as finalized at height 1.");

  std::filesystem::remove(recoveryPath, cleanupError);
}

} // namespace

int main() {
  try {
    testPermitsUnlockTable();
    testAttachedPrevoteAtIngress(false);
    testAttachedPrevoteAtIngress(true);
    testLockedValidatorDoesNotVoteForDifferentBlockWithoutJustification();
    testLockedValidatorRejectsInvalidQCJustification();
    testLockedValidatorAcceptsSafeQCJustification();
    testNeverFinalizesConflictingBlocksAtSameHeight();
    std::cout << "Consensus lock/unlock tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Consensus lock/unlock tests FAILED: " << error.what() << "\n";
    return 1;
  }
}
