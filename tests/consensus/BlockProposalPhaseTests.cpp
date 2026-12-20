#include "../common/TestFramework.hpp"
#include "node/consensus/BlockProposalPhase.hpp"

#include "node/consensus/BlockProductionPhase.hpp"
#include "config/NetworkParameters.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/OutofProcessSigner.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "p2p/GossipMesh.hpp"
#include "p2p/LoopbackTransport.hpp"
#include "p2p/PeerMessage.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kTs = 1900000000LL;
using nodo::test::require;

crypto::KeyPair userKey() {
    return test::consensusTestUserKey("block-proposal-phase-user");
}

config::GenesisConfig minimalGenesis() {
    return config::GenesisConfig(
        config::NetworkParameters::developmentLocal(),
        kTs,
        { config::BootstrapValidatorConfig::funded(
            crypto::KeyPair::createDeterministicBls12381KeyPair("prop-val"),
            1, 1'000'000, "prop-val-meta"
          ) },
        { test::fundedConsensusTestAccount(userKey()) },
        "block-proposal-phase-test"
    );
}

node::NodeRuntime startRuntime(const config::GenesisConfig& genesis) {
    const p2p::PeerInfo peer("prop-node", "127.0.0.1:29992", "nodo/test", 0, kTs);
    const auto result = node::NodeRuntimeFactory::startFromGenesis(
        node::NodeRuntimeConfig(genesis, peer, 10)
    );
    if (!result.started()) {
        throw std::runtime_error("startFromGenesis failed: " + result.reason());
    }
    return result.runtime();
}

struct TestGossipMesh {
    std::shared_ptr<p2p::LoopbackTransportBus> bus;
    p2p::LoopbackTransport transport;
    p2p::GossipMesh mesh;

    TestGossipMesh(const std::string& nodeId, const config::GenesisConfig& genesis)
        : bus(std::make_shared<p2p::LoopbackTransportBus>())
        , transport(bus)
        , mesh(
              p2p::GossipMeshConfig(nodeId, genesis.networkParameters().networkName(),
                                    genesis.networkParameters().chainId(),
                                    genesis.networkParameters().protocolVersion(),
                                    genesis.deterministicId(), 60, 2, 100, 50),
              transport
          )
    {}
};

void testProposalSucceedsWithValidBlock() {
    const config::GenesisConfig genesis = minimalGenesis();
    node::NodeRuntime runtime = startRuntime(genesis);
    test::admitConsensusTestTransfer(runtime, userKey(), 1, kTs + 1);

    const node::RuntimeBlockPipelineConfig prodConfig(10, 1, 1, kTs + 2);
    const consensus::BlockCandidateResult candidate =
        consensus::BlockProductionPhase::produce(runtime, prodConfig);
    require(candidate.produced(), "Need a produced block to test proposal phase.");

    TestGossipMesh tgm("prop-node", genesis);

    const crypto::KeyPair kp =
        crypto::KeyPair::createDeterministicBls12381KeyPair("prop-val");
    const crypto::Bls12381SignatureProvider provider;
    crypto::Signer signer(kp, provider);

    const consensus::BlockProposalResult result =
        consensus::BlockProposalPhase::propose(
            runtime, candidate.block(),
            signer.address(),
            1,       // round
            kTs + 3, // now
            signer,
            tgm.mesh,
            provider
        );

    require(result.proposed(),
            "Proposal phase must return proposed() for a valid block and signer.");

    const auto envelope = crypto::KeyEncryptionService::encrypt(
        "proposal-signer", kp.privateKeyForSigningOnly().hexForKeyStorageOnly().view(),
        "test password");
    crypto::OutofProcessSigner external(
        "proposal-signer", envelope, "test password", {}, true);
    signer.setOutofProcessSigner(&external);
    const auto remote = consensus::BlockProposalPhase::propose(
        runtime, candidate.block(), signer.address(), 1, kTs + 3, signer, tgm.mesh, provider);
    require(remote.proposed() && remote.serializedProposal() == result.serializedProposal(),
            "Typed external signing must produce the same broadcast bytes.");
    require(!consensus::BlockProposalPhase::propose(
                 runtime, candidate.block(), signer.address(), 1, kTs + 4, signer, tgm.mesh, provider)
                 .proposed(),
            "The same block ID cannot authorize a rewritten proposal timestamp.");
}

// The proposer applies the checks of every receiver before it signs, so it
// never publishes an authorization that the network must reject.
void testProposerRefusesInapplicableContext() {
    using Justification = consensus::ProposalJustification;
    const auto genesis = minimalGenesis();
    auto runtime = startRuntime(genesis);
    test::admitConsensusTestTransfer(runtime, userKey(), 1, kTs + 1);
    const auto candidate = consensus::BlockProductionPhase::produce(
        runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, kTs + 2));
    require(candidate.produced(), "Need a produced block.");
    const auto& block = candidate.block();
    const auto expires = runtime.consensusRoundManager().roundTimeout().expiresAt();
    require(runtime.advanceConsensusRoundIfTimedOut(expires + 1) &&
                runtime.consensusRoundManager().currentState().round() == 2,
            "Expected round two.");

    const crypto::Bls12381SignatureProvider provider;
    const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("prop-val");
    const auto stranger = crypto::KeyPair::createDeterministicBls12381KeyPair("stranger");
    const crypto::Signer signer(key, provider);
    const auto certify = [&](const crypto::Hash256& target) {
        constexpr auto step = consensus::ValidatorVoteDecision::PREVOTE;
        const auto vote = signer.signValidatorVote(
            block.index(), target, block.previousHash(), 1, step, kTs + 3);
        const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
            block.index(), target, block.previousHash(), 1, {vote},
            runtime.validatorSetHistory().setAt(1),
            crypto::CryptoPolicy::developmentPolicy(), provider, 2, 3, step);
        require(qc.certified(), qc.reason());
        return Justification::unlockQuorumCertificate(qc.certificate());
    };
    const auto propose = [&](TestGossipMesh& network, const crypto::Signer& author,
                             std::uint64_t round, const Justification& proof) {
        const auto result = consensus::BlockProposalPhase::propose(
            runtime, block, author.address(), round, expires + 2, author,
            network.mesh, provider, proof);
        require(result.proposed() != result.serializedProposal().empty(),
                "A refused proposal must not carry signed bytes.");
        return result.proposed();
    };

    TestGossipMesh network("prop-node", genesis);
    const config::GenesisConfig otherGenesis(
        config::NetworkParameters::developmentLocal(), kTs + 1,
        genesis.bootstrapValidators(),
        {test::fundedConsensusTestAccount(userKey())}, "another-genesis");
    TestGossipMesh otherNetwork("prop-node", otherGenesis);
    const auto valid = certify(block.hash());
    require(!propose(network, signer, 2, certify(test::testHash("other-value"))),
            "A certificate for another block cannot be published.");
    require(!propose(network, signer, 1, Justification::none()) &&
                !propose(network, signer, 3, valid),
            "Only the active round can be proposed.");
    require(!propose(network, crypto::Signer(stranger, provider), 2, valid),
            "An unscheduled key cannot propose.");
    require(!propose(otherNetwork, signer, 2, valid),
            "A proposal cannot leave through another network.");
    require(propose(network, signer, 2, valid),
            "The exact earlier certificate justifies the proposal.");
}

void testProposalHasNoSideEffectsOnChain() {
    const config::GenesisConfig genesis = minimalGenesis();
    node::NodeRuntime runtime = startRuntime(genesis);
    test::admitConsensusTestTransfer(runtime, userKey(), 1, kTs + 1);

    const node::RuntimeBlockPipelineConfig prodConfig(10, 1, 1, kTs + 2);
    const consensus::BlockCandidateResult candidate =
        consensus::BlockProductionPhase::produce(runtime, prodConfig);
    require(candidate.produced(), "Need a produced block.");

    TestGossipMesh tgm("prop-node", genesis);
    const crypto::KeyPair kp =
        crypto::KeyPair::createDeterministicBls12381KeyPair("prop-val");
    const crypto::Bls12381SignatureProvider provider;
    const crypto::Signer signer(kp, provider);

    const std::uint64_t tipBefore = runtime.blockchain().latestBlock().index();

    consensus::BlockProposalPhase::propose(
        runtime, candidate.block(), signer.address(), 1, kTs + 3,
        signer, tgm.mesh, provider
    );

    require(runtime.blockchain().latestBlock().index() == tipBefore,
            "Proposal phase must NOT modify the local blockchain.");
    require(runtime.consensusRoundManager().currentState().height() == 1,
            "Proposal phase must NOT advance the consensus round.");
}

} // namespace

int main() {
    try {
        testProposalSucceedsWithValidBlock();
        testProposerRefusesInapplicableContext();
        testProposalHasNoSideEffectsOnChain();

        std::cout << "BlockProposalPhase tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "BlockProposalPhase tests FAILED: " << e.what() << "\n";
        return 1;
    }
}
