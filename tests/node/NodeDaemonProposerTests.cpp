#include "node/TransactionAdmissionPolicy.hpp"
#include "../common/TestFramework.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "config/ProtocolVersion.hpp"
#include "consensus/ProposerSchedule.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/NodeDaemon.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "utils/Time.hpp"

#include <asio.hpp>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace nodo;

namespace {
using nodo::test::require;

std::uint16_t availablePort() {
  asio::io_context io;
  for (;;) {
    asio::ip::tcp::acceptor probe(io, {asio::ip::address_v4::loopback(), 0});
    const auto port = probe.local_endpoint().port();
    if (port < 65535) return port;
  }
}

void testProposalsInOneRound() {
  const auto first = crypto::KeyPair::createDeterministicBls12381KeyPair("proposer-a");
  const auto second = crypto::KeyPair::createDeterministicBls12381KeyPair("proposer-b");
  const auto user = test::consensusTestUserKey("proposer-user");
  const auto now = utils::currentUnixTimestamp();
  const auto network = config::NetworkParameters::developmentLocal();
  const config::GenesisConfig genesis(
      network, now - 5,
      {config::BootstrapValidatorConfig::funded(first, 1, 1'000'000, "a", user.address().value()),
       config::BootstrapValidatorConfig::funded(second, 1, 1'000'000, "b", user.address().value())},
      {test::fundedConsensusTestAccount(user)}, "proposer-test");
  const crypto::Ed25519SignatureProvider users;
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest("recipient", utils::Amount::fromRawUnits(1000),
                                    utils::Amount::fromRawUnits(10'000), 1, now - 1),
      crypto::Signer(user, users), network.chainId());
  const auto policy = crypto::CryptoPolicy::developmentPolicy();
  const crypto::Bls12381SignatureProvider provider;
  int proposers = 0;
  for (const auto *validator : {&first, &second}) {
    const auto root = std::filesystem::temp_directory_path() /
                      ("nodo-proposer-" + std::to_string(
                          std::chrono::steady_clock::now().time_since_epoch().count()));
    const node::NodeDataDirectoryConfig directory(root);
    const p2p::PeerInfo peer("proposer-node", "127.0.0.1:" + std::to_string(availablePort()),
                             config::kProtocolVersion, 0, now);
    node::NodeDaemonConfig settings;
    settings.orchestratorConfig = node::NodeOrchestratorConfig(
        genesis, directory, peer, validator->address().value(), 0, "127.0.0.1",
        1000, network.maxTransactionsPerBlock(), false);
    node::NodeDaemon daemon(settings, policy, provider);
    daemon.setLocalSigner(crypto::Signer(*validator, provider));
    daemon.setLocalNodeIdentity(test::consensusTestUserKey("proposer-node-identity"));
    const auto started = daemon.start();
    require(started.running(), started.reason);
    const auto &runtime = daemon.orchestrator().runtime();
    const node::TransactionAdmissionContext admission(runtime.cachedAccountStateAtTip(0), runtime);
    const auto saved = node::PersistentMempoolStore::persistTransaction(
        directory, tx, user.publicKey(), now, admission);
    require(saved.stored(), saved.reason());

    // Both validators see the same signed transfer. They are isolated so
    // neither can finalize and advance the height without the other vote.
    const auto &validators = runtime.validatorSetHistory().setAt(1);
    const auto expected = consensus::ProposerSchedule::selectProposer(
        validators, network.chainId(), 1, 1);
    const bool scheduled = expected == validator->address().value();
    if (scheduled) ++proposers;
    const auto &inbox = daemon.orchestrator().tcpRuntime().gossipMesh().inbox();
    constexpr auto type = p2p::NetworkMessageType::BLOCK_PROPOSAL;
    daemon.tick(now);
    require(runtime.mempool().size() == 1, "Transfer not admitted by daemon.");
    const auto proposals = inbox.messagesForType(type);
    require(proposals.size() == (scheduled ? 1U : 0U),
            "Only the scheduled validator must inject one local proposal.");
    if (scheduled) {
      const auto proposal = node::SignedBlockProposalMessage::decode(proposals[0].payload());
      require(proposal.blockIndex() == 1 && proposal.round() == 1 &&
              proposal.verify(expected, validators, policy, provider),
              "Invalid signature, height or round on local proposal.");
    }
    // The next tick drains the loopback. A second signing attempt in
    // this round would leave another proposal in that same inbox.
    daemon.tick(now + 1);
    const auto &state = runtime.consensusRoundManager().currentState();
    require(state.height() == 1 && state.round() == 1, "Unexpected consensus advance.");
    require(inbox.countForType(type) == 0, "Proposed twice in one round.");
    daemon.stop();
    std::filesystem::remove_all(root);
  }
  require(proposers == 1, "Test did not exercise both roles.");
}

} // namespace

int main() {
  try {
    testProposalsInOneRound();

    std::cout << "NodeDaemonProposerTests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "NodeDaemonProposerTests FAILED: " << error.what() << '\n';
    return 1;
  }
}
