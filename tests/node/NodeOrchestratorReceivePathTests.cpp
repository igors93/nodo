#include "../common/RealTcpNodeTestSupport.hpp"
#include "node/NodeOrchestrator.hpp"
#include <iostream>

using namespace nodo;

#ifndef _WIN32

namespace {

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

void testReceivePathDropsInvalidMessages() {
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() / "nodo-rx-test";
  std::filesystem::remove_all(root);

  {
    const NodeSpecs specs = makeNodeSpecs(root, "rx-test");
    const config::GenesisConfig genesis =
        makeGenesis(specs, unixTime() - 5, "rx-test");
    const NodeSpec &local = specs[0];

    node::NodeOrchestratorConfig orchestratorConfig(
        genesis, node::NodeDataDirectoryConfig(local.dataDirectory),
        peerInfo(local, genesis.genesisTimestamp()),
        local.validatorKey.address().value(), local.rpcPort, "127.0.0.1", 100,
        500);

    const crypto::CryptoPolicy policy =
        crypto::CryptoPolicy::developmentPolicy();
    const crypto::Bls12381SignatureProvider provider;
    node::NodeOrchestrator orchestrator(orchestratorConfig, policy, provider);

    const node::NodeOrchestratorStartResult started = orchestrator.start();
    requireCondition(started.running(), "Orchestrator failed to start");

    const std::int64_t now = unixTime();

    // Inject a payload that exceeds the receive-path cap for PING.
    orchestrator.gossipInjectLoopback(p2p::NetworkMessageType::PING,
                                      std::string(2048, 'x'), now);

    orchestrator.tick(now);

    const auto pingMsgs =
        orchestrator.drainGossipInbox(p2p::NetworkMessageType::PING);
    requireCondition(
        pingMsgs.empty(),
        "Oversize PING message reached handler (spy check failed).");

    // Test oversize block sync request (limit 4096)
    orchestrator.gossipInjectLoopback(
        p2p::NetworkMessageType::BLOCK_SYNC_REQUEST, std::string(5000, 'y'),
        now);
    orchestrator.tick(now);
    const auto syncMsgs = orchestrator.drainGossipInbox(
        p2p::NetworkMessageType::BLOCK_SYNC_REQUEST);
    requireCondition(syncMsgs.empty(),
                     "Oversize BLOCK_SYNC_REQUEST message reached handler.");

    orchestrator.stop();
  }
  std::filesystem::remove_all(root);
}

} // namespace

int main() {
  try {
    testReceivePathDropsInvalidMessages();
    std::cout << "NodeOrchestrator receive-path validation tests passed.\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "FAILED: " << e.what() << '\n';
    return 1;
  }
}

#else

int main() {
  std::cout << "NodeOrchestrator receive-path tests are skipped on Windows.\n";
  return 0;
}

#endif
