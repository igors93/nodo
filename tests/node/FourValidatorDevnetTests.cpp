// Four separate validator processes finalize over authenticated real TCP.
#define NODO_REAL_TCP_NODE_COUNT 4
#include "../common/RealTcpNodeTestSupport.hpp"

namespace {

#ifndef _WIN32
void testShutdownFailure(const NodeSpecs &specs,
                         const config::GenesisConfig &genesis, bool hang) {
  std::array<pid_t, 2> pids{};
  std::string error;
  try {
    ChildProcesses children(specs, genesis, {});
    for (std::size_t i = 0; i < pids.size(); ++i) {
      pids[i] = children.start(i, [i, hang] {
        // Handshake with the parent so SIGTERM cannot arrive before SIG_IGN.
        std::signal(SIGTERM, SIG_IGN);
        std::raise(SIGSTOP);
        if (i == 1) return 0;
        while (hang) ::pause();
        return 2;
      });
      int status = 0;
      pid_t waited;
      do {
        waited = ::waitpid(pids[i], &status, WUNTRACED);
      } while (waited < 0 && errno == EINTR);
      require(waited == pids[i] && WIFSTOPPED(status),
              "Shutdown test child did not become ready.");
    }
    children.stopAllChecked(hang ? 100ms : 5s);
  } catch (const std::runtime_error &failure) {
    error = failure.what();
  }

  const auto expected = hang ? " did not stop gracefully." : " exited with code 2.";
  require(error == specs[0].nodeId + expected,
          "Unexpected shutdown result: " + error);
  for (const pid_t pid : pids) {
    int status = 0;
    const pid_t waited = ::waitpid(pid, &status, WNOHANG);
    const bool reaped = waited == -1 && errno == ECHILD;
    require(reaped, "Shutdown failure left an unreaped child.");
  }
}

void testFourValidatorDevnet() {
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() /
      ("nodo-four-validator-devnet-" + std::to_string(::getpid()));
  std::error_code error;
  std::filesystem::remove_all(root, error);

  const NodeSpecs specs = makeNodeSpecs(root, "fourval");
  const config::GenesisConfig genesis =
      makeGenesis(specs, unixTime() - 5, "fourval");
  testShutdownFailure(specs, genesis, false);
  testShutdownFailure(specs, genesis, true);
  const Topology topology = fullMeshTopology();
  ChildProcesses nodes(specs, genesis, topology);

  try {
    nodes.startAll();
    for (const NodeSpec &spec : specs) waitForRpc(spec);
    require(waitUntil(90s, [&] {
              for (const NodeSpec &spec : specs) {
                if (authenticatedPeerCount(spec) < 3) return false;
              }
              return true;
            }), "Four validators did not form an authenticated TCP mesh.");

    const core::Transaction transaction =
        signedTransfer(genesis, "fourval", "recipient", 1, unixTime());
    const auto submitted = submitTransaction(specs[0], transaction);
    require(submitted.has_value() && submitted->statusCode == 200,
            "Devnet transaction submission failed.");
    require(waitUntil(120s, [&] {
              bool allFinalized = true;
              for (const NodeSpec &spec : specs) {
                allFinalized = reachedFinalizedHeight(spec, 1) && allFinalized;
              }
              return allFinalized;
            }), "Four validators did not finalize the same height.");
    const std::string hash = blockHashAt(specs[0], 1);
    for (const NodeSpec &spec : specs) {
      require(blockHashAt(spec, 1) == hash,
              "Four-validator devnet finalized divergent block hashes.");
    }
    nodes.stopAllChecked();
    for (const NodeSpec &spec : specs) requireChainAuditPasses(spec, genesis);
    std::filesystem::remove_all(root, error);
  } catch (...) {
    nodes.stopAll();
    std::filesystem::remove_all(root, error);
    throw;
  }
}
#endif

} // namespace

int main() {
#ifdef _WIN32
  return 0;
#else
  try {
    testFourValidatorDevnet();
    std::cout << "Four-validator TCP devnet passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Four-validator TCP devnet failed: " << error.what() << '\n';
    return 1;
  }
#endif
}
