#include "../common/HistoryChainFixture.hpp"
#include "../common/TestFramework.hpp"

#include "node/FinalizedBlockStore.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/StorageSchemaVersion.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <string>

using nodo::test::HistoryChainFixture;
using nodo::test::require;

namespace {

std::string run(const HistoryChainFixture &chain,
                std::vector<std::string> args, bool expectSuccess = true) {
  args.push_back("--data-dir");
  args.push_back(chain.path().string());
  const nodo::app::CommandLineResult result = chain.cli(args);
  require(result.success() == expectSuccess,
          args.front() + " " + args[1] + " unexpected result: " +
              result.message());
  return result.message();
}

bool contains(const std::string &text, const std::string &needle) {
  return text.find(needle) != std::string::npos;
}

} // namespace

int main() {
  try {
    HistoryChainFixture chain("cli-history");
    chain.produce(16);
    const nodo::node::HistoryStore store(chain.directory());
    const nodo::crypto::Hash256 id8 = store.loadCheckpoint(8)->checkpointId();

    require(contains(run(chain, {"checkpoint", "status"}), "Checkpoints: 2"),
            "checkpoint status counts checkpoints");
    const std::string list = run(chain, {"checkpoint", "list"});
    require(contains(list, "8 " + id8.toHex()) && contains(list, "16 "),
            "checkpoint list shows every checkpoint id");
    require(contains(run(chain, {"checkpoint", "show", "--height", "8"}),
                     "\"checkpointId\":\"" + id8.toHex() + "\""),
            "checkpoint show prints the checkpoint");
    const std::string verify = run(chain, {"checkpoint", "verify"});
    require(contains(verify, "Checkpoint 8: ACCEPTED") &&
                contains(verify, "Checkpoint 16: ACCEPTED"),
            "checkpoint verify re-verifies QCs and snapshots");

    const auto schemaVersion = nodo::storage::StorageSchemaVersion::currentNodeDataDirectoryVersion();
    require(contains(run(chain, {"storage", "status"}),
                     "Storage schema version: " + std::to_string(schemaVersion)),
            "storage status reports the schema");
    require(contains(run(chain, {"storage", "status", "--json"}),
                     "\"historyLayout\":true"),
            "storage status has a JSON form");
    require(contains(run(chain, {"storage", "migrate"}), "already current"),
            "migration is idempotent on a current directory");

    const std::string pruningStatus =
        run(chain, {"pruning", "status", "--mode", "normal"});
    require(contains(pruningStatus, "Block body pruning: BLOCKED") &&
                contains(pruningStatus, "3.17"),
            "pruning status explains why block bodies stay");
    require(contains(run(chain, {"pruning", "run", "--mode", "normal",
                                 "--dry-run"}),
                     "Pruning: DRY_RUN"),
            "dry runs touch nothing");
    const std::string pruned = run(chain, {"pruning", "run", "--mode", "normal"});
    require(contains(pruned, "Pruning: APPLIED") || contains(pruned, "Pruning: NOOP"),
            "pruning runs with the safe engine");

    require(contains(run(chain, {"archive", "status"}), "Committed segments: 4"),
            "archive status reports sealed segments");
    require(contains(run(chain, {"archive", "segments"}), "heights 13-16"),
            "archive segments lists commitments");
    require(contains(run(chain, {"archive", "self-audit"}), "Self-audit PASSED"),
            "a node can challenge its own copy of history");
    require(contains(run(chain, {"storage", "status", "--json"}),
                     "\"selfAudit\":{\"challenges\":1,\"passed\":1"),
            "self-audit results are recorded");
    require(contains(run(chain, {"archive", "enable"}), "Archive mode enabled"),
            "archive mode can be enabled");

    // A second node verifies the first one's data as an untrusted peer.
    HistoryChainFixture verifier("cli-history-verifier");
    const std::string now =
        std::to_string(HistoryChainFixture::timestampFor(16) + 60);
    const std::string verified = run(
        verifier, {"checkpoint", "verify-bootstrap", "--source-dir",
                   chain.path().string(), "--trusted-checkpoint",
                   "8:" + id8.toHex(), "--timestamp", now});
    require(contains(verified, "Bootstrap verified") &&
                contains(verified, "Verified tip height: 16"),
            "bootstrap from a trusted checkpoint reaches the tip");
    require(contains(run(verifier,
                         {"checkpoint", "verify-bootstrap", "--source-dir",
                          chain.path().string(), "--trusted-checkpoint",
                          "8:" + std::string(64, 'f'), "--timestamp", now},
                         false),
                     "ANCHOR_MISMATCH"),
            "an unanchored checkpoint is rejected");

    require(verifier.height() == 0, "verification must remain read-only");
    const std::vector<std::string> install{
        "checkpoint", "install", "--source-dir", chain.path().string(),
        "--trusted-checkpoint", "8:" + id8.toHex(), "--timestamp", now};
    const auto body = nodo::node::FinalizedBlockStore::blockFilePath(chain.directory(), 8);
    const auto other = nodo::node::FinalizedBlockStore::blockFilePath(chain.directory(), 9);
    const auto held = body.string() + ".held";
    std::filesystem::rename(body, held);
    run(verifier, install, false);
    std::filesystem::rename(other, body);
    run(verifier, install, false);
    std::filesystem::rename(body, other);
    std::filesystem::rename(held, body);
    require(verifier.height() == 0, "missing or mismatched source header changed the target");
    require(contains(run(verifier, install), "at height 8") && verifier.height() == 8,
            "installation must publish only the independently selected base");
    require(contains(run(verifier, {"checkpoint", "status"}), "Latest checkpoint height: 8") &&
                contains(run(verifier, {"checkpoint", "show"}), id8.toHex()) &&
                contains(run(verifier, {"checkpoint", "list"}), id8.toHex()) &&
                contains(run(verifier, {"checkpoint", "verify"}), "Verified pinned checkpoint"),
            "checkpoint tools must see the pinned base outside the rolling archive");
    require(contains(run(verifier, {"checkpoint", "audit-suffix"}), "suffix audit passed"),
            "the CLI must explicitly scope the verified height range");
    run(verifier, {"chain", "audit"}, false);
    run(verifier, install, false);

    // The legacy commands still work through the safe engine.
    run(chain, {"node", "pruning-status"});
    std::cout << "Command line history tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Command line history tests failed: " << error.what() << "\n";
    return 1;
  }
}
