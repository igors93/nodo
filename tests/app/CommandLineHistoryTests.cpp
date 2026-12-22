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

    require(contains(run(chain, {"pruning", "run", "--retain-blocks", "20",
                                "--retain-snapshots", "3"}), "Mode: NORMAL") &&
                contains(run(chain, {"pruning", "status"}), "Mode: NORMAL"),
            "omitted mode preserves the active policy");
    const auto status = run(chain, {"storage", "status", "--json"});
    require(contains(status, "\"mode\":\"NORMAL\"") &&
                contains(status, "\"prunedHeight\":0") &&
                contains(status, "\"firstRetainedHeight\":0") &&
                contains(status, "\"retentionBlocks\":20") &&
                contains(status, "\"bodyDeletionBlocked\":true"),
            "physical history must be reported separately from the RPC window");
    require(contains(run(chain, {"archive", "enable", "--dry-run"}), "DRY_RUN") &&
                contains(run(chain, {"pruning", "status"}), "Mode: NORMAL"),
            "dry run must not commit archive mode");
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
    run(verifier, {"pruning", "run", "--mode", "normal"});
    const std::vector<std::string> install{
        "checkpoint", "install", "--source-dir", chain.path().string(),
        "--trusted-checkpoint", "8:" + id8.toHex(), "--timestamp", now};
    {
      HistoryChainFixture batch("cli-install-batch");
      auto request = install;
      request.insert(request.end(), {"--height", "13"});
      run(batch, request, false);
      request.back() = "7";
      run(batch, request, false);
      require(batch.height() == 0, "invalid installation range changed the manifest");
      request.back() = "12";
      require(contains(run(batch, request), "Finalized tip height: 12") && batch.height() == 12,
              "installation must atomically include exactly four requested successors");
      run(batch, {"node", "reload", "--network", "localnet"});
      run(batch, {"checkpoint", "audit-suffix"});
      batch.produce(1);
      require(batch.height() == 13, "production after batch installation failed");
      batch.produce(3);
      const auto segments = run(batch, {"archive", "segments", "--json"});
      require(contains(segments, "\"segment\":2,\"firstHeight\":9") &&
                  contains(segments, "\"segment\":3,\"firstHeight\":13") &&
                  !contains(segments, "\"segment\":0") &&
                  contains(run(batch, {"archive", "self-audit"}), "Segment 3 (heights 13-16") &&
                  contains(run(batch, {"archive", "self-audit", "--segment", "1"}, false),
                           "outside the locally committed archive range"),
              "Local archival commands must use the authenticated suffix and its real indices");
      const auto activation = nodo::node::FinalizedBlockStore::blockFilePath(batch.directory(), 11);
      const auto saved = activation.string() + ".held";
      std::filesystem::rename(activation, saved);
      const auto failed = run(batch, {"archive", "self-audit"}, false);
      std::filesystem::rename(saved, activation);
      require(contains(failed, "activation block is unavailable"),
              "A missing activation block must not be replaced by the challenge seed");
    }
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
    const auto pinned = run(verifier, {"storage", "status", "--json"});
    require(contains(pinned, "\"mode\":\"NORMAL\"") &&
                contains(pinned, "\"firstRetainedHeight\":9"),
            "a preselected policy must keep the installed proof separate from bodies");
    run(verifier, {"node", "reload", "--network", "localnet"});
    run(verifier, {"pruning", "run", "--mode", "normal"});
    require(contains(run(verifier, {"checkpoint", "status"}), "Latest checkpoint height: 8") &&
                contains(run(verifier, {"checkpoint", "show"}), id8.toHex()) &&
                contains(run(verifier, {"checkpoint", "list"}), id8.toHex()) &&
                contains(run(verifier, {"checkpoint", "verify"}), "Verified pinned checkpoint"),
            "checkpoint tools must see the pinned base outside the rolling archive");
    require(contains(run(verifier, {"checkpoint", "audit-suffix"}), "suffix audit passed"),
            "the CLI must explicitly scope the verified height range");
    run(verifier, {"chain", "audit"}, false);
    run(verifier, install, false);

    chain.produce(8);
    run(chain, {"pruning", "run", "--mode", "normal"});
    const auto verifiedHistory = run(chain, {"checkpoint", "verify"});
    require(contains(verifiedHistory, "Checkpoint 8: VERIFIED_BY_REPLAY (snapshot PRUNED)") &&
                contains(verifiedHistory, "Checkpoint 24: ACCEPTED") &&
                !std::filesystem::exists(store.snapshotPath(8)),
            "checkpoint verification must audit pruned history without restoring it");

    // The legacy commands still work through the safe engine.
    run(chain, {"node", "pruning-status"});
    std::cout << "Command line history tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Command line history tests failed: " << error.what() << "\n";
    return 1;
  }
}
