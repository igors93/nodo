#include "../common/HistoryChainFixture.hpp"
#include "../common/TestFramework.hpp"

#include "app/CommandLineInterface.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "storage/AtomicFile.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

using namespace nodo;
using Json = nlohmann::json;
using storage::AtomicFile;
using test::HistoryChainFixture;
using test::require;

std::string run(const HistoryChainFixture &fixture, std::vector<std::string> args,
                bool success = true) {
  args.insert(args.end(), {"--data-dir", fixture.path().string()});
  const auto result = fixture.cli(args);
  require(result.success() == success, args[0] + " failed expectation: " + result.message());
  return result.message();
}

void testAlarmCommands() {
  HistoryChainFixture fixture("alarm-cli");
  const auto directory = fixture.directory();
  const auto path = node::CertifiedBlockAlarm::path(directory);
  const auto clear = Json::parse(run(fixture, {"alarm", "status", "--json"}));
  require(clear.at("status") == "CLEAR" && !clear.contains("alarmId") &&
              clear.at("pending") == false && !std::filesystem::exists(path),
          "alarm status created a spurious incident");
  const auto invalid = [](const std::vector<std::string> &args) {
    const auto result = app::CommandLineInterface::execute(args);
    require(result.status() == app::CommandLineStatus::INVALID_ARGUMENTS,
            "unsafe arguments reached reconciliation");
  };
  const std::string wrongId(64, 'a');
  invalid({"alarm", "clear"});
  invalid({"alarm", "reconcile"});
  invalid({"alarm", "reconcile", "--alarm-id", std::string(64, 'A')});
  invalid({"alarm", "reconcile", "--alarm-id", wrongId, "--alarm-id", wrongId});
  invalid({"alarm", "reconcile", "--alarm-id", wrongId, "--dry-run"});
  invalid({"alarm", "status", "--alarm-id", wrongId});
  invalid({"alarm", "verify", "--data-dir", "first", "--data-dir", "second"});
  invalid({"alarm", "verify", "--data-dir", "--json"});
  invalid({"alarm", "reconcile", "--alarm-id", wrongId, "--validator-key", "unused"});
  run(fixture, {"alarm", "status", "--network", "testnet-candidate"}, false);
  const auto unknownDir = fixture.path() / "uninitialized";
  const auto unavailable = fixture.cli({"alarm", "status", "--data-dir", unknownDir.string(), "--json"});
  require(!unavailable.success() && Json::parse(unavailable.message()).at("status") != "CLEAR" &&
              !std::filesystem::exists(unknownDir),
          "missing directory was initialized or declared clear");

  fixture.produce(1);
  run(fixture, {"tx", "submit", "--timestamp", std::to_string(fixture.timestampFor(2) - 5)});
  AtomicFile::setFaultHookForTesting([](std::string_view step, const std::filesystem::path &) {
    if (step == "alarm.prepared") throw std::runtime_error("interrupted certified execution");
  });
  const auto interrupted = fixture.cli(
      {"block", "produce", "--data-dir", fixture.path().string(), "--peer-id", fixture.peerId(),
       "--endpoint", "127.0.0.1:9911", "--timestamp", std::to_string(fixture.timestampFor(2))});
  AtomicFile::setFaultHookForTesting(nullptr);
  require(!interrupted.success() && fixture.height() == 1 && std::filesystem::is_regular_file(path),
          "missing durable preparation at height 2: " + interrupted.message());
  const auto evidence = AtomicFile::readTextFile(path);
  const auto status = Json::parse(run(fixture, {"alarm", "status", "--json"}));
  const auto id = status.at("alarmId").get<std::string>();
  const auto base = fixture.artifact(1).block();
  require(status.at("status") == "PENDING" && status.at("pending") == true &&
              status.at("height") == 2 && status.at("baseHeight") == 1 &&
              status.at("genesisConfigId") == fixture.genesis().deterministicId().toHex() &&
              status.at("baseHash") == base.hash().toHex() &&
              status.at("baseStateRoot") == base.stateRoot()->toHex() &&
              status.at("checkpointProofHash").is_null() &&
              crypto::Hash256::isCanonicalHex(id) && !status.contains("blockBytes") &&
              !status.contains("certificateBytes") &&
              run(fixture, {"alarm", "status"}).find(id) != std::string::npos &&
              run(fixture, {"status"}).find("Signing blocked") != std::string::npos,
          "offline inspection omitted evidence or exposed raw data");
  require(run(fixture, {"diagnostics"}).find("nodo alarm status") != std::string::npos &&
              run(fixture, {"testnet", "readiness"}).find("certified_block_alarm") != std::string::npos,
          "operator readiness failed to signal a pending alarm");
  run(fixture, {"node", "reload"}, false);
  run(fixture, {"block", "produce"}, false);

  const auto verified = Json::parse(run(fixture, {"alarm", "verify", "--json"}));
  require(verified.at("verified") == true && verified.at("executable") == true &&
              verified.at("pending") == true && verified.at("reconciled") == false &&
              verified.at("alarmId") == id && verified.at("stateRoot") == status.at("stateRoot") &&
              verified.at("certificateHash") == status.at("certificateHash"),
          "verification must explain the incident without publishing the block");
  run(fixture, {"alarm", "reconcile", "--alarm-id", wrongId}, false);
  require(fixture.height() == 1 && AtomicFile::readTextFile(path) == evidence,
          "inspection or a mismatched approval consumed the evidence");

  AtomicFile::writeTextFile(path, evidence.substr(0, evidence.size() / 2));
  const auto unreadable = Json::parse(run(fixture, {"alarm", "status", "--json"}, false));
  require(unreadable.at("pending") == true && unreadable.at("success") == false,
          "unreadable alarm was reported as safe");
  run(fixture, {"alarm", "verify"}, false);
  run(fixture, {"alarm", "reconcile", "--alarm-id", id}, false);
  require(node::CertifiedBlockAlarm::pending(directory) && fixture.height() == 1,
          "malformed evidence allowed signing to resume");
  AtomicFile::writeTextFile(path, evidence);

  const auto resolved = Json::parse(run(fixture, {"alarm", "reconcile", "--alarm-id", id, "--json"}));
  const auto archive = path.parent_path() / ("certified_alarm." + id + ".resolved");
  require(resolved.at("status") == "RECONCILED" && resolved.at("reconciled") == true &&
              !node::CertifiedBlockAlarm::pending(directory) && fixture.height() == 2 &&
              status.at("blockHash") == fixture.artifact(2).block().hash().toHex() &&
              AtomicFile::readTextFile(archive) == evidence,
          "reconciliation did not archive the original evidence and commit the approved block");
  run(fixture, {"node", "reload"});
  run(fixture, {"chain", "audit"});
  require(Json::parse(run(fixture, {"alarm", "status", "--json"})).at("pending") == false,
          "restart resurrected a resolved incident");
  fixture.produce(1);
  require(fixture.height() == 3, "consensus failed to advance after reconciliation");
}

} // namespace

int main() {
  try {
    testAlarmCommands();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Alarm CLI tests failed: " << error.what() << '\n';
    return 1;
  }
}
