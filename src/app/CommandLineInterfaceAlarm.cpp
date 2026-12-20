#include "app/CommandLineInterface.hpp"

#include "node/CertifiedBlockAlarm.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/RuntimeStartupService.hpp"
#include "utils/JsonText.hpp"

#include <sstream>
#include <stdexcept>

namespace nodo::app {
namespace {

using node::CertifiedAlarmReport;
using node::CertifiedBlockAlarm;
using utils::jsonString;

CertifiedAlarmReport runAlarm(const CommandLineOptions &options,
                              const node::NodeDataDirectoryConfig &dir) {
  const auto manifest = node::NodeDataDirectory::loadManifest(dir);
  if (!manifest.loaded()) {
    // Preserve access to the evidence if the tip or schema also needs repair.
    // An uninitialized or mistyped directory must never report "clear".
    if (options.command == "alarm status" && CertifiedBlockAlarm::pending(dir)) {
      auto report = CertifiedBlockAlarm::inspect(dir);
      report.success = false;
      report.reason += " Cannot verify the installation. " + manifest.reason();
      return report;
    }
    throw std::runtime_error(manifest.reason());
  }
  const auto &network = manifest.manifest().networkName();
  if (options.networkProvided && options.networkName != network)
    throw std::runtime_error("The selected network differs from the installed network.");
  if (options.command == "alarm status") return CertifiedBlockAlarm::inspect(dir);

  const auto genesis = node::RuntimeStartupService::resolveAndVerify(network, dir.rootPath(), {});
  if (!genesis.found()) throw std::runtime_error(genesis.reason());
  const auto compatible = node::RuntimeStartupService::validateDataDirectoryCompatibility(
      manifest.manifest(), genesis.genesis());
  if (!compatible.valid()) throw std::runtime_error(compatible.reason());
  if (options.command == "alarm verify") return CertifiedBlockAlarm::verify(dir, genesis.genesis());

  return CertifiedBlockAlarm::reconcile(
      dir, genesis.genesis(), crypto::Hash256::parseHex(options.alarmId, "--alarm-id"));
}

std::string formatAlarm(const CertifiedAlarmReport &r, bool json) {
  const char *state = r.pending ? "PENDING" : !r.success ? "UNKNOWN" :
                      r.reconciled ? "RECONCILED" : "CLEAR";
  std::ostringstream out;
  if (json) {
    out << std::boolalpha << "{\"status\":" << jsonString(state)
        << ",\"success\":" << r.success << ",\"pending\":" << r.pending
        << ",\"verified\":" << r.verified << ",\"executable\":" << r.executable
        << ",\"reconciled\":" << r.reconciled << ",\"reason\":" << jsonString(r.reason)
        << ",\"category\":" << jsonString(r.category) << ",\"source\":" << jsonString(r.source)
        << ",\"stage\":" << jsonString(r.stage) << ",\"detail\":" << jsonString(r.detail);
    if (!r.alarmId.isZero()) {
      out << ",\"alarmId\":" << jsonString(r.alarmId.toHex())
          << ",\"height\":" << r.height << ",\"baseHeight\":" << r.baseHeight
          << ",\"genesisConfigId\":" << jsonString(r.genesisConfigId.toHex())
          << ",\"baseHash\":" << jsonString(r.baseHash.toHex())
          << ",\"baseStateRoot\":" << jsonString(r.baseStateRoot.toHex())
          << ",\"checkpointProofHash\":"
          << (r.checkpointProofHash.isZero() ? "null" : jsonString(r.checkpointProofHash.toHex()))
          << ",\"blockHash\":" << jsonString(r.blockHash.toHex())
          << ",\"parentHash\":" << jsonString(r.parentHash.toHex())
          << ",\"certificateHash\":" << jsonString(r.certificateHash.toHex())
          << ",\"validatorSetRoot\":" << jsonString(r.validatorSetRoot.toHex())
          << ",\"parentStateRoot\":" << jsonString(r.parentStateRoot.toHex())
          << ",\"stateRoot\":" << jsonString(r.stateRoot.toHex())
          << ",\"receiptsRoot\":" << jsonString(r.receiptsRoot.toHex())
          << ",\"localStateRoot\":" << (r.localStateRoot ? jsonString(r.localStateRoot->toHex()) : "null")
          << ",\"localReceiptsRoot\":" << (r.localReceiptsRoot ? jsonString(r.localReceiptsRoot->toHex()) : "null");
    }
    out << "}\n";
  } else {
    out << "Certified block alarm: " << state << "\n";
    if (r.pending) out << "Signing blocked. Preserve the directory and investigate offline.\n";
    if (!r.alarmId.isZero()) {
      out << "Alarm ID: " << r.alarmId.toHex() << "\n"
          << "Genesis ID: " << r.genesisConfigId.toHex() << "\n"
          << "Height: " << r.height << "\nBase height: " << r.baseHeight << "\n"
          << "Base hash: " << r.baseHash.toHex() << "\n"
          << "Base state root: " << r.baseStateRoot.toHex() << "\n"
          << "Checkpoint proof hash: "
          << (r.checkpointProofHash.isZero() ? "none" : r.checkpointProofHash.toHex()) << "\n"
          << "Block hash: " << r.blockHash.toHex() << "\n"
          << "Parent hash: " << r.parentHash.toHex() << "\n"
          << "QC hash: " << r.certificateHash.toHex() << "\n"
          << "Validator set root: " << r.validatorSetRoot.toHex() << "\n"
          << "Parent state root: " << r.parentStateRoot.toHex() << "\n"
          << "Certified state root: " << r.stateRoot.toHex() << "\n"
          << "Certified receipts root: " << r.receiptsRoot.toHex() << "\n"
          << "Local state root: " << (r.localStateRoot ? r.localStateRoot->toHex() : "unavailable") << "\n"
          << "Local receipts root: " << (r.localReceiptsRoot ? r.localReceiptsRoot->toHex() : "unavailable") << "\n";
    }
    // Escape terminal control sequences in any diagnostic derived from storage.
    if (!r.category.empty()) out << "Category: " << jsonString(r.category) << "\n";
    if (!r.source.empty()) out << "Source: " << jsonString(r.source) << "\n";
    if (!r.stage.empty()) out << "Stage: " << jsonString(r.stage) << "\n";
    if (!r.detail.empty()) out << "Detail: " << jsonString(r.detail) << "\n";
    if (!r.reason.empty()) out << "Reason: " << jsonString(r.reason) << "\n";
    if (r.verified)
      out << "Evidence verified. Local execution " << (r.executable ? "passed" : "failed") << ".\n";
  }
  return out.str();
}

} // namespace

CommandLineResult CommandLineInterface::executeAlarm(const CommandLineOptions &options) {
  const node::NodeDataDirectoryConfig directory(options.dataDirectory);
  CertifiedAlarmReport report;
  try {
    report = runAlarm(options, directory);
  } catch (const std::exception &error) {
    report.success = false;
    report.pending = CertifiedBlockAlarm::pending(directory);
    report.reason = error.what();
  }
  const auto message = formatAlarm(report, options.outputJson);
  return report.success ? CommandLineResult::success(message)
                        : CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED, message);
}

} // namespace nodo::app
