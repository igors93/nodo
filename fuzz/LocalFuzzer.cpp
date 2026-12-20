#include "FuzzSupport.hpp"
#include "LocalFixtures.hpp"

#include "app/CommandLineInterface.hpp"
#include "app/CommandLineSecretInput.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "consensus/ConsensusRoundManager.hpp"
#include "core/State.hpp"
#include "crypto/Address.hpp"
#include "crypto/KeyEncryptionService.hpp"
#include "crypto/KeyStore.hpp"
#include "mempool/Mempool.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FastSyncSnapshotStore.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedTreasurySectionCodec.hpp"
#include "node/GovernanceLifecycleCodec.hpp"
#include "node/NodePruningConfig.hpp"
#include "node/NodePruningManifest.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RpcTransactionSubmission.hpp"
#include "node/RuntimeSafetyStateStore.hpp"
#include "node/StateSnapshotStore.hpp"
#include "node/TcpTestnetNodeRuntime.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/StorageStatus.hpp"
#include "storage/AccountStateSnapshotStore.hpp"

#include <sstream>
#include <string_view>

namespace {
using namespace nodo;

// One fresh input file, at a fixed path, for each call. The mempool and
// decoded state are never reused across fuzz iterations.
void checkFile(unsigned selector, const std::string &text) {
  static const fuzz::LocalFiles files;
  const auto &root = files.directory.rootPath();
  const auto path = root / "input.nodo";
  switch (selector) {
  case 19:
    files.replace(crypto::KeyStore::keyFilePath(root, "fuzz"), text);
    fuzz::decode("KeyStore::loadKey", [&] {
      // Validate the envelope, including its KDF bounds, without decrypting.
      return crypto::KeyStore::loadKey(root, "fuzz", {}, true).loaded();
    });
    break;
  case 20:
    files.replace(path, text);
    fuzz::decode("RuntimeSafetyStateStore::read", [&] {
      return node::RuntimeSafetyStateStore::read(path).isLoaded();
    });
    break;
  case 21: {
    const storage::AccountStateSnapshotStore snapshots(root);
    files.replace(snapshots.snapshotPath(), text);
    fuzz::decode("AccountStateSnapshotStore::load",
                 [&] { return snapshots.load(); });
    break;
  }
  case 22:
    files.replace(path, text);
    fuzz::decode("StateSnapshotStore::load",
                 [&] { return node::StateSnapshotStore(path).load(1); });
    break;
  case 23:
    files.replace(path, text);
    fuzz::decode("ConsensusRecoveryStore::load",
                 [&] { return consensus::ConsensusRecoveryStore::load(path); });
    break;
  case 24:
    files.replace(node::PersistentMempoolStore::transactionFilePath(
                      files.directory, files.pending.id()), text);
    fuzz::decode("PersistentMempoolStore::loadIntoMempool", [&] {
      mempool::Mempool pool;
      const node::TransactionAdmissionContext admission(
          files.runtime.cachedAccountStateAtTip(0), files.runtime);
      const auto result = node::PersistentMempoolStore::loadIntoMempool(
          files.directory, pool, crypto::CryptoPolicy::developmentPolicy(),
          crypto::SecurityContext::USER_TRANSACTION, crypto::Ed25519SignatureProvider{}, admission);
      return result.loaded() && result.loadedTransactionCount() == 1;
    });
    break;
  case 25: {
    const node::FastSyncSnapshotStore snapshots(root);
    files.replace(snapshots.snapshotPath(fuzz::kFastSnapshotHeight), text);
    fuzz::decode("FastSyncSnapshotStore::load", [&] {
      return snapshots.load(fuzz::kFastSnapshotHeight);
    });
    break;
  }
  case 26: {
    const node::FastSyncSnapshotStore snapshots(root);
    files.replace(snapshots.latestPointerPath(), text);
    fuzz::decode("FastSyncSnapshotStore::latestHeight", [&] {
      return snapshots.latestHeight() != 0;
    });
    break;
  }
  }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  const auto input = fuzz::select(data, size, 30);
  if (!input || input->size > (1U << 20U) + 1) {
    return 0;
  }

  const auto text = input->text();
  switch (input->selector) {
  case 0:
    fuzz::decode("NodeRuntimeManifest::fromFileContents", [&] {
      return node::NodeRuntimeManifest::fromFileContents(text);
    });
    break;
  case 1:
    fuzz::decode("StorageSchemaVersion::fromFileContents", [&] {
      return storage::StorageSchemaVersion::fromFileContents(text);
    });
    break;
  case 2:
    fuzz::decode("NodePruningConfig::deserialize", [&] {
      return node::NodePruningConfig::deserialize(text).isValid();
    });
    break;
  case 3:
    fuzz::decode("NodePruningManifest::fromFileContents", [&] {
      return node::NodePruningManifest::fromFileContents(text);
    });
    break;
  case 4:
    fuzz::decode("PruningManifestV2::fromFileContents", [&] {
      return node::PruningManifestV2::fromFileContents(text);
    });
    break;
  case 5:
    fuzz::decode("ArchivalSelfAuditCounters::fromFileContents", [&] {
      return node::ArchivalSelfAuditCounters::fromFileContents(text);
    });
    break;
  case 6:
    fuzz::decode("PersistentSyncCheckpoint::deserialize", [&] {
      return node::PersistentSyncCheckpoint::deserialize(text);
    });
    break;
  case 7:
    fuzz::decode("TcpTestnetPeerFileEntry::parseLine", [&] {
      return node::TcpTestnetPeerFileEntry::parseLine(text);
    });
    break;
  case 8:
    fuzz::decode("ConsensusRoundState::deserialize", [&] {
      return consensus::ConsensusRoundState::deserialize(text);
    });
    break;
  case 9:
    fuzz::canonical("State::deserialize", text,
                    [&] { return core::State::deserialize(text); },
                    [](const auto &state) { return state.serialize(); });
    break;
  case 10:
    fuzz::decode("FinalizedBlockArtifactCodec::decodeBlockFileContents", [&] {
      return node::FinalizedBlockArtifactCodec::decodeBlockFileContents(text);
    });
    break;
  case 11:
    fuzz::decode("FinalizedTreasurySectionCodec::decode", [&] {
      return node::FinalizedTreasurySectionCodec::decode(text);
    });
    break;
  case 12:
    fuzz::decode("GovernanceLifecycleCodec::decode", [&] {
      return node::GovernanceLifecycleCodec::decode(text);
    });
    break;
  case 13:
    fuzz::decode("EpochMonetaryReportStore::decode", [&] {
      return node::EpochMonetaryReportStore::decode(text, fuzz::reportPolicy());
    });
    break;
  case 14:
    fuzz::decode("EpochTreasuryReportStore::decode", [&] {
      return node::EpochTreasuryReportStore::decode(text);
    });
    break;
  case 15:
    fuzz::decode("CommandLineInterface::parse", [&] {
      // One argv entry per line. Parse only, never dispatch the command.
      std::istringstream lines(text);
      std::vector<std::string> args;
      std::string argument;
      while (args.size() < 256 && std::getline(lines, argument)) {
        args.push_back(argument);
      }
      return app::CommandLineInterface::parse(args);
    });
    break;
  case 16:
    fuzz::decode("Address::fromString", [&] {
      return crypto::Address::fromString(text).isValid();
    });
    break;
  case 17:
    fuzz::canonical("Hash256::parseHex", text,
                    [&] { return crypto::Hash256::parseHex(text, "hash"); },
                    [](const auto &hash) { return hash.toHex(); });
    break;
  case 18:
    fuzz::decode("HistoryStore::parseNumberedFileName", [&] {
      return node::HistoryStore::parseNumberedFileName(text, ".snapshot");
    });
    break;
  case 27:
    fuzz::decode("KeyEncryptionService::isWellFormedEnvelope", [&] {
      return crypto::KeyEncryptionService::isWellFormedEnvelope(text);
    });
    break;
  case 28: {
    std::istringstream stream(text);
    const auto first = fuzz::decode("readSecretLine",
                                    [&] { return app::readSecretLine(stream); });
    fuzz::require(first && first->view() == std::string_view(text).substr(
                                               0, text.find('\n')),
                  "readSecretLine", "wrong line returned");
    break;
  }
  case 29:
    fuzz::decode("parseSignedTransactionSubmission", [&] {
      return node::parseSignedTransactionSubmission(text);
    });
    break;
  default:
    checkFile(input->selector, text);
    break;
  }
  return 0;
}
