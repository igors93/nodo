#include "../../common/HistoryChainFixture.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ChainAuditor.hpp"
#include "node/MonetaryFirewall.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/consensus/DurableVote.hpp"
#include "node/history/HistoryStore.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"

#include <cstdlib>
#include <iostream>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace nodo;
using namespace nodo::node;
using test::HistoryChainFixture;
using test::require;
namespace fs = std::filesystem;
using Atomic = storage::AtomicFile;

constexpr std::uint64_t baseHeight = 8;
constexpr std::uint64_t tipHeight = 10;
const auto genesis = HistoryChainFixture::genesis();
const p2p::PeerInfo peer(HistoryChainFixture::peerId(), "127.0.0.1:9911",
                         genesis.networkParameters().protocolVersion(), 0,
                         HistoryChainFixture::kBaseTimestamp);
const NodeRuntimeConfig configForInstall(genesis, peer, genesis.networkParameters().maxPeerCount());

struct Package {
  FinalizedStateCheckpoint checkpoint;
  std::vector<unsigned char> snapshot;
  TrustedCheckpointAnchor anchor;
  std::vector<BootstrapFinalizedBlock> suffix;

  explicit Package(const NodeDataDirectoryConfig &source) {
    const HistoryStore history(source);
    checkpoint = history.loadCheckpoint(baseHeight).value();
    snapshot = history.loadSnapshotBytes(
        baseHeight, config::HistoryParameters::developmentLocal().maxSnapshotBytes()).value();
    anchor = {baseHeight, checkpoint.checkpointId()};
    for (auto h = baseHeight + 1; h <= tipHeight; ++h) {
      const auto item = FinalizedBlockArtifactCodec::readBlockArtifactFile(
          FinalizedBlockStore::blockFilePath(source, h));
      suffix.push_back({item.block(), item.finalizedRecord()});
    }
  }

  void install(const NodeDataDirectoryConfig &target) const {
    (void)AuthenticatedReplayBase::install(
        target, configForInstall, anchor, checkpoint, snapshot,
        HistoryChainFixture::timestampFor(tipHeight) + 1, checkpoint.fields().blockHeader.value(), suffix);
  }
};

#ifdef _WIN32
constexpr int interrupted = 94;
constexpr wchar_t childCommand[] = L"CheckpointCrashProbe node_history_CheckpointInstallCrashTests";
#endif

std::string killAt;
unsigned int stagedBodies = 0;

int runCrashProbe() {
  const auto cwd = fs::current_path();
  const NodeDataDirectoryConfig source(cwd.parent_path() / Atomic::readTextFile(cwd / "install.source"));
  const Package package(source);
  killAt = Atomic::readTextFile(cwd / "install.step");
  Atomic::setFaultHookForTesting([](std::string_view event, const fs::path &path) {
    std::string step(event);
    if (event == "bootstrap.body") step += "." + std::to_string(baseHeight + ++stagedBodies);
    if (event == "atomic.rename" || event == "atomic.sync-parent")
      step += "." + path.filename().string();
    if (step != killAt) return;
#ifdef _WIN32
    if (!::TerminateProcess(::GetCurrentProcess(), interrupted)) std::_Exit(2);
#else
    ::kill(::getpid(), SIGKILL);
#endif
    std::_Exit(3);
  });
  package.install(NodeDataDirectoryConfig(cwd));
  return 1;
}

void interruptInstallation(const std::filesystem::path &cwd) {
#ifdef _WIN32
  std::wstring exe(32768, L'\0');
  const auto length = ::GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  require(length && length < exe.size(), "Cannot locate installation test executable");
  exe.resize(length);
  std::wstring command(childCommand);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, cwd.c_str(), &startup, &process),
          "Cannot launch installation crash probe");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == interrupted, "Installation did not reach the requested interruption");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot fork installation crash probe");
  if (!pid) {
    ::alarm(30);
    try {
      std::filesystem::current_path(cwd);
      std::_Exit(runCrashProbe());
    } catch (...) {
      std::_Exit(1);
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) require(errno == EINTR, "waitpid failed");
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "Installation probe was not killed");
#endif
}

RuntimeStateLoadResult reload(const NodeDataDirectoryConfig &directory, bool full) {
  auto loaded = RuntimeStateLoader::loadFromDataDirectory(
      directory, genesis, peer, full, RuntimeStorageCacheConfig{1, 1, 1, 1, 1, 1});
  require(loaded.loaded(), "Checkpoint reload failed. " + loaded.reason());
  return loaded;
}

void verifyUnsignedRound(const NodeRuntime &runtime, const NodeDataDirectoryConfig &directory) {
  std::optional<consensus::ConsensusRecoveryStore::VoteIntent> intent;
  const auto saved = consensus::ConsensusRecoveryStore::load(directory.consensusRecoveryPath(), &intent);
  const auto &round = runtime.consensusRoundManager().currentState();
  require(saved && !intent && saved->serialize() == round.serialize() &&
              round.height() == runtime.blockchain().tipHeight() + 1 &&
              !round.persistedPrevote() && !round.persistedPrecommit() &&
              !round.votedPrevote() && !round.votedPrecommit() && !round.lockedBlockHash(),
          "Importing certified blocks created local votes or a signing reservation.");
}

void verifyPublished(const NodeDataDirectoryConfig &directory, const Package &package,
                     const NodeRuntime &oldRuntime, bool full) {
  const auto loaded = reload(directory, full);
  const auto &runtime = loaded.runtime();
  const auto &chain = runtime.blockchain();
  const auto &manifest = loaded.manifest();
  const auto &tip = package.suffix.back().block;
  require(chain.baseHeight() == baseHeight && chain.tipHeight() == tipHeight &&
              chain.size() == package.suffix.size() && chain.replayBase() &&
              !chain.blockByHeight(baseHeight) && !chain.blockByHeight(0) &&
              chain.tipHash() == tip.hash() && chain.tipStateRoot() == tip.stateRoot() &&
              manifest.latestStateRoot() == tip.stateRoot() && manifest.latestBlockHash() == tip.hash() &&
              manifest.checkpointHeight() == baseHeight &&
              manifest.checkpointId() == package.anchor.checkpointId &&
              manifest.checkpointProofHash() == crypto::sha256(package.checkpoint.encode()) &&
              chain.checkpointHeader()->quorumCertificate().encode() ==
                  package.checkpoint.quorumCertificate().encode(),
          "Reload mixed checkpoint generations or lost the exact checkpoint proof.");
  const auto store = runtime.persistentChainStore();
  require(store && store->storedBlockCount() == package.suffix.size() &&
              store->storedFinalizationRecordCount() == package.suffix.size() &&
              store->verifyLookupIndexes() && !store->hasFinalizationRecord(baseHeight) &&
              !fs::exists(FinalizedBlockStore::blockFilePath(directory, baseHeight)),
          "The published store does not contain the exact bounded suffix.");
  for (const auto &item : package.suffix) {
    const auto h = item.block.index();
    const auto record = store->loadFinalizationRecord(h);
    const auto found = chain.blockByHash(item.block.hash());
    const auto file = FinalizedBlockArtifactCodec::readBlockArtifactFile(
        FinalizedBlockStore::blockFilePath(directory, h));
    require(record && record->encode() == item.finalizedRecord.encode() &&
                file.finalizedRecord().encode() == item.finalizedRecord.encode() &&
                found && found->encode() == item.block.encode() && file.block().encode() == item.block.encode(),
            "A suffix body, index or finality certificate changed across publication.");
  }
  const auto &genesis = runtime.config().genesisConfig();
  const auto policy = economics::MonetaryPolicy::localnetDefault(
      genesis.networkParameters().chainId(), MonetaryFirewall::genesisSupply(genesis));
  const auto money = EpochMonetaryReportStore::decode(
      Atomic::readTextFile(directory.epochMonetaryReportPath()), policy);
  const auto treasury = EpochTreasuryReportStore::decode(
      Atomic::readTextFile(directory.epochTreasuryReportPath()));
  require(money.isValid() && money.startBlock() == baseHeight + 1 && money.endBlock() == tipHeight &&
              money.endingSupply() == runtime.supplyState().latestSupply() && treasury.epoch() == 0,
          "The new manifest omitted the finalized accounting projection.");
  const auto audit = ChainAuditor::auditCheckpointSuffix(loaded);
  require(audit.passed(), audit.reason());
  verifyUnsignedRound(runtime, directory);
  const storage::HistoryWriteLock lock(directory.rootPath());
  consensus::requirePublishedTip(runtime, directory);
  bool staleRejected = false;
  try {
    consensus::requirePublishedTip(oldRuntime, directory);
  } catch (const std::exception &) {
    staleRejected = true;
  }
  require(staleRejected, "A pre-installation runtime remained eligible to sign.");
}

void testPublication(const HistoryChainFixture &source, const Package &package,
                     const std::string &step, int index) {
  HistoryChainFixture target("install-crash-" + std::to_string(index));
  const auto directory = target.directory();
  const auto old = reload(directory, false);
  const auto previous = Atomic::readTextFile(directory.manifestPath());
  Atomic::writeTextFile(target.path() / "install.source", source.path().filename().string());
  Atomic::writeTextFile(target.path() / "install.step", step);
  interruptInstallation(target.path());

  // Only the manifest can switch the active generation. The first reader
  // after process death must see either all of the suffix or none of it.
  if (step != "bootstrap.after-manifest") {
    require(Atomic::readTextFile(directory.manifestPath()) == previous,
            "Interrupted installation changed genesis at " + step);
    const auto before = reload(directory, false);
    const auto &chain = before.runtime().blockchain();
    require(!chain.hasSnapshotBase() && !before.manifest().checkpointHeight() &&
                !chain.tipHeight() && chain.tipHash() == old.runtime().blockchain().tipHash() &&
                !chain.blockByHeight(9) && !chain.blockByHeight(10) &&
                !fs::exists(FinalizedBlockStore::blockFilePath(directory, 9)) &&
                !fs::exists(FinalizedBlockStore::blockFilePath(directory, 10)),
            "Staging exposed bodies, votes or an uncommitted pin at " + step);
    require(!fs::exists(directory.epochMonetaryReportPath()) &&
                !fs::exists(directory.epochTreasuryReportPath()),
            "An unpublished accounting projection escaped into genesis.");
    verifyUnsignedRound(before.runtime(), directory);
    {
      const storage::HistoryWriteLock lock(directory.rootPath());
      consensus::requirePublishedTip(before.runtime(), directory);
    }
    if (step == "atomic.rename.8.checkpoint" || step == "atomic.rename.8.snapshot" ||
        step == "atomic.rename.header.nodo") {
      // The first process died with the name visible but its parent still
      // unsynced. Require a second process to reach that exact barrier
      // before it can switch the runtime to the recovered generation.
      const auto name = step.substr(std::string_view("atomic.rename.").size());
      Atomic::writeTextFile(target.path() / "install.step", "atomic.sync-parent." + name);
      interruptInstallation(target.path());
      require(Atomic::readTextFile(directory.manifestPath()) == previous &&
                  !reload(directory, false).runtime().blockchain().hasSnapshotBase(),
              "A retry published the checkpoint before syncing " + name);
    }
    package.install(directory);
  }
  verifyPublished(directory, package, old.runtime(), false);
  const auto published = Atomic::readTextFile(directory.manifestPath());
  bool rejected = false;
  try {
    package.install(directory);
  } catch (const std::exception &) {
    rejected = true;
  }
  require(rejected && Atomic::readTextFile(directory.manifestPath()) == published,
          "A retry replaced a published installation at " + step);
  verifyPublished(directory, package, old.runtime(), true);
}
} // namespace

int main() {
  try {
#ifdef _WIN32
    if (std::wstring_view(::GetCommandLineW()) == childCommand) return runCrashProbe();
#endif
    HistoryChainFixture source("install-crash-source");
    source.produce(tipHeight);
    const Package package(source.directory());
    int index = 0;
    for (const auto *step : {"atomic.sync-parent.checkpoints", "atomic.rename.8.checkpoint",
                             "atomic.rename.8.snapshot", "atomic.rename.header.nodo",
                             "bootstrap.checkpoint", "bootstrap.snapshot", "bootstrap.header",
                             "bootstrap.body.9", "bootstrap.body.10", "bootstrap.store",
                             "atomic.rename.epoch_monetary_report.nodo",
                             "atomic.rename.epoch_treasury_report.nodo", "atomic.rename.epoch_reports.cursor",
                             "bootstrap.before-manifest", "bootstrap.after-manifest"}) {
      testPublication(source, package, step, ++index);
    }
    std::cout << "Verified " << index << " interrupted checkpoint installations.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Checkpoint installation crash test failed. " << error.what() << '\n';
    return 1;
  }
}
