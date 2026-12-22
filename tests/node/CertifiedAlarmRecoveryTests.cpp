#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "core/DomainTree.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/consensus/DurableVote.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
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
using storage::AtomicFile;
using test::require;
using Alarm = CertifiedBlockAlarm;
using Dir = NodeDataDirectoryConfig;
namespace fs = std::filesystem;
constexpr std::int64_t start = 1910000000;

struct Scratch {
  const fs::path root = fs::temp_directory_path() /
      ("nodo-alarm-probe-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  const Dir dir{root};
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

struct Fixture {
  const crypto::KeyPair validator =
      crypto::KeyPair::createDeterministicBls12381KeyPair("alarm-operator");
  const crypto::KeyPair user = test::consensusTestUserKey("alarm-user");
  const config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), start,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(user)}, "alarm-genesis"};
  const p2p::PeerInfo peer{"alarm-peer", "127.0.0.1:29875",
                           genesis.networkParameters().protocolVersion(), 0, start};
  const crypto::Bls12381SignatureProvider provider;

  void init(const Dir &dir) const {
    const auto result = NodeDataDirectory::initialize(dir, genesis, peer, start);
    require(result.initialized(), result.reason());
  }
  NodeRuntime load(const Dir &dir) const {
    const auto result = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer);
    require(result.loaded(), result.reason());
    return result.runtime();
  }
  RuntimeBlockPipelineResult candidate() const {
    auto source = NodeRuntimeFactory::startFromGenesis({genesis, peer, 16}).runtime();
    test::admitConsensusTestTransfer(source, user, 1, start + 9);
    auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        source, {1, 1, 1, start + 10}, crypto::Signer(validator, provider));
    require(result.finalized(), result.reason());
    return result;
  }
  RuntimeBlockPipelineResult submit(NodeRuntime &runtime, const Dir *dir, bool divergent) const {
    const auto valid = candidate();
    const auto &original = valid.block();
    if (!divergent)
      return RuntimeBlockPipeline::commitCertifiedBlock(
          runtime, original, valid.certificate(), start + 12, dir);
    const core::Block bad(1, original.previousHash(), original.records(), original.timestamp(),
                          crypto::sha256("wrong-state"), original.receiptsRoot(), original.resources());
    const auto vote = crypto::Signer(validator, provider).signValidatorVote(
        1, bad.hash(), bad.previousHash(), 1, consensus::ValidatorVoteDecision::PRECOMMIT, start + 11);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        1, bad.hash(), bad.previousHash(), 1, {vote}, runtime.validatorSetHistory().setAt(1),
        crypto::CryptoPolicy::developmentPolicy(), provider);
    require(qc.certified(), qc.reason());
    return RuntimeBlockPipeline::commitCertifiedBlock(runtime, bad, qc.certificate(), start + 12, dir);
  }
};

void checkBlocked(const Fixture &f, const Dir &dir) {
  for (const bool full : {false, true}) {
    const auto reload = RuntimeStateLoader::loadFromDataDirectory(dir, f.genesis, f.peer, full);
    require(!reload.loaded() && reload.reason().find("Signing blocked") != std::string::npos,
            "restart ignored certified alarm: " + reload.reason());
  }
}

void rejection() {
  const Fixture f;
  const Scratch scratch;
  const auto &dir = scratch.dir;
  f.init(dir);
  auto runtime = f.load(dir);
  auto stale = runtime;
  const auto before = AtomicFile::readTextFile(dir.manifestPath());
  const auto valid = f.candidate();
  const auto rejected = f.submit(runtime, nullptr, true); // infer the active disk store
  const auto report = Alarm::inspect(dir);
  require(!rejected.finalized() && rejected.recoveryRequired() && runtime.isHalted() &&
              report.success && report.pending && report.height == 1 &&
              report.category == "EXECUTION_DIVERGENCE" && report.stage == "STATE_TRANSITION" &&
              report.localStateRoot == valid.block().stateRoot() &&
              report.localReceiptsRoot == valid.block().receiptsRoot() &&
              report.stateRoot == crypto::sha256("wrong-state") &&
              report.detail.find("State root mismatch") != std::string::npos &&
              report.blockHash == core::Block::decode(report.blockBytes).hash() &&
              report.certificateHash == consensus::QuorumCertificate::decode(
                  report.certificateBytes).certificateHash(),
          "state divergence was not preserved: " + report.reason + " / " + rejected.reason());
  const auto active = Alarm::path(dir);
  const auto bytes = AtomicFile::readTextFile(active);
  require(AtomicFile::removeDurable(active) &&
              Alarm::inspect(dir).alarmId == report.alarmId, "loss of primary lost the incident");
  checkBlocked(f, dir);
  AtomicFile::writeTextFile(active, bytes);
  {
    const storage::HistoryWriteLock lock(dir.rootPath());
    bool refused = false;
    try {
      consensus::requirePublishedTip(stale, dir);
    } catch (const std::exception &) {
      refused = true;
    }
    require(refused, "stale runtime could still sign");
  }
  const auto retry = f.submit(stale, &dir, false);
  require(!retry.finalized() && retry.recoveryRequired() && stale.isHalted(),
          "stale writer replaced the disputed block");
  auto resolved = Alarm::reconcile(dir, f.genesis, report.alarmId);
  require(!resolved.success && resolved.verified && !resolved.executable && resolved.pending &&
              !resolved.reconciled && AtomicFile::readTextFile(active) == bytes &&
              AtomicFile::readTextFile(dir.manifestPath()) == before &&
              !fs::exists(FinalizedBlockStore::blockFilePath(dir, 1)),
          "an unreproducible block was cleared or published: " + resolved.reason);
  auto corrupt = bytes;
  corrupt.back() ^= 1;
  AtomicFile::writeTextFile(active, corrupt);
  require(!Alarm::verify(dir, f.genesis).success && !Alarm::inspect(dir).success,
          "conflicting evidence was automatically trusted");
  checkBlocked(f, dir);

  // A valid checksum on both copies cannot substitute for rechecking
  // the historical QC. Use a signature for a different block at height one.
  auto altered = bytes.substr(0, bytes.size() - crypto::Hash256::SIZE);
  const auto offset = altered.find(report.certificateBytes);
  require(offset != std::string::npos, "Missing certificate in evidence");
  constexpr std::size_t signatureSize = 96;
  const auto other = valid.certificate().encode();
  altered.replace(offset + report.certificateBytes.size() - signatureSize, signatureSize,
                  other, other.size() - signatureSize, signatureSize);
  const auto alteredId = crypto::taggedHash("NODE/CERTIFIED-EXECUTION/V1", altered);
  altered += alteredId.toBytes();
  AtomicFile::writeTextFile(active, altered);
  AtomicFile::writeTextFile(dir.runtimeDirectoryPath() / "certified_alarm.guard", altered);
  require(Alarm::inspect(dir).alarmId == alteredId, "Altered fixture failed structural checks");
  const auto invalid = Alarm::reconcile(dir, f.genesis, alteredId);
  require(!invalid.success && !invalid.verified && invalid.pending &&
              invalid.reason.find("does not authenticate") != std::string::npos &&
              AtomicFile::readTextFile(dir.manifestPath()) == before,
          "Unverified QC was admitted despite an invalid signature: " + invalid.reason);
  checkBlocked(f, dir);
}

void stagedSigningRespectsDurableVotes() {
  const Fixture f;
  const crypto::Signer signer(f.validator, f.provider);
  const auto valid = f.candidate();
  for (const bool completed : {false, true}) {
    const Scratch scratch;
    const auto &dir = scratch.dir;
    f.init(dir);
    auto runtime = f.load(dir);
    test::admitConsensusTestTransfer(runtime, f.user, 1, start + 9);
    const auto path = dir.consensusRecoveryPath();
    if (completed) {
      (void)consensus::signLocalFinalityVote(runtime, dir, valid.block(), start + 11, signer);
    } else {
      require(consensus::ConsensusRecoveryStore::reserve(
                  path, runtime.consensusRoundManager().currentState(),
                  {crypto::sha256("pending-vote"), start + 11}),
              "Failed to persist a test vote intent");
    }
    const auto original = AtomicFile::readTextFile(path);
    // A batch caller omits the directory to delay publication. It must
    // still see the reservation belonging to the attached history.
    const auto conflict = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {1, 1, 1, start + 20}, signer);
    require(conflict.status() == RuntimeBlockPipelineStatus::VOTE_BUILD_FAILED &&
                runtime.blockchain().tipHeight() == 0 && !Alarm::pending(dir) &&
                AtomicFile::readTextFile(path) == original,
            "Staging bypassed durable vote slots: " + conflict.reason());
    if (completed) {
      const auto retry = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
          runtime, {1, 1, 1, start + 10}, signer, &dir);
      require(retry.finalized() && retry.certificate().encode() == valid.certificate().encode() &&
                  f.load(dir).blockchain().tipHash() == valid.block().hash(),
              "Explicit retry failed to reuse the durable vote: " + retry.reason());
    }
  }
}

void localStorageFailure() {
  const Fixture f;
  const Scratch scratch;
  const auto &dir = scratch.dir;
  f.init(dir);
  auto runtime = f.load(dir);
  AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &file) {
    if (event == "atomic.remove" && file.filename() == "certified_alarm.nodo")
      throw std::runtime_error("injected retirement failure");
  });
  const auto result = f.submit(runtime, &dir, false);
  AtomicFile::setFaultHookForTesting(nullptr);
  const auto report = Alarm::inspect(dir);
  require(result.status() == RuntimeBlockPipelineStatus::PERSISTENCE_FAILED &&
              result.recoveryRequired() && runtime.isHalted() && report.success &&
              report.category == "LOCAL_STORAGE" && report.stage == "BARRIER_RETIREMENT" &&
              report.detail.find("injected retirement failure") != std::string::npos &&
              runtime.blockchain().tipHeight() == 0 &&
              NodeDataDirectory::loadManifest(dir).manifest().latestBlockHeight() == 0,
          "local storage failure misclassified or exposed a staged tip: " + result.reason());
  checkBlocked(f, dir);
  const auto verified = Alarm::verify(dir, f.genesis);
  require(verified.success && verified.executable && verified.verified && verified.pending,
          "local storage error could not be independently replayed");
  const auto recovered = Alarm::reconcile(dir, f.genesis, verified.alarmId);
  require(recovered.reconciled && f.load(dir).blockchain().tipHash() == report.blockHash,
          "recovery lost certified block after storage failure: " + recovered.reason);
}

void coldPageFailure() {
  using Tree = core::DomainTree;
  const Fixture f;
  const auto valid = f.candidate();
  for (const bool corrupt : {false, true}) {
    const Scratch scratch;
    const auto &dir = scratch.dir;
    f.init(dir);
    auto runtime = f.load(dir);
    const auto &lots = runtime.monetaryLots();
    const auto original = lots.tree().root();
    // Keep the authoritative store intact for independent recovery. Use
    // the same committed tree with only its cold-page reader disturbed.
    auto store = std::make_shared<std::string>();
    const auto root = lots.tree().persist(store, [&](std::string_view bytes) {
      const auto offset = store->size();
      store->append(bytes);
      return Tree::Page{offset, static_cast<std::uint32_t>(bytes.size()), crypto::sha256(bytes)};
    });
    auto cold = Tree::restore(store, root, [store, root, corrupt](const Tree::Page &page) {
      auto bytes = store->substr(page.offset, page.size);
      if (page != root) {
        if (!corrupt) throw std::runtime_error("injected domain read failure");
        bytes.back() ^= 1;
      }
      return bytes;
    });
    runtime.mutableMonetaryLots().useStoredPages(cold, lots.liveTree(), runtime.burnRecords());
    const auto result = RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, valid.block(), valid.certificate(), start + 12, &dir);
    const auto report = Alarm::inspect(dir);
    const auto reason = corrupt ? "Domain page checksum mismatch" : "injected domain read failure";
    require(result.status() == RuntimeBlockPipelineStatus::PERSISTENCE_FAILED &&
                result.recoveryRequired() && runtime.isHalted() && report.success && report.pending &&
                report.category == "LOCAL_STORAGE" && report.stage == "STATE_TRANSITION" &&
                report.detail.find(reason) != std::string::npos &&
                runtime.monetaryLots().tree().root() == original && runtime.blockchain().tipHeight() == 0 &&
                NodeDataDirectory::loadManifest(dir).manifest().latestBlockHeight() == 0,
            "Cold domain page failure was mistaken for a protocol rejection: " + result.reason());
    checkBlocked(f, dir);
    const auto recovered = Alarm::reconcile(dir, f.genesis, report.alarmId);
    require(recovered.reconciled && f.load(dir).blockchain().tipHash() == valid.block().hash(),
            "Could not recover certified block after cold page failure: " + recovered.reason);
  }
}

std::string stop;

void executionFailures() {
  const Fixture f;
  const auto valid = f.candidate();
  for (const auto *stage : {"CAPACITY", "EPOCH_SETTLEMENT", "PARENT_CONTEXT", "STATE_TRANSITION",
                            "MONETARY_VALIDATION", "ECONOMIC_ACCOUNTING", "SUPPLY_CONTINUITY",
                            "FINALIZATION", "POST_QUORUM", "SLASHING_AUDIT", "POST_STATE"}) {
    const Scratch scratch;
    const auto &dir = scratch.dir;
    f.init(dir);
    auto runtime = f.load(dir);
    const auto before = AtomicFile::readTextFile(dir.manifestPath());
    stop = stage;
    AtomicFile::setFaultHookForTesting([](std::string_view event, const fs::path &) {
      if (event == stop) throw std::runtime_error("injected certified execution failure");
    });
    const auto result = RuntimeBlockPipeline::commitCertifiedBlock(
        runtime, valid.block(), valid.certificate(), start + 12, &dir);
    AtomicFile::setFaultHookForTesting(nullptr);
    const auto report = Alarm::inspect(dir);
    require(!result.finalized() && result.recoveryRequired() && runtime.isHalted() &&
                report.success && report.pending && report.stage == stage &&
                report.detail.find("injected certified execution failure") != std::string::npos &&
                report.blockBytes == valid.block().encode() &&
                report.certificateBytes == valid.certificate().encode() &&
                runtime.blockchain().tipHeight() == 0 &&
                runtime.finalizationRegistry().highestFinalizedHeight() == 0 &&
                AtomicFile::readTextFile(dir.manifestPath()) == before,
            stop + " escaped the certified execution guard: " + result.reason());
    checkBlocked(f, dir);
    const auto verified = Alarm::verify(dir, f.genesis);
    require(verified.success && verified.verified && verified.executable && verified.pending,
            stop + " failed offline reproduction after fault removal: " + verified.reason);
    const auto resolution = Alarm::reconcile(dir, f.genesis, report.alarmId);
    require(resolution.reconciled && f.load(dir).blockchain().tipHash() == valid.block().hash(),
            stop + " failed reconciliation: " + resolution.reason);
  }
  stop.clear();
}

#ifdef _WIN32
constexpr int interrupted = 94;
constexpr wchar_t childCommand[] = L"CertifiedAlarmProbe node_CertifiedAlarmRecoveryTests";
#endif

int runCrashProbe() {
  const Fixture f;
  const Dir dir(fs::current_path());
  stop = AtomicFile::readTextFile(dir.rootPath() / "cut");
  const auto existing = Alarm::inspect(dir);
  const auto hook = [](std::string_view event, const fs::path &path) {
    if (std::string(event) + " " + path.filename().string() != stop) return;
#ifdef _WIN32
    if (!::TerminateProcess(::GetCurrentProcess(), interrupted)) std::_Exit(2);
#else
    ::kill(::getpid(), SIGKILL);
#endif
    std::_Exit(3);
  };
  if (existing.pending) {
    AtomicFile::setFaultHookForTesting(hook);
    (void)Alarm::reconcile(dir, f.genesis, existing.alarmId);
  } else {
    auto runtime = f.load(dir);
    AtomicFile::setFaultHookForTesting(hook);
    (void)f.submit(runtime, &dir, !stop.starts_with("alarm.prepared"));
  }
  return 1;
}

void interruptAlarm(const std::filesystem::path &cwd) {
#ifdef _WIN32
  std::wstring exe(32768, L'\0');
  const auto length = ::GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  require(length && length < exe.size(), "Cannot locate alarm test executable");
  exe.resize(length);
  std::wstring command(childCommand);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, cwd.c_str(), &startup, &process),
          "Cannot launch alarm crash probe");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == interrupted, "Alarm did not reach the requested interruption");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot fork alarm crash probe");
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
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "Alarm probe was not killed");
#endif
}


void interrupt(const Scratch &scratch, const std::string &point) {
  AtomicFile::writeTextFile(scratch.root / "cut", point);
  interruptAlarm(scratch.root);
}

void crashRecovery() {
  const Fixture f;
  for (const auto *point : {"alarm.rejected certified_alarm.nodo",
                            "alarm.recorded certified_alarm.nodo"}) {
    const Scratch scratch;
    const auto &dir = scratch.dir;
    f.init(dir);
    interrupt(scratch, point);
    checkBlocked(f, dir);
    const auto verification = Alarm::verify(dir, f.genesis);
    require(verification.success && verification.verified && !verification.executable &&
                verification.pending && verification.reason.find("State root mismatch") != std::string::npos,
            "cannot reproduce interrupted divergence: " + verification.reason);
    const auto refused = Alarm::reconcile(dir, f.genesis, verification.alarmId);
    require(!refused.success && !refused.reconciled && refused.pending &&
                NodeDataDirectory::loadManifest(dir).manifest().latestBlockHeight() == 0,
            "interrupted rejection was silently waived");
  }

  for (const auto *point : {"atomic.rename finalization.commit.pending",
                            "atomic.rename manifest.nodo",
                            "alarm.published certified_alarm.nodo",
                            "alarm.archived certified_alarm."}) {
    const Scratch scratch;
    const auto &dir = scratch.dir;
    f.init(dir);
    interrupt(scratch, "alarm.prepared certified_alarm.nodo");
    const auto alarm = Alarm::inspect(dir);
    require(alarm.success && alarm.pending && alarm.category == "INTERRUPTED_EXECUTION",
            "preparation missing after process termination: " + alarm.reason);
    const auto stored = AtomicFile::readTextFile(Alarm::path(dir));
    const auto archive = dir.runtimeDirectoryPath() /
        ("certified_alarm." + alarm.alarmId.toHex() + ".resolved");
    const std::string cut(point);
    interrupt(scratch, cut.starts_with("alarm.archived") ?
                        cut + alarm.alarmId.toHex() + ".resolved" : cut);
    checkBlocked(f, dir);
    const auto verified = Alarm::verify(dir, f.genesis);
    require(verified.success && verified.verified && verified.executable && verified.pending &&
                AtomicFile::readTextFile(Alarm::path(dir)) == stored,
            cut + " unrecoverable after interruption: " + verified.reason);
    const auto result = Alarm::reconcile(dir, f.genesis, alarm.alarmId);
    require(result.success && result.reconciled && !result.pending &&
                AtomicFile::readTextFile(archive) == stored && !Alarm::pending(dir),
            cut + " could not finish approved recovery: " + result.reason);
    require(!Alarm::reconcile(dir, f.genesis, alarm.alarmId).success,
            "consumed approval was replayed");
    const auto clean = f.load(dir);
    const auto store = clean.persistentChainStore();
    const auto qc = clean.finalizationRegistry().findRecordForHeight(1);
    require(clean.isRunning() && clean.blockchain().tipHeight() == 1 &&
                clean.blockchain().tipHash() == alarm.blockHash && qc &&
                qc->quorumCertificate().encode() == alarm.certificateBytes &&
                store->storedFinalizationRecordCount() == 1 && store->verifyLookupIndexes() &&
                clean.mempool().empty() && !fs::exists(FinalizedBlockStore::commitJournalPath(dir)),
            "recovery duplicated or lost state, finality or indexes");
  }
}
} // namespace

int main() {
  try {
#ifdef _WIN32
    if (std::wstring_view(::GetCommandLineW()) == childCommand) return runCrashProbe();
#endif
    rejection();
    stagedSigningRespectsDurableVotes();
    localStorageFailure();
    coldPageFailure();
    executionFailures();
    crashRecovery();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Certified alarm recovery tests failed: " << error.what() << '\n';
    return 1;
  }
}
