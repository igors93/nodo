#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Hash256.hpp"
#include "node/ChainAuditor.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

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
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using storage::AtomicFile;
using test::require;
using Directory = NodeDataDirectoryConfig;
using Json = nlohmann::json;
constexpr std::int64_t start = 1910000000;
#ifdef _WIN32
constexpr int killed = 92;
constexpr wchar_t child[] = L"NodoCrashProbe node_FinalizationCrashTests";
#endif

struct Fixture {
  crypto::KeyPair validator = crypto::KeyPair::createDeterministicBls12381KeyPair("crash-validator");
  crypto::KeyPair a = test::consensusTestUserKey("crash-a");
  crypto::KeyPair b = test::consensusTestUserKey("crash-b");
  crypto::KeyPair c = test::consensusTestUserKey("crash-c");
  config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), start,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(a), test::fundedConsensusTestAccount(b),
       test::fundedConsensusTestAccount(c)}, "crash-genesis"};
  p2p::PeerInfo peer{"crash-peer", "127.0.0.1:29911",
                     genesis.networkParameters().protocolVersion(), 0, start};

  RuntimeStateLoadResult load(const Directory &dir, bool full = false) const {
    auto result = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, full);
    require(result.loaded(), "Restart refused: " + result.reason());
    return result;
  }

  RuntimeBlockPipelineResult produce(NodeRuntime &runtime) const {
    const crypto::Bls12381SignatureProvider provider;
    const auto now = start + 10 * static_cast<std::int64_t>(runtime.blockchain().nextHeight());
    auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, RuntimeBlockPipelineConfig(1, 1, 1, now), crypto::Signer(validator, provider));
    require(result.finalized(), "Produce failed: " + result.reason());
    require(result.finalizedTransactionIds().size() == 1, "Expected one transfer");
    return result;
  }

  void initialize(const Directory &dir) const {
    const auto init = NodeDataDirectory::initialize(dir, genesis, peer, start);
    require(init.initialized(), "Fixture init failed: " + init.reason());
    auto runtime = load(dir).runtime();
    test::admitConsensusTestTransfer(runtime, a, 1, start + 1);
    const auto first = produce(runtime);
    const auto result = FinalizedBlockStore::persistStaged(dir, runtime, first, start + 12);
    require(result.success() && !result.maintenancePending(), "Seed failed: " + result.reason());
    test::admitConsensusTestTransfer(runtime, a, 2, start + 13);
    test::admitConsensusTestTransfer(runtime, b, 1, start + 14);
    test::admitConsensusTestTransfer(runtime, c, 1, start + 15);
    for (const auto &tx : runtime.mempool().transactionsForBlock(3)) {
      const auto stored = PersistentMempoolStore::persistTransaction(
          dir, tx, tx.signatureBundle().signatures().front().publicKey(), start + 16);
      require(stored.success(), "Mempool seed failed: " + stored.reason());
    }
  }
};

std::vector<std::string> events;
std::size_t stop = 0;
std::string expectedCut;

void observe(std::string_view step, const fs::path &path) {
  // Contention depends on the other processes running during a probe. A
  // failed sharing attempt does not write anything or advance publication.
  if (step == "windows.retry") return;
  // Paths differ between the reference and the isolated child. Compare
  // logical filenames, ignoring only generated temporary-file suffixes.
  auto name = path.filename().string();
  if (const auto suffix = name.rfind(".tmp."); suffix != std::string::npos) {
    name.resize(suffix + 4);
  }
  events.push_back(std::string(step) + " " + name);
  if (stop != events.size()) return;
  if (events.back() != expectedCut) std::_Exit(3);
  // No C++ unwinding, file closes, user-space flushes or lock release.
#ifdef _WIN32
  if (!::TerminateProcess(::GetCurrentProcess(), killed)) std::_Exit(2);
#else
  ::kill(::getpid(), SIGKILL);
#endif
  std::_Exit(2);
}

void append(const Directory &dir, unsigned count, std::size_t step,
            AtomicFile::FaultHook hook = observe) {
  const Fixture fixture;
  auto staged = fixture.load(dir).runtime();
  require(staged.mempool().size() == 3, "Source mempool incomplete");
  std::vector<RuntimeBlockPipelineResult> blocks;
  blocks.push_back(fixture.produce(staged));
  if (count == 2) {
    // A peer included a different transfer at the same nonce. Simulate
    // its proposal, then publish against the actual local pending pool.
    const auto local = staged.mempool();
    const auto remaining = local.transactionsForBlock(2);
    const auto &conflict = remaining.at(0);
    for (const auto &tx : remaining) staged.mutableMempool().removeTransaction(tx.id());
    const auto &sender = conflict.fromAddress() == fixture.a.address().value() ? fixture.a
                       : conflict.fromAddress() == fixture.b.address().value() ? fixture.b
                                                                             : fixture.c;
    test::admitConsensusTestTransfer(staged, sender, conflict.nonce(), start + 21);
    blocks.push_back(fixture.produce(staged));
    require(blocks.back().finalizedTransactionIds().front() != conflict.id(),
            "Peer transfer must have a different identity");
    staged.mutableMempool() = local;
  }
  events.clear();
  stop = step;
  AtomicFile::setFaultHookForTesting(hook);
  const auto result = count == 1
      ? FinalizedBlockStore::persistStaged(dir, staged, blocks.front(), start + 40)
      : FinalizedBlockStore::persistBatch(dir, staged, blocks, start + 40);
  AtomicFile::setFaultHookForTesting(nullptr);
  require(result.success() && !result.maintenancePending(), "Commit failed: " + result.reason());
  require(staged.mempool().size() == 3 - count, "Incorrect staged mempool");
}

int childRun() {
  unsigned count = 0;
  std::size_t step = 0;
  std::ifstream plan("plan");
  require((plan >> count >> step >> std::ws) && std::getline(plan, expectedCut) &&
              (count == 1 || count == 2) && step && !expectedCut.empty(),
          "Missing crash plan");
  append(Directory(fs::current_path() / "data"), count, step);
  return 1;
}

void interrupt(const fs::path &cwd) {
#ifdef _WIN32
  std::wstring exe(32768, L'\0');
  const DWORD n = ::GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  require(n && n < exe.size(), "Cannot find test runner");
  exe.resize(n);
  std::wstring command(child);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, cwd.c_str(), &startup, &process),
          "Cannot launch crash probe");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == killed, "Writer did not reach interruption point");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot fork crash probe");
  if (!pid) {
    ::alarm(30);
    try {
      fs::current_path(cwd);
      std::_Exit(childRun());
    } catch (...) {
      // Never unwind the parent's scratch-directory guard in the child.
      std::_Exit(1);
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) require(errno == EINTR, "waitpid failed");
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "Writer was not killed");
#endif
}

crypto::Hash256 checkLookupIndexes(const NodeRuntime &runtime) {
  const auto store = runtime.persistentChainStore();
  const auto &chain = runtime.blockchain();
  require(store && store->verifyLookupIndexes(), "Recovered lookup indexes disagree with history");
  // Hash the verified logical entries in chain order. Bucket layout and
  // generation counters can depend on which index had to be rebuilt.
  serialization::CanonicalWriter indexes;
  std::uint64_t transfers = 0;
  for (const auto &block : chain.blocks()) {
    const auto body = chain.blockBodyByHash(block.hash());
    require(body && body->index() == block.index() && body->hash() == block.hash(),
            "Recovered hash lookup returned the wrong block");
    indexes.writeHash(body->hash());
    indexes.writeUInt64(body->index());
    indexes.writeUInt64(body->records().size());
    std::uint32_t index = 0;
    for (const auto &record : block.records()) {
      const core::RecordLocation expected{block.index(), index++};
      const auto txId = record.sourceTransactionId();
      indexes.writeUInt32(expected.index);
      indexes.writeHash(record.id());
      indexes.writeHash(record.sourceId());
      indexes.writeBool(txId.has_value());
      if (!txId) continue;
      ++transfers;
      // Both RPC predicates must resolve the transaction and its ledger
      // record to the same ordinal, including preceding system records.
      for (const auto &id : {*txId, record.id()}) {
        for (const bool sources : {false, true}) {
          const auto found = chain.recordById(id, sources);
          require(store->findRecordLocation(id, sources) == expected &&
                      found && found->height == expected.height && found->index == expected.index &&
                      found->block->hash() == block.hash() && found->record().encode() == record.encode(),
                  "Recovered transaction index points to a different record");
        }
      }
    }
  }
  require(transfers == chain.tipHeight(), "Expected one transfer per finalized block");
  for (const auto &tx : runtime.mempool().transactionsForBlock(3)) {
    for (const bool sources : {false, true}) {
      require(!store->findRecordLocation(tx.id(), sources) && !chain.recordById(tx.id(), sources),
              "A pending transaction survived in the finalized index");
    }
  }
  return crypto::sha256(indexes.bytes());
}

Json check(const Directory &dir, const Directory &reference, unsigned count) {
  const Fixture fixture;
  const auto expected = NodeDataDirectory::loadManifest(reference).manifest();
  const auto height = expected.latestBlockHeight();
  Json authenticated;
  for (const auto full : {false, true}) {
    const auto restarted = fixture.load(dir, full);
    const auto &runtime = restarted.runtime();
    const auto &chain = runtime.blockchain();
    const auto store = runtime.persistentChainStore();
    const auto persisted = store->loadLatestTipState(height);
    require(restarted.manifest().toFileContents() == expected.toFileContents() &&
                chain.tipHash() == expected.latestBlockHash() && chain.tipHeight() == height &&
                chain.tipStateRoot() == expected.latestStateRoot() && runtime.isHistoryValid() &&
                runtime.finalizationRegistry().highestFinalizedHeight() == height &&
                store->storedFinalizationRecordCount() == height &&
                store->storedBlockCount() == height + 1 &&
                persisted && persisted->height == height && persisted->blockHash == chain.tipHash() &&
                !fs::exists(FinalizedBlockStore::commitJournalPath(dir)),
            "Recovered a mixed state or a duplicate finalization");
    const auto indexes = checkLookupIndexes(runtime);
    serialization::CanonicalWriter certificates;
    for (unsigned h = 1; h <= 1 + count; ++h) {
      const auto path = FinalizedBlockStore::blockFilePath(dir, h);
      const auto record = store->loadFinalizationRecord(h);
      if (h > height) {
        require(!fs::exists(path) && !record && !store->loadBlockByHeight(h) &&
                    !store->loadStateRoot(h) && !store->loadSupplyDelta(h) &&
                    !store->loadTipState(h),
                "An unpublished batch member survived recovery");
        continue;
      }
      const auto original = FinalizedBlockArtifactCodec::readBlockArtifactFile(
          FinalizedBlockStore::blockFilePath(reference, h));
      require(record && record->encode() == original.finalizedRecord().encode() &&
                  FinalizedBlockArtifactCodec::readBlockArtifactFile(path).finalizedRecord().encode() ==
                      record->encode() &&
                  store->findBlockHeightByHash(original.block().hash()) == h &&
                  store->loadStateRoot(h) == original.postStateRoot(),
              "Wrong QC, height index or state commitment");
      certificates.writeUInt64(h);
      certificates.writeString(record->quorumCertificate().encode());
    }
    const auto slots = consensus::ConsensusRecoveryStore::load(dir.consensusRecoveryPath());
    const auto consensusBytes = AtomicFile::readTextFile(dir.consensusRecoveryPath());
    require(slots && slots->height() == height + 1 &&
                consensusBytes == AtomicFile::readTextFile(reference.consensusRecoveryPath()) &&
                AtomicFile::readTextFile(dir.runtimeSnapshotPath()) ==
                    AtomicFile::readTextFile(reference.runtimeSnapshotPath()),
            "Recovery lost signed votes or exposed a stale consensus height");
    std::size_t files = 0;
    for (const auto &entry : fs::directory_iterator(dir.mempoolDirectoryPath())) {
      if (entry.path().extension() == ".nodo") ++files;
    }
    require(runtime.mempool().size() == 4 - height && files == runtime.mempool().size(),
            "Wrong pending transaction count in memory or on disk");
    // Use deterministic transaction priority, independent of directory iteration.
    serialization::CanonicalWriter pending;
    for (const auto &tx : runtime.mempool().transactionsForBlock(3)) {
      const auto path = PersistentMempoolStore::transactionFilePath(dir, tx.id());
      const auto contents = AtomicFile::readTextFile(path);
      require(contents == AtomicFile::readTextFile(
                  PersistentMempoolStore::transactionFilePath(reference, tx.id())),
              "Recovery lost an unrelated transaction or requeued a finalized one");
      pending.writeHash(tx.id());
      pending.writeString(contents);
    }
    // All timestamps here belong to the fixed fixture clock. Only recovered
    // values enter this report, never the reference or scratch paths.
    const Json state{
        {"height", chain.tipHeight()},
        {"blockHash", chain.tipHash().toHex()},
        {"stateRoot", chain.tipStateRoot().value().toHex()},
        {"manifest", crypto::sha256(restarted.manifest().toFileContents()).toHex()},
        {"qcs", crypto::sha256(certificates.bytes()).toHex()},
        {"indexes", indexes.toHex()},
        {"consensus", crypto::sha256(consensusBytes).toHex()},
        {"mempool", crypto::sha256(pending.bytes()).toHex()}};
    if (full) {
      require(state == authenticated, "Full replay disagreed with authenticated restart");
      const auto audit = ChainAuditor::auditLoadedRuntime(
          restarted, dir.epochMonetaryReportPath(), dir.epochTreasuryReportPath());
      require(audit.passed(), "Full audit failed: " + audit.reason());
    } else {
      authenticated = state;
    }
  }
  return authenticated;
}

struct Scratch {
  fs::path root = fs::temp_directory_path() / ("nodo-finalize-" + std::to_string(
      std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(root), "Cannot create scratch space"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

enum class Fault {
  prepare, table, hashIndex, recordIndex, cursor, rollback, manifest, barrier, report, removal
};
Fault injected;
bool fired;
std::string signedRound;
const Directory *active = nullptr;

void failWrite(std::string_view event, const fs::path &path) {
  const auto &dir = *active;
  if (event == "atomic.rename" && path == FinalizedBlockStore::commitJournalPath(dir)) {
    signedRound = AtomicFile::readTextFile(dir.consensusRecoveryPath());
  }
  if (injected == Fault::rollback && fired && event == "store.truncate") {
    throw std::runtime_error("Injected interruption during rollback");
  }
  if (fired && injected != Fault::barrier) return;
  if ((injected == Fault::prepare && event == "atomic.write" &&
       path == FinalizedBlockStore::commitJournalPath(dir)) ||
      (injected == Fault::table && event == "store.write") ||
      (injected == Fault::hashIndex && event == "store.write" && path.filename() == "blocks.hashidx") ||
      (injected == Fault::recordIndex && event == "store.write" && path.filename() == "records.hashidx") ||
      ((injected == Fault::cursor || injected == Fault::rollback) &&
       !signedRound.empty() && event == "atomic.rename" && path == dir.consensusRecoveryPath()) ||
      (injected == Fault::manifest && event == "atomic.rename" && path == dir.manifestPath()) ||
      (injected == Fault::barrier && event == "atomic.sync-parent" && path == dir.manifestPath()) ||
      (injected == Fault::report && event == "atomic.rename" && path == dir.epochMonetaryReportPath()) ||
      (injected == Fault::removal && event == "atomic.remove" &&
       path == FinalizedBlockStore::commitJournalPath(dir))) {
    fired = true;
    throw std::runtime_error("Injected finalization I/O fault");
  }
}

void testError(Fault fault) {
  Scratch scratch;
  const Directory dir(scratch.root / "failed");
  const Fixture fixture;
  fixture.initialize(dir);
  auto live = fixture.load(dir).runtime();
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(fixture.validator, provider);
  const auto commit = [&] {
    return RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        live, RuntimeBlockPipelineConfig(1, 1, 1, start + 20), signer, &dir);
  };
  injected = fault;
  active = &dir;
  signedRound.clear();
  fired = false;
  AtomicFile::setFaultHookForTesting(failWrite);
  const auto result = commit();
  AtomicFile::setFaultHookForTesting(nullptr);
  active = nullptr;
  require(fired, "Injected fault did not run: " + result.reason());
  const bool published = fault == Fault::manifest || fault == Fault::barrier ||
                         fault == Fault::report || fault == Fault::removal;
  const bool pending = fault == Fault::report || fault == Fault::removal;
  const bool uncertain = fault == Fault::barrier || fault == Fault::rollback;
  const auto journal = FinalizedBlockStore::commitJournalPath(dir);
  const auto visible = NodeDataDirectory::loadManifest(dir);
  require(visible.loaded() && visible.manifest().latestBlockHeight() == (published ? 2u : 1u) &&
              live.blockchain().tipHash() == visible.manifest().latestBlockHash() &&
              live.mempool().size() == (published ? 2u : 3u) &&
              result.finalized() == (published && !uncertain) &&
              result.maintenancePending() == pending &&
              result.recoveryRequired() == (pending || uncertain) &&
              live.isHalted() == (pending || uncertain),
          "Incorrect transaction outcome after fault " +
              std::to_string(static_cast<int>(fault)) + ": " + result.reason());
  if (fault == Fault::hashIndex || fault == Fault::recordIndex) {
    // Rollback must restore the same live handles before the next signature.
    checkLookupIndexes(live);
  }
  if (pending || uncertain) {
    const auto before = AtomicFile::readTextFile(dir.consensusRecoveryPath());
    require(!commit().finalized() && before == AtomicFile::readTextFile(dir.consensusRecoveryPath()),
            "An unreconciled runtime signed another vote");
  }
  if (fault == Fault::barrier || fault == Fault::rollback) {
    const auto original = AtomicFile::readTextFile(journal);
    auto corrupt = original;
    corrupt.back() ^= 1;
    AtomicFile::writeTextFile(journal, corrupt);
    require(!RuntimeStateLoader::loadFromDataDirectory(dir, fixture.genesis, fixture.peer).loaded() &&
                fs::exists(journal), "Corrupt journal was accepted or discarded");
    AtomicFile::writeTextFile(journal, original);
  }
  const auto recovered = fixture.load(dir);
  checkLookupIndexes(recovered.runtime());
  require(!fs::exists(journal) && recovered.runtime().isValid() &&
              recovered.runtime().blockchain().tipHash() == live.blockchain().tipHash() &&
              recovered.runtime().mempool().size() == live.mempool().size(),
          "Restart disagrees with the publication boundary");
  if (!published) {
    const auto prior = AtomicFile::readTextFile(dir.consensusRecoveryPath());
    const auto round = consensus::ConsensusRecoveryStore::load(dir.consensusRecoveryPath());
    require(round && round->persistedPrecommit() && round->persistedPrevote() &&
                (signedRound.empty() || prior == signedRound),
            "Rollback lost the previous consensus votes");
    if (uncertain) live = recovered.runtime();
    const auto retry = commit();
    require(retry.finalized() && retry.certificate().encode() == retry.finalizedRecord().quorumCertificate().encode() &&
                retry.block().hash() == round->persistedPrecommit()->blockHash(),
            "Exact retry did not reuse signed block: " + retry.reason());
  }
  const auto final = fixture.load(dir, true);
  checkLookupIndexes(final.runtime());
  const auto audit = ChainAuditor::auditLoadedRuntime(
      final, dir.epochMonetaryReportPath(), dir.epochTreasuryReportPath());
  require(final.runtime().blockchain().tipHeight() == 2 &&
              final.runtime().persistentChainStore()->storedFinalizationRecordCount() == 2 &&
              final.runtime().mempool().size() == 2 && audit.passed(),
          "Fault recovery or idempotent retry diverged: " + audit.reason());
}

#ifdef _WIN32
enum class Obstacle { transientReader, heldReader, readOnly, heldJournal };

// Interfere immediately before replacing the manifest. Holding a handle
// without FILE_SHARE_DELETE still allows the node to read the visible tip.
class PublicationBlocker {
public:
  PublicationBlocker(const Directory &dir, Obstacle obstacle)
      : manifest(dir.manifestPath()), kind(obstacle),
        target(kind == Obstacle::heldJournal ? FinalizedBlockStore::commitJournalPath(dir)
                                             : manifest) {
    current = this;
    AtomicFile::setFaultHookForTesting(observePublication);
  }
  ~PublicationBlocker() {
    AtomicFile::setFaultHookForTesting(nullptr);
    current = nullptr;
    releaseReader();
    if (armed && kind == Obstacle::readOnly) ::SetFileAttributesW(target.c_str(), previous);
  }
  PublicationBlocker(const PublicationBlocker &) = delete;
  PublicationBlocker &operator=(const PublicationBlocker &) = delete;

  bool armed = false;
  unsigned retries = 0;

private:
  void releaseReader() {
    if (handle != INVALID_HANDLE_VALUE) {
      ::CloseHandle(handle);
      handle = INVALID_HANDLE_VALUE;
    }
  }

  static void observePublication(std::string_view step, const fs::path &path) {
    auto &gate = *current;
    if (step == "windows.retry" && gate.armed && path == gate.target) {
      ++gate.retries;
      // Release at a real failed attempt, independent of scheduler timing.
      if (gate.kind == Obstacle::transientReader) gate.releaseReader();
    }
    if (step != "atomic.sync" || path != gate.manifest || gate.armed) return;
    if (gate.kind == Obstacle::readOnly) {
      gate.previous = ::GetFileAttributesW(path.c_str());
      gate.armed = gate.previous != INVALID_FILE_ATTRIBUTES &&
                   ::SetFileAttributesW(path.c_str(), gate.previous | FILE_ATTRIBUTE_READONLY);
    } else {
      gate.handle = ::CreateFileW(gate.target.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      gate.armed = gate.handle != INVALID_HANDLE_VALUE;
    }
    require(gate.armed, "Unable to obstruct publication");
  }

  static inline PublicationBlocker *current = nullptr;
  const fs::path manifest;
  const Obstacle kind;
  const fs::path target;
  HANDLE handle = INVALID_HANDLE_VALUE;
  DWORD previous = INVALID_FILE_ATTRIBUTES;
};

void testWindowsPublication() {
  Scratch scratch;
  const Fixture fixture;
  const Directory original(scratch.root / "original");
  const Directory complete(scratch.root / "complete");
  fixture.initialize(original);
  const crypto::Bls12381SignatureProvider provider;
  const crypto::Signer signer(fixture.validator, provider);
  const auto commit = [&](const Directory &dir, NodeRuntime &runtime) {
    return RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, RuntimeBlockPipelineConfig(1, 1, 1, start + 20), signer, &dir);
  };
  fs::copy(original.rootPath(), complete.rootPath(), fs::copy_options::recursive);
  auto control = fixture.load(complete).runtime();
  require(commit(complete, control).finalized(), "Cannot create unlocked reference");
  for (const auto kind : {Obstacle::transientReader, Obstacle::heldReader,
                          Obstacle::readOnly, Obstacle::heldJournal}) {
    const Directory dir(scratch.root / std::to_string(static_cast<int>(kind)));
    fs::copy(original.rootPath(), dir.rootPath(), fs::copy_options::recursive);
    auto live = fixture.load(dir).runtime();
    const auto journal = FinalizedBlockStore::commitJournalPath(dir);
    const bool pending = kind == Obstacle::heldJournal;
    const bool published = pending || kind == Obstacle::transientReader;
    {
      PublicationBlocker gate(dir, kind);
      const auto result = commit(dir, live);
      const bool validRetries = kind == Obstacle::readOnly ? gate.retries == 0
          : kind == Obstacle::transientReader ? gate.retries >= 1 && gate.retries <= 6
                                              : gate.retries == 6;
      require(gate.armed && validRetries,
              "Incorrect Windows retry policy for case " + std::to_string(static_cast<int>(kind)) +
                  " after " + std::to_string(gate.retries) + " retries: " + result.reason());
      require(result.finalized() == published && result.maintenancePending() == pending &&
                  result.recoveryRequired() == pending && live.isHalted() == pending &&
                  fs::exists(journal) == pending && live.mempool().size() == (published ? 2u : 3u) &&
                  live.blockchain().tipHash() == (published ? control.blockchain().tipHash()
                      : NodeDataDirectory::loadManifest(original).manifest().latestBlockHash()),
              "Blocked publication diverged from the durable tip: " + result.reason());
      if (pending) {
        require(!RuntimeStateLoader::loadFromDataDirectory(dir, fixture.genesis, fixture.peer).loaded()
                    && fs::exists(journal),
                "Restart ignored an unresolved journal");
      }
    }
    if (!published) {
      auto restarted = fixture.load(dir).runtime();
      checkLookupIndexes(restarted);
      const auto slots = consensus::ConsensusRecoveryStore::load(dir.consensusRecoveryPath());
      require(restarted.blockchain().tipHeight() == 1 && restarted.mempool().size() == 3 &&
                  restarted.persistentChainStore()->storedFinalizationRecordCount() == 1 &&
                  slots && slots->persistedPrecommit() &&
                  slots->persistedPrecommit()->blockHash() == control.blockchain().tipHash(),
              "Failed replacement lost the previous state or the signed vote");
      require(commit(dir, restarted).finalized(), "Exact retry after releasing manifest failed");
    }
    check(dir, complete, 1);
  }
  std::cout << "Verified 4 Windows publication and recovery cases.\n";
}
#endif

struct Outcome {
  Json state;
  std::size_t cuts = 0;

  void observeRecovery(const Json &recovered) {
    if (!cuts) state = recovered;
    require(state == recovered, "Same publication outcome produced different recovered states");
    ++cuts;
  }

  void appendTo(Json &cases, unsigned count, const char *name) {
    require(cuts > 0, "No process interruption exercised this publication outcome");
    state["count"] = count;
    state["outcome"] = name;
    state["cuts"] = cuts;
    cases.push_back(std::move(state));
  }
};

void suite(unsigned count, Json &cases) {
  Scratch scratch;
  const Directory original(scratch.root / "original");
  const Directory complete(scratch.root / "complete");
  Fixture{}.initialize(original);
  fs::copy(original.rootPath(), complete.rootPath(), fs::copy_options::recursive);
  append(complete, count, 0);
  const auto trace = events;
  Outcome previous, committed;
  bool published = false;
  bool removed = false;
  unsigned recordWrites = 0;
  bool recordsSynced = false;
  bool hashesSynced = false;
  const auto cwd = scratch.root / "attempt";
  fs::create_directory(cwd);
  const Directory data(cwd / "data");
  for (std::size_t step = 1; step <= trace.size(); ++step) {
    const auto &event = trace[step - 1];
    if (event == "store.write records.hashidx") {
      ++recordWrites;
      recordsSynced = false;
    }
    if (event == "store.write blocks.hashidx") hashesSynced = false;
    if (event == "store.sync records.hashidx") recordsSynced = true;
    if (event == "store.sync blocks.hashidx") hashesSynced = true;
    if (event == "atomic.rename " + data.manifestPath().filename().string()) {
      require(recordWrites >= count && recordsSynced && hashesSynced,
              "Manifest published before both lookup indexes were written and synced");
      published = true;
    }
    if (event == "atomic.remove finalization.commit.pending") removed = true;
    try {
      std::ofstream(cwd / "plan") << count << " " << step << " " << event << "\n";
      fs::copy(original.rootPath(), data.rootPath(), fs::copy_options::recursive);
      interrupt(cwd);
      const auto recovered = check(data, published ? complete : original, count);
      (published ? committed : previous).observeRecovery(recovered);
      fs::remove_all(data.rootPath());
    } catch (const std::exception &error) {
      throw std::runtime_error("Batch " + std::to_string(count) + ", interruption " +
                               std::to_string(step) + " after " + event + ": " + error.what());
    }
  }
  require(published && removed, "Trace missed manifest publication or journal removal");
  previous.appendTo(cases, count, "old");
  committed.appendTo(cases, count, "new");
  std::cout << "Verified " << trace.size() << " process kills for " << count
            << " block(s).\n";
}

// Optional external lab. Only the test process is controlled here. A real
// power interruption must be witnessed and recorded by a separate controller.
namespace lab {
std::string phase;
bool rehearse = false;

void pauseAtBarrier(std::string_view event, const fs::path &file) {
  if (file.filename() == "manifest.nodo") {
    if (!((phase == "rename" && event == "atomic.rename") ||
          (phase == "published" && event == "atomic.sync-parent"))) return;
  } else if (file.filename() == "finalization.commit.pending") {
    if (event != "atomic.sync-parent" || phase != (fs::exists(file) ? "journal" : "retired"))
      return;
  } else if (phase != "tables" || file.filename() != "blocks.dat" || event != "store.sync") {
    return;
  }
  std::cout << "NODO_STORAGE_BARRIER " << phase << std::endl;
  if (rehearse) std::_Exit(86);
  std::this_thread::sleep_for(std::chrono::seconds(60));
  std::cerr << "No external power interruption observed." << std::endl;
  std::_Exit(87);
}

void probe(std::string_view action) {
  const auto *path = std::getenv("NODO_POWER_PROBE_DIR");
  const auto *batch = std::getenv("NODO_POWER_PROBE_COUNT");
  const auto *point = std::getenv("NODO_POWER_PROBE_PHASE");
  require(path && batch && point && !std::getenv("NODO_RECOVERY_REPORT"),
          "Specify a separate power probe directory, block count and phase outside CI");
  const fs::path root(path);
  require(root.is_absolute() && root.has_filename(), "Use an absolute, dedicated probe path");
  const std::string_view size(batch);
  require(size == "1" || size == "2", "Expected one or two blocks");
  const unsigned count = size == "1" ? 1 : 2;
  phase = point;
  require(phase == "journal" || phase == "tables" || phase == "rename" ||
              phase == "published" || phase == "retired", "Unknown power probe phase");
  const auto marker = root / "nodo-power-probe.json";
  const Directory data(root / "fixture");
  Json plan{{"schema", 1}, {"count", count}, {"phase", phase}};
  if (action == "arm" || action == "rehearse") {
    require(fs::create_directory(root), "Choose a new directory for each power probe");
    rehearse = action == "rehearse";
    plan["mode"] = std::string(action);
    AtomicFile::writeTextFile(marker, plan.dump());
    Fixture{}.initialize(data);
    append(data, count, 0, pauseAtBarrier);
    throw std::runtime_error("Probe did not reach its requested barrier");
  }
  require(action == "verify" && fs::is_directory(fs::symlink_status(root)) &&
              fs::is_directory(fs::symlink_status(data.rootPath())) &&
              fs::is_regular_file(fs::symlink_status(marker)), "Missing power probe fixture");
  const auto recorded = Json::parse(AtomicFile::readTextFile(marker));
  const auto mode = recorded.at("mode").get<std::string>();
  plan["mode"] = mode;
  require((mode == "arm" || mode == "rehearse") && recorded == plan, "Wrong power probe plan");
  // Inspect metadata before recovery has a chance to repair or retire it.
  const auto manifest = NodeDataDirectory::loadManifest(data);
  require(manifest.loaded(), "Power probe lost its manifest");
  const bool published = manifest.manifest().latestBlockHeight() == 1 + count;
  const bool journal = fs::exists(FinalizedBlockStore::commitJournalPath(data));
  require(journal == (phase != "retired"), "Unexpected journal after interruption");
  // POSIX rename can lose its new name before the directory sync.
  bool either = false;
#ifndef _WIN32
  either = phase == "rename";
#endif
  require(either || published == (phase != "journal" && phase != "tables"),
          "Power probe lost a durable publication or published too early");
  const Scratch scratch;
  const Directory reference(scratch.root / "independent");
  Fixture{}.initialize(reference);
  if (published) append(reference, count, 0);
  auto result = check(data, reference, count);
  result["plan"] = plan;
  result["outcome"] = published ? "new" : "old";
  std::cout << result.dump() << std::endl;
}
} // namespace lab

void writeReport(const Json &cases) {
  const auto *path = std::getenv("NODO_RECOVERY_REPORT");
  if (!path) return;
#if defined(_WIN32)
  constexpr auto platform = "windows";
#elif defined(__APPLE__)
  constexpr auto platform = "macos";
#elif defined(__linux__)
  constexpr auto platform = "linux";
#else
  constexpr auto platform = "other";
#endif
  const Json report{{"schema", 1}, {"platform", platform}, {"cases", cases}};
  AtomicFile::writeTextFile(path, report.dump(2) + "\n");
}
} // namespace

int main() {
  try {
    if (const auto *action = std::getenv("NODO_POWER_PROBE_ACTION")) {
      lab::probe(action);
      return 0;
    }
#ifdef _WIN32
    if (std::wstring_view(::GetCommandLineW()) == child) return childRun();
    testWindowsPublication();
#endif
    for (const auto fault : {Fault::prepare, Fault::table, Fault::hashIndex,
                             Fault::recordIndex, Fault::cursor, Fault::rollback,
                             Fault::manifest, Fault::barrier, Fault::report, Fault::removal}) {
      testError(fault);
    }
    Json cases = Json::array();
    suite(1, cases);
    suite(2, cases);
    writeReport(cases);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
