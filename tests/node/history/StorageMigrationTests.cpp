#include "../../common/TestFramework.hpp"

#include "node/ProtocolDomainCodec.hpp"
#include "node/history/StorageMigration.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistedTipState.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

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
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using Directory = NodeDataDirectoryConfig;
using Migration = StorageMigration;
using storage::AtomicFile;
using test::require;
using Files = std::map<fs::path, std::string>;

// Trusted independently of any files under test (schema 4, commit 2a6b452).
const auto genesis = crypto::Hash256::parseHex(
    "68ab3d70b3f42ff514aa3f4ccbebfed8cf4d4b6884872b50b4c079f7e1c265d1");
const auto tip = crypto::Hash256::parseHex(
    "1e296a0e803b29f67330e30f07b3dcbf9a22e40856574523e0406e8c1949c647");
const auto historical = crypto::Hash256::parseHex(
    "3b965a06a8eba34ba913ccd924cbe1c26417836f244ad5aeda252e0b0267e546");
const auto projected = crypto::Hash256::parseHex(
    "1df2255865647b9591090cd2ffea6a957c01f98d5f1f3c31677ac9684f9ebc99");
constexpr std::uint64_t supply = 999'999'999'980;

struct Scratch {
  const fs::path root = fs::temp_directory_path() / ("nodo-migrate-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(root), "Cannot create migration test directory"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

Files files(const fs::path &root) {
  Files result;
  if (fs::exists(root)) {
    for (const auto &entry : fs::recursive_directory_iterator(root)) {
      if (entry.is_regular_file()) {
        result.emplace(entry.path().lexically_relative(root), AtomicFile::readTextFile(entry.path()));
      }
    }
  }
  return result;
}

void unchanged(const Directory &dir, const Files &original) {
  for (const auto &[name, bytes] : original)
    require(AtomicFile::readTextFile(dir.rootPath() / name) == bytes,
            "Changed historical file " + name.string());
  require(!NodeDataDirectory::loadManifest(dir).loaded(),
          "An uncertified projection became a live directory");
}

void check(const StorageMigrationResult &result, bool archive = false) {
  require(result.success, result.reason);
  require(result.height == 1 && result.supplyRaw == supply && result.inputRoot == historical &&
              result.outputRoot == (archive ? historical : projected) &&
              !result.sourceRules.isZero() && !result.targetRules.isZero(),
          "Wrong migration height, supply, state roots or rules");
}

// Read both persisted images with their own codecs. The historical block,
// QC and governance commitments remain independently verifiable.
void checkImages(const Files &installed) {
  const auto old = storage::PersistedTipState::decode(installed.at("1.state"));
  const auto next = storage::PersistedTipState::decode(installed.at("2.state"));
  const auto legacy = ProtocolDomainCodec::decodeHistorical(old.protocolDomains);
  const auto typed = ProtocolDomainCodec::decodeHistoricalProjection(next.protocolDomains);
  bool rejected = false;
  try { (void)ProtocolDomainCodec::decodeState(next.protocolDomains); }
  catch (const std::exception &) { rejected = true; }
  require(rejected, "A projection without a lot ledger became live state.");
  require(old.genesisConfigId == genesis && next.genesisConfigId == genesis &&
              old.blockHash == tip && next.blockHash == tip && old.height == 1 && next.height == 1 &&
              old.stateRoot == historical && next.stateRoot == projected &&
              old.accountRoot == next.accountRoot && legacy.supply.rawUnits() == supply &&
              legacy.supply == typed.supply && legacy.governance.isHistorical() &&
              !typed.governance.isHistorical() && legacy.staking.isHistorical() &&
              !typed.staking.isHistorical() &&
              ProtocolDomainCodec::encodeState(legacy) == old.protocolDomains &&
              ProtocolDomainCodec::encodeHistoricalProjection(typed) == next.protocolDomains,
          "Lost original commitments, monetary value or domain encodings");
}

std::vector<std::string> trace;
std::size_t cut = 0;
std::string expected;
#ifdef _WIN32
constexpr DWORD killed = 94;
constexpr wchar_t child[] = L"MigrationCrashProbe node_history_StorageMigrationTests";
#endif

void observe(std::string_view event, const fs::path &file) {
  if (event == "windows.retry") return;
  trace.emplace_back(std::string(event) + " " + file.filename().string());
  if (!cut || trace.size() != cut) return;
  if (trace.back() != expected) std::_Exit(3);
#ifdef _WIN32
  ::TerminateProcess(::GetCurrentProcess(), killed);
#else
  ::kill(::getpid(), SIGKILL);
#endif
  std::_Exit(2);
}

struct Record {
  Record() {
    trace.clear();
    AtomicFile::setFaultHookForTesting(observe);
  }
  ~Record() { AtomicFile::setFaultHookForTesting(nullptr); }
};

int probe() {
  std::ifstream plan("cut");
  require((plan >> cut >> std::ws) && cut && std::getline(plan, expected), "Missing migration cut");
  const Record record;
  (void)Migration::migrateHistorical(Directory(fs::current_path() / "data"), genesis, tip);
  return 1;
}

void interrupt(const fs::path &cwd, std::size_t step, const std::string &event) {
  std::ofstream(cwd / "cut") << step << " " << event << "\n";
#ifdef _WIN32
  std::wstring exe(32768, L'\0');
  const auto length = ::GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  require(length && length < exe.size(), "Cannot find migration test executable");
  exe.resize(length);
  std::wstring command(child);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, cwd.c_str(), &startup, &process),
          "Cannot launch migration crash probe");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == killed, "Migration never reached its requested interruption");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot fork migration crash probe");
  if (!pid) {
    ::alarm(30);
    try {
      fs::current_path(cwd);
      std::_Exit(probe());
    } catch (...) {
      std::_Exit(1);
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) require(errno == EINTR, "waitpid failed");
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "Migration probe was not killed");
#endif
}

void refuse(const Directory &dir) {
  const auto before = files(dir.rootPath());
  require(!Migration::verifyHistorical(dir, genesis, tip).success &&
              !Migration::migrateHistorical(dir, genesis, tip).success &&
              files(dir.rootPath()) == before,
          "Damaged history was accepted or silently replaced");
}

void testCorruption(const Directory &dir, const Files &archive, const Files &complete) {
  const auto base = dir.rootPath() / "migrations";
  const auto rejectReplacement = [&](const fs::path &path, const std::string &bytes) {
    const auto original = AtomicFile::readTextFile(path);
    require(original != bytes, "Corruption case did not change any bytes");
    AtomicFile::writeTextFile(path, bytes);
    refuse(dir);
    AtomicFile::writeTextFile(path, original);
  };
  for (const auto &[name, bytes] : complete) {
    require(!bytes.empty(), "Empty migration file");
    rejectReplacement(base / name, bytes.substr(0, bytes.size() - 1));
  }
  // Valid predecessor bytes must not satisfy a later generation.
  rejectReplacement(base / "2.state", archive.at("1.state"));
  rejectReplacement(base / "current.nodo", archive.at("current.nodo"));
  require(!Migration::migrateHistorical(dir, genesis, tip, true).success &&
              files(base) == complete, "An explicit downgrade rewound the migration");
  require(AtomicFile::removeDurable(base / "1.state"), "Missing archived state");
  refuse(dir);
  AtomicFile::writeTextFile(base / "1.state", complete.at("1.state"));

  // A self-consistent local receipt and manifest have no authority over
  // the rules selected from independently pinned historical replay.
  auto record = complete.at("2.nodo");
  auto head = complete.at("current.nodo");
  const auto receipt = crypto::taggedHash("STORAGE-MIGRATION-RECORD", record).toHex();
  constexpr std::string_view field = "targetRules=";
  const auto rules = record.find(field);
  require(rules != std::string::npos, "Missing target rule commitment");
  record.replace(rules + field.size(), crypto::Hash256::HEX_SIZE,
                 crypto::sha256("unsupported rules").toHex());
  head.replace(head.find(receipt), receipt.size(),
               crypto::taggedHash("STORAGE-MIGRATION-RECORD", record).toHex());
  AtomicFile::writeTextFile(base / "2.nodo", record);
  rejectReplacement(base / "current.nodo", head);
  AtomicFile::writeTextFile(base / "2.nodo", complete.at("2.nodo"));

  auto inflated = storage::PersistedTipState::decode(complete.at("2.state"));
  inflated.protocolDomains.at("supply") =
      SupplyDomainCodec::encode(utils::Amount::fromRawUnits(supply + 1));
  rejectReplacement(base / "2.state", inflated.encode());
  auto manifest = AtomicFile::readTextFile(dir.manifestPath());
  manifest.replace(manifest.find(historical.toHex()), crypto::Hash256::HEX_SIZE, projected.toHex());
  rejectReplacement(dir.manifestPath(), manifest);
  manifest = AtomicFile::readTextFile(dir.manifestPath());
  manifest.replace(manifest.find("nodo/0.13"), 9, "nodo/0.14");
  rejectReplacement(dir.manifestPath(), manifest);

  const auto block = dir.blocksDirectoryPath() / "block_1.nodo";
  auto changed = AtomicFile::readTextFile(block);
  const auto certificate = changed.find("\nquorumCertificate=");
  require(certificate != std::string::npos, "Fixture has no QC");
  const auto end = changed.find('\n', certificate + 1);
  require(end != std::string::npos, "Missing certificate terminator");
  changed[end - 1] = changed[end - 1] == '0' ? '1' : '0';
  rejectReplacement(block, changed);
  check(Migration::verifyHistorical(dir, genesis, tip));
}

// A second process can itself die while cleaning a disposable temporary
// or making an already-renamed head durable. Derive its barriers from
// an identical interrupted directory, including the temporary filenames.
void interruptRecovery(const fs::path &cwd, const Directory &dir, std::string_view barrier) {
  const Directory recovery(cwd / "recovery");
  fs::copy(dir.rootPath(), recovery.rootPath(), fs::copy_options::recursive);
  {
    const Record record;
    check(Migration::migrateHistorical(recovery, genesis, tip));
  }
  const auto event = std::find_if(trace.begin(), trace.end(), [&](const std::string &step) {
    return step.starts_with(barrier);
  });
  require(event != trace.end(), "Missing recovery barrier " + std::string(barrier));
  interrupt(cwd, static_cast<std::size_t>(event - trace.begin()) + 1, *event);
  fs::remove_all(recovery.rootPath());
}

void run() {
  const Scratch scratch;
  const auto seed = fs::path(NODO_TEST_SPEC_DIRECTORY).parent_path().parent_path() /
                    "tests/fixtures/storage/schema-4";
  const auto original = files(seed);
  const Directory staged(scratch.root / "staged"), direct(scratch.root / "direct");
  fs::copy(seed, staged.rootPath(), fs::copy_options::recursive);
  fs::copy(seed, direct.rootPath(), fs::copy_options::recursive);
  {
    const storage::HistoryWriteLock lock(staged.rootPath());
    require(!Migration::migrateHistorical(staged, genesis, tip).success,
            "Migration raced another history writer");
  }
  require(!Migration::migrateHistorical(staged, tip, tip).success &&
              !Migration::migrateHistorical(staged, genesis, genesis).success &&
              !Migration::verifyHistorical(staged, genesis, tip).success &&
              files(staged.rootPath() / "migrations").empty(),
          "Invalid pins or absent installation accepted");

  check(Migration::migrateHistorical(staged, genesis, tip, true), true);
  check(Migration::verifyHistorical(staged, genesis, tip, true), true);
  const auto archive = files(staged.rootPath() / "migrations");
  require(!Migration::verifyHistorical(staged, genesis, tip).success,
          "First stage alone was accepted as the typed projection");
  check(Migration::migrateHistorical(staged, genesis, tip));
  const auto complete = files(staged.rootPath() / "migrations");
  checkImages(complete);
  testCorruption(staged, archive, complete);
  unchanged(staged, original);

  {
    const Record record;
    check(Migration::migrateHistorical(direct, genesis, tip));
  }
  const auto steps = trace;
  require(files(direct.rootPath() / "migrations") == complete,
          "Successive migration and direct installation disagree");
  unchanged(direct, original);
  for (const auto event : {"atomic.write", "atomic.sync", "atomic.rename", "atomic.sync-parent"}) {
    for (const auto name : {"pending.nodo", "1.state", "1.nodo", "2.state", "2.nodo", "current.nodo"})
      require(std::find(steps.begin(), steps.end(), std::string(event) + " " + name) != steps.end(),
              std::string("Unobserved migration barrier ") + event + " " + name);
  }
  require(std::count(steps.begin(), steps.end(), "atomic.rename current.nodo") == 2 &&
              std::count(steps.begin(), steps.end(), "atomic.remove pending.nodo") == 2,
          "Both migrations must publish and retire their journals");

  const Directory dir(scratch.root / "data");
  const auto base = dir.rootPath() / "migrations";
  unsigned published = 0;
  std::string firstJournal;
  bool checkedStaleJournal = false;
  bool interruptedCleanup = false;
  for (std::size_t i = 0; i < steps.size(); ++i) {
    try {
      fs::copy(seed, dir.rootPath(), fs::copy_options::recursive);
      interrupt(scratch.root, i + 1, steps[i]);
      unchanged(dir, original);
      if (steps[i] == "atomic.rename current.nodo") ++published;
      if (published) {
        const auto &visible = published == 1 ? archive : complete;
        for (const auto &[name, bytes] : visible)
          require(AtomicFile::readTextFile(base / name) == bytes,
                  "Published an incomplete or inconsistent migration");
      } else {
        require(!fs::exists(base / "current.nodo"), "Migration published too early");
      }
      const auto journal = base / "pending.nodo";
      const bool pending = fs::exists(journal);
      if (pending && (firstJournal.empty() || (published == 1 && !checkedStaleJournal))) {
        const auto bytes = AtomicFile::readTextFile(journal);
        if (firstJournal.empty()) {
          firstJournal = bytes;
          AtomicFile::writeTextFile(journal, "damaged");
          refuse(dir);
          AtomicFile::writeTextFile(journal, bytes);
        } else if (fs::exists(base / "2.state")) {
          // Even a correctly encoded earlier journal must not move the
          // publication pointer back or silently abandon the second phase.
          AtomicFile::writeTextFile(journal, firstJournal);
          refuse(dir);
          AtomicFile::writeTextFile(journal, bytes);
          checkedStaleJournal = true;
        }
      }
      const auto before = files(base);
      require(Migration::verifyHistorical(dir, genesis, tip).success == (published == 2 && !pending) &&
                  files(base) == before,
              "Read-only verification accepted a partial migration or changed files");
      if (!interruptedCleanup && steps[i] == "atomic.sync pending.nodo") {
        interruptRecovery(scratch.root, dir, "migration.discard-temp ");
        interruptedCleanup = true;
      } else if (steps[i] == "atomic.rename current.nodo") {
        interruptRecovery(scratch.root, dir, "atomic.sync-parent current.nodo");
      }
      check(Migration::migrateHistorical(dir, genesis, tip));
      {
        const Record record;
        check(Migration::verifyHistorical(dir, genesis, tip));
        const auto again = Migration::migrateHistorical(dir, genesis, tip);
        check(again);
        require(again.actions.empty() && trace.empty(), "Repeated a completed migration");
      }
      require(files(base) == complete, "Recovery diverged from the uninterrupted publication");
      unchanged(dir, original);
      fs::remove_all(dir.rootPath());
    } catch (const std::exception &error) {
      throw std::runtime_error("Migration interruption " + std::to_string(i + 1) +
                               " after " + steps[i] + " failed: " + error.what());
    }
  }
  require(checkedStaleJournal, "No second migration with persisted state and a journal");
  std::cout << "Verified " << steps.size() << " migration and 3 recovery process interruptions.\n";
}
} // namespace

int main() {
  try {
#ifdef _WIN32
    if (std::wstring_view(::GetCommandLineW()) == child) return probe();
#endif
    run();
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
