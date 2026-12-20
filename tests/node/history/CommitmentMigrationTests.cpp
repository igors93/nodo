#include "../../common/TestFramework.hpp"

#include "core/StateRootCalculator.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/history/CommitmentMigration.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistedTipState.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using Migration = CommitmentMigration;
using Dir = NodeDataDirectoryConfig;
using File = storage::AtomicFile;
using Image = storage::PersistedTipState;
using Hash = crypto::Hash256;
using test::require;

// Frozen 0.17 localnet height 1 produced by FinalizedBlockStoreTests at
// bbf9621, before the keyed commitment change. Pins come from the manifest,
// the SHA-256 of the encoded QC and the checksum of the slot payload.
const CommitmentAnchor anchor{
    "nodo/0.17", "nodo-localnet-1", 1,
    Hash::parseHex("8882e0ac52d5529fe78175a40513df2c1e48e87b1d1d88e79411398cb7dc0cad"),
    Hash::parseHex("75b4eee3d71d9019712ae505363984f93027ff2b1afc1937a318b8449283e1c7"),
    Hash::parseHex("15f0bd5e4070a8138e2cf7f182291d914e9961a3e7e429156fe84b3f336ea395"),
    Hash::parseHex("5d40a8c7f03876cf547e130c81cb36ffd09e3dc032e90144ecf7020951459b5c"),
    Hash::parseHex("7130884143a57dee14073d8dde9ea986ed62d964bb0f38dfba14caa61a6b9bbc")};

const std::string &original() {
  static const auto bytes = serialization::KeyValueFileDocument("fixture", {{"image",
      "8882e0ac52d5529fe78175a40513df2c1e48e87b1d1d88e79411398cb7dc0cad000000000000000175b4eee3d71d"
      "9019712ae505363984f93027ff2b1afc1937a318b8449283e1c715f0bd5e4070a8138e2cf7f182291d914e9961a3"
      "e7e429156fe84b3f336ea3959c67ab59b9be8c4a9d61821d836b0c3960aceaf5b5757ba9c7042082a66a37951545"
      "7c84ce34fbe70f8c49e80ff2a5cd84e3ecaef4b0f2d780ef49915d1aa4490000000201f60f5f3ab50bf20ce691e9"
      "20239acc0907ea380d000000e8d4a4e5080000000000000001000000000f73746f72652d726563697069656e7400"
      "000000000003e8000000000000000000000008000000056275726e730000006f4e4f444f00000126000000010000"
      "005f4e4f444f000001022f121e8c68ddafaf169570a9ae4551f73348328595e1e9ffec8787f2dbaac84c00000000"
      "000000010000000000000001000000000d6e6f646f5f6665655f706f6f6c00000000000027100000000866656520"
      "6275726e0000000009636f696e5f6c6f7473000001c74e4f444f00000145000000be8882e0ac52d5529fe78175a4"
      "0513df2c1e48e87b1d1d88e79411398cb7dc0cad000000086c6f63616c6e65740000000f6e6f646f2d6c6f63616c"
      "6e65742d310000000101f60f5f3ab50bf20ce691e920239acc0907ea380d000000e8d4a510000000000000000000"
      "000000013847ea49f5cd711919253cc7a3be244f8b7c025d96c3abce205720a1d075c97a019ac06b63d40631ac40"
      "1a810b89d2f2f5f59ddf75019ac06b63d40631ac401a810b89d2f2f5f59ddf7500000000000f4240000000010100"
      "00000000000001000000ec000000e84e4f444f000000020000000f6e6f646f2d6c6f63616c6e65742d310101f60f"
      "5f3ab50bf20ce691e920239acc0907ea380d000000000f73746f72652d726563697069656e740000000000000001"
      "00000000713fb30a00000000000003e80000000000002710000000000000000001000000764e4f444f0000010b00"
      "000001010100000020c9d163d9629fd9288fd90cedec22988799d9075478ed8713c79bf95eec6bbb8e0000004071"
      "deff2895826996c50acf962593bf859f8210739f3f19d709d950441d04693c40690836443b9661e78b1e5b3523aa"
      "1466287d4d698d31047bc5b97fe0fb380a0000000a676f7665726e616e6365000000144e4f444f00000140000000"
      "00000000000000000000000008736c617368696e670000000c4e4f444f0000012400000000000000077374616b69"
      "6e67000001664e4f444f0000014300000001019ac06b63d40631ac401a810b89d2f2f5f59ddf7500000000000f42"
      "4000000000000000000000000000010000008b019ac06b63d40631ac401a810b89d2f2f5f59ddf75019ac06b63d4"
      "0631ac401a810b89d2f2f5f59ddf7500000000000f42400000000000000000000000000000000000000000000000"
      "00000000000000000000000000000000000000000000000001000000000000000100000000000000000000000000"
      "000000000000000000000000000000000000000100000000000000013847ea49f5cd711919253cc7a3be244f8b7c"
      "025d96c3abce205720a1d075c97a019ac06b63d40631ac401a810b89d2f2f5f59ddf75019ac06b63d40631ac401a"
      "810b89d2f2f5f59ddf75019ac06b63d40631ac401a810b89d2f2f5f59ddf7501000000000000000000000000000f"
      "424000000000000f4240000000000000000000000000000000000000000000000000000000000000000000000006"
      "737570706c79000000104e4f444f00000125000000e8d4b42b300000001176616c696461746f725f776569676874"
      "73000000203975c897da500f9df7b3b96ada4a848c4236702e9941acc9b91816701eb1ff990000000a76616c6964"
      "61746f7273000001574e4f444f0000000a00000001000001470200000000713fb30000000000000f424000000000"
      "000000000000000000000000000000356e6f646f3139616330366236336434303633316163343031613831306238"
      "3964326632663566353964646637353434383234393035000000e94e4f444f00000110019ac06b63d40631ac401a"
      "810b89d2f2f5f59ddf750300000030b86325e927d26333264c76947e2c1e05d1a4612093da58435fbcafad3d1969"
      "54dee31c9f6cbee41d0c420460de997bd400000000000000010000001f66696e616c697a65642d626c6f636b2d73"
      "746f72652d76616c696461746f7200000000713fb30000000060a6f3881a93a7f91086a22ee52aa1136994e8f978"
      "96071a93561fb1362ad697d633abc5b37775b0f86061ee51c16a1cb40ee7dae3342d4ce2046915bb54d6d312881d"
      "307cc4f685d4ea021440d509435dfe70a8e457600a62343af729324f2bf9"}}).requireBytes("image");
  return bytes;
}

struct Workspace {
  const fs::path root = fs::temp_directory_path() / ("nodo-projection-" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  const Dir dir{root / "data"};
  const fs::path input = dir.rootPath() / Migration::sourceName;
  const fs::path base = dir.rootPath() / "migrations";
  Workspace() {
    require(fs::create_directory(root) && fs::create_directory(dir.rootPath()),
            "Cannot create projection workspace.");
    File::writeTextFile(input, original());
  }
  ~Workspace() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

using Files = std::map<fs::path, std::string>;
Files capture(const fs::path &base) {
  Files files;
  for (const auto &entry : fs::directory_iterator(base))
    files.emplace(entry.path().filename(), File::readTextFile(entry.path()));
  return files;
}

void validate(const StorageMigrationResult &result) {
  require(result.success, result.reason);
  require(result.fromVersion == 17 && result.toVersion == 18 && result.height == 1 &&
              result.supplyRaw == 1'000'000'990'000 && result.inputRoot == anchor.stateRoot &&
              result.outputRoot == Hash::parseHex(
                  "9db30b484f8510d74d129349bd2eedcb818615cd4036bea9d7a256eeacd97558") &&
              result.sourceRules != result.targetRules,
          "Incorrect commitment version, state root or monetary supply.");
}

void refuse() {
  Workspace workspace;
  auto reject = [&](CommitmentAnchor pin) {
    require(!Migration::install(workspace.dir, pin).success && !fs::exists(workspace.base),
            "An unverified boundary acquired a migration journal.");
  };
  auto pin = anchor;
  pin.sourceProtocol = "nodo/0.18";
  reject(pin);
  pin = anchor;
  pin.genesis = crypto::sha256("other");
  reject(pin);
  pin = anchor;
  pin.chainId = "other";
  reject(pin);
  pin = anchor;
  ++pin.height;
  reject(pin);
  for (auto member : {&CommitmentAnchor::block, &CommitmentAnchor::stateRoot,
                      &CommitmentAnchor::imageHash, &CommitmentAnchor::certificateHash}) {
    pin = anchor;
    pin.*member = {};
    reject(pin);
  }
  {
    storage::HistoryWriteLock lock(workspace.dir.rootPath());
    reject(anchor);
  }
  // Pin matching altered bytes too, forcing the adapter to check the root,
  // the lot genesis and the independently reconciled supply.
  const auto altered = [&](const Image &image, CommitmentAnchor changed) {
    const auto bytes = image.encode();
    File::writeTextFile(workspace.input, bytes);
    changed.imageHash = crypto::sha256(bytes);
    reject(changed);
  };
  auto image = Image::decode(original());
  image.accountRoot = crypto::sha256("other accounts");
  altered(image, anchor);
  image = Image::decode(original());
  pin = anchor;
  image.genesisConfigId = pin.genesis = crypto::sha256("other chain");
  altered(image, pin);
  image = Image::decode(original());
  image.protocolDomains["supply"] = SupplyDomainCodec::encode(utils::Amount{1});
  altered(image, anchor);
  core::AccountStateView accounts;
  for (const auto &item : image.accounts) require(accounts.putAccount(item), "Invalid fixture.");
  pin = anchor;
  image.stateRoot = pin.stateRoot = core::StateRootCalculator::calculateProtocolStateRoot(
      accounts, image.protocolDomains).value();
  altered(image, pin);
  File::writeTextFile(workspace.input, original());
  fs::resize_file(workspace.input, Image::kMaxEncodedBytes + 1);
  reject(anchor);
  File::writeTextFile(workspace.input, original());
  File::writeTextFile(workspace.dir.manifestPath(), "untouched");
  reject(anchor);
  require(File::readTextFile(workspace.dir.manifestPath()) == "untouched",
          "Projection overwrote a node manifest.");
}

std::vector<std::string> events;
std::size_t stop = 0;
std::string expected;
constexpr int interrupted = 93;
#ifdef _WIN32
constexpr wchar_t child[] = L"CommitmentProbe node_history_CommitmentMigrationTests";
#endif

void trace(std::string_view event, const fs::path &file) {
  if (event == "windows.retry") return;
  events.emplace_back(std::string(event) + " " + file.filename().string());
  // No stack unwinding or temporary-file cleanup in a stopped child.
  if (events.size() == stop) std::_Exit(events.back() == expected ? interrupted : 3);
}

struct Hook {
  explicit Hook(File::FaultHook hook) {
    events.clear();
    File::setFaultHookForTesting(hook);
  }
  ~Hook() { File::setFaultHookForTesting(nullptr); }
};

void changedSource() {
  Workspace workspace;
  {
    Hook hook([](std::string_view event, const fs::path &file) {
      if (event == "atomic.rename" && file.filename() == "2.nodo")
        std::ofstream(file.parent_path().parent_path() / Migration::sourceName,
                      std::ios::binary | std::ios::trunc) << "changed";
    });
    require(!Migration::install(workspace.dir, anchor).success,
            "Published after the source changed.");
  }
  File::writeTextFile(workspace.input, original());
  require(!Migration::verify(workspace.dir, anchor).success, "Verified an unfinished projection.");
  validate(Migration::install(workspace.dir, anchor));
}

int probe() {
  std::ifstream plan("cut");
  require((plan >> stop >> std::ws) && stop && std::getline(plan, expected),
          "Missing commitment failure point.");
  Hook hook(trace);
  (void)Migration::install(Dir(fs::current_path() / "data"), anchor);
  return 1;
}

void interrupt(const fs::path &root, std::size_t step, const std::string &event) {
  std::ofstream(root / "cut") << step << " " << event << "\n";
#ifdef _WIN32
  std::wstring executable(32768, L'\0');
  const auto length = ::GetModuleFileNameW(nullptr, executable.data(),
                                           static_cast<DWORD>(executable.size()));
  require(length && length < executable.size(), "Cannot locate the projection test.");
  executable.resize(length);
  std::wstring command(child);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  require(::CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, root.c_str(), &startup, &process),
          "Cannot launch the commitment probe.");
  ::CloseHandle(process.hThread);
  DWORD code = 0;
  const bool done = ::WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0 &&
                    ::GetExitCodeProcess(process.hProcess, &code);
  if (!done) ::TerminateProcess(process.hProcess, 2);
  ::CloseHandle(process.hProcess);
  require(done && code == interrupted, "Probe missed its requested interruption.");
#else
  const auto pid = ::fork();
  require(pid >= 0, "Cannot launch the commitment probe.");
  if (!pid) {
    ::alarm(30);
    try {
      fs::current_path(root);
      std::_Exit(probe());
    } catch (...) {
      std::_Exit(2);
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0)
    require(errno == EINTR, "Cannot wait for the commitment probe.");
  require(WIFEXITED(status) && WEXITSTATUS(status) == interrupted,
          "Probe missed its requested interruption.");
#endif
}

void run() {
  require(crypto::sha256(original()) == anchor.imageHash, "Invalid frozen input.");
  refuse();
  changedSource();
  Workspace normal;
  {
    Hook hook(trace);
    validate(Migration::install(normal.dir, anchor));
  }
  const auto steps = events;
  require(std::count(steps.begin(), steps.end(), "atomic.rename current.nodo") == 2 &&
              std::count(steps.begin(), steps.end(), "atomic.remove pending.nodo") == 2,
          "Did not observe both atomic publications and journal retirements.");
  const auto baseline = capture(normal.base);
  require(baseline.at("1.state") == original() && baseline.at("2.state").size() <= 8192,
          "Lost the source image or wrote an unbounded projection.");
  validate(Migration::verify(normal.dir, anchor));
  const auto again = Migration::install(normal.dir, anchor);
  validate(again);
  require(again.actions.empty() && capture(normal.base) == baseline, "Rewrote an existing generation.");
  for (const auto &[name, bytes] : baseline) {
    File::writeTextFile(normal.base / name, bytes + "x");
    require(!Migration::verify(normal.dir, anchor).success &&
                !Migration::install(normal.dir, anchor).success &&
                File::readTextFile(normal.base / name) == bytes + "x",
            "An altered image, receipt or head was accepted or overwritten.");
    File::writeTextFile(normal.base / name, bytes);
  }
  auto changed = anchor;
  changed.certificateHash = crypto::sha256("different certificate");
  require(!Migration::verify(normal.dir, changed).success,
          "Replaced the pinned certificate for an existing receipt.");
  require(File::removeDurable(normal.input), "Cannot detach the original export.");
  const auto view = Migration::rebuild(normal.dir, anchor);
  validate(view.result);
  const auto accounts = core::AccountStateView::fromTree(view.trees.at("accounts"));
  auto state = restoreExecutionTrees(accounts, view.trees, view.summaries);
  require(view.result.outputRoot ==
              core::StateRootCalculator::calculateProtocolStateRoot(accounts, encodeChangedDomains(state)) &&
              ProtocolDomainCodec::encodeState(state) == Image::decode(original()).protocolDomains &&
              !fs::exists(normal.dir.manifestPath()), "Archive did not reproduce the verified state.");

  for (std::size_t i = 0; i < steps.size(); ++i) {
    Workspace attempt;
    interrupt(attempt.root, i + 1, steps[i]);
    require(File::readTextFile(attempt.input) == original(), "Interrupted write modified the source.");
    validate(Migration::install(attempt.dir, anchor));
    validate(Migration::verify(attempt.dir, anchor));
    require(capture(attempt.base) == baseline, "Recovery differs after " + steps[i]);
  }
  std::cout << "Recovered " << steps.size() << " interrupted commitment projections at "
            << view.result.outputRoot.toHex() << ".\n";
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
