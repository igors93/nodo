#include "../common/PendingTransactionFixture.hpp"
#include "../common/ConsensusPhaseTestFixtures.hpp"
#include "../common/TestFramework.hpp"

#include "consensus/ConsensusRecoveryStore.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistentChainStore.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace fs = std::filesystem;
using namespace nodo;
using namespace nodo::node;
using storage::AtomicFile;
using test::require;
using Directory = NodeDataDirectoryConfig;
constexpr std::int64_t start = 1910000000;

struct Scratch {
  const fs::path root = fs::temp_directory_path() / ("nodo-loss-" + std::to_string(
      std::chrono::steady_clock::now().time_since_epoch().count()));
  Scratch() { require(fs::create_directory(root), "Cannot create isolated storage image"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(root, ignored);
  }
};

// Model a device that loses all volatile writes at once. The hook follows
// the actual batch publication. A data flush preserves an existing table's
// bytes, whereas a new name needs both flushed bytes and a namespace barrier.
// Reconstructing these images exercises the real recovery code independently
// of the host page cache. It cannot certify a physical device or its firmware.
using Image = std::map<fs::path, std::optional<std::string>>;
struct PowerModel {
  explicit PowerModel(const Directory &dir) : live(dir) {}
  const Directory &live;
  Image durable;
  std::set<fs::path> flushed, renamed, dirty;
  std::map<std::string, Image> cuts;

  void observe(std::string_view step, const fs::path &file) {
    const auto journal = FinalizedBlockStore::commitJournalPath(live);
    const auto manifest = live.manifestPath();
    if (step == "atomic.write" && file != journal) {
      require(durable.contains(journal) && durable.at(journal),
              "Publication preceded the durable undo journal");
    } else if (step == "atomic.sync") {
      flushed.insert(file);
    } else if (step == "atomic.rename") {
      require(flushed.erase(file) == 1, "Atomic replacement preceded its file flush");
      if (file == manifest) {
        require(dirty.empty() && renamed.empty(), "Manifest published before store barrier");
        cuts.emplace("lost-manifest-rename", durable);
      }
    } else if (step == "atomic.remove" && file == journal) {
      cuts.emplace("lost-journal-removal", durable);
    } else if (step == "atomic.sync-parent") {
      if (!fs::exists(file)) durable[file] = std::nullopt;
      else if (fs::is_regular_file(file)) durable[file] = AtomicFile::readTextFile(file);
      if (file == journal && durable.at(file)) cuts.emplace("journal-only", durable);
      if (file == manifest) cuts.emplace("before-cleanup", durable);
    } else if (step == "store.write" || step == "store.truncate") {
      require(durable.contains(journal) && durable.at(journal),
              "Store mutation preceded the durable undo journal");
      dirty.insert(file);
    } else if (step == "store.sync") {
      dirty.erase(file);
      if (file.extension() == ".tmp") {
        flushed.insert(file);
      } else {
        durable[file] = AtomicFile::readTextFile(file);
        if (file.filename() == "blocks.dat") cuts.emplace("partial-tables", durable);
      }
    } else if (step == "store.rename") {
      auto temporary = file;
      temporary += ".tmp";
      require(flushed.erase(temporary) == 1, "Store replacement preceded its file flush");
      renamed.insert(file);
    } else if (step == "store.sync-parent") {
      for (const auto &name : renamed) durable[name] = AtomicFile::readTextFile(name);
      renamed.clear();
    }
  }

  void restore(const Directory &seed, const Directory &target, const Image &image) const {
    fs::copy(seed.rootPath(), target.rootPath(), fs::copy_options::recursive);
    for (const auto &[file, bytes] : image) {
      const auto relative = file.lexically_relative(live.rootPath());
      require(!relative.empty() && *relative.begin() != "..", "Unexpected image path");
      const auto path = target.rootPath() / relative;
      if (bytes) AtomicFile::writeTextFile(path, *bytes);
      else AtomicFile::removeDurable(path);
    }
  }
};

struct RecordBarriers {
  static inline thread_local PowerModel *active = nullptr;
  explicit RecordBarriers(PowerModel &model) {
    active = &model;
    AtomicFile::setFaultHookForTesting([](std::string_view step, const fs::path &file) {
      active->observe(step, file);
    });
  }
  ~RecordBarriers() {
    AtomicFile::setFaultHookForTesting(nullptr);
    active = nullptr;
  }
};

struct Fixture {
  const crypto::KeyPair validator = crypto::KeyPair::createDeterministicBls12381KeyPair("loss-validator");
  const crypto::KeyPair user = test::consensusTestUserKey("loss-user");
  const config::GenesisConfig genesis{
      config::NetworkParameters::developmentLocal(), start,
      {config::BootstrapValidatorConfig::funded(validator, 1, 1'000'000, "v1")},
      {test::fundedConsensusTestAccount(user)}, "loss-genesis"};
  const p2p::PeerInfo peer{"loss-peer", "127.0.0.1:29912",
                           genesis.networkParameters().protocolVersion(), 0, start};

  NodeRuntime load(const Directory &dir, bool full = false) const {
    auto result = RuntimeStateLoader::loadFromDataDirectory(dir, genesis, peer, full);
    require(result.loaded(), dir.rootPath().filename().string() + " refused: " + result.reason());
    return result.runtime();
  }

  RuntimeBlockPipelineResult produce(NodeRuntime &runtime) const {
    const crypto::Bls12381SignatureProvider provider;
    const auto now = start + 10 * static_cast<std::int64_t>(runtime.blockchain().nextHeight());
    auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {1, 1, 1, now}, crypto::Signer(validator, provider));
    require(result.finalized() && result.finalizedTransactionIds().size() == 1, result.reason());
    return result;
  }

  void seed(const Directory &dir) const {
    const auto init = NodeDataDirectory::initialize(dir, genesis, peer, start);
    require(init.initialized(), init.reason());
    auto runtime = load(dir);
    test::admitConsensusTestTransfer(runtime, user, 1, start + 1);
    const auto first = produce(runtime);
    const auto saved = FinalizedBlockStore::persistStaged(dir, runtime, first, start + 12);
    require(saved.success() && !saved.maintenancePending(), saved.reason());
    for (unsigned nonce = 2; nonce <= 4; ++nonce)
      test::admitConsensusTestTransfer(runtime, user, nonce, start + 12 + nonce);
    for (const auto &tx : runtime.mempool().transactionsForBlock(3)) {
      test::seedPendingFile(dir, tx, start + 17);
    }
  }

  void publish(PowerModel &model) const {
    auto staged = load(model.live);
    require(staged.mempool().size() == 3, "Incomplete pending set");
    const std::vector<RuntimeBlockPipelineResult> blocks{produce(staged), produce(staged)};
    const RecordBarriers trace(model);
    const auto result = FinalizedBlockStore::persistBatch(model.live, staged, blocks, start + 40);
    require(result.success() && !result.maintenancePending(), result.reason());
  }

  void check(const Directory &dir, const Directory &reference) const {
    const auto expected = NodeDataDirectory::loadManifest(reference).manifest();
    const auto height = expected.latestBlockHeight();
    const auto label = dir.rootPath().filename().string();
    for (const bool full : {false, true}) {
      const auto runtime = load(dir, full);
      const auto &chain = runtime.blockchain();
      const auto store = runtime.persistentChainStore();
      const auto slot = store->loadLatestTipState(height);
      require(runtime.isHistoryValid() && chain.tipHeight() == height &&
                  chain.tipHash() == expected.latestBlockHash() &&
                  chain.tipStateRoot() == expected.latestStateRoot() &&
                  slot && slot->height == height && slot->blockHash == chain.tipHash() &&
                  slot->stateRoot == expected.latestStateRoot() &&
                  AtomicFile::readTextFile(dir.manifestPath()) == expected.toFileContents() &&
                  store->storedFinalizationRecordCount() == height &&
                  store->verifyLookupIndexes() &&
                  !fs::exists(FinalizedBlockStore::commitJournalPath(dir)) &&
                  AtomicFile::readTextFile(dir.consensusRecoveryPath()) ==
                      AtomicFile::readTextFile(reference.consensusRecoveryPath()),
              label + " recovered a mixed history or stale consensus state");
      for (unsigned h = 1; h <= 3; ++h) {
        const auto qc = store->loadFinalizationRecord(h);
        if (h > height) {
          require(!qc && !store->loadBlockByHeight(h) && !store->loadStateRoot(h) &&
                      !fs::exists(FinalizedBlockStore::blockFilePath(dir, h)),
                  "Unpublished history survived rollback");
          continue;
        }
        const auto artifact = FinalizedBlockArtifactCodec::readBlockArtifactFile(
            FinalizedBlockStore::blockFilePath(reference, h));
        require(qc && qc->encode() == artifact.finalizedRecord().encode() &&
                    chain.hashAtHeight(h) == artifact.block().hash(),
                "Recovered block or QC differs from the reference");
      }
      require(runtime.mempool().size() == 4 - height, label + " lost pending transactions");
      for (const auto &tx : runtime.mempool().transactionsForBlock(3))
        require(AtomicFile::readTextFile(PersistentMempoolStore::transactionFilePath(dir, tx.id())) ==
                    AtomicFile::readTextFile(PersistentMempoolStore::transactionFilePath(reference, tx.id())),
                label + " restored the wrong pending transaction");
    }
  }
};

void run() {
  const Scratch scratch;
  const Directory seed(scratch.root / "seed"), live(scratch.root / "live");
  const Fixture fixture;
  fixture.seed(seed);
  fs::copy(seed.rootPath(), live.rootPath(), fs::copy_options::recursive);
  PowerModel model(live);
  fixture.publish(model);
  const auto journal = FinalizedBlockStore::commitJournalPath(live);
  require(model.cuts.size() == 5 && !model.durable.at(journal), "Incomplete barrier trace");
  for (const std::string cut : {"journal-only", "partial-tables", "lost-manifest-rename",
                                "before-cleanup", "lost-journal-removal"}) {
    const Directory target(scratch.root / cut);
    auto image = model.cuts.at(cut);
    const bool published = cut == "before-cleanup" || cut == "lost-journal-removal";
    require(!image.at(journal).value().empty() && image.contains(live.manifestPath()) == published,
            "Incorrect transaction boundary at " + cut);
    if (cut == "partial-tables") {
      // Some dirty sectors reached the medium out of order. The QC table
      // contains part of the append before its corresponding index survived.
      const auto name = live.chainStoreDirectoryPath() / "finality.dat";
      auto bytes = AtomicFile::readTextFile(name);
      const auto oldSize = fs::file_size(seed.chainStoreDirectoryPath() / name.filename());
      require(bytes.size() > oldSize + 1, "No QC append to tear");
      bytes.resize(oldSize + 1);
      image[name] = std::move(bytes);
    }
    model.restore(seed, target, image);
    fixture.check(target, published ? live : seed);
  }

  // Existing V2 directories have the same append payload without the two
  // new digests. Exercise both outcomes of that recovery path.
  for (const std::string cut : {"lost-manifest-rename", "before-cleanup"}) {
    const Directory target(scratch.root / ("v2-" + cut));
    auto image = model.cuts.at(cut);
    auto &bytes = image.at(journal).value();
    constexpr std::string_view magic = "NODO_FINALIZATION_COMMIT_V3\n";
    constexpr auto digest = crypto::Hash256::SIZE;
    require(bytes.starts_with(magic) && bytes.size() > magic.size() + 3 * digest,
            "Missing V3 finalization journal");
    const auto body = bytes.substr(magic.size() + digest, bytes.size() - magic.size() - 3 * digest);
    bytes = "NODO_FINALIZATION_COMMIT_V2\n" + crypto::sha256(body).toBytes() + body;
    model.restore(seed, target, image);
    fixture.check(target, cut == "before-cleanup" ? live : seed);
  }

  // These images violate a completed barrier. If storage lost acknowledged
  // bytes, refusing startup is the only safe outcome for either reload mode.
  for (const auto &lost : {journal, live.chainStoreDirectoryPath() / "finality.dat",
                           live.chainStoreDirectoryPath() / "tipstate.pages",
                           live.runtimeSnapshotPath(),
                           FinalizedBlockStore::blockFilePath(live, 3), live.consensusRecoveryPath()}) {
    const Directory target(scratch.root / ("broken-" + lost.filename().string()));
    auto image = model.cuts.at("before-cleanup");
    if (lost == journal) image.at(lost).value().pop_back();
    else require(image.erase(lost) == 1, "No acknowledged data to discard");
    model.restore(seed, target, image);
    for (const bool full : {false, true}) {
      const auto result = RuntimeStateLoader::loadFromDataDirectory(
          target, fixture.genesis, fixture.peer, full);
      require(!result.loaded() && fs::exists(FinalizedBlockStore::commitJournalPath(target)),
              "Lost acknowledged data bypassed recovery: " + lost.filename().string());
    }
  }
  // A syntactically valid cursor at the expected height can still belong
  // to a different round. Recovery cannot invent progress on behalf of
  // a signer that was blocked throughout the pending append.
  const Directory mixed(scratch.root / "mixed-round");
  model.restore(seed, mixed, model.cuts.at("before-cleanup"));
  const auto cursor = mixed.consensusRecoveryPath();
  const auto original = consensus::ConsensusRecoveryStore::load(cursor);
  require(original && consensus::ConsensusRecoveryStore::save(cursor,
              {original->height(), original->round(), original->proposerAddress(),
               original->roundStartedAt() + 1}),
          "Cannot build a different cursor at the same height");
  for (const bool full : {false, true}) {
    const auto result = RuntimeStateLoader::loadFromDataDirectory(
        mixed, fixture.genesis, fixture.peer, full);
    require(!result.loaded() && fs::exists(FinalizedBlockStore::commitJournalPath(mixed)),
            "Mixed consensus cursor at the right height escaped recovery");
  }
  AtomicFile::writeTextFile(cursor, AtomicFile::readTextFile(live.consensusRecoveryPath()));
  fixture.check(mixed, live);
}
} // namespace

int main() {
  try {
    run();
    std::cout << "Verified simulated volatile data and metadata loss at batch barriers.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Storage loss simulation failed: " << error.what() << '\n';
    return 1;
  }
}
