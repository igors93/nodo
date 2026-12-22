#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"
#include "../protection/ProtectionVectorSupport.hpp"
#include "../../src/funding/FundingLedgerTables.hpp"

#include "funding/FundingStore.hpp"
#include "storage/AtomicFile.hpp"

#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace nodo;
using nodo::funding::Bytes;
using nodo::funding::Bytes32;
using nodo::funding::FundingBooks;
using nodo::funding::FundingContext;
using nodo::funding::FundingStore;
using nodo::funding::HeightDecisions;
using nodo::funding::HeightRecords;
using nodo::funding::RuleActivation;
using nodo::funding::StoreBlocked;
using nodo::storage::AtomicFile;
using nodo::test::require;
using Json = nlohmann::json;
using nodo::test::protection::hash;
using nodo::test::protection::hexBytes;
namespace fs = std::filesystem;
namespace tables = nodo::funding::ledger;
constexpr std::uint8_t kStateRow = 0;

// --- fixture ---------------------------------------------------------------------

struct Fixture {
  std::string name;
  std::uint64_t first = 0;
  std::uint64_t last = 0;
  Json context;
  Json final;
  Json targets;
  Json chain; // the 3.21 synthetic chain with this fixture's clock
  std::map<std::uint64_t, HeightRecords> records;
  std::map<std::uint64_t, std::pair<std::vector<std::string>, std::vector<std::string>>> expected;

  HeightRecords at(std::uint64_t height) const {
    const auto found = records.find(height);
    return found == records.end() ? HeightRecords{height, {}, {}} : found->second;
  }
  std::uint64_t target(const char *name) const { return targets.at(name).get<std::uint64_t>(); }
};

struct All {
  Json raw;
  Json protectionContext;
  std::vector<Fixture> fixtures;
};

All load() {
  All all;
  all.raw = Json::parse(test::readSpecFile("funding-persistence-vectors.json"));
  const Json protection =
      Json::parse(test::readSpecFile(all.raw.at("protection_fixture").get<std::string>()))
          .at("scenario");
  all.protectionContext = protection.at("context");
  for (const auto &raw : all.raw.at("fixtures")) {
    Fixture fx;
    fx.name = raw.at("name").get<std::string>();
    fx.first = raw.at("first").get<std::uint64_t>();
    fx.last = raw.at("last").get<std::uint64_t>();
    fx.context = raw.at("context");
    fx.final = raw.at("final");
    fx.targets = raw.at("targets");
    fx.chain = all.protectionContext;
    fx.chain["origin"] = fx.context.at("origin");
    fx.chain["spacing"] = fx.context.at("spacing");
    fx.chain["jumps"] = fx.context.at("jumps");
    const auto through = raw.at("protection_through").get<std::uint64_t>();
    for (const auto &step : protection.at("steps")) {
      const auto h = step.at("height").get<std::uint64_t>();
      if (h > through) {
        continue;
      }
      auto &entry = fx.records[h];
      entry.height = h;
      entry.protection.push_back(hexBytes(step.at("hex")));
      fx.expected[h].first.push_back(step.at("expect").get<std::string>());
    }
    for (const auto &step : raw.at("steps")) {
      const auto h = step.at("height").get<std::uint64_t>();
      require(step.at("ledger") == "funding", "funding steps only");
      auto &entry = fx.records[h];
      entry.height = h;
      entry.funding.push_back(hexBytes(step.at("hex")));
      fx.expected[h].second.push_back(step.at("expect").get<std::string>());
    }
    all.fixtures.push_back(std::move(fx));
  }
  return all;
}

// The 3.21 synthetic chain gives header IDs and times; its fixture context
// gives the frozen epoch weights.
class Chain final : public protection::FinalizedChainView, public funding::HeaderView {
public:
  explicit Chain(const Fixture &fx) : m_chain(fx.chain) {
    for (const auto &[epoch, entry] : fx.context.at("epochs").items()) {
      m_epochs[std::stoull(epoch)] = {entry.at(0).get<std::uint64_t>(), hash(entry.at(1))};
    }
  }
  std::optional<protection::FinalizedHeader> header(std::uint64_t height) const override {
    return m_chain.header(height);
  }
  std::optional<std::int64_t> time(std::uint64_t height) const override {
    return m_chain.header(height)->time;
  }
  std::optional<funding::EpochWeight> epoch(std::uint64_t epoch) const override {
    const auto found = m_epochs.find(epoch);
    return found == m_epochs.end() ? std::nullopt : std::optional(found->second);
  }

private:
  test::protection::SyntheticChain m_chain;
  std::map<std::uint64_t, funding::EpochWeight> m_epochs;
};

funding::GenesisPins pins(const Json &raw) {
  funding::GenesisPins pins;
  pins.chainId = raw.at("chain_id").get<std::string>();
  pins.genesisTime = raw.at("genesis_time").get<std::int64_t>();
  pins.ruleHash = hash(raw.at("rule_hash"));
  pins.manifestDigest = hash(raw.at("manifest_digest"));
  pins.creatorKey = hash(raw.at("creator_key"));
  for (const auto &entry : raw.at("review")) {
    pins.review.emplace_back(hash(entry.at(0)), hash(entry.at(1)));
  }
  pins.creatorControl = hash(raw.at("creator_control"));
  for (const auto &key : raw.at("test_keys")) {
    pins.testKeys.push_back(hash(key));
  }
  return pins;
}

std::vector<RuleActivation> upgrades(const Fixture &fx) {
  std::vector<RuleActivation> out;
  for (const auto &entry : fx.context.at("upgrades")) {
    out.push_back({hash(entry.at(1)), entry.at(0).get<std::uint64_t>()});
  }
  return out;
}

FundingContext context(const All &all, const Fixture &fx,
                       std::optional<std::vector<RuleActivation>> schedule = std::nullopt) {
  FundingContext ctx;
  ctx.genesis = hexBytes(all.raw.at("genesis"));
  ctx.pins = pins(all.raw.at("pins"));
  const Json &point = fx.context.at("checkpoint");
  if (!point.is_null()) {
    funding::Checkpoint base;
    base.clock = hexBytes(point.at("clock"));
    base.protectionReserve = point.at("reserves").at(0).get<std::uint64_t>();
    base.validatorReserve = point.at("reserves").at(1).get<std::uint64_t>();
    base.minted = point.at("minted").get<std::uint64_t>();
    for (const auto &[lot, state] : point.at("lots").items()) {
      base.lots[Bytes32::parseHex(lot)] = {state.at(kStateRow).get<std::uint64_t>(),
                                           state.at(1).get<std::uint64_t>(),
                                           state.at(2).get<std::uint64_t>()};
    }
    ctx.base = base;
  }
  ctx.upgrades = schedule ? *schedule : upgrades(fx);
  ctx.protection = test::protection::context(all.protectionContext);
  return ctx;
}

// --- helpers ---------------------------------------------------------------------

fs::path scratch(const std::string &name) {
  static std::atomic<int> counter{0};
  const auto path = fs::temp_directory_path() /
                    ("nodo-funding-store-" + name + "-" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                     "-" + std::to_string(counter++));
  fs::remove_all(path);
  return path;
}

struct Cleanup {
  std::vector<fs::path> paths;
  fs::path make(const std::string &name) {
    paths.push_back(scratch(name));
    return paths.back();
  }
  ~Cleanup() {
    for (const auto &path : paths) {
      std::error_code ignored;
      fs::remove_all(path, ignored);
    }
  }
};

void copyTree(const fs::path &from, const fs::path &to) {
  fs::create_directories(to);
  for (const auto &entry : fs::directory_iterator(from)) {
    fs::copy_file(entry.path(), to / entry.path().filename(), fs::copy_options::overwrite_existing);
  }
}

std::string fileBytes(const fs::path &path) {
  std::ifstream input(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

template <typename Function> bool blocks(Function &&function, std::string_view reason = "") {
  try {
    function();
  } catch (const StoreBlocked &error) {
    if (std::string_view(error.what()).find(reason) == std::string_view::npos) {
      throw std::runtime_error(std::string("blocked for another reason: ") + error.what());
    }
    return true;
  }
  return false;
}

void checkDecisions(const Fixture &fx, std::uint64_t height, const HeightDecisions &codes) {
  const auto found = fx.expected.find(height);
  const std::vector<std::string> none;
  const auto &protection = found == fx.expected.end() ? none : found->second.first;
  const auto &funding = found == fx.expected.end() ? none : found->second.second;
  require(codes.protection.size() == protection.size() && codes.funding.size() == funding.size(),
          fx.name + " decision count at " + std::to_string(height));
  for (std::size_t i = 0; i < protection.size(); ++i) {
    require(std::string(protection::decisionName(codes.protection[i])) == protection[i],
            fx.name + " protection record " + std::to_string(i) + " at " +
                std::to_string(height));
  }
  for (std::size_t i = 0; i < funding.size(); ++i) {
    const std::string got(funding::decisionName(codes.funding[i]));
    require(got == funding[i], fx.name + " funding record " + std::to_string(i) + " at " +
                                   std::to_string(height) + ": got " + got + ", expected " +
                                   funding[i]);
  }
}

struct Bound {
  std::uint64_t maxRows = 0;
  std::uint64_t maxBytes = 0;
};

// Applies [from, to]. Each record-bearing height and each stop publishes
// alone; empty stretches publish in batches of at most `batch` heights.
void drive(FundingStore &store, const Fixture &fx, std::uint64_t from, std::uint64_t to,
           const std::set<std::uint64_t> &stops = {}, std::map<std::uint64_t, Bytes32> *roots =
                                                          nullptr,
           Bound *bound = nullptr, std::uint64_t batch = 4096) {
  std::vector<HeightRecords> pending;
  const auto publish = [&] {
    if (pending.empty()) {
      return;
    }
    const auto codes = store.applyBatch(pending);
    for (std::size_t i = 0; i < pending.size(); ++i) {
      checkDecisions(fx, pending[i].height, codes[i]);
    }
    const HeightRecords &top = pending.back();
    if (bound != nullptr && pending.size() == 1) {
      // A height writes the rows of its records: at most 160 per funding
      // record (a reservation marks at most 97 window nodes) and the 3.21
      // bound for protection records and retirement.
      const std::uint64_t limit = 160 * top.funding.size() + 16 * top.protection.size() + 1024;
      require(store.stats().lastDirtyRows <= limit,
              fx.name + " height " + std::to_string(top.height) + " wrote " +
                  std::to_string(store.stats().lastDirtyRows) + " rows");
      bound->maxRows = std::max(bound->maxRows, store.stats().lastDirtyRows);
      bound->maxBytes = std::max(bound->maxBytes, store.stats().lastAppendedBytes);
    }
    if (roots != nullptr && stops.count(top.height)) {
      (*roots)[top.height] = store.root();
    }
    pending.clear();
  };
  for (std::uint64_t h = from; h <= to; ++h) {
    if (fx.records.count(h) || stops.count(h)) {
      publish();
      pending.push_back(fx.at(h));
      publish();
    } else {
      pending.push_back(fx.at(h));
      if (pending.size() >= batch) {
        publish();
      }
    }
  }
  publish();
}

// Heights with records or stops, and the boundary heights the tests revisit.
std::set<std::uint64_t> stopsOf(const Fixture &fx) {
  std::set<std::uint64_t> stops;
  for (const auto &[name, value] : fx.targets.items()) {
    const auto t = value.get<std::uint64_t>();
    stops.insert({t - 1, t, t + 3});
  }
  stops.insert(fx.last);
  return stops;
}

struct Reference {
  Bytes32 root;
  Bytes32 transcript;
  std::map<std::uint64_t, Bytes32> roots;
  Bound bound;
  std::uint64_t publications = 0;
};

// --- evidence ----------------------------------------------------------------------

// Full replay from the genesis or the authenticated base, one publication
// per record-bearing height: every decision, the transcript and the totals
// match the independent checker.
Reference replay(const All &all, const Fixture &fx, const fs::path &dir) {
  const Chain chain(fx);
  auto store = FundingStore::open(dir, context(all, fx), chain, chain);
  Reference ref;
  drive(store, fx, fx.first, fx.last, stopsOf(fx), &ref.roots, &ref.bound);
  ref.root = store.root();
  ref.transcript = store.transcript();
  ref.publications = store.stats().publications;
  const Json &final = fx.final;
  FundingBooks &books = store.books();
  require(books.transcript() == hash(final.at("transcript")), fx.name + " funding transcript");
  require(books.paid() == final.at("paid").get<std::uint16_t>(), fx.name + " paid");
  require(books.reserve(1) == final.at("reserves").at(0).get<std::uint64_t>() &&
              books.reserve(2) == final.at("reserves").at(1).get<std::uint64_t>(),
          fx.name + " reserves");
  const auto totals = books.supply();
  require(totals.supply == final.at("supply").get<std::uint64_t>() &&
              totals.restricted == final.at("restricted").get<std::uint64_t>() &&
              totals.liquid == final.at("liquid").get<std::uint64_t>() &&
              totals.minted == final.at("minted").get<std::uint64_t>() &&
              totals.burned == final.at("burned").get<std::uint64_t>(),
          fx.name + " supply totals");
  tables::BooksTables &t = books.tables();
  const std::uint8_t row = 0;
  const auto st = t.state.at(row);
  require(st.clockHeight == final.at("clock_height").get<std::uint64_t>() &&
              st.lastDay == final.at("last_day").get<std::uint64_t>(),
          fx.name + " clock");
  require(t.accepted.tree().size() == final.at("accepted").get<std::uint64_t>() &&
              t.receipts.tree().size() == final.at("receipts").get<std::uint64_t>() &&
              t.lots.tree().size() == final.at("lots").get<std::uint64_t>(),
          fx.name + " consumed IDs, receipts and lots");
  for (const auto &[lot, state] : final.at("founding").items()) {
    const auto founding = books.founding(Bytes32::parseHex(lot));
    require(founding.withdrawn == state.at(kStateRow).get<std::uint64_t>() &&
                founding.slashed == state.at(1).get<std::uint64_t>() &&
                founding.sequence == state.at(2).get<std::uint64_t>(),
            fx.name + " founding lot " + lot);
  }
  require(!books.inconsistency(true), fx.name + " books fail their full check");
  // Every receipt carries the supply after its record; the last equals the
  // live supply and no output lot is spendable before Phase 6.
  static_assert(!funding::kFundingPaymentsEnabled);
  std::uint64_t lastHeight = 0;
  std::uint64_t lastSupply = 0;
  t.receipts.tree().forEach([&](const std::string &, const std::string &value) {
    const auto receipt = tables::decode<tables::FundingReceipt>(value);
    if (receipt.height >= lastHeight) {
      lastHeight = receipt.height;
      lastSupply = receipt.supply;
    }
  });
  require(lastSupply == totals.supply, fx.name + " receipts and supply");
  // The plain books decide the same records into the same committed rows.
  FundingBooks plain(hexBytes(all.raw.at("genesis")), pins(all.raw.at("pins")), chain,
                     context(all, fx).base, upgrades(fx));
  for (const auto &[height, records] : fx.records) {
    for (const Bytes &record : records.funding) {
      (void)plain.apply(height, record);
    }
  }
  plain.advance(fx.last);
  require(plain.transcript() == books.transcript() &&
              plain.ledgerRoot() == books.ledgerRoot(),
          fx.name + " plain books differ from the store");
  return ref;
}

// Restarts at every boundary height reach the reference root.
void testRestarts(const All &all, const Fixture &fx, const Reference &ref, Cleanup &cleanup) {
  const Chain chain(fx);
  const auto dir = cleanup.make(fx.name + "-restarts");
  std::uint64_t at = fx.first - 1;
  std::set<std::uint64_t> points;
  for (const auto &[name, value] : fx.targets.items()) {
    points.insert(value.get<std::uint64_t>());
  }
  for (const std::uint64_t point : points) {
    auto store = FundingStore::open(dir, context(all, fx), chain, chain);
    require(store.height().value_or(fx.first - 1) == at, fx.name + " reopened elsewhere");
    drive(store, fx, at + 1, point);
    require(store.root() == ref.roots.at(point),
            fx.name + " restart at " + std::to_string(point));
    at = point;
  }
  auto store = FundingStore::open(dir, context(all, fx), chain, chain);
  drive(store, fx, at + 1, fx.last);
  require(store.root() == ref.root && store.transcript() == ref.transcript,
          fx.name + " restarts");
}

// Batch import with a compaction halfway reaches the reference root, and
// the compacted generation holds only live pages.
void testBatches(const All &all, const Fixture &fx, const Reference &ref, std::uint64_t size,
                 Cleanup &cleanup) {
  const Chain chain(fx);
  const auto dir = cleanup.make(fx.name + "-batches");
  auto store = FundingStore::open(dir, context(all, fx), chain, chain);
  const std::uint64_t middle = fx.first + (fx.last - fx.first) / 2;
  bool compacted = false;
  for (std::uint64_t h = fx.first; h <= fx.last; h += size) {
    std::vector<HeightRecords> batch;
    for (std::uint64_t k = h; k < h + size && k <= fx.last; ++k) {
      batch.push_back(fx.at(k));
    }
    const auto codes = store.applyBatch(batch);
    for (std::size_t i = 0; i < batch.size(); ++i) {
      checkDecisions(fx, batch[i].height, codes[i]);
    }
    if (!compacted && batch.back().height >= middle) {
      const auto before = store.stats().pageBytes;
      store.compact();
      require(store.stats().pageBytes < before && store.stats().generation == 2,
              fx.name + " compaction kept superseded pages");
      require(!fs::exists(dir / "pages-1.bin"), fx.name + " the old generation remains");
      compacted = true;
    }
  }
  require(compacted && store.root() == ref.root && store.transcript() == ref.transcript,
          fx.name + " batch import");
}

// A checkpoint restored under its authenticated root continues to the
// reference; a damaged checkpoint or another root is refused.
void testCheckpoints(const All &all, const Fixture &fx, const Reference &ref,
                     const std::vector<std::uint64_t> &points, Cleanup &cleanup) {
  const Chain chain(fx);
  for (const std::uint64_t point : points) {
    const auto source = cleanup.make(fx.name + "-checkpoint-source");
    Bytes checkpoint;
    {
      auto store = FundingStore::open(source, context(all, fx), chain, chain);
      drive(store, fx, fx.first, point);
      checkpoint = store.exportCheckpoint();
    }
    const Bytes32 trusted = ref.roots.at(point);
    Bytes damaged = checkpoint;
    damaged[damaged.size() / 2] ^= 1;
    require(blocks([&] {
              (void)FundingStore::restoreCheckpoint(cleanup.make("damaged"), context(all, fx),
                                                    chain, chain, damaged, trusted);
            }),
            fx.name + " accepted a damaged checkpoint");
    require(blocks([&] {
              (void)FundingStore::restoreCheckpoint(cleanup.make("untrusted"), context(all, fx),
                                                    chain, chain, checkpoint,
                                                    ref.roots.at(fx.last));
            }),
            fx.name + " accepted a checkpoint under another root");
    auto restored = FundingStore::restoreCheckpoint(cleanup.make(fx.name + "-restored"),
                                                    context(all, fx), chain, chain, checkpoint,
                                                    trusted);
    require(restored.height() == point && restored.root() == trusted,
            fx.name + " restored checkpoint");
    drive(restored, fx, point + 1, fx.last);
    require(restored.root() == ref.root && restored.transcript() == ref.transcript,
            fx.name + " checkpoint at " + std::to_string(point));
  }
}

// An upgrade learned before its activation continues the same books; a
// schedule that rewrites a reached activation is refused before any record.
void testUpgrade(const All &all, const Fixture &fx, const Reference &ref,
                 const fs::path &reference, Cleanup &cleanup) {
  const Chain chain(fx);
  const auto activation = fx.target("upgrade");
  const auto schedule = upgrades(fx);
  const auto dir = cleanup.make(fx.name + "-upgrade");
  {
    auto store = FundingStore::open(dir, context(all, fx, std::vector<RuleActivation>{}), chain,
                                    chain);
    drive(store, fx, fx.first, activation - 1);
  }
  {
    auto store = FundingStore::open(dir, context(all, fx, schedule), chain, chain);
    drive(store, fx, activation, fx.last);
    require(store.root() == ref.root, fx.name + " upgraded store differs from the replay");
  }
  const auto copy = cleanup.make(fx.name + "-schedules");
  copyTree(reference, copy);
  require(blocks([&] {
            (void)FundingStore::open(copy, context(all, fx, std::vector<RuleActivation>{}), chain,
                                     chain);
          }),
          fx.name + " opened without a reached activation");
  auto retroactive = schedule;
  retroactive.front().height = activation - 10;
  require(blocks([&] {
            (void)FundingStore::open(copy, context(all, fx, retroactive), chain, chain);
          }),
          fx.name + " opened with a retroactive activation");
  auto future = schedule;
  future.push_back({hash(Json(std::string(64, 'a'))), fx.last + 100});
  auto store = FundingStore::open(copy, context(all, fx, future), chain, chain);
  require(store.root() == ref.root, fx.name + " a future activation changed the books");
}

struct InjectedCrash {};
std::atomic<int> g_countdown{-1};
std::atomic<int> g_seen{0};

void hook(std::string_view, const fs::path &) {
  ++g_seen;
  if (g_countdown.load() > 0 && --g_countdown == 0) {
    throw InjectedCrash{};
  }
}

// The 3.6 fault injection: every append, flush, write, sync, rename,
// truncation and removal of the publication of `target` (or of a
// compaction just before it), then once during the recovery. The reopened
// store holds the previous or the new version and converges.
void testInterruptions(const All &all, const Fixture &fx, const Reference &ref,
                       std::uint64_t target, bool compaction, Cleanup &cleanup,
                       std::size_t &cases, std::size_t &recoveries) {
  const Chain chain(fx);
  const auto base = cleanup.make(fx.name + "-crash-base");
  {
    auto store = FundingStore::open(base, context(all, fx), chain, chain);
    drive(store, fx, fx.first, target - 1);
  }
  const HeightRecords next = fx.at(target);
  const auto act = [&](FundingStore &store) {
    if (compaction) {
      store.compact();
    } else {
      (void)store.applyHeight(next);
    }
  };
  int boundaries = 0;
  {
    const auto probe = cleanup.make("crash-count");
    copyTree(base, probe);
    auto store = FundingStore::open(probe, context(all, fx), chain, chain);
    g_seen = 0;
    g_countdown = -1;
    AtomicFile::setFaultHookForTesting(hook);
    act(store);
    AtomicFile::setFaultHookForTesting(nullptr);
    boundaries = g_seen.load();
  }
  require(boundaries >= 4, "too few storage boundaries observed");
  for (int k = 1; k <= boundaries; ++k) {
    const auto dir = scratch("crash");
    copyTree(base, dir);
    {
      auto store = FundingStore::open(dir, context(all, fx), chain, chain);
      g_countdown = k;
      AtomicFile::setFaultHookForTesting(hook);
      bool crashed = false;
      try {
        act(store);
      } catch (const InjectedCrash &) {
        crashed = true;
      }
      AtomicFile::setFaultHookForTesting(nullptr);
      g_countdown = -1;
      require(crashed || k == boundaries, "an injected crash did not stop publication");
      if (crashed) {
        require(blocks([&] { (void)store.applyHeight(fx.at(target + 1)); }) && store.blocked(),
                "an interrupted funding store kept publishing");
      }
    }
    g_seen = 0;
    g_countdown = 1;
    AtomicFile::setFaultHookForTesting(hook);
    try {
      (void)FundingStore::open(dir, context(all, fx), chain, chain);
    } catch (const InjectedCrash &) {
      ++recoveries;
    }
    AtomicFile::setFaultHookForTesting(nullptr);
    g_countdown = -1;
    auto reopened = FundingStore::open(dir, context(all, fx), chain, chain);
    const auto at = reopened.height();
    require(at == target - 1 || (!compaction && at == target),
            fx.name + " reopened at an unexpected height");
    drive(reopened, fx, *at + 1, target + 3);
    require(reopened.root() == ref.roots.at(target + 3),
            fx.name + " a crash at boundary " + std::to_string(k) + " of height " +
                std::to_string(target) + " changed the books");
    ++cases;
    std::error_code ignored;
    fs::remove_all(dir, ignored);
  }
}

// Missing locks and forged progress are refused before anything is
// published, and a forged checkpoint is refused even under its own root.
void testForgeries(const All &all, const Fixture &fx, const Reference &ref,
                   const fs::path &reference, Cleanup &cleanup) {
  const Chain chain(fx);
  const auto ctx = context(all, fx);
  FundingBooks probe(ctx.genesis, ctx.pins, chain, ctx.base, ctx.upgrades);
  probe.commit();
  std::map<std::uint8_t, Bytes32> lotOf;
  probe.tables().allocation.tree().forEach([&](const std::string &, const std::string &value) {
    const auto lot = tables::decode<funding::Lot>(value);
    if (!lotOf.count(lot.origin) || (lot.origin == 4 && lot.lotId < lotOf[4])) {
      lotOf[lot.origin] = lot.lotId;
    }
  });
  const Bytes32 creator = lotOf.at(3);
  const Bytes32 stake = lotOf.at(4);
  struct Case {
    std::string name;
    bool light; // caught by the check before every publication
    std::function<void(tables::BooksTables &)> tamper;
    std::string reason;
  };
  const std::vector<Case> forgeries = {
      {"a missing creator lock", true, [&](auto &t) { t.locks.erase(creator); }, "a restricted lock is missing"},
      {"a missing founding lock", true, [&](auto &t) { t.locks.erase(stake); }, "a restricted lock is missing"},
      {"a missing reserve", true, [&](auto &t) { t.locks.erase(lotOf.at(1)); }, "a restricted lock is missing"},
      {"paid installments without their index", true,
       [&](auto &t) {
         auto &st = t.state.edit(kStateRow);
         st.paid += 1;
         st.clockPaid += 1;
         t.locks.edit(creator).released =
             funding::FundingEvidenceCodec::limit(funding::Reference::kCreatorGrant, st.paid);
       },
       "lacks an installment"},
      {"a forged last day", true, [&](auto &t) { t.state.edit(kStateRow).lastDay += 1; }, "last day is not derived"},
      {"a withdrawal above its time limit", true,
       [&](auto &t) {
         auto &lock = t.locks.edit(stake);
         lock.released = funding::FundingEvidenceCodec::limit(lock.principal,
                                                              t.state.at(kStateRow).lastDay) + 1;
       },
       "exceeds its time limit"},
      {"an altered original allocation", true,
       [&](auto &t) {
         auto lot = *t.allocation.find(lotOf.at(5));
         lot.amount += 1;
         t.allocation.put(lot.lotId, lot);
       },
       "allocation differs from the genesis"},
      {"unconserved supply", true, [&](auto &t) { t.state.edit(kStateRow).supply += 1; }, "supply is not conserved"},
      {"a lost installment", true, [&](auto &t) { t.installments.erase(1); }, "lacks an installment"},
      {"a restored reserve", false, [&](auto &t) { t.locks.edit(lotOf.at(1)).released -= 1; }, "service reserve differs from its debit receipts"},
      {"a forged stake snapshot", false,
       [&](auto &t) {
         std::uint64_t height = 0;
         t.tests.tree().forEach([&](const std::string &key, const std::string &) {
           height = tables::decode<std::uint64_t>(key);
         });
         t.tests.edit(height).currentWeight += 1;
       },
       "stake snapshot"},
  };
  for (const Case &forgery : forgeries) {
    const auto dir = cleanup.make(fx.name + "-forged");
    copyTree(reference, dir);
    Bytes forged;
    Bytes32 forgedRoot;
    {
      auto store = FundingStore::open(dir, ctx, chain, chain);
      forgery.tamper(store.books().tables());
      forged = store.exportCheckpoint();
      forgedRoot = store.root();
      if (forgery.light) {
        require(blocks([&] { (void)store.applyHeight(fx.at(fx.last + 1)); }, forgery.reason) &&
                    store.blocked(),
                forgery.name + " was published");
      }
    }
    require(blocks([&] {
              (void)FundingStore::restoreCheckpoint(cleanup.make("forged"), ctx, chain, chain,
                                                    forged, forgedRoot);
            }, forgery.reason),
            forgery.name + " was restored under its own root");
    require(blocks([&] {
              (void)FundingStore::restoreCheckpoint(cleanup.make("forged"), ctx, chain, chain,
                                                    forged, ref.root);
            }, "differs from the trusted root"),
            forgery.name + " was restored under the honest root");
    auto reopened = FundingStore::open(dir, ctx, chain, chain);
    require(reopened.root() == ref.root, forgery.name + " changed the published books");
  }
  // Damaged manifests and a foreign base fail closed.
  const auto corrupt = cleanup.make(fx.name + "-corrupt");
  copyTree(reference, corrupt);
  for (const char *name : {"manifest-a", "manifest-b"}) {
    auto bytes = AtomicFile::readTextFile(corrupt / name);
    bytes[bytes.size() / 2] ^= 1;
    AtomicFile::writeTextFile(corrupt / name, bytes);
  }
  require(blocks([&] { (void)FundingStore::open(corrupt, ctx, chain, chain); }),
          "two damaged manifests did not block the funding store");
  const auto foreign = cleanup.make(fx.name + "-foreign");
  copyTree(reference, foreign);
  auto other = ctx;
  other.base->minted += 1;
  require(blocks([&] { (void)FundingStore::open(foreign, other, chain, chain); }),
          "another base did not block the funding store");
}

// Two replays write identical files.
void testDeterminism(const All &all, const Fixture &fx, const fs::path &reference,
                     Cleanup &cleanup) {
  const Chain chain(fx);
  const auto dir = cleanup.make(fx.name + "-again");
  {
    auto store = FundingStore::open(dir, context(all, fx), chain, chain);
    drive(store, fx, fx.first, fx.last, stopsOf(fx));
  }
  for (const auto &entry : fs::directory_iterator(reference)) {
    require(fileBytes(entry.path()) == fileBytes(dir / entry.path().filename()),
            fx.name + " " + entry.path().filename().string() + " differs between replays");
  }
}

} // namespace

int main() {
  try {
    Cleanup cleanup;
    const All all = load();
    require(all.fixtures.size() == 2, "two fixtures");
    std::size_t cases = 0;
    std::size_t recoveries = 0;
    for (const Fixture &fx : all.fixtures) {
      const auto reference = cleanup.make(fx.name + "-reference");
      const Reference ref = replay(all, fx, reference);
      testRestarts(all, fx, ref, cleanup);
      if (fx.name == "from-genesis") {
        testBatches(all, fx, ref, 97, cleanup);
        testCheckpoints(all, fx, ref, {fx.target("between_credits")}, cleanup);
        testInterruptions(all, fx, ref, fx.target("credits"), false, cleanup, cases,
                          recoveries);
      } else {
        testBatches(all, fx, ref, 997, cleanup);
        testCheckpoints(all, fx, ref, {fx.target("year"), fx.target("grant") - 1}, cleanup);
        testUpgrade(all, fx, ref, reference, cleanup);
        for (const char *name : {"depletion", "year", "grant"}) {
          testInterruptions(all, fx, ref, fx.target(name), false, cleanup, cases, recoveries);
        }
        testInterruptions(all, fx, ref, fx.target("grant"), true, cleanup, cases, recoveries);
        testForgeries(all, fx, ref, reference, cleanup);
        testDeterminism(all, fx, reference, cleanup);
      }
      std::cout << "  " << fx.name << ": " << ref.publications << " publications, at most "
                << ref.bound.maxRows << " rows and " << ref.bound.maxBytes
                << " bytes per height\n";
    }
    require(cases >= 24 && recoveries > 0, "interruption cases");
    std::cout << "Funding store tests passed: interrupted " << cases
              << " storage boundaries and " << recoveries << " recoveries.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Funding store tests failed: " << error.what() << "\n";
    return 1;
  }
}
