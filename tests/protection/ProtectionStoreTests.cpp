#include "ProtectionVectorSupport.hpp"
#include "../../src/protection/ProtectionLedgerTables.hpp"

#include "protection/ProtectionStore.hpp"
#include "storage/AtomicFile.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using namespace nodo::test::protection;
using nodo::protection::Decision;
using nodo::protection::ProtectionEvidenceGate;
using nodo::protection::ProtectionStore;
using nodo::protection::StoreBlocked;
using nodo::storage::AtomicFile;
using nodo::test::require;
namespace fs = std::filesystem;

struct Height {
  std::uint64_t height = 0;
  std::vector<Bytes> records;
  std::vector<std::string> expected;
};

// Every height from 1 to the last step, with its records in order.
std::vector<Height> heights(const Json &scenario, std::uint64_t extra = 0) {
  std::map<std::uint64_t, Height> byHeight;
  std::uint64_t last = 0;
  for (const auto &step : scenario.at("steps")) {
    const auto h = step.at("height").get<std::uint64_t>();
    auto &entry = byHeight[h];
    entry.height = h;
    entry.records.push_back(hexBytes(step.at("hex")));
    entry.expected.push_back(step.at("expect").get<std::string>());
    last = std::max(last, h);
  }
  std::vector<Height> out;
  for (std::uint64_t h = 1; h <= last + extra; ++h) {
    const auto found = byHeight.find(h);
    out.push_back(found != byHeight.end() ? found->second : Height{h, {}, {}});
  }
  return out;
}

Json fixture() {
  return Json::parse(nodo::test::readSpecFile("protection-persistence-vectors.json")).at("scenario");
}

fs::path scratch(const std::string &name) {
  static std::atomic<int> counter{0};
  const auto path = fs::temp_directory_path() /
                    ("nodo-protection-store-" + name + "-" +
                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                     "-" + std::to_string(counter++));
  fs::remove_all(path);
  return path;
}

struct Cleanup {
  std::vector<fs::path> paths;
  ~Cleanup() {
    for (const auto &path : paths) {
      std::error_code ignored;
      fs::remove_all(path, ignored);
    }
  }
};

void checkDecisions(const Height &h, const std::vector<Decision> &codes, const std::string &what) {
  require(codes.size() == h.expected.size(), what + " decision count");
  for (std::size_t i = 0; i < codes.size(); ++i) {
    require(std::string(nodo::protection::decisionName(codes[i])) == h.expected[i],
            what + " height " + std::to_string(h.height) + " record " + std::to_string(i) +
                ": got " + std::string(nodo::protection::decisionName(codes[i])) +
                ", expected " + h.expected[i]);
  }
}

struct Reference {
  Bytes32 root;
  Bytes32 transcript;
  std::map<std::uint64_t, Bytes32> roots; // published root after selected heights
  std::map<std::string, std::uint64_t> rowsAtLastWork;
  std::map<std::string, std::uint64_t> maxRows;
  std::map<std::string, std::uint64_t> rowsAtEnd;
  nodo::protection::StoreStats stats;
};

// Genesis replay with one publication per height.
Reference genesisReplay(const Json &scenario, const std::vector<Height> &list, const fs::path &dir,
                        const std::set<std::uint64_t> &keep, std::uint64_t lastWork) {
  const SyntheticChain chain(scenario.at("context"));
  auto store = ProtectionStore::open(dir, context(scenario.at("context")), chain);
  Reference ref;
  for (const Height &h : list) {
    checkDecisions(h, store.applyHeight(h.height, h.records), "genesis replay");
    // Rows written at a height: its records plus a bounded retirement step.
    const std::uint64_t bound = 16 * h.records.size() + 1024;
    require(store.stats().lastDirtyRows <= bound,
            "height " + std::to_string(h.height) + " wrote " +
                std::to_string(store.stats().lastDirtyRows) + " rows, above " +
                std::to_string(bound));
    if (keep.count(h.height)) {
      ref.roots[h.height] = store.root();
    }
    const auto counts = store.rowCounts();
    for (const auto &[table, rows] : counts) {
      ref.maxRows[table] = std::max(ref.maxRows[table], rows);
    }
    if (h.height == lastWork) {
      ref.rowsAtLastWork = counts;
    }
  }
  ref.root = store.root();
  ref.transcript = store.transcript();
  ref.rowsAtEnd = store.rowCounts();
  ref.stats = store.stats();
  return ref;
}

// The fixture decides as stated by hand through the plain gate too, and
// the gate's committed root equals the store's.
void testFixtureAndBounds(const Json &scenario, const std::vector<Height> &list,
                          const Reference &ref) {
  const SyntheticChain chain(scenario.at("context"));
  ProtectionEvidenceGate gate(context(scenario.at("context")), chain);
  gate.keepJournal(false);
  for (const Height &h : list) {
    std::vector<Decision> codes;
    if (h.records.empty()) {
      gate.advance(h.height);
    }
    for (const Bytes &record : h.records) {
      codes.push_back(gate.apply(h.height, record));
    }
    checkDecisions(h, codes, "plain gate");
  }
  require(gate.transcript() == hash(scenario.at("transcript")), "fixture transcript");
  require(gate.ledgerRoot() == ref.root, "the plain gate and the store disagree on the root");
  require(ref.transcript == gate.transcript(), "store transcript");

  // Settled slots, ended sessions, expired requests, old enrollments and
  // needs past their window are gone; only lasting rows remain.
  for (const char *table : {"assignments", "challenges", "seals", "deliveries", "coverage",
                            "outcomes", "summaries", "slots", "slot-jobs", "slot-rules", "lanes",
                            "paid-identities", "obligations", "requests", "waiting"}) {
    const auto atWork = ref.rowsAtLastWork.at(table);
    require(ref.rowsAtEnd.at(table) <= 1, std::string(table) + " still holds retired rows: " +
                                              std::to_string(ref.rowsAtEnd.at(table)));
    (void)atWork;
  }
  // 300 assignments over four hours, but settled hours retire as work goes
  // on: at most three overlapping hours of A and the shared hour of B, and
  // only the last two hours of A when the last credits arrive.
  require(ref.maxRows.at("assignments") <= 240,
          "retained assignments: " + std::to_string(ref.maxRows.at("assignments")));
  require(ref.rowsAtLastWork.at("assignments") <= 120,
          "assignments retained at the last credits: " +
              std::to_string(ref.rowsAtLastWork.at("assignments")));
  // A combined credit spends both the base and the supplement identity.
  require(ref.maxRows.at("paid-identities") <= 2 * 240,
          "retained paid identities: " + std::to_string(ref.maxRows.at("paid-identities")));
  require(ref.rowsAtEnd.at("needs") == 1, "needs past their window remain");
  require(ref.rowsAtEnd.at("enrollments") == 1,
          "old enrollments remain: " + std::to_string(ref.rowsAtEnd.at("enrollments")));
  require(ref.rowsAtEnd.at("sessions") == 1, "ended sessions remain");
  require(ref.rowsAtEnd.at("accepted") <= 8, "retired record identities remain");
  // Receipts and pending lots are outstanding obligations until Phase 6.
  require(ref.rowsAtEnd.at("receipts") == 300, "receipts must stay until Phase 6");
  require(ref.rowsAtEnd.at("pending-lots") > 0, "pending lots must stay until Phase 6");
  // Per-height work depends on the height's records and retirements only.
  require(ref.stats.maxDirtyRows <= 16 * 182 + 1024,
          "rows written in one height: " + std::to_string(ref.stats.maxDirtyRows) + " at " +
              std::to_string(ref.stats.maxDirtyHeight));
  require(ref.stats.maxAppendedBytes <= 8U * 1024U * 1024U,
          "bytes appended in one height: " + std::to_string(ref.stats.maxAppendedBytes));
}

// Fractional carry and pending units follow the credits exactly.
void testSettlement(const Json &scenario, const std::vector<Height> &list, const fs::path &dir) {
  const SyntheticChain chain(scenario.at("context"));
  auto store = ProtectionStore::open(dir, context(scenario.at("context")), chain);
  auto &tables = store.gate().tables();
  std::map<Bytes32, std::uint64_t> carry;
  std::uint64_t units = 0;
  std::uint64_t lots = 0;
  bool fractional = false;
  for (const auto &step : scenario.at("steps")) {
    const Bytes bytes = hexBytes(step.at("hex"));
    if (step.at("expect") != "ACCEPTED" || bytes[7] != 13) {
      continue;
    }
    const auto decoded = nodo::protection::ProtectionEvidenceCodec::decode(bytes);
    const auto &credit = decoded.record.as<nodo::protection::Credit>();
    const std::uint64_t amount = (credit.phase != 2 ? credit.base : 0) +
                                 (credit.phase != 1 ? credit.extra : 0);
    carry[credit.beneficiary] += amount;
    const std::uint64_t whole = carry[credit.beneficiary] / 100;
    carry[credit.beneficiary] %= 100;
    fractional = fractional || carry[credit.beneficiary] > 0;
    units += whole;
    lots += whole > 0 ? 1 : 0;
  }
  require(units > 0 && lots > 0, "the fixture credits whole units");
  require(fractional, "the fixture never leaves a fractional carry");
  for (const Height &h : list) {
    (void)store.applyHeight(h.height, h.records);
  }
  require(tables.scalar("pending-units") == units, "pending units");
  require(tables.scalar("pending-lots") == lots, "pending lots");
  require(tables.scalar("settled-credits") == 300, "settled credits");
  for (const auto &[beneficiary, rest] : carry) {
    const auto *row = tables.carries.find(beneficiary);
    std::uint64_t held = 0;
    if (row != nullptr) {
      for (const auto &source : *row) {
        held += source.second;
      }
    }
    require(held == rest, "fractional carry of a beneficiary");
    require(held < 100, "carry below one raw unit");
  }
  // Any committed row has a proof along one path of its table.
  std::size_t proved = 0;
  std::size_t longest = 0;
  const auto &receipts = tables.receipts.tree();
  receipts.forEach([&](const std::string &key, const std::string &value) {
    if (proved >= 32) {
      return;
    }
    const auto proof = receipts.prove(key);
    require(nodo::core::DomainTree::verify(key, value, receipts.root(), proof),
            "a receipt proof does not verify");
    require(!nodo::core::DomainTree::verify(key, value + "x", receipts.root(), proof),
            "a changed receipt verified");
    longest = std::max(longest, proof.steps.size());
    ++proved;
  });
  require(proved == 32 && longest <= 32, "receipt proofs: longest " + std::to_string(longest));
  static_assert(!nodo::protection::kProtectionPaymentsEnabled);
  bool disabled = false;
  try {
    ProtectionEvidenceGate::settle();
  } catch (const nodo::protection::PaymentsDisabled &) {
    disabled = true;
  }
  require(disabled, "payments must stay disabled");
}

// Restarts mid-hour, between credits and around every jump reproduce the
// uninterrupted root and transcript, and the page files are identical.
void testRestarts(const Json &scenario, const std::vector<Height> &list, const Reference &ref,
                  const fs::path &dir, const fs::path &reference) {
  const SyntheticChain chain(scenario.at("context"));
  const auto &points = scenario.at("checkpoints");
  std::set<std::uint64_t> restarts = {points.at("mid_hour").get<std::uint64_t>(),
                                      points.at("between_credits").get<std::uint64_t>(),
                                      points.at("last_work").get<std::uint64_t>()};
  for (const auto &jump : points.at("jumps")) {
    restarts.insert(jump.get<std::uint64_t>() - 1);
    restarts.insert(jump.get<std::uint64_t>() + 5);
  }
  std::optional<ProtectionStore> store;
  store.emplace(ProtectionStore::open(dir, context(scenario.at("context")), chain));
  for (const Height &h : list) {
    checkDecisions(h, store->applyHeight(h.height, h.records), "restart run");
    if (restarts.count(h.height)) {
      store.reset();
      store.emplace(ProtectionStore::open(dir, context(scenario.at("context")), chain));
      require(store->height() == h.height, "reopened height");
    }
  }
  require(store->root() == ref.root && store->transcript() == ref.transcript,
          "restarts changed the final state");
  store.reset();
  for (const auto &entry : fs::directory_iterator(reference)) {
    const auto name = entry.path().filename();
    require(AtomicFile::readTextFile(entry.path()) == AtomicFile::readTextFile(dir / name),
            "two runs wrote different " + name.string());
  }
}

// A checkpoint plus the suffix, and batched imports, give the same state.
void testCheckpointAndBatches(const Json &scenario, const std::vector<Height> &list,
                              const Reference &ref, Cleanup &cleanup) {
  const SyntheticChain chain(scenario.at("context"));
  const auto at = scenario.at("checkpoints").at("mid_hour").get<std::uint64_t>();
  const auto source = scratch("checkpoint-source");
  cleanup.paths.push_back(source);
  Bytes checkpoint;
  {
    auto store = ProtectionStore::open(source, context(scenario.at("context")), chain);
    std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> batch;
    for (const Height &h : list) {
      if (h.height > at) {
        break;
      }
      batch.emplace_back(h.height, h.records);
    }
    (void)store.applyBatch(batch);
    checkpoint = store.exportCheckpoint();
  }
  const auto target = scratch("checkpoint-target");
  cleanup.paths.push_back(target);
  auto restored =
      ProtectionStore::restoreCheckpoint(target, context(scenario.at("context")), chain, checkpoint);
  require(restored.height() == at, "checkpoint height");
  for (const Height &h : list) {
    if (h.height > at) {
      checkDecisions(h, restored.applyHeight(h.height, h.records), "checkpoint suffix");
    }
  }
  require(restored.root() == ref.root && restored.transcript() == ref.transcript,
          "checkpoint plus suffix differs from genesis replay");

  Bytes damaged = checkpoint;
  damaged[damaged.size() / 2] ^= 1;
  bool refused = false;
  try {
    (void)ProtectionStore::restoreCheckpoint(scratch("checkpoint-damaged"),
                                             context(scenario.at("context")), chain, damaged);
  } catch (const StoreBlocked &) {
    refused = true;
  }
  require(refused, "a damaged checkpoint was restored");

  const auto batchDir = scratch("batches");
  cleanup.paths.push_back(batchDir);
  auto batched = ProtectionStore::open(batchDir, context(scenario.at("context")), chain);
  std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> batch;
  std::vector<const Height *> pending;
  for (const Height &h : list) {
    batch.emplace_back(h.height, h.records);
    pending.push_back(&h);
    if (batch.size() == 97 || &h == &list.back()) {
      const auto codes = batched.applyBatch(batch);
      for (std::size_t i = 0; i < codes.size(); ++i) {
        checkDecisions(*pending[i], codes[i], "batch import");
      }
      batch.clear();
      pending.clear();
    }
    if (h.height == list.size() / 2) {
      batched.compact();
    }
  }
  require(batched.root() == ref.root && batched.transcript() == ref.transcript,
          "batch import differs from genesis replay");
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

void copyTree(const fs::path &from, const fs::path &to) {
  fs::create_directories(to);
  for (const auto &entry : fs::directory_iterator(from)) {
    fs::copy_file(entry.path(), to / entry.path().filename(), fs::copy_options::overwrite_existing);
  }
}

// Interrupt every write, flush, rename, truncation and removal of a
// publication, a retirement-heavy height and a compaction. Each reopened
// store holds the previous or the new version and converges afterwards.
void testInterruptions(const Json &scenario, const std::vector<Height> &list, const Reference &ref,
                       Cleanup &cleanup) {
  const SyntheticChain chain(scenario.at("context"));
  const auto &points = scenario.at("checkpoints");
  const std::uint64_t credits = points.at("between_credits").get<std::uint64_t>() - 1;
  const std::uint64_t jump = points.at("jumps").at(1).get<std::uint64_t>() + 1;
  std::size_t cases = 0;
  std::size_t recoveries = 0;
  for (const std::uint64_t target : {credits, jump}) {
    const auto base = scratch("crash-base");
    cleanup.paths.push_back(base);
    {
      auto store = ProtectionStore::open(base, context(scenario.at("context")), chain);
      std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> batch;
      for (const Height &h : list) {
        if (h.height >= target) {
          break;
        }
        batch.emplace_back(h.height, h.records);
      }
      (void)store.applyBatch(batch);
    }
    const Height &next = list.at(target - 1);
    for (const bool compaction : {false, true}) {
      // Count the boundaries of one clean run.
      const auto probe = scratch("crash-count");
      cleanup.paths.push_back(probe);
      copyTree(base, probe);
      {
        auto store = ProtectionStore::open(probe, context(scenario.at("context")), chain);
        g_seen = 0;
        g_countdown = -1;
        AtomicFile::setFaultHookForTesting(hook);
        if (compaction) {
          store.compact();
        } else {
          (void)store.applyHeight(next.height, next.records);
        }
        AtomicFile::setFaultHookForTesting(nullptr);
      }
      const int boundaries = g_seen.load();
      require(boundaries >= 4, "too few storage boundaries observed");
      for (int k = 1; k <= boundaries; ++k) {
        const auto dir = scratch("crash");
        copyTree(base, dir);
        {
          auto store = ProtectionStore::open(dir, context(scenario.at("context")), chain);
          g_countdown = k;
          AtomicFile::setFaultHookForTesting(hook);
          bool crashed = false;
          try {
            if (compaction) {
              store.compact();
            } else {
              (void)store.applyHeight(next.height, next.records);
            }
          } catch (const InjectedCrash &) {
            crashed = true;
          }
          AtomicFile::setFaultHookForTesting(nullptr);
          g_countdown = -1;
          require(crashed || k == boundaries, "an injected crash did not stop publication");
          if (crashed) {
            bool refused = false;
            try {
              (void)store.applyHeight(next.height + 1, {});
            } catch (const StoreBlocked &) {
              refused = true;
            }
            require(refused && store.blocked(), "an interrupted store kept publishing");
          }
        }
        // Interrupt the recovery itself once: it truncates unpublished pages
        // and retires unreachable generations before verifying the root.
        g_seen = 0;
        g_countdown = 1;
        AtomicFile::setFaultHookForTesting(hook);
        try {
          (void)ProtectionStore::open(dir, context(scenario.at("context")), chain);
        } catch (const InjectedCrash &) {
          ++recoveries;
        }
        AtomicFile::setFaultHookForTesting(nullptr);
        g_countdown = -1;
        auto reopened = ProtectionStore::open(dir, context(scenario.at("context")), chain);
        const auto at = reopened.height();
        require(at == target - 1 || at == target, "reopened at an unexpected height");
        if (at == target - 1 && !compaction) {
          checkDecisions(next, reopened.applyHeight(next.height, next.records), "after a crash");
        } else if (at == target - 1) {
          (void)reopened.applyHeight(next.height, next.records);
        } else if (compaction) {
          (void)reopened.applyHeight(next.height, next.records);
        }
        for (std::uint64_t h = next.height + 1; h <= next.height + 3; ++h) {
          (void)reopened.applyHeight(h, list.at(h - 1).records);
        }
        require(reopened.root() == ref.roots.at(next.height + 3),
                "a crash at boundary " + std::to_string(k) + " changed the state");
        ++cases;
        std::error_code ignored;
        fs::remove_all(dir, ignored);
      }
    }
  }
  require(cases >= 16, "interruption cases");
  require(recoveries > 0, "no recovery step was interrupted");
  std::cout << "  interrupted " << cases << " storage boundaries and " << recoveries
            << " recoveries\n";
}

// Damaged or foreign stores fail closed instead of starting over.
void testBlocked(const Json &scenario, const fs::path &reference, Cleanup &cleanup) {
  const SyntheticChain chain(scenario.at("context"));
  const auto expectBlocked = [&](const fs::path &dir, const std::string &what,
                                 nodo::protection::GateContext ctx) {
    bool blocked = false;
    try {
      (void)ProtectionStore::open(dir, std::move(ctx), chain);
    } catch (const StoreBlocked &) {
      blocked = true;
    }
    require(blocked, what + " did not block the store");
  };
  const auto corrupt = scratch("corrupt");
  cleanup.paths.push_back(corrupt);
  copyTree(reference, corrupt);
  for (const char *name : {"manifest-a", "manifest-b"}) {
    auto bytes = AtomicFile::readTextFile(corrupt / name);
    bytes[bytes.size() / 2] ^= 1;
    AtomicFile::writeTextFile(corrupt / name, bytes);
  }
  expectBlocked(corrupt, "two damaged manifests", context(scenario.at("context")));

  const auto foreign = scratch("foreign");
  cleanup.paths.push_back(foreign);
  copyTree(reference, foreign);
  auto other = context(scenario.at("context"));
  other.chainId = "another-chain";
  expectBlocked(foreign, "a foreign context", other);

  const auto shortened = scratch("short");
  cleanup.paths.push_back(shortened);
  copyTree(reference, shortened);
  for (const auto &entry : fs::directory_iterator(shortened)) {
    if (entry.path().filename().string().rfind("pages-", 0) == 0) {
      fs::resize_file(entry.path(), fs::file_size(entry.path()) / 2);
    }
  }
  expectBlocked(shortened, "truncated pages", context(scenario.at("context")));
}

// Resource bounds halt admission before a table could grow without limit.
void testResourceBounds() {
  const Json all = vectors();
  const auto &scenario = all.at("scenarios").at(3);
  require(scenario.at("name") == "capacity", "capacity scenario");
  const SyntheticChain chain(scenario.at("context"));
  const auto list = heights(scenario);
  for (const char *counter : {"enrollments", "sessions", "cycles"}) {
    ProtectionEvidenceGate gate(context(scenario.at("context")), chain);
    gate.keepJournal(false);
    gate.advance(1);
    const std::uint64_t limit = std::string(counter) == "enrollments" ? 65536
                                : std::string(counter) == "sessions"  ? 1024
                                                                       : 256;
    gate.tables().meta.put(counter, limit - 1);
    std::size_t accepted = 0;
    std::size_t limited = 0;
    const std::uint8_t kind = std::string(counter) == "enrollments" ? 1 : 3;
    for (const Height &h : list) {
      for (const Bytes &record : h.records) {
        const Decision code = gate.apply(h.height, record);
        if (record[7] == kind) {
          accepted += code == Decision::ACCEPTED ? 1 : 0;
          limited += code == Decision::LIMIT ? 1 : 0;
        }
      }
    }
    require(accepted == 1 && limited >= 7,
            std::string(counter) + " bound: " + std::to_string(accepted) + " accepted, " +
                std::to_string(limited) + " limited");
  }
}

// Every 2.14 scenario decides identically through the store, and a
// checkpoint taken halfway reproduces its end state.
void testScenariosThroughStore(Cleanup &cleanup) {
  const Json all = vectors();
  for (const auto &scenario : all.at("scenarios")) {
    const std::string name = scenario.at("name").get<std::string>();
    const SyntheticChain chain(scenario.at("context"));
    const auto list = heights(scenario);
    const auto dir = scratch("scenario");
    cleanup.paths.push_back(dir);
    auto store = ProtectionStore::open(dir, context(scenario.at("context")), chain);
    std::vector<std::pair<std::uint64_t, std::vector<Bytes>>> batch;
    std::vector<const Height *> pending;
    const std::uint64_t half = list.size() / 2;
    Bytes checkpoint;
    for (const Height &h : list) {
      batch.emplace_back(h.height, h.records);
      pending.push_back(&h);
      if (h.height == half || &h == &list.back() || !h.records.empty()) {
        const auto codes = store.applyBatch(batch);
        for (std::size_t i = 0; i < codes.size(); ++i) {
          checkDecisions(*pending[i], codes[i], name);
        }
        batch.clear();
        pending.clear();
      }
      if (h.height == half) {
        checkpoint = store.exportCheckpoint();
      }
    }
    require(store.transcript() == hash(scenario.at("transcript")), name + " transcript");
    const auto target = scratch("scenario-checkpoint");
    cleanup.paths.push_back(target);
    auto restored = ProtectionStore::restoreCheckpoint(target, context(scenario.at("context")),
                                                       chain, checkpoint);
    for (const Height &h : list) {
      if (h.height > half) {
        checkDecisions(h, restored.applyHeight(h.height, h.records), name + " suffix");
      }
    }
    require(restored.root() == store.root(), name + " checkpoint plus suffix");
  }
}

} // namespace

int main() {
  try {
    Cleanup cleanup;
    const Json scenario = fixture();
    const auto list = heights(scenario);
    const auto &points = scenario.at("checkpoints");
    const auto between = points.at("between_credits").get<std::uint64_t>();
    const auto jump = points.at("jumps").at(1).get<std::uint64_t>() + 1;
    std::set<std::uint64_t> keep = {between + 2, jump + 3};
    const auto reference = scratch("reference");
    cleanup.paths.push_back(reference);
    const Reference ref = genesisReplay(scenario, list, reference, keep,
                                        points.at("last_work").get<std::uint64_t>());
    testFixtureAndBounds(scenario, list, ref);
    const auto settlement = scratch("settlement");
    cleanup.paths.push_back(settlement);
    testSettlement(scenario, list, settlement);
    const auto restarts = scratch("restarts");
    cleanup.paths.push_back(restarts);
    testRestarts(scenario, list, ref, restarts, reference);
    testCheckpointAndBatches(scenario, list, ref, cleanup);
    testInterruptions(scenario, list, ref, cleanup);
    testBlocked(scenario, reference, cleanup);
    testResourceBounds();
    testScenariosThroughStore(cleanup);
    std::cout << "Protection store tests passed: " << ref.stats.publications
              << " publications, at most " << ref.stats.maxDirtyRows << " rows and "
              << ref.stats.maxAppendedBytes << " bytes per height.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Protection store tests failed: " << error.what() << "\n";
    return 1;
  }
}
