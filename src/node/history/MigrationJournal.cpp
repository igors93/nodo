#include "MigrationJournal.hpp"

#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/PersistedTipState.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>

namespace nodo::node::migration {
namespace {
namespace fs = std::filesystem;
using File = storage::AtomicFile;
using Document = serialization::KeyValueFileCodec;
using Hash = crypto::Hash256;
constexpr std::size_t maxMetadata = 8192;
constexpr auto maxImage = storage::PersistedTipState::kMaxEncodedBytes;

void check(bool valid, const std::string &reason) {
  if (!valid) throw std::runtime_error("Storage migration: " + reason);
}

bool present(const fs::path &file) {
  return fs::exists(fs::symlink_status(file));
}

void regular(const fs::path &file) {
  check(fs::is_regular_file(fs::symlink_status(file)) && fs::hard_link_count(file) == 1,
        "expected an independent regular file " + file.filename().string());
}

std::optional<std::string> metadata(const fs::path &file) {
  if (!present(file)) return std::nullopt;
  regular(file);
  check(fs::file_size(file) <= maxMetadata, "oversized metadata");
  return File::readTextFile(file);
}

void match(const fs::path &file, std::string_view expected) {
  regular(file);
  check(fs::file_size(file) == expected.size() && File::readTextFile(file) == expected,
        "replay differs from " + file.filename().string());
}

enum class Phase { Prepared, Images, Verified, Published };
constexpr std::array phases{Phase::Prepared, Phase::Images, Phase::Verified, Phase::Published};
constexpr std::array labels{"PREPARED", "IMAGES", "VERIFIED", "PUBLISHED"};

struct Generation {
  std::string number, record, head;
  std::string_view state;

  std::string journal(Phase phase) const {
    return Document::serialize("NODO_MIGRATION_PENDING_V1", {
        {"generation", number}, {"phase", labels.at(static_cast<std::size_t>(phase))},
        {"commitment", crypto::taggedHash("STORAGE-MIGRATION-HEAD", head).toHex()}});
  }

  void verifyImages(const fs::path &dir) const {
    match(dir / (number + ".state"), state);
  }

  void verify(const fs::path &dir) const {
    verifyImages(dir);
    match(dir / (number + ".nodo"), record);
  }
};

// Both adapters use exactly the same durable sequence. The first generation
// freezes the replayed source. Its receipt already binds the authorized
// transition, even when projection is deferred until a later invocation.
std::vector<Generation> generations(const StorageMigrationPlan &p, bool archiveOnly) {
  check(!p.chainId.empty() && !p.genesis.isZero() && !p.tip.isZero() &&
        !p.historyHash.isZero() && p.height > 0, "missing finalized history");
  check(p.fromVersion && p.toVersion > p.fromVersion && p.toVersion - p.fromVersion == 1 &&
        !p.sourceCodec.empty() && !p.targetCodec.empty() &&
        !p.inputState.empty() && !p.outputState.empty() &&
        p.inputState.size() <= maxImage && p.outputState.size() <= maxImage &&
        !p.inputRoot.isZero() && !p.outputRoot.isZero() && !p.sourceRules.isZero() &&
        !p.targetRules.isZero() && !p.migrationHash.isZero(), "invalid migration profile");
  const auto archiveHash = crypto::taggedHash("STORAGE-ARCHIVE",
      {p.sourceRules.toBytes(), p.sourceCodec, "preserve-finalized-state-v1"});
  const auto inputHash = crypto::sha256(p.inputState).toHex();
  std::vector<Generation> out;
  for (std::size_t i = 0; i < (archiveOnly ? 1U : 2U); ++i) {
    const auto &output = i ? p.outputState : p.inputState;
    const auto number = std::to_string(i + 1);
    const auto parent = i ? crypto::taggedHash("STORAGE-MIGRATION-HEAD", out.back().head).toHex()
                          : "BASE";
    const auto record = Document::serialize("NODO_STORAGE_MIGRATION_V1", {
        {"generation", number}, {"parent", parent}, {"chain", p.chainId},
        {"genesis", p.genesis.toHex()}, {"height", std::to_string(p.height)},
        {"block", p.tip.toHex()}, {"history", p.historyHash.toHex()},
        {"certificate", p.certificate.isZero() ? "embedded-in-history" : p.certificate.toHex()},
        {"authorizedRules", p.targetRules.toHex()}, {"transition", p.migrationHash.toHex()},
        {"fromVersion", std::to_string(p.fromVersion)},
        {"toVersion", std::to_string(i ? p.toVersion : p.fromVersion)},
        {"sourceCodec", p.sourceCodec}, {"targetCodec", i ? p.targetCodec : p.sourceCodec},
        {"sourceRules", p.sourceRules.toHex()},
        {"targetRules", (i ? p.targetRules : p.sourceRules).toHex()},
        {"migration", (i ? p.migrationHash : archiveHash).toHex()},
        {"inputRoot", p.inputRoot.toHex()},
        {"outputRoot", (i ? p.outputRoot : p.inputRoot).toHex()},
        {"supplyRaw", std::to_string(p.supplyRaw)},
        {"inputHash", inputHash}, {"outputHash", i ? crypto::sha256(output).toHex() : inputHash}});
    check(record.size() <= maxMetadata, "oversized receipt");
    const auto head = Document::serialize("NODO_MIGRATION_HEAD_V1", {
        {"generation", number},
        {"receipt", crypto::taggedHash("STORAGE-MIGRATION-RECORD", record).toHex()}});
    out.push_back({number, record, head, output});
  }
  return out;
}

// Only the numeric suffixes produced by AtomicFile are disposable. Never
// use untrusted file names from the directory or journal as destinations.
bool temporary(const std::string &name, const std::set<std::string> &allowed) {
  const auto pos = name.find(".tmp.");
  if (pos == std::string::npos || !allowed.contains(name.substr(0, pos))) return false;
  const auto suffix = name.substr(pos + 5);
  return !suffix.empty() && suffix.front() != '.' && suffix.back() != '.' &&
         suffix.find("..") == std::string::npos &&
         std::count(suffix.begin(), suffix.end(), '.') == 2 &&
         suffix.find_first_not_of("0123456789.") == std::string::npos;
}

struct Progress {
  std::size_t committed = 0;
  std::size_t pending = 0;
  Phase phase = Phase::Prepared;
  std::vector<fs::path> debris;
};

Progress inspect(const fs::path &dir, const std::vector<Generation> &all) {
  Progress progress;
  if (!present(dir)) return progress;
  check(fs::is_directory(fs::symlink_status(dir)), "invalid migration directory");
  const auto head = metadata(dir / "current.nodo");
  const auto journal = metadata(dir / "pending.nodo");
  for (std::size_t i = 0; i < all.size(); ++i) {
    if (head && *head == all[i].head) progress.committed = i + 1;
    if (journal) {
      for (const auto phase : phases) {
        if (*journal == all[i].journal(phase)) {
          progress.pending = i + 1;
          progress.phase = phase;
        }
      }
    }
  }
  const auto done = progress.committed;
  const auto next = progress.pending;
  check(!head || done, "unknown, incompatible or damaged manifest");
  check(!journal || next, "unknown, incompatible or damaged journal");
  if (next) {
    // A crash between renaming current.nodo and recording PUBLISHED
    // leaves VERIFIED alongside either the new or the prior head.
    check((next == done + 1 && progress.phase != Phase::Published) ||
          (next == done && progress.phase >= Phase::Verified),
          "journal contradicts the committed generation");
  }
  std::set<std::string> allowed{"current.nodo", "pending.nodo"};
  for (std::size_t i = 0; i < std::max(done, next); ++i) {
    const auto &g = all[i];
    allowed.insert(g.number + ".state");
    allowed.insert(g.number + ".nodo");
    if (i < done || progress.phase >= Phase::Verified) {
      g.verify(dir);
    } else {
      const auto image = dir / (g.number + ".state");
      const auto record = dir / (g.number + ".nodo");
      if (progress.phase == Phase::Images || present(image)) g.verifyImages(dir);
      if (present(record)) {
        check(progress.phase == Phase::Images, "receipt precedes the verified images");
        match(record, g.record);
      }
    }
  }
  for (const auto &entry : fs::directory_iterator(dir)) {
    const auto name = entry.path().filename().string();
    if (allowed.contains(name)) continue;
    check(temporary(name, allowed) && (next || done || name.starts_with("pending.nodo.tmp.")), "unexpected data outside the committed prefix");
    regular(entry.path());
    progress.debris.push_back(entry.path());
  }
  return progress;
}

void storeImmutable(const fs::path &path, std::string_view bytes) {
  if (!present(path)) File::writeTextFile(path, bytes);
  else {
    match(path, bytes);
    File::syncParent(path);
  }
  match(path, bytes);
}
} // namespace

StorageMigrationResult install(const fs::path &root, const StorageMigrationPlan &boundary,
    bool archiveOnly, Mode mode, const std::function<void()> &recheckSource) {
  const auto all = generations(boundary, archiveOnly);
  const auto dir = root / "migrations";
  const auto pending = dir / "pending.nodo";
  const auto current = dir / "current.nodo";
  auto progress = inspect(dir, all);
  StorageMigrationResult result;
  result.fromVersion = boundary.fromVersion;
  result.toVersion = archiveOnly ? boundary.fromVersion : boundary.toVersion;
  result.height = boundary.height;
  result.supplyRaw = boundary.supplyRaw;
  result.inputRoot = boundary.inputRoot;
  result.outputRoot = archiveOnly ? boundary.inputRoot : boundary.outputRoot;
  result.sourceRules = boundary.sourceRules;
  result.targetRules = archiveOnly ? boundary.sourceRules : boundary.targetRules;

  if (mode == Mode::Verify) {
    check(!progress.pending && progress.committed == all.size(), "installation is incomplete");
  } else if (mode == Mode::Recover && !progress.pending && !progress.committed) {
    // A crash before the first journal rename leaves no durable intent.
    // Only an explicit retry may start this migration.
    result.success = true;
    result.reason = "No durable migration intent";
    return result;
  } else {
#ifndef _WIN32
    // Retry the directory creation barrier if the first write failed
    // between mkdir and fsync of the parent.
    if (!progress.committed && present(dir)) File::syncParent(dir);
#endif
    for (const auto &file : progress.debris) {
      // These names were never published. Retiring them through another
      // temporary name could leave nested suffixes after a second crash.
      check(fs::remove(file), "cannot discard a migration temporary");
      File::notifyFaultHookForTesting("migration.discard-temp", file);
      File::syncParent(file);
    }
    // On Windows a crash after retirement can leave a temporary file
    // containing the old journal. Only a verified head permits retirement.
    const auto first = progress.pending ? progress.pending - 1 : progress.committed;
    for (std::size_t i = first; i < all.size(); ++i) {
      const auto &g = all[i];
      const auto record = [&](Phase phase) {
        const auto journal = g.journal(phase);
        File::writeTextFile(pending, journal);
        match(pending, journal);
      };
      auto phase = Phase::Prepared;
      if (progress.pending == i + 1) {
        phase = progress.phase;
        File::syncParent(pending);
      } else {
        record(phase);
      }
      if (phase == Phase::Prepared) {
        storeImmutable(dir / (g.number + ".state"), g.state);
        record(Phase::Images);
      }
      if (phase <= Phase::Images) {
        g.verifyImages(dir);
        storeImmutable(dir / (g.number + ".nodo"), g.record);
        record(Phase::Verified);
      }
      recheckSource();
      g.verify(dir);
      match(pending, g.journal(phase == Phase::Published ? phase : Phase::Verified));
      if (i) all[i - 1].verify(dir);
      if (progress.committed < i + 1) {
        if (i) match(current, all[i - 1].head);
        else check(!present(current), "unexpected initial manifest");
        // Sole publication point. All prior versions remain addressable.
        File::writeTextFile(current, g.head);
        result.actions.push_back("Published migration generation " + g.number);
      } else {
        File::syncParent(current);
        result.actions.push_back("Recovered migration generation " + g.number);
      }
      match(current, g.head);
      if (phase != Phase::Published) record(Phase::Published);
      match(current, g.head);
      g.verify(dir);
      check(File::removeDurable(pending), "pending journal disappeared");
      progress.committed = i + 1;
    }
    const auto installed = inspect(dir, all);
    check(installed.committed == all.size() && !installed.pending, "incomplete publication");
  }
  result.success = true;
  result.reason = "Verified migration storage only. Protocol activation is disabled.";
  return result;
}

} // namespace nodo::node::migration
