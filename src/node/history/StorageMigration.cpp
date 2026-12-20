#include "node/history/StorageMigration.hpp"

#include "MigrationJournal.hpp"
#include "config/GenesisDocumentCodec.hpp"
#include "config/ProtocolVersion.hpp"
#include "node/CertifiedBlockAlarm.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "node/V1ArtifactStream.hpp"
#include "node/V1ValidationContext.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include <filesystem>
#include <stdexcept>
#include <utility>

namespace nodo::node {
namespace {
namespace fs = std::filesystem;
using Hash = crypto::Hash256;
using Directory = NodeDataDirectoryConfig;
using Result = StorageMigrationResult;

Result rejected(const std::exception &error) {
  Result result;
  result.reason = error.what();
  return result;
}

bool present(const fs::path &path) { return fs::exists(fs::symlink_status(path)); }

void requireIdle(const Directory &directory) {
  CertifiedBlockAlarm::requireClear(directory);
  if (present(FinalizedBlockStore::commitJournalPath(directory)) ||
      present(directory.pruningJournalPath()) || hasV1History(directory.rootPath())) {
    throw std::invalid_argument("Recover existing storage operations before migration");
  }
}

StorageMigrationPlan historicalPlan(const Directory &directory, const Hash &genesis,
                                    const Hash &tip) {
  requireIdle(directory);
  auto projection = RuntimeStateLoader::verifyHistorical(directory, genesis, tip);
  StorageMigrationPlan p;
  p.chainId = projection.chainId;
  p.fromVersion = 4;
  p.toVersion = 5;
  p.height = projection.height;
  p.genesis = genesis;
  p.tip = tip;
  p.historyHash = projection.historyHash;
  p.inputRoot = projection.historicalRoot;
  p.outputRoot = projection.typedRoot;
  p.inputState = std::move(projection.historicalState);
  p.outputState = std::move(projection.typedState);
  p.supplyRaw = projection.supplyRaw;
  p.sourceCodec = "nodo/0.13/schema-4/policy-1";
  p.targetCodec = "nodo/0.14/schema-5/policy-2/projection";
  // Development headers lack V1 rule-set fields. Bind the fixed historical
  // profiles to the independently pinned genesis, never to an operator flag.
  // These local fingerprints are deliberately outside the V1 RULESET domain.
  p.sourceRules = crypto::taggedHash("STORAGE-DEVELOPMENT-RULES",
      {genesis.toBytes(), p.sourceCodec, "ADR0016:290,291,297"});
  p.targetRules = crypto::taggedHash("STORAGE-DEVELOPMENT-RULES",
      {genesis.toBytes(), p.targetCodec, "ADR0016:typed-staking-and-governance"});
  p.migrationHash = crypto::taggedHash("STORAGE-DEVELOPMENT-MIGRATION",
      {p.sourceRules.toBytes(), p.targetRules.toBytes(), "project-typed-domains-v1"});
  return p;
}

Result historical(const Directory &directory, const Hash &genesis, const Hash &tip,
                  bool archiveOnly, bool verifyOnly) {
  try {
    const auto &root = directory.rootPath();
    if (!directory.isValid() || !fs::is_directory(fs::symlink_status(root)) ||
        genesis.isZero() || tip.isZero()) {
      throw std::invalid_argument("Expected a historical directory and two independent pins");
    }
    // Read-only verification must not even create a lock in an untouched
    // archive. Reject an incompatible source before the first lock creation.
    if (!present(root / "history.write.lock")) {
      if (verifyOnly) throw std::invalid_argument("No installed migration");
      (void)historicalPlan(directory, genesis, tip);
    }
    const storage::HistoryWriteLock lock(root);
    const auto p = historicalPlan(directory, genesis, tip);
    const auto mode = verifyOnly ? migration::Mode::Verify : migration::Mode::Install;
    return migration::install(root, p, archiveOnly, mode, [&] {
      const auto fresh = historicalPlan(directory, genesis, tip);
      if (fresh.height != p.height || fresh.historyHash != p.historyHash ||
          fresh.inputRoot != p.inputRoot || fresh.outputRoot != p.outputRoot ||
          fresh.supplyRaw != p.supplyRaw || fresh.inputState != p.inputState ||
          fresh.outputState != p.outputState) {
        throw std::runtime_error("Historical replay changed during migration");
      }
    });
  } catch (const std::exception &error) {
    return rejected(error);
  }
}
} // namespace

std::uint64_t StorageMigration::schemaVersion(const Directory &directory) {
  if (!directory.isValid()) return 0;
  const auto validation = storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
      directory.rootPath());
  return validation.accepted() ? validation.schema()->version() : 0;
}

bool StorageMigration::supportsHistoryLayout(const Directory &directory) {
  return schemaVersion(directory) >= kHistoryLayoutVersion;
}

Result StorageMigration::migrate(const Directory &directory) {
  try {
    Result result;
    result.toVersion = storage::StorageSchemaVersion::currentNodeDataDirectoryVersion();
    if (!directory.isValid()) throw std::invalid_argument("data directory is invalid");
    const auto validation = storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
        directory.rootPath());
    if (!validation.accepted()) {
      result.reason = validation.reason();
      return result;
    }
    result.fromVersion = validation.schema()->version();
    const auto current = NodeDataDirectory::loadManifest(directory);
    if (!current.loaded()) throw std::invalid_argument(current.reason());
    const auto &manifest = current.manifest();
    const auto genesis = config::GenesisDocumentCodec::loadFile(directory.genesisConfigPath());
    requireIdle(directory);
    if (result.fromVersion != result.toVersion || manifest.protocolVersion() != config::kProtocolVersion ||
        manifest.genesisConfigId() != genesis.deterministicId() ||
        manifest.chainId() != genesis.networkParameters().chainId() ||
        manifest.networkName() != genesis.networkParameters().networkName()) {
      throw std::invalid_argument("Storage profile differs from the installed protocol");
    }
    result.success = true;
    result.reason = "storage schema is already current";
    return result;
  } catch (const std::exception &error) {
    return rejected(error);
  }
}

Result StorageMigration::migrateHistorical(const Directory &directory, const Hash &genesis,
                                            const Hash &tip, bool archiveOnly) {
  return historical(directory, genesis, tip, archiveOnly, false);
}

Result StorageMigration::verifyHistorical(const Directory &directory, const Hash &genesis,
                                           const Hash &tip, bool archiveOnly) {
  return historical(directory, genesis, tip, archiveOnly, true);
}

Result StorageMigration::runV1(const V1ValidationContext &chain, bool verifyOnly, bool recovery) {
  try {
    auto p = v1Plan(chain);
    const auto &root = chain.m_directory;
    const auto path = root / "history.v1";
    const auto unchanged = [&] {
      if (!fs::is_regular_file(fs::symlink_status(path)) || fs::hard_link_count(path) != 1 ||
          fs::file_size(path) != chain.m_historyBytes ||
          present(root / "history.v1.pending") || present(root / "manifest.nodo") ||
          present(root / "storage_schema.nodo") || v1StreamHash(path) != chain.m_verifiedStream) {
        throw std::runtime_error("V1 history changed since finality verification");
      }
    };
    unchanged();
    p.historyHash = Hash(chain.m_verifiedStream);
    const auto mode = recovery ? migration::Mode::Recover :
        (verifyOnly ? migration::Mode::Verify : migration::Mode::Install);
    return migration::install(root, p, false, mode, unchanged);
  } catch (const std::exception &error) {
    return rejected(error);
  }
}

Result StorageMigration::migrate(const V1ValidationContext &chain) {
  return runV1(chain, false);
}

Result StorageMigration::verify(const V1ValidationContext &chain) {
  return runV1(chain, true);
}

void StorageMigration::recoverV1(const V1ValidationContext &replay) {
  const auto result = runV1(replay, false, true);
  if (!result.success) throw std::runtime_error(result.reason);
}

} // namespace nodo::node
