#ifndef NODO_NODE_HISTORY_STORAGE_MIGRATION_HPP
#define NODO_NODE_HISTORY_STORAGE_MIGRATION_HPP

#include "crypto/Hash256.hpp"
#include "node/NodeDataDirectory.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::node {

class V1ValidationContext;
class FinalizedBlockStore;

struct StorageMigrationResult {
  bool success = false;
  std::uint64_t fromVersion = 0;
  std::uint64_t toVersion = 0;
  std::vector<std::string> actions;
  std::string reason;
  std::uint64_t height = 0;
  std::uint64_t supplyRaw = 0;
  crypto::Hash256 inputRoot, outputRoot, sourceRules, targetRules;
};

struct StorageMigrationPlan;

class StorageMigration {
public:
  static constexpr std::uint64_t kHistoryLayoutVersion = 3;
  using Digest = crypto::Hash256::Bytes;
  static std::uint64_t schemaVersion(const NodeDataDirectoryConfig &directory);
  static bool supportsHistoryLayout(const NodeDataDirectoryConfig &directory);
  // Without independent pins only a current, compatible directory is eligible.
  static StorageMigrationResult migrate(const NodeDataDirectoryConfig &directory);

  // Schema 4 stays immutable. An archived image precedes the schema 5
  // projection. Neither is an activation certificate (ADR 0016).
  static StorageMigrationResult migrateHistorical(const NodeDataDirectoryConfig &directory,
      const crypto::Hash256 &genesis, const crypto::Hash256 &tip, bool archiveOnly = false);
  static StorageMigrationResult verifyHistorical(const NodeDataDirectoryConfig &directory,
      const crypto::Hash256 &genesis, const crypto::Hash256 &tip, bool archiveOnly = false);

  // Storage support at a certified boundary grants no signing or execution
  // capability for the successor. See ADR 0010 and roadmap 7.1.
  static Digest v1BundleHash();
  static Digest v1VectorsHash();
  static Digest v1MigrationHash();
  static Digest v1SupportedRules();
  static StorageMigrationResult migrate(const V1ValidationContext &chain);
  static StorageMigrationResult verify(const V1ValidationContext &chain);

private:
  friend class FinalizedBlockStore;
  static StorageMigrationPlan v1Plan(const V1ValidationContext &chain);
  static StorageMigrationResult runV1(const V1ValidationContext &chain, bool verifyOnly,
                                      bool recovery = false);
  static Digest v1StreamHash(const std::filesystem::path &path);
  static void recoverV1(const V1ValidationContext &replay);
};

} // namespace nodo::node

#endif
