#ifndef NODO_NODE_HISTORY_STORAGE_MIGRATION_HPP
#define NODO_NODE_HISTORY_STORAGE_MIGRATION_HPP

#include "node/NodeDataDirectory.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::node {

struct StorageMigrationResult {
  bool success = false;
  std::uint64_t fromVersion = 0;
  std::uint64_t toVersion = 0;
  std::vector<std::string> actions;
  std::string reason;
};

/*
 * Explicit node data directory migrations (roadmap 3.15). Nodo never migrates
 * implicitly.
 *
 * Schema 3 is the first one with binary protocol objects (ADR 0016). Older
 * directories cannot be converted: every block ID, transaction ID and
 * signature in them covers the text bytes of nodo/0.11. migrate() reports
 * them as unsupported and changes nothing.
 */
class StorageMigration {
public:
  static constexpr std::uint64_t kHistoryLayoutVersion = 3;

  // 0 when the schema file is missing or invalid.
  static std::uint64_t schemaVersion(const NodeDataDirectoryConfig &directory);
  static bool supportsHistoryLayout(const NodeDataDirectoryConfig &directory);
  static StorageMigrationResult migrate(const NodeDataDirectoryConfig &directory);
};

} // namespace nodo::node

#endif
