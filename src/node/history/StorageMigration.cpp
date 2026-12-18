#include "node/history/StorageMigration.hpp"

#include "storage/StorageSchemaVersion.hpp"

namespace nodo::node {

std::uint64_t
StorageMigration::schemaVersion(const NodeDataDirectoryConfig &directory) {
  if (!directory.isValid()) {
    return 0;
  }
  const storage::StorageSchemaValidationResult validation =
      storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
          directory.rootPath());
  return validation.accepted() ? validation.schema()->version() : 0;
}

bool StorageMigration::supportsHistoryLayout(
    const NodeDataDirectoryConfig &directory) {
  return schemaVersion(directory) >= kHistoryLayoutVersion;
}

StorageMigrationResult
StorageMigration::migrate(const NodeDataDirectoryConfig &directory) {
  StorageMigrationResult result;
  result.toVersion =
      storage::StorageSchemaVersion::currentNodeDataDirectoryVersion();
  if (!directory.isValid()) {
    result.reason = "data directory is invalid";
    return result;
  }
  const storage::StorageSchemaValidationResult validation =
      storage::StorageSchemaVersionFile::validateNodeDataDirectoryRoot(
          directory.rootPath());
  if (!validation.accepted()) {
    result.reason = validation.reason();
    return result;
  }
  result.fromVersion = validation.schema()->version();
  result.success = result.fromVersion == result.toVersion;
  result.reason = result.success
                      ? "storage schema is already current"
                      : "no migration to the current storage schema exists";
  return result;
}

} // namespace nodo::node
