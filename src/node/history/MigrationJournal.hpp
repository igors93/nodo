#pragma once

#include "node/history/StorageMigration.hpp"

#include <filesystem>
#include <functional>
#include <string_view>

namespace nodo::node {

// Only the replay adapters construct plans. No API accepts a plan, expected
// roots or rule selections supplied by a peer or read from a journal.
struct StorageMigrationPlan {
  std::string chainId, sourceCodec, targetCodec, inputState, outputState;
  std::uint64_t fromVersion = 0, toVersion = 0, height = 0, supplyRaw = 0;
  crypto::Hash256 genesis, tip, certificate, historyHash, sourceRules, targetRules,
      migrationHash, inputRoot, outputRoot;
};

namespace migration {
enum class Mode { Install, Verify, Recover };

StorageMigrationResult install(const std::filesystem::path &root,
    const StorageMigrationPlan &boundary, bool archiveOnly,
    Mode mode, const std::function<void()> &recheckSource);

} // namespace migration
} // namespace nodo::node
