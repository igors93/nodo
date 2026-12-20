#pragma once

#include "core/DomainTree.hpp"
#include "node/history/StorageMigration.hpp"

#include <cstdint>
#include <map>
#include <string>

namespace nodo::node {

// Supplied by the operator after finality verification with the original
// binary. Neither the local source image nor a migration receipt is a pin.
struct CommitmentAnchor {
  std::string sourceProtocol, chainId;
  std::uint64_t height = 0;
  crypto::Hash256 genesis, block, stateRoot, certificateHash, imageHash;
};

// An offline projection has no finalized header or activation authority.
// In particular the source block did not certify this new state root.
struct CommitmentProjection {
  StorageMigrationResult result;
  std::map<std::string, core::DomainTree> trees;
  std::map<std::string, std::string> summaries;
};

class CommitmentMigration {
public:
  static constexpr const char *sourceName = "source-0.17.state";

  // Install or resume in a detached workspace. Never edit a node manifest.
  static StorageMigrationResult install(const NodeDataDirectoryConfig &directory,
                                        const CommitmentAnchor &anchor);
  static StorageMigrationResult verify(const NodeDataDirectoryConfig &directory,
                                       const CommitmentAnchor &anchor);
  // Rebuild from the archived image after validating both generations.
  // Throws if the installation is incomplete or any verification fails.
  static CommitmentProjection rebuild(const NodeDataDirectoryConfig &directory,
                                      const CommitmentAnchor &anchor);
};

} // namespace nodo::node
