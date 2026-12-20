#pragma once

#include "core/Blockchain.hpp"
#include "node/history/HistoryPruningEngine.hpp"

#include <cstdint>
#include <optional>

namespace nodo::node {

enum class HistoryLookupStatus { FOUND, PRUNED, NOT_FOUND, UNAVAILABLE };

template <class T> struct HistoryLookup {
  HistoryLookupStatus status;
  std::optional<T> value;
};

// The height and both secondary indexes share one immutable interval.
// Finalization publishes its upper bound in the runtime manifest. A pruning
// transaction publishes the window in the policy manifest under the same
// writer lock. Neither operation rewrites or removes the audit indexes.
class RetainedHistory {
public:
  explicit RetainedHistory(const core::Blockchain &chain,
                           const NodeDataDirectoryConfig *directory = nullptr);

  NodeStorageMode mode() const { return m_mode; }
  std::uint64_t firstRetainedHeight() const { return m_first; }
  std::uint64_t tipHeight() const { return m_chain.tipHeight(); }
  bool matchesStorage(const NodeDataDirectoryConfig &directory) const;
  HistoryLookup<core::Block> blockByHeight(std::uint64_t height) const;
  HistoryLookup<core::Block> blockByHash(const crypto::Hash256 &hash) const;
  HistoryLookup<core::LocatedRecord> recordById(const crypto::Hash256 &id,
                                               bool includeSourceIds = true) const;

  // Zero denotes the entire genesis-based chain. If a window excludes early
  // bodies, genesis is still separately accessible. A checkpoint is never
  // a body, even when it is the only finalized height.
  static std::uint64_t firstHeight(const NodeRuntimeManifest &tip,
                                   const std::optional<PruningManifestV2> &policy);
  static void checkAnchor(const core::Blockchain &chain,
                          const std::optional<PruningManifestV2> &policy);

private:
  core::Blockchain m_chain;
  NodeStorageMode m_mode = NodeStorageMode::ARCHIVE;
  std::uint64_t m_first = 0;
  std::optional<crypto::Hash256> m_publication;
};

} // namespace nodo::node
