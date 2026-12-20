#include "node/history/RetainedHistory.hpp"

#include "config/HistoryParameters.hpp"
#include "node/FinalizedBlockStore.hpp"

#include <algorithm>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::node {
namespace {
using Status = HistoryLookupStatus;

bool pending(const NodeDataDirectoryConfig &dir) {
  for (const auto &path : {dir.pruningJournalPath(), FinalizedBlockStore::commitJournalPath(dir)}) {
    if (std::filesystem::exists(std::filesystem::symlink_status(path))) return true;
  }
  return false;
}

bool sameTip(const core::Blockchain &chain, const NodeRuntimeManifest &tip) {
  return chain.tipHeight() == tip.latestBlockHeight() && chain.tipHash() == tip.latestBlockHash() &&
         chain.baseHeight() == tip.checkpointHeight();
}
} // namespace

std::uint64_t RetainedHistory::firstHeight(
    const NodeRuntimeManifest &tip, const std::optional<PruningManifestV2> &policy) {
  const auto base = tip.checkpointHeight();
  const auto height = tip.latestBlockHeight();
  if (base > height || height == std::numeric_limits<std::uint64_t>::max())
    throw std::runtime_error("Invalid retained history bounds.");
  const auto first = base ? base + 1 : 0;
  if (!policy) return first;
  if (policy->chainId != tip.chainId() || policy->genesisConfigId != tip.genesisConfigId() ||
      policy->lastFinalizedHeight > height || policy->lastPrunedHeight ||
      policy->prunedBlockBodies || (!policy->legacy && policy->lastFinalizedHeight == height &&
                                    policy->tipHash != tip.latestBlockHash())) {
    throw std::runtime_error("Retention policy conflicts with the finalized history.");
  }
  if (policy->mode == NodeStorageMode::ARCHIVE) return first;
  const auto params = config::HistoryParameters::forNetwork(tip.networkName());
  const auto minimum = params.minimumPruningRetentionBlocks();
  const auto window = policy->mode == NodeStorageMode::LIGHT
      ? minimum : std::max(minimum, policy->retentionBlocks);
  return height > window ? std::max(first, height - window + 1) : first;
}

void RetainedHistory::checkAnchor(const core::Blockchain &chain,
                                   const std::optional<PruningManifestV2> &policy) {
  if (!policy || policy->legacy) return;
  // A policy chosen at initialization can survive installation of a pinned
  // suffix. The genesis identity is checked against the runtime manifest.
  if (chain.hasSnapshotBase() && !policy->lastFinalizedHeight) return;
  if (chain.hashAtHeight(policy->lastFinalizedHeight) != policy->tipHash)
    throw std::runtime_error("Retention policy refers to a different finalized block.");
}

RetainedHistory::RetainedHistory(const core::Blockchain &chain,
                                 const NodeDataDirectoryConfig *directory)
    : m_chain(chain) {
  if (chain.empty()) throw std::invalid_argument("Missing finalized history.");
  if (chain.hasSnapshotBase()) m_first = chain.baseHeight() + 1;
  if (!directory) return;
  const auto &dir = *directory;
  if (pending(dir)) throw std::runtime_error("History recovery is pending.");
  const auto tip = NodeDataDirectory::loadManifest(dir);
  if (!tip.loaded() || !sameTip(chain, tip.manifest()))
    throw std::runtime_error("History reader is not at the published tip.");
  const auto policy = HistoryPruningEngine::loadManifest(dir);
  m_first = firstHeight(tip.manifest(), policy);
  checkAnchor(chain, policy);
  if (policy) {
    m_mode = policy->mode;
    m_publication = policy->lastPlanId;
  }
  // A batch may have completed during the policy read. A writer starting
  // after this check cannot change the pinned chain or the selected range.
  const auto after = NodeDataDirectory::loadManifest(dir);
  if (!after.loaded() || !sameTip(chain, after.manifest()) || pending(dir))
    throw std::runtime_error("History changed during retention publication.");
}

bool RetainedHistory::matchesStorage(const NodeDataDirectoryConfig &directory) const {
  try {
    const auto policy = HistoryPruningEngine::loadManifest(directory);
    const auto tip = NodeDataDirectory::loadManifest(directory);
    return tip.loaded() && sameTip(m_chain, tip.manifest()) &&
           m_mode == (policy ? policy->mode : NodeStorageMode::ARCHIVE) &&
           m_publication == (policy ? policy->lastPlanId : std::nullopt) &&
           m_first == firstHeight(tip.manifest(), policy) && !pending(directory);
  } catch (const std::exception &) {
    return false;
  }
}

HistoryLookup<core::Block> RetainedHistory::blockByHeight(std::uint64_t height) const {
  if (height > tipHeight()) return {Status::NOT_FOUND, {}};
  if (!m_chain.isBlockAvailable(height)) return {Status::UNAVAILABLE, {}};
  if (height && height < m_first) return {Status::PRUNED, {}};
  auto block = m_chain.blockByHeight(height);
  if (!block) throw std::runtime_error("Missing indexed history body.");
  return {Status::FOUND, std::move(block)};
}

HistoryLookup<core::Block> RetainedHistory::blockByHash(const crypto::Hash256 &hash) const {
  if (m_chain.hasSnapshotBase() && m_chain.baseHash() == hash) return {Status::UNAVAILABLE, {}};
  const auto height = m_chain.indexedBlockHeight(hash);
  if (!height) return {Status::NOT_FOUND, {}};
  auto result = blockByHeight(*height);
  if (result.value && result.value->hash() != hash)
    throw std::runtime_error("Block hash index disagrees with stored history.");
  return result;
}

HistoryLookup<core::LocatedRecord> RetainedHistory::recordById(
    const crypto::Hash256 &id, bool includeSourceIds) const {
  auto position = m_chain.indexedRecordLocation(id, includeSourceIds);
  if (!position) return {Status::NOT_FOUND, {}};
  if (position->height && position->height < m_first) {
    // A retired alias must not shadow a retained occurrence. Genesis is
    // always addressable when present. Ordinary hits need only one probe.
    position = m_chain.indexedRecordLocation(id, includeSourceIds, m_first);
    if (!position) return {Status::PRUNED, {}};
  }
  return {Status::FOUND, m_chain.recordAt(id, includeSourceIds, *position)};
}

} // namespace nodo::node
