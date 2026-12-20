#include "node/RuntimeSupplyState.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

RuntimeSupplyState::RuntimeSupplyState()
    : m_latestSupply(utils::Amount::fromRawUnits(0)) {}

RuntimeSupplyState::RuntimeSupplyState(utils::Amount initialSupply,
                                       std::uint64_t baseHeight)
    : m_latestSupply(initialSupply), m_initialSupply(initialSupply),
      m_baseHeight(baseHeight) {}

void RuntimeSupplyState::attachBackingStore(
    std::shared_ptr<economics::SupplyDeltaBackingStore> backingStore,
    std::size_t maxCachedDeltas) {
  if (!backingStore) {
    return;
  }
  if (m_backingStore && m_backingStore != backingStore) {
    throw std::invalid_argument("Rebuild supply history before changing stores.");
  }
  // Reconfiguring a copy must not resize the original runtime's cache.
  m_deltaCache = std::make_shared<
      utils::BoundedLruCache<std::uint64_t, economics::SupplyDelta>>(maxCachedDeltas);
  m_backingStore = std::move(backingStore);
}

std::optional<RuntimeSupplyState> RuntimeSupplyState::openFromBackingStore(
    std::shared_ptr<economics::SupplyDeltaBackingStore> backingStore,
    utils::Amount initialSupply, std::uint64_t tipHeight,
    std::size_t maxCachedDeltas, std::uint64_t baseHeight) {
  if (!backingStore || tipHeight < baseHeight) {
    return std::nullopt;
  }
  RuntimeSupplyState state(initialSupply, baseHeight);
  const auto count = backingStore->storedSupplyDeltaCount();
  const auto lowest = backingStore->lowestStoredSupplyHeight();
  const auto highest = backingStore->highestStoredSupplyHeight();
  if (count < tipHeight - baseHeight ||
      (lowest && (*lowest <= baseHeight || *lowest - baseHeight != 1)) ||
      (highest && (*highest <= baseHeight || *highest - baseHeight != count))) {
    return std::nullopt;
  }
  state.attachBackingStore(backingStore, maxCachedDeltas);
  if (tipHeight == baseHeight) {
    return state;
  }
  state.m_firstHeight = baseHeight + 1;
  state.m_deltaCount = tipHeight - baseHeight;
  const auto tipDelta = backingStore->loadSupplyDelta(tipHeight);
  if (!tipDelta.has_value() || !tipDelta->isValid() ||
      tipDelta->blockHeight() != tipHeight) {
    return std::nullopt;
  }
  const auto firstDelta = tipHeight == state.m_firstHeight
      ? tipDelta : backingStore->loadSupplyDelta(state.m_firstHeight);
  if (!firstDelta || !firstDelta->isValid() ||
      firstDelta->blockHeight() != state.m_firstHeight ||
      firstDelta->supplyBefore() != initialSupply) {
    return std::nullopt;
  }
  state.m_latestSupply = tipDelta->supplyAfter();
  if (maxCachedDeltas > 0) {
    state.m_deltaCache->put(tipHeight, *tipDelta);
  }
  return state;
}

void RuntimeSupplyState::flushToBackingStore() {
  if (!m_backingStore || m_finalizedDeltas.empty()) {
    return;
  }
  // Migration and replay can stage a large prefix. Keep the temporary batch
  // bounded and preserve the overlay until every idempotent write succeeds.
  constexpr std::size_t batchSize = 32;
  std::vector<economics::SupplyDelta> batch;
  for (const auto &delta : m_finalizedDeltas) {
    batch.push_back(delta);
    if (batch.size() == batchSize) {
      m_backingStore->putSupplyDeltas(batch);
      batch.clear();
    }
  }
  if (!batch.empty()) {
    m_backingStore->putSupplyDeltas(batch);
  }
  m_finalizedDeltas.clear();
}

bool RuntimeSupplyState::isDiskBacked() const {
  return m_backingStore != nullptr;
}

std::size_t RuntimeSupplyState::cachedDeltaCount() const {
  return m_deltaCache ? m_deltaCache->size() : 0;
}

std::size_t RuntimeSupplyState::maxCachedDeltas() const {
  return m_deltaCache ? m_deltaCache->capacity() : 0;
}

std::size_t RuntimeSupplyState::uncommittedDeltaCount() const {
  return m_finalizedDeltas.size();
}

std::size_t RuntimeSupplyState::inMemoryDeltaCount() const {
  if (!m_backingStore) {
    return m_finalizedDeltas.size();
  }
  return cachedDeltaCount() + m_finalizedDeltas.size();
}

utils::Amount RuntimeSupplyState::latestSupply() const {
  return m_latestSupply;
}

utils::Amount RuntimeSupplyState::initialSupply() const {
  return m_initialSupply;
}

std::uint64_t RuntimeSupplyState::baseHeight() const { return m_baseHeight; }

std::uint64_t RuntimeSupplyState::finalizedDeltaCount() const {
  return m_deltaCount;
}

std::optional<economics::SupplyDelta>
RuntimeSupplyState::deltaAtHeight(std::uint64_t blockHeight) const {
  if (blockHeight < m_firstHeight || blockHeight - m_firstHeight >= m_deltaCount) {
    return std::nullopt;
  }
  const auto index = blockHeight - m_firstHeight;
  const auto persisted = m_deltaCount - m_finalizedDeltas.size();
  if (index >= persisted) {
    return m_finalizedDeltas.at(static_cast<std::size_t>(index - persisted));
  }
  if (!m_backingStore) {
    throw std::logic_error("Missing store for finalized supply history.");
  }
  if (m_deltaCache) {
    if (const auto cached = m_deltaCache->get(blockHeight);
        cached.has_value()) {
      return cached;
    }
  }
  const auto loaded = m_backingStore->loadSupplyDelta(blockHeight);
  if (!loaded || loaded->blockHeight() != blockHeight || !loaded->isValid()) {
    throw std::runtime_error("Missing or invalid persisted supply delta.");
  }
  if (m_deltaCache) {
    m_deltaCache->put(blockHeight, *loaded);
  }
  return loaded;
}

bool RuntimeSupplyState::forEachFinalizedDelta(
    const std::function<bool(const economics::SupplyDelta &)> &visitor) const {
  // Only this version's prefix is visible. Full scans bypass the cache so a
  // missing persisted delta cannot be hidden by a later version or a hit.
  auto supply = m_initialSupply;
  const auto persisted = m_deltaCount - m_finalizedDeltas.size();
  for (std::uint64_t i = 0; i < persisted; ++i) {
    const auto height = m_firstHeight + i;
    const auto delta = m_backingStore->loadSupplyDelta(height);
    if (!delta || delta->blockHeight() != height || !delta->isValid() ||
        delta->supplyBefore() != supply) {
      throw std::runtime_error("Missing or inconsistent finalized supply delta.");
    }
    supply = delta->supplyAfter();
    if (!visitor(*delta)) {
      return false;
    }
  }
  for (const auto &delta : m_finalizedDeltas) {
    if (delta.supplyBefore() != supply) {
      throw std::runtime_error("Inconsistent staged supply delta.");
    }
    supply = delta.supplyAfter();
    if (!visitor(delta)) {
      return false;
    }
  }
  if (supply != m_latestSupply) {
    throw std::runtime_error("Finalized supply does not match the current tip.");
  }
  return true;
}

std::vector<economics::SupplyDelta> RuntimeSupplyState::finalizedDeltas() const {
  if (!m_backingStore) {
    return m_finalizedDeltas.toVector();
  }
  std::vector<economics::SupplyDelta> result;
  result.reserve(static_cast<std::size_t>(m_deltaCount));
  forEachFinalizedDelta([&](const economics::SupplyDelta &delta) {
    result.push_back(delta);
    return true;
  });
  return result;
}

void RuntimeSupplyState::applyFinalizedDelta(economics::SupplyDelta delta) {
  if (!delta.isValid()) {
    throw std::invalid_argument(
        "RuntimeSupplyState::applyFinalizedDelta: invalid delta: " +
        delta.rejectionReason());
  }
  if (delta.supplyBefore() != m_latestSupply) {
    throw std::invalid_argument(
        "RuntimeSupplyState::applyFinalizedDelta: supply continuity break: "
        "delta.supplyBefore (" +
        std::to_string(delta.supplyBefore().rawUnits()) +
        ") does not equal latestSupply (" +
        std::to_string(m_latestSupply.rawUnits()) + ").");
  }
  const auto height = delta.blockHeight();
  if (height <= m_baseHeight ||
      (!m_deltaCount && m_baseHeight && height - m_baseHeight != 1) ||
      (m_deltaCount && (m_deltaCount > std::numeric_limits<std::uint64_t>::max() - m_firstHeight ||
                        height != m_firstHeight + m_deltaCount))) {
    throw std::invalid_argument("RuntimeSupplyState: discontinuous finalized height.");
  }
  const auto after = delta.supplyAfter();
  m_finalizedDeltas.push_back(std::move(delta));
  if (!m_deltaCount) {
    m_firstHeight = height;
    // Standalone imports may supply just a suffix without an explicit base.
    m_baseHeight = height - 1;
  }
  m_latestSupply = after;
  ++m_deltaCount;
}

std::string RuntimeSupplyState::serialize() const {
  std::ostringstream oss;
  oss << "RuntimeSupplyState{"
      << "latestSupplyRaw=" << m_latestSupply.rawUnits()
      << ";deltaCount=" << m_deltaCount << "}";
  return oss.str();
}

} // namespace nodo::node
