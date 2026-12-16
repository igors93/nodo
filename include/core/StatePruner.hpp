#ifndef NODO_CORE_STATE_PRUNER_HPP
#define NODO_CORE_STATE_PRUNER_HPP

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <map>
#include <optional>

namespace nodo::core {

/*
 * StatePruner maintains a rolling window of (blockHeight → stateRoot) entries.
 * It is not thread-safe; callers must synchronize externally.
 *
 * Used by the sync layer so that recent state roots can be looked up without
 * replaying the full chain from genesis.
 */
class StatePruner {
public:
    explicit StatePruner(std::size_t keepRecentStatesCount = 100);

    void recordStateRoot(std::uint64_t blockHeight, const crypto::Hash256& stateRoot);
    void pruneHistory(std::uint64_t currentBlock);

    bool hasStateRoot(std::uint64_t blockHeight) const;
    // std::nullopt when no root is retained for blockHeight.
    std::optional<crypto::Hash256> getStateRoot(std::uint64_t blockHeight) const;

    std::size_t prunedCount() const;

private:
    std::size_t m_keepRecentStatesCount;
    std::map<std::uint64_t, crypto::Hash256> m_historicalStateRoots;
    std::size_t m_prunedCount{0};
};

} // namespace nodo::core

#endif
