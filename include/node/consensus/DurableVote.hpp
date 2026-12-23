#pragma once

#include "consensus/ConsensusRoundManager.hpp"
#include "consensus/ValidValue.hpp"
#include "crypto/Signer.hpp"

#include <filesystem>
#include <optional>

namespace nodo::core {
class Block;
}

namespace nodo::node {
class NodeRuntime;
class NodeDataDirectoryConfig;
}

namespace nodo::consensus {

// Call under HistoryWriteLock. Signing is unsafe during recovery or when a
// different process has advanced the directory since this runtime loaded.
void requirePublishedTip(const node::NodeRuntime &runtime,
                         const node::NodeDataDirectoryConfig &directory);

// Persist a reservation for this exact digest, then the resulting vote, lock
// and round before returning it to the pool. Null means an interrupted request
// reserved a different digest. Only another round can select a new target.
// `learned` is the PREVOTE quorum behind a PRECOMMIT for the same block and
// round. Its proof file is written first, and the reservation records it
// with the lock and intent in one replacement (ADR 0015).
std::optional<ConsensusRoundState> signRoundVote(
    node::NodeRuntime &runtime, const node::NodeDataDirectoryConfig *directory,
    const std::optional<std::filesystem::path> &path,
    const ConsensusRoundState &expected, const core::Block *target,
    ValidatorVoteDecision decision, std::int64_t now, const crypto::Signer &signer,
    const ValidValue *learned = nullptr);

// The single-validator CLI uses the same two durable vote slots as the daemon.
ValidatorVoteRecord signLocalFinalityVote(
    node::NodeRuntime &runtime, const node::NodeDataDirectoryConfig &directory,
    const core::Block &target, std::int64_t now, const crypto::Signer &signer);

} // namespace nodo::consensus
