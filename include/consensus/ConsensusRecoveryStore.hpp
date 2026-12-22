#ifndef NODO_CONSENSUS_CONSENSUS_RECOVERY_STORE_HPP
#define NODO_CONSENSUS_CONSENSUS_RECOVERY_STORE_HPP

#include "consensus/ConsensusRoundManager.hpp"

#include <filesystem>
#include <optional>
#include <string>

namespace nodo::consensus {

/*
 * ConsensusRecoveryStore persists the minimum round state needed to resume
 * consensus after a node restart.
 *
 * Security principle:
 * On restart, a node must not start from round 0 if it was already in the
 * middle of a round. Doing so could cause it to vote for two different blocks
 * at the same height. The recovery store saves the last known round state plus
 * the exact signed PREVOTE/PRECOMMIT records, allowing the node to reload,
 * resubmit and rebroadcast the original votes instead of either double-voting
 * or getting stuck behind boolean-only markers.
 */
class ConsensusRecoveryStore {
public:
  // A crash between reservation and completion preserves the original
  // timestamp and payload digest. The step is the next unfilled vote slot.
  struct VoteIntent {
    crypto::Hash256 digest;
    std::int64_t createdAt;
  };

  static bool reserve(const std::filesystem::path &path,
                      const ConsensusRoundState &state, const VoteIntent &intent);

  // Exact bytes used by save() and by the finalization journal.
  static std::string encode(const ConsensusRoundState &state);

  static bool save(const std::filesystem::path &path,
                   const ConsensusRoundState &state);

  static std::optional<ConsensusRoundState>
  load(const std::filesystem::path &path,
       std::optional<VoteIntent> *intent = nullptr);

  static bool remove(const std::filesystem::path &path);
};

} // namespace nodo::consensus

#endif
