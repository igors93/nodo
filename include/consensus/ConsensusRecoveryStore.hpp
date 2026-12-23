#ifndef NODO_CONSENSUS_CONSENSUS_RECOVERY_STORE_HPP
#define NODO_CONSENSUS_CONSENSUS_RECOVERY_STORE_HPP

#include "consensus/ConsensusRoundManager.hpp"
#include "consensus/ValidValue.hpp"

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

  // The block and PREVOTE certificate of a valid value live beside the round
  // file, named by the SHA-256 of their file. Write the file before any
  // round state names it. An interrupted write leaves an unreferenced file.
  static std::filesystem::path
  validValuePath(const std::filesystem::path &path, const crypto::Hash256 &digest);

  // SHA-256 of the file saveValidValue() writes. Throws if inconsistent.
  static crypto::Hash256 validValueDigest(std::uint64_t height,
                                          const ValidValue &value);

  // Throws if the value is inconsistent or the write fails.
  static ValidValueReference saveValidValue(const std::filesystem::path &path,
                                            std::uint64_t height,
                                            const ValidValue &value);

  // The exact file a round state names, with matching height, round, block
  // ID and digest. The caller verifies the certificate against its set.
  static std::optional<ValidValue>
  loadValidValue(const std::filesystem::path &path, std::uint64_t height,
                 const ValidValueReference &reference);

  // Remove value files other than `keep`. Call it only after the durable
  // round state names `keep`, or names no value when keep is empty.
  static void pruneValidValues(const std::filesystem::path &path,
                               const std::optional<crypto::Hash256> &keep);
};

} // namespace nodo::consensus

#endif
