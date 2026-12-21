#ifndef NODO_NODE_EPOCH_PARTICIPATION_HPP
#define NODO_NODE_EPOCH_PARTICIPATION_HPP

#include "consensus/BlockFinalizer.hpp"
#include "core/Blockchain.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "storage/EpochCursor.hpp"
#include "utils/PersistentMap.hpp"
#include "utils/PersistentVector.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::crypto { class ProtocolCryptoContext; }

namespace nodo::node {

class StakingRegistry;

/*
 * Canonical, compact evidence for one completed validator epoch.
 *
 * The snapshot is derived only from finalized quorum certificates and the
 * immutable validator set recorded for each height.  It intentionally stores
 * aggregate work per validator instead of copying 43,200 certificates into the
 * settlement block.
 */
class EpochParticipationSnapshot {
public:
  EpochParticipationSnapshot();

  EpochParticipationSnapshot(
      std::uint64_t epoch, std::uint64_t startBlock, std::uint64_t endBlock,
      std::uint64_t targetWorkWeight,
      std::vector<economics::ValidationWorkRecord> workRecords,
      std::vector<economics::ValidatorScoreRecord> scoreRecords);

  std::uint64_t epoch() const;
  std::uint64_t startBlock() const;
  std::uint64_t endBlock() const;
  std::uint64_t targetWorkWeight() const;
  std::uint64_t acceptedWorkWeight() const;
  const std::vector<economics::ValidationWorkRecord> &workRecords() const;
  const std::vector<economics::ValidatorScoreRecord> &scoreRecords() const;

  std::vector<core::LedgerRecord> ledgerRecords(std::int64_t timestamp) const;
  bool isValid() const;

private:
  std::uint64_t m_epoch;
  std::uint64_t m_startBlock;
  std::uint64_t m_endBlock;
  std::uint64_t m_targetWorkWeight;
  std::vector<economics::ValidationWorkRecord> m_workRecords;
  std::vector<economics::ValidatorScoreRecord> m_scoreRecords;
};

// The checkpoint pin authenticates this material via the snapshot digest.
// Each block in the current epoch contributes just the fields needed to
// reconstruct the existing ordered evidence hashes. The first block of
// the following epoch replaces those rows after settling the old epoch.
class EpochCheckpoint {
public:
  static constexpr std::size_t kMaxBytes = 60U * 1024U * 1024U;
  EpochCheckpoint() = default;
  std::uint64_t height() const { return m_height; }
  const crypto::Hash256 &blockHash() const;
  // Compare the tip evidence of an already authenticated QC without
  // rechecking the voting history or authenticating the signature again.
  bool matchesTip(std::uint64_t height, const crypto::Hash256 &blockHash,
                  const consensus::QuorumCertificate &qc) const;
  static EpochCheckpoint capture(
      const std::string &chainId, const core::Blockchain &blockchain,
      const core::ValidatorSetHistory &history,
      const consensus::BlockFinalizationRegistry &finality, std::uint64_t height,
      const crypto::ProtocolCryptoContext *verify = nullptr);

  // The persisted finality table owns the rows. Reopen its tip in constant
  // work and verify the frozen prefix once when its contents are needed.
  static EpochCheckpoint resume(
      const std::string &chainId, const std::string &network,
      const core::Blockchain &chain, const core::ValidatorSetHistory &history,
      const consensus::BlockFinalizationRegistry &finality,
      const std::optional<storage::EpochCursor> &cursor);
  storage::EpochCursor cursor() const;

  // Only after validating the block, QC and any due reward bundle.
  void append(const std::string &chainId, const core::Block &block,
              const core::ValidatorRegistry &validators,
              const consensus::QuorumCertificate &qc);
  void verify(std::uint64_t height, const crypto::Hash256 &blockHash,
              const core::ValidatorSetHistory &history,
              const consensus::QuorumCertificate &qc) const;
  void verifyScoreOwners(const StakingRegistry &staking) const;
  std::string encode() const;
  static EpochCheckpoint decode(std::string_view bytes);
  EpochParticipationSnapshot settlement(
      const std::string &chainId, const core::ValidatorSetHistory &history,
      std::int64_t settlementTimestamp) const;

private:
  friend class EpochParticipation;
  struct Score {
    std::uint8_t value;
    std::uint64_t epoch;
  };
  struct Round {
    crypto::Hash256 hash;
    std::uint64_t round;
    std::vector<std::uint8_t> bitmap;
  };
  // A staged runtime shares the immutable prefix and score tree. Only the
  // last page's references are copied when another round is appended.
  static constexpr std::size_t kRoundsPerPage = 64;
  using RoundPage = std::vector<std::shared_ptr<const Round>>;
  std::uint64_t m_height = 0;
  using Scores = utils::PersistentMap<std::string, Score>;
  Scores m_scores;
  struct Prefix;
  std::shared_ptr<const Prefix> m_prefix;
  const Scores &scores() const;
  const Round &lastRound() const;
  std::optional<storage::EpochCursor> m_cursor;
  crypto::Hash256 scoreDigest() const;
  static storage::EpochCursor extend(const crypto::Hash256 &parent,
                                     std::uint64_t height, const Round &row);
  utils::PersistentVector<std::shared_ptr<const RoundPage>> m_fullPages;
  std::shared_ptr<const RoundPage> m_tail;
  std::size_t roundCount() const;
  void appendRound(Round row);
  template <class Visit> void visitRounds(std::size_t begin, Visit visit) const;
  void applyScores(const core::Block &block);
  void collect(const core::Block &block, const core::ValidatorRegistry &validators,
               const consensus::QuorumCertificate &qc);
  EpochParticipationSnapshot participation(
      const std::string &chainId, const core::ValidatorSetHistory &history,
      std::uint64_t startBlock, std::int64_t settlementTimestamp) const;
};

class EpochParticipation {
public:
  static EpochParticipationSnapshot
  build(std::uint64_t epoch, std::uint64_t startBlock, std::uint64_t endBlock,
        const std::string &chainId, const core::Blockchain &blockchain,
        const core::ValidatorSetHistory &validatorSetHistory,
        const consensus::BlockFinalizationRegistry &finalizationRegistry,
        std::int64_t settlementTimestamp);
};

} // namespace nodo::node

#endif
