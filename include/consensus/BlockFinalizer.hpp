#ifndef NODO_CONSENSUS_BLOCK_FINALIZER_HPP
#define NODO_CONSENSUS_BLOCK_FINALIZER_HPP

#include "consensus/FinalizationBackingStore.hpp"
#include "consensus/QuorumCertificate.hpp"
#include "core/AuthenticatedCheckpointHeader.hpp"
#include "core/Block.hpp"
#include "core/Blockchain.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"
#include "utils/BoundedLruCache.hpp"
#include "utils/PersistentMap.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::consensus {

/*
 * FinalizedBlockRecord is the local finality checkpoint for one block.
 *
 * Security principle:
 * A finalized record must commit to the exact block hash, previous hash,
 * block height, consensus round and quorum certificate that finalized it.
 */
class FinalizedBlockRecord {
public:
  FinalizedBlockRecord();

  FinalizedBlockRecord(std::uint64_t blockIndex, crypto::Hash256 blockHash,
                       crypto::Hash256 previousHash, std::uint64_t round,
                       std::int64_t finalizedAt,
                       QuorumCertificate quorumCertificate);

  std::uint64_t blockIndex() const;
  const crypto::Hash256 &blockHash() const;
  const crypto::Hash256 &previousHash() const;
  std::uint64_t round() const;
  std::int64_t finalizedAt() const;
  const QuorumCertificate &quorumCertificate() const;

  bool matchesBlock(const core::Block &block) const;

  bool isStructurallyValid() const;

  bool verify(const core::ValidatorRegistry &validatorRegistry,
              const crypto::CryptoPolicy &policy,
              const crypto::SignatureProvider &provider,
              VoteProfile profile = VoteProfile::CURRENT) const;

  std::string encode() const;

  // Throws for anything but the canonical bytes of one structurally valid
  // record.
  static FinalizedBlockRecord decode(std::string_view bytes);

private:
  std::uint64_t m_blockIndex;
  crypto::Hash256 m_blockHash;
  crypto::Hash256 m_previousHash;
  std::uint64_t m_round;
  std::int64_t m_finalizedAt;
  QuorumCertificate m_quorumCertificate;
};

enum class BlockFinalizationRegistryStatus {
  REGISTERED,
  DUPLICATE,
  CONFLICTING_FINALIZATION,
  INVALID_RECORD,
  INVALID_REGISTRY
};

std::string
blockFinalizationRegistryStatusToString(BlockFinalizationRegistryStatus status);

class BlockFinalizationRegistryResult {
public:
  BlockFinalizationRegistryResult();

  static BlockFinalizationRegistryResult
  registered(FinalizedBlockRecord record);

  static BlockFinalizationRegistryResult duplicate(FinalizedBlockRecord record);

  static BlockFinalizationRegistryResult
  rejected(BlockFinalizationRegistryStatus status, std::string reason);

  BlockFinalizationRegistryStatus status() const;
  const std::string &reason() const;
  const FinalizedBlockRecord &record() const;

  bool registered() const;
  bool duplicate() const;
  bool success() const;

  std::string serialize() const;

private:
  BlockFinalizationRegistryStatus m_status;
  std::string m_reason;
  FinalizedBlockRecord m_record;
};

/*
 * BlockFinalizationRegistry protects local finality from conflicting decisions.
 *
 * It allows duplicate registration of the same finalized block but rejects a
 * different block hash for an already finalized height.
 */
class BlockFinalizationRegistry {
public:
  static constexpr std::size_t DEFAULT_CACHE_CAPACITY = 256;

  BlockFinalizationRegistry();
  // The snapshot authenticates the boundary itself. Local finalization
  // records start at the first successor, so size() can be zero at height B.
  void resetFromCheckpoint(const core::AuthenticatedCheckpointHeader &checkpoint);
  bool matchesBase(const core::Blockchain &chain) const;
  std::uint64_t baseHeight() const;

  void attachBackingStore(
      std::shared_ptr<FinalizationBackingStore> backingStore,
      std::size_t maxCachedRecords = DEFAULT_CACHE_CAPACITY);
  static std::optional<BlockFinalizationRegistry> openFromBackingStore(
      std::shared_ptr<FinalizationBackingStore> backingStore,
      std::uint64_t tipHeight,
      std::size_t maxCachedRecords = DEFAULT_CACHE_CAPACITY,
      const core::AuthenticatedCheckpointHeader *checkpoint = nullptr);
  void flushToBackingStore();

  bool isDiskBacked() const;
  std::size_t cachedRecordCount() const;
  std::size_t maxCachedRecords() const;
  std::size_t uncommittedRecordCount() const;
  std::size_t inMemoryRecordCount() const;

  bool canRegister(const FinalizedBlockRecord &record) const;

  BlockFinalizationRegistryResult
  registerFinalizedBlock(const FinalizedBlockRecord &record);

  bool hasFinalizedHeight(std::uint64_t blockIndex) const;

  bool isFinalizedBlock(std::uint64_t blockIndex,
                        const crypto::Hash256 &blockHash) const;

  std::optional<FinalizedBlockRecord>
  findRecordForHeight(std::uint64_t blockIndex) const;

  // Compatibility accessor. The pointer expires at the next call on this
  // registry. Prefer findRecordForHeight() for a result with its own lifetime.
  const FinalizedBlockRecord *recordForHeight(std::uint64_t blockIndex) const;

  std::uint64_t highestFinalizedHeight() const;
  std::size_t size() const;

  // Audits every record. registerFinalizedBlock() is the only writer and
  // checks each record once, so finalizing a block uses isTipValid().
  bool isValid() const;
  bool isTipValid() const;

  std::string serialize() const;

private:
  bool acceptsNewRecord(const FinalizedBlockRecord &record) const;
  void visitRecords(const std::function<void(const FinalizedBlockRecord &)> &visitor) const;
  // In standalone mode holds all records; in disk-backed mode holds only
  // uncommitted transactional overlay records until flushToBackingStore().
  utils::PersistentMap<std::uint64_t, FinalizedBlockRecord> m_recordsByHeight;
  std::uint64_t m_recordCount = 0;
  std::shared_ptr<const core::AuthenticatedCheckpointHeader> m_checkpoint;
  std::uint64_t m_firstHeight = 0;
  std::uint64_t m_highestHeight = 0;
  std::uint64_t m_persistedHeight = 0;
  std::shared_ptr<const FinalizedBlockRecord> m_latestRecord;
  std::shared_ptr<FinalizationBackingStore> m_backingStore;
  std::shared_ptr<utils::BoundedLruCache<
      std::uint64_t, std::shared_ptr<const FinalizedBlockRecord>>>
      m_recordCache;
  mutable std::shared_ptr<const FinalizedBlockRecord> m_pinnedLastRecord;
};

enum class BlockFinalizationStatus {
  FINALIZED,
  DUPLICATE_FINALIZATION,
  INVALID_BLOCKCHAIN,
  INVALID_BLOCK,
  INVALID_CERTIFICATE,
  CERTIFICATE_BLOCK_MISMATCH,
  INVALID_FINALIZATION_REGISTRY,
  ALREADY_FINALIZED_CONFLICT,
  APPEND_REJECTED,
  REGISTRATION_FAILED
};

std::string blockFinalizationStatusToString(BlockFinalizationStatus status);

class BlockFinalizationResult {
public:
  BlockFinalizationResult();

  static BlockFinalizationResult finalized(FinalizedBlockRecord record);

  static BlockFinalizationResult duplicate(FinalizedBlockRecord record);

  static BlockFinalizationResult rejected(BlockFinalizationStatus status,
                                          std::string reason);

  BlockFinalizationStatus status() const;
  const std::string &reason() const;
  const FinalizedBlockRecord &record() const;

  bool finalized() const;
  bool duplicate() const;
  bool success() const;

  std::string serialize() const;

private:
  BlockFinalizationStatus m_status;
  std::string m_reason;
  FinalizedBlockRecord m_record;
};

/*
 * BlockFinalizer appends a block only after a valid quorum certificate proves
 * that registered validators precommitted to that exact block.
 */
class BlockFinalizer {
public:
  static BlockFinalizationResult
  finalizeBlock(core::Blockchain &blockchain, const core::Block &block,
                const QuorumCertificate &certificate,
                const core::ValidatorRegistry &validatorRegistry,
                BlockFinalizationRegistry &finalizationRegistry,
                const crypto::CryptoPolicy &policy,
                const crypto::SignatureProvider &provider,
                std::int64_t finalizedAt,
                VoteProfile profile = VoteProfile::CURRENT);

  static bool certificateMatchesBlock(const core::Block &block,
                                      const QuorumCertificate &certificate);
};

} // namespace nodo::consensus

#endif
