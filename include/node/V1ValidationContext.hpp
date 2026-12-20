#ifndef NODO_NODE_V1_VALIDATION_CONTEXT_HPP
#define NODO_NODE_V1_VALIDATION_CONTEXT_HPP

#include "consensus/V1Execution.hpp"
#include "consensus/V1ProposalAdmission.hpp"
#include "storage/VerifiedHistory.hpp"
#include "utils/BoundedLruCache.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>

namespace nodo::consensus {
class BlockProductionPhase;
}

namespace nodo::node {

// Verification-only node profile. History is constructed exclusively by
// replay from an independently pinned network. No key or signing service.
class V1ValidationContext {
public:
  using Execution = consensus::V1Execution;
  using Codec = Execution::Codec;
  using Digest = Codec::Digest;
  using Bytes = Execution::Bytes;

  V1ValidationContext(const std::string &chain, const Digest &genesisHash,
                      const Digest &rules, const Bytes &genesis);
  V1ValidationContext(const V1ValidationContext &) = delete;
  V1ValidationContext &operator=(const V1ValidationContext &) = delete;

  const std::string &chainId() const { return m_genesis.chainId; }
  const Digest &genesisHash() const { return m_hash; }
  std::uint64_t finalizedHeight() const { return m_finalizedHeight; }
  std::uint64_t nextHeight() const;
  const Digest &stateRoot() const { return m_root; }
  // A returned header remains valid across further commits and cache eviction.
  std::shared_ptr<const Codec::Header> finalizedHeader(std::uint64_t height) const;
  static constexpr std::size_t kHeaderWindow = 32;
  std::size_t cachedHeaderCount() const;
  static constexpr std::size_t kValidatorSetWindow = 4;
  std::size_t cachedValidatorSetCount() const { return m_setCache.size(); }
  Execution::SetHandle validatorsAt(std::uint64_t height) const;
  bool verifySnapshot(const Codec::StateSnapshot &page) const;
  bool verifyStatus(const Codec::StatusMessage &status) const;
  bool verifyTransaction(const Codec::Transaction &tx) const;
  // A local queue is never consulted by proposal or artifact validation.
  bool admitTransactions(const std::vector<Codec::Transaction> &transactions, std::int64_t arrival);
  std::size_t pendingCount() const;
  Codec::Proposal buildPendingCandidate(std::uint64_t round,
      const std::optional<Codec::QuorumCertificate> &parentQc,
      const std::vector<Codec::Evidence> &evidence,
      std::vector<Codec::Receipt> *receipts = nullptr) const;
  bool verifyEvidence(const Codec::Evidence &evidence) const;
  bool verifyProposal(const Bytes &proposal) const;
  // Unsigned block value. The round envelope and vote remain disabled.
  Codec::Proposal buildCandidate(std::uint64_t round,
      const std::optional<Codec::QuorumCertificate> &parentQc,
      const std::vector<Codec::Transaction> &transactions,
      const std::vector<Codec::Evidence> &evidence,
      std::vector<Codec::Receipt> *receipts = nullptr) const;
  bool sync(const std::vector<Bytes> &artifacts);
  const std::string &error() const { return m_error; }

private:
  friend class consensus::BlockProductionPhase;
  friend class RuntimeBlockPipeline;
  friend class PersistentBlockStateSyncApplier;
  friend class FinalizedBlockStore;
  friend class StorageMigration;
  using Admission = consensus::V1ProposalAdmission;
  struct Finalized {
    Codec::Header header;
    Digest certificate;
    std::uint64_t pendingHeight = 0;
    Digest pendingRules{};
    std::vector<std::uint16_t> order;
  };
  struct Validated {
    Codec::Header header;
    Digest certificate;
    Execution::Result result;
    std::vector<std::uint16_t> order;
  };
  const Codec::Genesis m_genesis;
  const Digest m_hash;
  Digest m_root;
  Execution::State m_state;
  std::shared_ptr<const Execution::HistoryLineage> m_lineage = Execution::indexGenesis(m_genesis);
  storage::VerifiedHistory m_sets;
  mutable utils::BoundedLruCache<std::uint64_t, Execution::SetHandle>
      m_setCache{kValidatorSetWindow};
  Execution::SetHandle setForEpoch(std::uint64_t epoch) const;
  Execution::HistoryView validatorHistory() const;
  // Scratch records are built only from already verified artifacts. Retain
  // a fixed window in memory, including during replay and speculative batches.
  // The cache and scratch file can evict or roll back independently.
  // Heights come from accepted headers, including after journal replay.
  std::uint64_t m_firstHeaderHeight = 0;
  std::uint64_t m_finalizedHeight = 0;
  storage::VerifiedHistory m_headers;
  std::array<std::shared_ptr<const Finalized>, kHeaderWindow> m_recentHeaders{};
  std::filesystem::path m_directory;
  struct WriterLock;
  std::shared_ptr<WriterLock> m_lock;
  bool m_storageFailed = false;
  std::uintmax_t m_historyBytes = 0;
  Digest m_verifiedStream{};
  std::string m_error;

  struct Pending {
    Codec::Transaction tx;
    Digest id;
    std::int64_t arrival;
    std::uint64_t units;
    bool preferred(const Pending &other) const;
  };
  using Queue = std::vector<Pending>;
  using Pool = std::map<Digest, Queue>;
  Pool m_pool;
  Codec::Header previewHeader() const;
  void simulate(Queue &queue) const;
  void refreshPool() noexcept;

  std::uint64_t epoch(std::uint64_t height) const;
  Admission selectValidator() const;
  std::uint64_t nextPrice() const;
  Execution::Offense authenticate(const Codec::Evidence &, std::int64_t now) const;
  Execution::Result execute(const Codec::Proposal &, const Admission::Result &) const;
  Execution::Result checkProposal(const Bytes &) const;
  Validated checkArtifact(const Bytes &) const;
  void apply(Validated validated);
  void appendFinalized(Finalized entry);
  std::shared_ptr<const Finalized> finalizedAt(std::uint64_t height) const;
  bool commit(const std::vector<Bytes> &batch);
};

} // namespace nodo::node

#endif
