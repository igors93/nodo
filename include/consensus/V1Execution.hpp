#ifndef NODO_CONSENSUS_V1_EXECUTION_HPP
#define NODO_CONSENSUS_V1_EXECUTION_HPP

#include "serialization/V1CanonicalCodec.hpp"
#include "utils/PersistentMap.hpp"

#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <utility>

namespace nodo::node {
class V1ValidationContext;
}

namespace nodo::consensus {
namespace detail {
struct V1ExecutionIndex;
}

// One disposable execution overlay. Only the node's authenticated chain owns
// the committed state and can advance it after comparing all commitments.
class V1Execution {
  friend class node::V1ValidationContext;
  struct HistoryLineage;
  static std::shared_ptr<const HistoryLineage>
  indexGenesis(const serialization::V1CanonicalCodec::Genesis &);

public:
  using Codec = serialization::V1CanonicalCodec;
  using Digest = Codec::Digest;
  using Bytes = std::vector<unsigned char>;
  using History = std::map<std::uint64_t, Codec::ValidatorSet>; // Epoch -> set.
  using SetHandle = std::shared_ptr<const Codec::ValidatorSet>;
  // A verifier can page in an earlier electorate. The handle keeps its
  // entries alive across nested lookups and cache eviction.
  class HistoryView {
  public:
    using Lookup = std::function<SetHandle(std::uint64_t)>;
    explicit HistoryView(Lookup lookup) : m_lookup(std::move(lookup)) {}
    HistoryView(const History &sets) : m_lookup([&sets](std::uint64_t epoch) -> SetHandle {
      const auto it = sets.find(epoch);
      return it == sets.end() ? nullptr : std::make_shared<const Codec::ValidatorSet>(it->second);
    }) {}
    SetHandle operator()(std::uint64_t epoch) const { return m_lookup(epoch); }
  private:
    friend class V1Execution;
    friend class node::V1ValidationContext;
    // Only the context which replays the authenticated history can vouch
    // for its earlier electorate checks. Public callbacks have no identity.
    HistoryView(Lookup lookup, const Codec::Genesis &origin,
                std::shared_ptr<const HistoryLineage> lineage)
        : m_lookup(std::move(lookup)), m_origin(&origin), m_lineage(std::move(lineage)) {}
    Lookup m_lookup;
    const Codec::Genesis *m_origin = nullptr;
    std::shared_ptr<const HistoryLineage> m_lineage;
  };
  using VoteKey = std::pair<Digest, Digest>;
  // A checkpoint keeps the immutable table roots. A write replaces only
  // the path to the affected entry in the execution's own version.
  struct Tables {
    utils::PersistentMap<Digest, Codec::AccountStateValue> accounts;
    utils::PersistentMap<Digest, Codec::CoinLotStateValue> lots;
    utils::PersistentMap<Digest, Codec::StakeStateValue> stakes;
    utils::PersistentMap<Digest, Codec::ValidatorStateValue> validators;
    utils::PersistentMap<Digest, Codec::ProposalStateValue> proposals;
    utils::PersistentMap<VoteKey, Codec::GovernanceVoteStateValue> votes;
    utils::PersistentMap<Digest, Codec::TreasuryExecutionStateValue> spends;
    utils::PersistentMap<std::uint64_t, Codec::ParameterSet> parameters;
    utils::PersistentMap<Digest, Codec::EvidenceStateValue> evidence;
    utils::PersistentMap<std::uint64_t, Codec::UpgradeScheduleStateValue> upgrades;
  };
  struct State : Tables {
    Codec::SupplyStateValue supply;
    Codec::ProposerScheduleStateValue schedule;
    Codec::LivenessWindowStateValue live;
    Codec::ValidatorSet active;

    static State restore(const std::vector<Codec::StateLeaf> &leaves);
    std::vector<Codec::StateLeaf> leaves() const;
    Digest root() const;
    const Codec::ParameterSet &parametersAt(std::uint64_t epoch) const;
    std::uint64_t locked(const Codec::StakeStateValue &position) const;
    void audit() const;

  private:
    friend class V1Execution;
    friend class node::V1ValidationContext;
    struct Commitment;
    std::shared_ptr<const Commitment> committed;
    std::shared_ptr<const HistoryLineage> checkedHistory;
    bool matchesCommitment() const;
    const detail::V1ExecutionIndex &index() const;
    std::uint64_t pendingUpgradeHeight() const;
    void auditMembership() const;
    Digest checkpoint(std::vector<Digest> *effects = nullptr);
    Bytes committedValue(std::uint8_t domain, const Bytes &key) const;
  };

  struct Offense {
    Digest id;
    Digest validator;
    std::uint64_t height;
    std::uint8_t kind;
  };
  struct Result {
    State state;
    std::vector<Codec::Receipt> receipts;
    std::vector<Codec::SystemRecord> records;
    std::uint64_t units = 0;
  };

  static Result run(const State &initial, const HistoryView &history,
                    const Codec::Genesis &genesis, const Codec::Header &header,
                    const Codec::BlockBody &body, const std::vector<Digest> &signers,
                    const std::vector<Offense> &offenses);
  static Result build(const State &initial, const HistoryView &history,
                      const Codec::Genesis &genesis, const Codec::Header &header,
                      const Codec::BlockBody &inputs, const std::vector<Digest> &signers,
                      const std::vector<Offense> &offenses);
  static Digest root(const std::vector<Codec::StateLeaf> &leaves);
  static std::vector<Codec::Receipt> previewTransactions(
      const State &, const HistoryView &, const Codec::Genesis &, const Codec::Header &,
      const std::vector<Codec::Transaction> &);
  static void previewTransaction(const State &, const HistoryView &, const Codec::Genesis &,
                                 const Codec::Header &, const Codec::Transaction &);

  static void require(bool ok, std::string_view code);
  static std::uint64_t add(std::uint64_t a, std::uint64_t b);
  static Bytes bytes(const Digest &key);
  static Bytes u64(std::uint64_t value);
  static Digest digest(std::string_view domain, const Bytes &data = {});
  static Digest digest(std::string_view domain, const Digest &a, const Digest &b);

private:
  V1Execution(const State &, const HistoryView &, const Codec::Genesis &,
              const Codec::Header &, const std::vector<Digest> &,
              const std::vector<Offense> &);
  State state;
  const HistoryView &history;
  const Codec::Genesis &genesis;
  const Codec::Header &header;
  const std::vector<Digest> &signers;
  const std::vector<Offense> &offenses;
  const std::uint64_t height, epoch, offset;
  const std::int64_t now;
  const Codec::ParameterSet params;
  const bool boundary;
  std::vector<Codec::Receipt> receipts;
  std::vector<Codec::SystemRecord> records;
  std::uint64_t units = 0;
  std::uint64_t bodyBytes = 0, nestedReceiptBytes = 0;
  std::uint64_t reservedUnits = 0, scheduleSurcharge = 0;
  std::uint32_t recordCount = 0;

  decltype(Tables::parameters) scheduled;
  decltype(Tables::upgrades) upgrades;
  std::vector<Digest> queue;
  std::uint64_t remaining = 0, spent = 0;
  bool upgradeAction = false;

  std::int64_t deadline(std::uint64_t duration) const;
  void credit(const Digest &owner, std::uint64_t amount);
  Digest output(const Digest &key, const Digest &origin, const Digest &owner,
                std::uint64_t amount, std::uint8_t status, std::int64_t unlock = 0);
  void checkCapacity() const;
  void reserveRecord(bool extended, std::uint64_t surcharge = 0);
  void transactionReceipt(const Codec::Transaction &tx, std::uint32_t outputs,
                          std::uint32_t txBytes);
  void record(std::uint8_t tag, const Digest &affected, std::uint8_t domain,
              const Bytes &key, std::uint64_t surcharge = 0);
  void setRecord(const Codec::ValidatorSet &oldSet);
  void appendRecord(Codec::SystemRecord record, std::uint64_t surcharge,
                    const Digest &postRoot);
  void transaction(const Codec::Transaction &tx);
  void validateStoredVotes() const;
  void governance(const Codec::Transaction &tx, const Digest &sender,
                  const Digest &id, const Digest &deposit);
  void settle();
  void slash();
  void advance();
  void issue();
  void release(const Digest &id, std::uint64_t amount);
  void select(const std::map<Digest, std::uint64_t> &counts);
};

} // namespace nodo::consensus

#endif
