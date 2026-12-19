#ifndef NODO_CONSENSUS_V1_EXECUTION_HPP
#define NODO_CONSENSUS_V1_EXECUTION_HPP

#include "serialization/V1CanonicalCodec.hpp"

#include <map>
#include <set>
#include <string_view>
#include <utility>

namespace nodo::consensus {

// One disposable execution overlay. Only the node's authenticated chain owns
// the committed state and can advance it after comparing all commitments.
class V1Execution {
public:
  using Codec = serialization::V1CanonicalCodec;
  using Digest = Codec::Digest;
  using Bytes = std::vector<unsigned char>;
  using History = std::map<std::uint64_t, Codec::ValidatorSet>; // Epoch -> set.
  using VoteKey = std::pair<Digest, Digest>;
  struct State {
    std::map<Digest, Codec::AccountStateValue> accounts;
    std::map<Digest, Codec::CoinLotStateValue> lots;
    std::map<Digest, Codec::StakeStateValue> stakes;
    std::map<Digest, Codec::ValidatorStateValue> validators;
    std::map<Digest, Codec::ProposalStateValue> proposals;
    std::map<VoteKey, Codec::GovernanceVoteStateValue> votes;
    std::map<Digest, Codec::TreasuryExecutionStateValue> spends;
    Codec::SupplyStateValue supply;
    std::map<std::uint64_t, Codec::ParameterSet> parameters;
    std::map<Digest, Codec::EvidenceStateValue> evidence;
    std::map<std::uint64_t, Codec::UpgradeScheduleStateValue> upgrades;
    Codec::ProposerScheduleStateValue schedule;
    Codec::LivenessWindowStateValue live;
    Codec::ValidatorSet active;

    static State restore(const std::vector<Codec::StateLeaf> &leaves);
    std::vector<Codec::StateLeaf> leaves() const;
    const Codec::ParameterSet &parametersAt(std::uint64_t epoch) const;
    std::uint64_t locked(const Codec::StakeStateValue &position) const;
    void audit() const;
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

  static Result run(const State &initial, const History &history,
                    const Codec::Genesis &genesis, const Codec::Header &header,
                    const Codec::BlockBody &body, const std::vector<Digest> &signers,
                    const std::vector<Offense> &offenses);
  static Result build(const State &initial, const History &history,
                      const Codec::Genesis &genesis, const Codec::Header &header,
                      const Codec::BlockBody &inputs, const std::vector<Digest> &signers,
                      const std::vector<Offense> &offenses);
  static Digest root(const std::vector<Codec::StateLeaf> &leaves);
  static void previewTransaction(const State &, const History &, const Codec::Genesis &,
                                 const Codec::Header &, const Codec::Transaction &);

  static void require(bool ok, std::string_view code);
  static std::uint64_t add(std::uint64_t a, std::uint64_t b);
  static Bytes bytes(const Digest &key);
  static Bytes u64(std::uint64_t value);
  static Digest digest(std::string_view domain, const Bytes &data = {});
  static Digest digest(std::string_view domain, const Digest &a, const Digest &b);

private:
  V1Execution(const State &, const History &, const Codec::Genesis &,
              const Codec::Header &, const std::vector<Digest> &,
              const std::vector<Offense> &);
  State state;
  const History &history;
  const Codec::Genesis &genesis;
  const Codec::Header &header;
  const std::vector<Digest> &signers;
  const std::vector<Offense> &offenses;
  const std::uint64_t height, epoch, offset;
  const std::int64_t now;
  const Codec::ParameterSet params;
  const bool boundary;
  std::vector<Codec::StateLeaf> previous;
  std::vector<Codec::Receipt> receipts;
  std::vector<Codec::SystemRecord> records;
  std::uint64_t units = 0;

  std::map<std::uint64_t, Codec::ParameterSet> scheduled;
  std::map<std::uint64_t, Codec::UpgradeScheduleStateValue> upgrades;
  std::vector<Digest> queue;
  std::uint64_t remaining = 0, spent = 0;
  bool upgradeAction = false;

  std::int64_t deadline(std::uint64_t duration) const;
  void credit(const Digest &owner, std::uint64_t amount);
  Digest output(const Digest &key, const Digest &origin, const Digest &owner,
                std::uint64_t amount, std::uint8_t status, std::int64_t unlock = 0);
  void transactionReceipt(const Codec::Transaction &tx, std::uint32_t outputs);
  void record(std::uint8_t tag, const Digest &affected, std::uint8_t domain,
              const Bytes &key, std::uint64_t surcharge = 0);
  void setRecord(const Codec::ValidatorSet &oldSet);
  void appendRecord(Codec::SystemRecord record, std::uint64_t surcharge);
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
