#ifndef NODO_CONSENSUS_V1_EXECUTION_INDEX_HPP
#define NODO_CONSENSUS_V1_EXECUTION_INDEX_HPP

#include "consensus/V1Execution.hpp"

#include <array>
#include <memory>

namespace nodo::consensus::detail {

// An execution row is only a claim until it matches the immutable
// payment lot. Keep these checks on both the independent snapshot audit
// and the incremental receipt path, including already spent outputs.
void checkReserveLot(const V1Execution::State &, const V1Execution::Digest &,
                     const V1Execution::Codec::CoinLotStateValue &);
void checkDeposit(const V1Execution::State &, const V1Execution::Digest &,
                  const V1Execution::Codec::ProposalStateValue &);
void checkPayment(const V1Execution::State &, const V1Execution::Digest &,
                  const V1Execution::Codec::TreasuryExecutionStateValue &);

// Ordered by the consensus tie-break (validator, position), not by deadline.
// A subtree's minimum epoch lets a query skip all of its future requests.
// Compressed binary branches give at most 512 decisions per result, even
// when every request shares one prospective validator. No priority depends
// on wall time, insertion order or a local batch size.
class MaturityIndex {
public:
  using Key = std::pair<V1Execution::Digest, V1Execution::Digest>;
  void set(const Key &key, std::uint64_t epoch);
  std::vector<Key> firstDue(std::uint64_t epoch, std::size_t limit) const;

private:
  struct Node;
  using Ptr = std::shared_ptr<const Node>;
  Ptr root;
  static Ptr replace(const Ptr &, const Key &, std::uint64_t);
};

// A frozen set may temporarily retain the weight burned by evidence in
// that same epoch. Keep the most recent inclusion epoch per offender so a
// stale proof cannot cover an unrelated deficit after re-entry.
struct StakeBurnWindow {
  std::uint64_t epoch = 0, burned = 0;

  void include(const V1Execution::Codec::EvidenceStateValue &proof,
               std::uint64_t epochLength);
  static void requireBacking(const V1Execution::State &state,
                             const V1Execution::Codec::ValidatorEntry &member,
                             std::uint64_t locked, const StakeBurnWindow *last);
};

// Derived from exactly the immutable table roots in State::Commitment.
// These indexes are never deserialized or accepted as evidence from peers.
// All their roots are persistent, including in a discarded preview.
struct V1ExecutionIndex {
  using Digest = V1Execution::Digest;
  using Ids = utils::PersistentMap<Digest, bool>;
  using Tally = std::array<std::uint64_t, 4>;

  utils::PersistentMap<Digest, std::uint64_t> treasury;
  utils::PersistentMap<std::uint64_t, std::uint64_t> spent;
  utils::PersistentMap<std::uint64_t, Ids> events;
  utils::PersistentMap<Digest, Tally> tallies;
  Ids keys, candidates;
  MaturityIndex maturities;
  std::uint64_t treasuryBalance = 0, pendingUpgrade = 0;

  void update(const V1Execution::Tables &before, const V1Execution::State &after);
  void checkMembership(const V1Execution::State &state) const;

private:
  std::uint64_t live = 0, slashed = 0;
  std::uint64_t initialReserve = 0, issued = 0, disbursed = 0;
  std::size_t executedSpends = 0;
  utils::PersistentMap<Digest, std::uint64_t> available, locked;
  utils::PersistentMap<Digest, Digest> assigned, deposits;
  utils::PersistentMap<Digest, StakeBurnWindow> burns;
};
} // namespace nodo::consensus::detail

#endif
