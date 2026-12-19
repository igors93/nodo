#ifndef NODO_CONSENSUS_V1_PROPOSAL_ADMISSION_HPP
#define NODO_CONSENSUS_V1_PROPOSAL_ADMISSION_HPP

#include "consensus/V1WeightedProposerSchedule.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::consensus {

// Reference checks of a v1 proposal before PREVOTE, at one height (ADR 0008,
// protocol v1 section 5). They stop where execution starts and do not switch
// nodo/0.x. Local clocks, timeouts and locks are separate.
class V1ProposalAdmission {
public:
  using Codec = serialization::V1CanonicalCodec;
  using Digest = Codec::Digest;

  // Pinned genesis supplies the initial set, parameters and schedule.
  // At later heights replay supplies the parent and both frozen sets.
  struct Context {
    std::string chainId;
    Digest genesisHash{};
    Digest ruleSetHash{}; // Active at this height.
    std::int64_t genesisTime = 0;
    std::optional<Codec::Header> parent; // Absent only at height 1.
    Codec::ValidatorSet parentValidators; // Frozen set of the parent's height.
    Codec::ValidatorSet validators;       // Frozen set of this height.
    Codec::ParameterSet parameters;
    Codec::ProposerScheduleStateValue schedule; // Parent state, domain 12.
  };

  // The first failing code in protocol order.
  enum class Outcome : std::uint8_t {
    ADMITTED,
    B_ENCODING,
    B_NETWORK,
    B_PARENT,
    B_HEIGHT,
    B_SET,
    B_PROPOSER,
    B_QC,
    B_TIME,
    B_SIZE,
    B_ROOT,
  };
  static std::string_view name(Outcome outcome);

  // The parent QC supplies signers for BFT time. At an epoch transition
  // these signers count toward neither participation window.
  struct Result {
    Outcome outcome = Outcome::B_ENCODING;
    Digest blockId{};
    std::int64_t time = 0;
    std::vector<Digest> parentSigners;
  };

  // Verified parent certificates kept for one height. Eviction only repeats
  // signature checks; it never changes an outcome.
  static constexpr std::size_t kMaxCachedParentCertificates = 4;

  // Fails if any part of the context is missing or contradicts the parent
  // header. The node then signs nothing at this height.
  static std::optional<V1ProposalAdmission> create(Context context);

  Result admit(const std::vector<unsigned char> &proposalBytes);

  // Artifacts carry a final certificate instead of a round envelope.
  Result admitFinalized(const Codec::FinalizedArtifact &artifact);
  // Derive the immutable creation fields and BFT time before execution.
  Codec::Header candidate(std::uint64_t round,
                          const std::optional<Codec::QuorumCertificate> &parent);
  std::vector<std::uint16_t> order() const { return m_schedule.value().order(); }

  std::size_t cachedParentCertificates() const { return m_parents.size(); }

private:
  Result check(const Codec::Proposal &proposal, bool signedEnvelope);
  struct ParentCertificate {
    Digest hash{};
    std::int64_t earliestVote = 0;
    std::int64_t medianVote = 0;
    std::vector<Digest> signers;
  };

  explicit V1ProposalAdmission(Context context);

  // The certificate, if it is an authentic PRECOMMIT quorum for the parent.
  std::optional<ParentCertificate>
  authenticateParent(const Codec::QuorumCertificate &qc);

  Context m_context;
  std::optional<V1WeightedProposerSchedule> m_schedule;
  std::uint64_t m_height = 1;
  Digest m_parentId{};
  Digest m_parentSetRoot{};
  Digest m_setRoot{};
  Digest m_parameterRoot{};
  std::vector<ParentCertificate> m_parents; // Least recently used first.
};

} // namespace nodo::consensus

#endif
