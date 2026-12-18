#include "consensus/V1ProposalAdmission.hpp"

#include "consensus/V1WeightedProposerSchedule.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <utility>

namespace nodo::consensus {

namespace {

using Codec = V1ProposalAdmission::Codec;
using Digest = V1ProposalAdmission::Digest;

const Codec::ValidatorEntry *find(const Codec::ValidatorSet &set,
                                  const Digest &id) {
  const auto found = std::lower_bound(
      set.entries.begin(), set.entries.end(), id,
      [](const auto &entry, const Digest &key) { return entry.validatorId < key; });
  return found != set.entries.end() && found->validatorId == id ? &*found
                                                                : nullptr;
}

// ADR 0006: lower median by historical weight over every signer of the QC.
std::int64_t medianVote(const Codec::QuorumCertificate &qc,
                        const Codec::ValidatorSet &validators) {
  std::vector<std::pair<std::int64_t, std::uint64_t>> times;
  times.reserve(qc.votes.size());
  for (const auto &vote : qc.votes) {
    times.emplace_back(vote.voteTime, find(validators, vote.validatorId)->weight);
  }
  std::sort(times.begin(), times.end());
  const std::uint64_t threshold = qc.signedWeight / 2U + qc.signedWeight % 2U;
  std::uint64_t cumulative = 0;
  for (const auto &[time, weight] : times) {
    cumulative += weight; // Bounded by the verified signed weight.
    if (cumulative >= threshold) {
      return time;
    }
  }
  return times.back().first;
}

bool scheduleMatchesSet(const Codec::ProposerScheduleStateValue &schedule,
                        const Codec::ValidatorSet &validators,
                        const Digest &setRoot) {
  std::uint64_t total = 0;
  for (const auto &entry : validators.entries) {
    total += entry.weight; // The encoded set already fits u64.
  }
  return schedule.setRoot == setRoot && schedule.totalWeight == total &&
         std::equal(schedule.entries.begin(), schedule.entries.end(),
                    validators.entries.begin(), validators.entries.end(),
                    [](const auto &priority, const auto &validator) {
                      return priority.validatorId == validator.validatorId;
                    });
}

} // namespace

std::string_view V1ProposalAdmission::name(Outcome outcome) {
  switch (outcome) {
  case Outcome::ADMITTED: return "ADMITTED";
  case Outcome::B_ENCODING: return "B_ENCODING";
  case Outcome::B_NETWORK: return "B_NETWORK";
  case Outcome::B_PARENT: return "B_PARENT";
  case Outcome::B_HEIGHT: return "B_HEIGHT";
  case Outcome::B_SET: return "B_SET";
  case Outcome::B_PROPOSER: return "B_PROPOSER";
  case Outcome::B_QC: return "B_QC";
  case Outcome::B_TIME: return "B_TIME";
  case Outcome::B_SIZE: return "B_SIZE";
  case Outcome::B_ROOT: return "B_ROOT";
  }
  return "UNKNOWN";
}

V1ProposalAdmission::V1ProposalAdmission(Context context)
    : m_context(std::move(context)), m_parentId(m_context.genesisHash),
      m_setRoot(Codec::hashValidatorSet(m_context.validators)),
      m_parameterRoot(Codec::hashParameterSet(m_context.parameters)) {
  if (m_context.parent) {
    m_height = m_context.parent->height + 1U;
    m_parentId = Codec::hashHeader(*m_context.parent);
    m_parentSetRoot = Codec::hashValidatorSet(m_context.parentValidators);
  }
}

std::optional<V1ProposalAdmission>
V1ProposalAdmission::create(Context context) {
  try {
    if (context.parent &&
        (context.parent->height == 0 ||
         context.parent->height == std::numeric_limits<std::uint64_t>::max())) {
      return std::nullopt;
    }
    V1ProposalAdmission admission(std::move(context));
    const auto &c = admission.m_context;
    if (!scheduleMatchesSet(c.schedule, c.validators, admission.m_setRoot) ||
        c.schedule.lastFinalizedHeight != admission.m_height - 1U ||
        c.genesisTime <= 0 || c.ruleSetHash == Digest{}) {
      return std::nullopt;
    }
    if (c.parent) {
      const auto &parent = *c.parent;
      const bool sameEpoch = parent.height % c.parameters.epochLengthBlocks != 0;
      if (parent.chainId != c.chainId || parent.genesisHash != c.genesisHash ||
          parent.nextProtocolVersion != 1U ||
          parent.nextRuleSetHash != c.ruleSetHash ||
          parent.validatorSetRoot != admission.m_parentSetRoot ||
          parent.nextValidatorSetRoot != admission.m_setRoot ||
          (sameEpoch && parent.parameterRoot != admission.m_parameterRoot)) {
        return std::nullopt;
      }
    }
    return admission;
  } catch (const std::exception &) {
    return std::nullopt; // An unencodable set, header or parameter set.
  }
}

std::optional<Digest>
V1ProposalAdmission::scheduledProposer(std::uint64_t round) const {
  std::vector<V1WeightedProposerSchedule::Validator> validators;
  std::vector<V1WeightedProposerSchedule::Priority> priorities;
  validators.reserve(m_context.validators.entries.size());
  priorities.reserve(validators.capacity());
  for (const auto &entry : m_context.validators.entries) {
    validators.push_back({entry.validatorId, entry.weight});
  }
  for (const auto &entry : m_context.schedule.entries) {
    priorities.push_back(entry.priority);
  }
  return V1WeightedProposerSchedule::select(validators, priorities, round);
}

std::optional<V1ProposalAdmission::ParentCertificate>
V1ProposalAdmission::authenticateParent(const Codec::QuorumCertificate &qc) {
  if (qc.chainId != m_context.chainId ||
      qc.genesisHash != m_context.genesisHash || qc.height != m_height - 1U ||
      qc.step != 2U || qc.blockId != std::optional<Digest>(m_parentId) ||
      qc.round < m_context.parent->round || qc.setRoot != m_parentSetRoot) {
    return std::nullopt;
  }
  const Digest hash = Codec::hashQuorumCertificate(qc);
  const auto cached =
      std::find_if(m_parents.begin(), m_parents.end(),
                   [&](const auto &entry) { return entry.hash == hash; });
  if (cached != m_parents.end()) {
    std::rotate(cached, cached + 1, m_parents.end());
    return m_parents.back();
  }
  if (!Codec::verifyQuorumCertificate(qc, m_context.parentValidators)) {
    return std::nullopt;
  }
  ParentCertificate verified;
  verified.hash = hash;
  verified.medianVote = medianVote(qc, m_context.parentValidators);
  verified.earliestVote = qc.votes.front().voteTime;
  for (const auto &vote : qc.votes) {
    verified.earliestVote = std::min(verified.earliestVote, vote.voteTime);
    verified.signers.push_back(vote.validatorId);
  }
  if (m_parents.size() == kMaxCachedParentCertificates) {
    m_parents.erase(m_parents.begin());
  }
  m_parents.push_back(verified);
  return verified;
}

V1ProposalAdmission::Result V1ProposalAdmission::admit(
    const std::vector<unsigned char> &proposalBytes) {
  Result result;
  Codec::Proposal p;
  try {
    p = Codec::decodeProposalFields(proposalBytes);
  } catch (const std::exception &) {
    return result;
  }
  const auto &header = p.header;
  const auto reject = [&](Outcome outcome) {
    result.outcome = outcome;
    return result;
  };

  if (header.chainId != m_context.chainId ||
      header.genesisHash != m_context.genesisHash ||
      header.ruleSetHash != m_context.ruleSetHash) {
    return reject(Outcome::B_NETWORK);
  }
  if (header.parentId != m_parentId) {
    return reject(Outcome::B_PARENT);
  }
  if (header.height != m_height) {
    return reject(Outcome::B_HEIGHT);
  }
  if (header.validatorSetRoot != m_setRoot ||
      header.parameterRoot != m_parameterRoot) {
    return reject(Outcome::B_SET);
  }

  // One signature authorizes this round before any certificate costs work.
  const auto *signer = find(m_context.validators, p.proposer);
  if (signer == nullptr || scheduledProposer(p.round) != p.proposer ||
      scheduledProposer(header.round) != header.proposer ||
      !Codec::verifySignedProposalHeader(Codec::signedProposalHeader(p),
                                         *signer)) {
    return reject(Outcome::B_PROPOSER);
  }

  std::optional<ParentCertificate> parent;
  if (m_context.parent) {
    if (!p.parentQc ||
        Codec::hashQuorumCertificate(*p.parentQc) != header.parentQcHash) {
      return reject(Outcome::B_QC);
    }
    parent = authenticateParent(*p.parentQc);
  }
  if (p.parentQc.has_value() != parent.has_value()) {
    return reject(Outcome::B_QC);
  }
  result.blockId = Codec::hashHeader(header);
  if (p.validPrevoteQc) {
    const auto &qc = *p.validPrevoteQc;
    if (qc.chainId != header.chainId || qc.genesisHash != header.genesisHash ||
        qc.height != m_height || qc.round != *p.validRound || qc.step != 1U ||
        qc.blockId != std::optional<Digest>(result.blockId) ||
        !Codec::verifyQuorumCertificate(qc, m_context.validators)) {
      return reject(Outcome::B_QC);
    }
  }

  const std::int64_t parentTime =
      parent ? m_context.parent->time : m_context.genesisTime;
  std::int64_t expected = 0;
  if ((parent && parent->earliestVote < parentTime) ||
      __builtin_add_overflow(parentTime, m_context.parameters.targetBlockSeconds,
                             &expected)) {
    return reject(Outcome::B_TIME);
  }
  if (parent) {
    expected = std::max(expected, parent->medianVote);
  }
  if (header.time != expected) {
    return reject(Outcome::B_TIME);
  }

  if (Codec::encodeBlockBody(p.body).size() >
      m_context.parameters.maxBlockBytes) {
    return reject(Outcome::B_SIZE);
  }
  try {
    // Only the body commitments remain of the object-level bindings.
    (void)Codec::encodeProposal(p);
  } catch (const std::exception &) {
    return reject(Outcome::B_ROOT);
  }

  result.time = expected;
  if (parent) {
    result.parentSigners = std::move(parent->signers);
  }
  return reject(Outcome::ADMITTED);
}

} // namespace nodo::consensus
