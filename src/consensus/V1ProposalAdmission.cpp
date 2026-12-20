#include "consensus/V1ProposalAdmission.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <stdexcept>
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

std::optional<V1WeightedProposerSchedule>
restoreSchedule(const V1ProposalAdmission::Context &context,
                const Digest &setRoot) {
  using Schedule = V1WeightedProposerSchedule;
  const auto &schedule = context.schedule;
  const auto &members = context.validators.entries;
  if (schedule.setRoot != setRoot || schedule.entries.size() != members.size()) {
    return std::nullopt;
  }
  std::vector<Schedule::Validator> validators;
  std::vector<Schedule::Priority> priorities;
  validators.reserve(members.size());
  priorities.reserve(members.size());
  for (std::size_t i = 0; i < members.size(); ++i) {
    if (members[i].validatorId != schedule.entries[i].validatorId) {
      return std::nullopt;
    }
    validators.push_back({members[i].validatorId, members[i].weight});
    priorities.push_back(schedule.entries[i].priority);
  }
  auto restored = Schedule::restore(context.parameters.epochLengthBlocks,
                                    schedule.lastFinalizedHeight, setRoot,
                                    validators, priorities);
  if (!restored || restored->totalWeight() != schedule.totalWeight) {
    return std::nullopt;
  }
  return restored;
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
    admission.m_schedule = restoreSchedule(c, admission.m_setRoot);
    if (!admission.m_schedule ||
        admission.m_schedule->nextHeight() != admission.m_height ||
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
          (sameEpoch && (parent.parameterRoot != admission.m_parameterRoot ||
                         admission.m_parentSetRoot != admission.m_setRoot))) {
        return std::nullopt;
      }
    }
    return admission;
  } catch (const std::exception &) {
    return std::nullopt; // An unencodable set, header or parameter set.
  }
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

Codec::Header V1ProposalAdmission::candidate(
    std::uint64_t round, const std::optional<Codec::QuorumCertificate> &parent) {
  if (parent.has_value() != m_context.parent.has_value()) {
    throw std::invalid_argument("B_QC");
  }
  Codec::Header h;
  h.chainId = m_context.chainId;
  h.genesisHash = m_context.genesisHash;
  h.ruleSetHash = h.nextRuleSetHash = m_context.ruleSetHash;
  h.height = m_height;
  h.parentId = m_parentId;
  h.round = round;
  h.proposer = m_schedule->proposer(m_height, round).value();
  h.validatorSetRoot = m_setRoot;
  h.parameterRoot = m_parameterRoot;
  const auto proof = parent ? authenticateParent(*parent) : std::nullopt;
  if (parent && !proof) {
    throw std::invalid_argument("B_QC");
  }
  const auto time = parent ? m_context.parent->time : m_context.genesisTime;
  if ((proof && proof->earliestVote < time) ||
      __builtin_add_overflow(time, m_context.parameters.targetBlockSeconds, &h.time)) {
    throw std::invalid_argument("B_TIME");
  }
  if (proof) {
    h.parentQcHash = proof->hash;
    h.time = std::max(h.time, proof->medianVote);
  }
  return h;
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
  return check(p, true);
}

V1ProposalAdmission::Result V1ProposalAdmission::admitFinalized(
    const Codec::FinalizedArtifact &artifact) {
  try {
    (void)Codec::encodeFinalizedArtifact(artifact);
    if (!Codec::verifyQuorumCertificate(artifact.finalQc, m_context.validators) ||
        std::any_of(artifact.finalQc.votes.begin(), artifact.finalQc.votes.end(),
                    [&](const auto &v) { return v.voteTime < artifact.header.time; })) {
      Result failed;
      failed.outcome = Outcome::B_QC;
      return failed;
    }
    Codec::Proposal p;
    p.header = artifact.header;
    p.body = artifact.body;
    p.parentQc = artifact.parentQc;
    p.round = p.header.round;
    p.proposer = p.header.proposer;
    return check(p, false);
  } catch (const std::exception &) {
    return {};
  }
}

V1ProposalAdmission::Result V1ProposalAdmission::check(
    const Codec::Proposal &p, bool signedEnvelope) {
  Result result;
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
  if (signer == nullptr ||
      m_schedule->proposer(m_height, p.round) != p.proposer ||
      m_schedule->proposer(m_height, header.round) != header.proposer ||
      (signedEnvelope &&
       !Codec::verifySignedProposalHeader(Codec::signedProposalHeader(p), *signer))) {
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
  // Always check a reproposal before execution. A local lock is irrelevant
  // here. The authenticated parent may have a different signing set.
  if (!Codec::verifyProposalPrevote(p, m_context.validators)) {
    return reject(Outcome::B_QC);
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

  // An in-range declaration is only a preflight. V1Execution still derives
  // receipts, new lots and both set sizes and checks the exact resource sum.
  if (header.resourceUnits > m_context.parameters.maxBlockUnits) {
    return reject(Outcome::B_SIZE);
  }
  try {
    (void)Codec::validateBlockInputCapacity(m_context.parameters, p.body);
  } catch (const std::invalid_argument &) {
    return reject(Outcome::B_SIZE);
  }
  try {
    // Only the body commitments remain of the object-level bindings.
    if (signedEnvelope) {
      (void)Codec::encodeProposal(p);
    }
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
