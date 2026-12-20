#include "economics/GovernanceTallyReport.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

namespace {

bool checkedAddPower(
    std::uint64_t& target,
    std::uint64_t add,
    std::string& reason
) {
    if (add > utils::Amount::MAX_RAW_UNITS - target) {
        reason = "GovernanceTallyReport: voting power overflow.";
        return false;
    }
    target += add;
    return true;
}

} // namespace

GovernanceTallyReport::GovernanceTallyReport()
    : m_totalVotingPower(utils::Amount::fromRawUnits(0)),
      m_yesVotingPower(utils::Amount::fromRawUnits(0)),
      m_noVotingPower(utils::Amount::fromRawUnits(0)),
      m_abstainVotingPower(utils::Amount::fromRawUnits(0)),
      m_voteCount(0),
      m_yesCount(0),
      m_noCount(0),
      m_abstainCount(0),
      m_quorumMet(false),
      m_approvalThresholdMet(false),
      m_approved(false),
      m_valid(false),
      m_rejectionReason("GovernanceTallyReport: default-constructed.") {}

GovernanceTallyReport::GovernanceTallyReport(
    crypto::Hash256 governanceProposalId,
    std::string policyVersion,
    std::uint64_t totalVotingPower,
    std::uint64_t yesVotingPower,
    std::uint64_t noVotingPower,
    std::uint64_t abstainVotingPower,
    std::uint64_t yesCount,
    std::uint64_t noCount,
    std::uint64_t abstainCount,
    bool quorumMet,
    bool approvalThresholdMet,
    bool approved,
    crypto::Hash256 tallyProof
)
    : m_governanceProposalId(std::move(governanceProposalId)),
      m_policyVersion(std::move(policyVersion)),
      m_totalVotingPower(utils::Amount::fromRawUnits(0)),
      m_yesVotingPower(utils::Amount::fromRawUnits(0)),
      m_noVotingPower(utils::Amount::fromRawUnits(0)),
      m_abstainVotingPower(utils::Amount::fromRawUnits(0)),
      m_voteCount(0),
      m_yesCount(0),
      m_noCount(0),
      m_abstainCount(0),
      m_quorumMet(quorumMet),
      m_approvalThresholdMet(approvalThresholdMet),
      m_approved(approved),
      m_tallyProof(std::move(tallyProof)),
      m_valid(false),
      m_rejectionReason("")
{
    if (m_governanceProposalId.isZero()) {
        m_rejectionReason =
            "GovernanceTallyReport: governanceProposalId must not be empty.";
        return;
    }
    if (m_policyVersion.empty()) {
        m_rejectionReason = "GovernanceTallyReport: policyVersion must not be empty.";
        return;
    }
    if (m_tallyProof.isZero()) {
        m_rejectionReason = "GovernanceTallyReport: tallyProof must not be empty.";
        return;
    }

    try {
        m_totalVotingPower = utils::Amount::fromRawUnits(totalVotingPower);
        m_yesVotingPower = utils::Amount::fromRawUnits(yesVotingPower);
        m_noVotingPower = utils::Amount::fromRawUnits(noVotingPower);
        m_abstainVotingPower = utils::Amount::fromRawUnits(abstainVotingPower);
    } catch (const std::exception& error) {
        m_rejectionReason = error.what();
        return;
    }

    std::uint64_t rebuiltTotal = 0;
    std::string sumReason;
    if (!checkedAddPower(
            rebuiltTotal,
            yesVotingPower,
            sumReason) ||
        !checkedAddPower(
            rebuiltTotal,
            noVotingPower,
            sumReason) ||
        !checkedAddPower(
            rebuiltTotal,
            abstainVotingPower,
            sumReason)) {
        m_rejectionReason = sumReason;
        return;
    }

    if (rebuiltTotal != totalVotingPower) {
        m_rejectionReason =
            "GovernanceTallyReport: totalVotingPower does not match choice totals.";
        return;
    }

    const auto count = static_cast<unsigned __int128>(yesCount) + noCount + abstainCount;
    if (count > std::numeric_limits<std::size_t>::max()) {
        m_rejectionReason = "GovernanceTallyReport: vote count overflow.";
        return;
    }
    m_yesCount = static_cast<std::size_t>(yesCount);
    m_noCount = static_cast<std::size_t>(noCount);
    m_abstainCount = static_cast<std::size_t>(abstainCount);
    m_voteCount = static_cast<std::size_t>(count);

    if (m_approved != (m_quorumMet && m_approvalThresholdMet)) {
        m_rejectionReason =
            "GovernanceTallyReport: approved must equal quorumMet && approvalThresholdMet.";
        return;
    }

    const crypto::Hash256 expectedProof = buildTallyProof(
        m_governanceProposalId,
        m_policyVersion,
        totalVotingPower,
        yesVotingPower,
        noVotingPower,
        abstainVotingPower,
        yesCount,
        noCount,
        abstainCount,
        m_quorumMet,
        m_approvalThresholdMet,
        m_approved
    );
    if (m_tallyProof != expectedProof) {
        m_rejectionReason =
            "GovernanceTallyReport: tallyProof does not match tally fields.";
        return;
    }

    m_valid = true;
}

GovernanceTallyReport GovernanceTallyReport::build(
    const GovernanceVoteSetAuditResult& auditResult,
    const GovernanceVotingPolicy& votingPolicy
) {
    if (!auditResult.accepted()) {
        GovernanceTallyReport report;
        report.m_rejectionReason =
            "GovernanceTallyReport: vote set audit failed: " +
            auditResult.reason();
        return report;
    }

    if (!votingPolicy.isValid()) {
        GovernanceTallyReport report;
        report.m_rejectionReason =
            "GovernanceTallyReport: voting policy is invalid: " +
            votingPolicy.rejectionReason();
        return report;
    }

    if (auditResult.canonicalVotes().empty()) {
        GovernanceTallyReport report;
        report.m_rejectionReason =
            "GovernanceTallyReport: no canonical votes to tally.";
        return report;
    }

    const crypto::Hash256 governanceProposalId =
        auditResult.canonicalVotes().front()
            .voteRecord()
            .governanceProposalId();
    std::uint64_t yesPower = 0;
    std::uint64_t noPower = 0;
    std::uint64_t abstainPower = 0;
    std::uint64_t yesCount = 0;
    std::uint64_t noCount = 0;
    std::uint64_t abstainCount = 0;

    for (const GovernanceVoteEvidence& evidence : auditResult.canonicalVotes()) {
        const GovernanceVoteRecord& vote = evidence.voteRecord();
        std::string addReason;
        switch (vote.voteChoice()) {
            case GovernanceVoteChoice::YES:
                if (!checkedAddPower(yesPower, vote.votingPower().rawUnits(), addReason)) {
                    GovernanceTallyReport report;
                    report.m_rejectionReason = addReason;
                    return report;
                }
                ++yesCount;
                break;
            case GovernanceVoteChoice::NO:
                if (!checkedAddPower(noPower, vote.votingPower().rawUnits(), addReason)) {
                    GovernanceTallyReport report;
                    report.m_rejectionReason = addReason;
                    return report;
                }
                ++noCount;
                break;
            case GovernanceVoteChoice::ABSTAIN:
                if (!checkedAddPower(
                        abstainPower,
                        vote.votingPower().rawUnits(),
                        addReason)) {
                    GovernanceTallyReport report;
                    report.m_rejectionReason = addReason;
                    return report;
                }
                ++abstainCount;
                break;
        }
    }

    std::uint64_t totalPower = 0;
    std::string addReason;
    if (!checkedAddPower(totalPower, yesPower, addReason) ||
        !checkedAddPower(totalPower, noPower, addReason) ||
        !checkedAddPower(totalPower, abstainPower, addReason)) {
        GovernanceTallyReport report;
        report.m_rejectionReason = addReason;
        return report;
    }

    const bool quorumMet = totalPower >= votingPolicy.quorumVotingPower().rawUnits();

    bool approvalThresholdMet = false;
    std::uint64_t yesNoPower = 0;
    if (!checkedAddPower(yesNoPower, yesPower, addReason) ||
        !checkedAddPower(yesNoPower, noPower, addReason)) {
        GovernanceTallyReport report;
        report.m_rejectionReason = addReason;
        return report;
    }
    if (yesNoPower != 0) {
        const unsigned __int128 lhs =
            static_cast<unsigned __int128>(yesPower) * 10000U;
        const unsigned __int128 rhs =
            static_cast<unsigned __int128>(yesNoPower) *
            votingPolicy.approvalThresholdBasisPoints();
        approvalThresholdMet = lhs >= rhs;
    }

    const bool approved = quorumMet && approvalThresholdMet;
    const crypto::Hash256 proof = buildTallyProof(
        governanceProposalId,
        votingPolicy.policyVersion(),
        totalPower,
        yesPower,
        noPower,
        abstainPower,
        yesCount,
        noCount,
        abstainCount,
        quorumMet,
        approvalThresholdMet,
        approved
    );

    return GovernanceTallyReport(
        governanceProposalId,
        votingPolicy.policyVersion(),
        totalPower,
        yesPower,
        noPower,
        abstainPower,
        yesCount,
        noCount,
        abstainCount,
        quorumMet,
        approvalThresholdMet,
        approved,
        proof
    );
}

const crypto::Hash256& GovernanceTallyReport::governanceProposalId() const {
    return m_governanceProposalId;
}
const std::string& GovernanceTallyReport::policyVersion() const {
    return m_policyVersion;
}
utils::Amount GovernanceTallyReport::totalVotingPower() const {
    return m_totalVotingPower;
}
utils::Amount GovernanceTallyReport::yesVotingPower() const {
    return m_yesVotingPower;
}
utils::Amount GovernanceTallyReport::noVotingPower() const {
    return m_noVotingPower;
}
utils::Amount GovernanceTallyReport::abstainVotingPower() const {
    return m_abstainVotingPower;
}
std::size_t GovernanceTallyReport::voteCount() const { return m_voteCount; }
std::size_t GovernanceTallyReport::yesCount() const { return m_yesCount; }
std::size_t GovernanceTallyReport::noCount() const { return m_noCount; }
std::size_t GovernanceTallyReport::abstainCount() const { return m_abstainCount; }
std::size_t GovernanceTallyReport::yesVoteCount() const { return m_yesCount; }
std::size_t GovernanceTallyReport::noVoteCount() const { return m_noCount; }
std::size_t GovernanceTallyReport::abstainVoteCount() const {
    return m_abstainCount;
}
bool GovernanceTallyReport::quorumMet() const { return m_quorumMet; }
bool GovernanceTallyReport::approvalThresholdMet() const {
    return m_approvalThresholdMet;
}
bool GovernanceTallyReport::approved() const { return m_approved; }
const crypto::Hash256& GovernanceTallyReport::tallyProof() const {
    return m_tallyProof;
}
bool GovernanceTallyReport::isValid() const { return m_valid; }
const std::string& GovernanceTallyReport::rejectionReason() const {
    return m_rejectionReason;
}

std::string GovernanceTallyReport::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeHash(m_governanceProposalId);
  writer.writeString(m_policyVersion);
  writer.writeAmount(m_totalVotingPower);
  writer.writeAmount(m_yesVotingPower);
  writer.writeAmount(m_noVotingPower);
  writer.writeAmount(m_abstainVotingPower);
  writer.writeUInt64(m_voteCount);
  writer.writeUInt64(m_yesCount);
  writer.writeUInt64(m_noCount);
  writer.writeUInt64(m_abstainCount);
  writer.writeBool(m_quorumMet);
  writer.writeBool(m_approvalThresholdMet);
  writer.writeBool(m_approved);
  writer.writeHash(m_tallyProof);
  return writer.byteString();
}

crypto::Hash256 GovernanceTallyReport::digest() const {
  return crypto::taggedHash("ECONOMICS/GovernanceTallyReport", encode());
}

crypto::Hash256 GovernanceTallyReport::buildTallyProof(
    const crypto::Hash256& governanceProposalId,
    const std::string& policyVersion,
    std::uint64_t totalVotingPower,
    std::uint64_t yesVotingPower,
    std::uint64_t noVotingPower,
    std::uint64_t abstainVotingPower,
    std::uint64_t yesCount,
    std::uint64_t noCount,
    std::uint64_t abstainCount,
    bool quorumMet,
    bool approvalThresholdMet,
    bool approved
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(governanceProposalId);
    writer.writeString(policyVersion);
    writer.writeUInt64(totalVotingPower);
    writer.writeUInt64(yesVotingPower);
    writer.writeUInt64(noVotingPower);
    writer.writeUInt64(abstainVotingPower);
    writer.writeUInt64(yesCount);
    writer.writeUInt64(noCount);
    writer.writeUInt64(abstainCount);
    writer.writeBool(quorumMet);
    writer.writeBool(approvalThresholdMet);
    writer.writeBool(approved);
    return crypto::taggedHash("GOVERNANCE/TALLY-PROOF", writer.bytes());
}

} // namespace nodo::economics
