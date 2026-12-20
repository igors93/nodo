#include "economics/EpochMonetaryReport.hpp"

#include "economics/SupplyAudit.hpp"

#include <climits>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

EpochMonetaryReport::EpochMonetaryReport()
    : m_epoch(0),
      m_startBlock(0),
      m_endBlock(0),
      m_startingSupply(utils::Amount::fromRawUnits(0)),
      m_endingSupply(utils::Amount::fromRawUnits(0)),
      m_totalMinted(utils::Amount::fromRawUnits(0)),
      m_totalBurned(utils::Amount::fromRawUnits(0)),
      m_deltaCount(0),
      m_mintRecordCount(0),
      m_burnRecordCount(0),
      m_policyVersion(""),
      m_valid(false),
      m_rejectionReason("EpochMonetaryReport: default-constructed.") {}

EpochMonetaryReport EpochMonetaryReport::fromDeltas(
    const MonetaryPolicy& policy,
    std::uint64_t epoch,
    std::uint64_t startBlock,
    std::uint64_t endBlock,
    const std::vector<SupplyDelta>& deltas
) {
    EpochMonetaryReport report;

    if (!policy.isValid()) {
        report.m_rejectionReason = "EpochMonetaryReport: invalid policy: " +
                                    policy.rejectionReason();
        return report;
    }

    if (startBlock > endBlock) {
        report.m_rejectionReason = "EpochMonetaryReport: startBlock (" +
                                    std::to_string(startBlock) + ") > endBlock (" +
                                    std::to_string(endBlock) + ").";
        return report;
    }

    EpochMonetaryReportBuilder builder(policy, epoch);
    for (const auto& delta : deltas) {
        builder.append(delta);
    }
    report = builder.report();
    // A caller may request a wider epoch window than the supplied sequence.
    report.m_startBlock = startBlock;
    report.m_endBlock = endBlock;
    report.m_deltaCount = deltas.size();
    return report;
}

EpochMonetaryReportBuilder::EpochMonetaryReportBuilder(
    const MonetaryPolicy& policy, std::uint64_t epoch
) : EpochMonetaryReportBuilder(policy, epoch, policy.initialSupply()) {}

EpochMonetaryReportBuilder::EpochMonetaryReportBuilder(
    const MonetaryPolicy& policy, std::uint64_t epoch, utils::Amount startingSupply
) : m_audit(SupplyAudit::auditDeltaSequence(policy, {})) {
    if (!m_audit.isValid()) {
        m_report.m_rejectionReason =
            "EpochMonetaryReport: invalid policy: " + policy.rejectionReason();
        return;
    }
    if (startingSupply.isNegative()) {
        m_report.m_rejectionReason = "EpochMonetaryReport: negative starting supply.";
        m_audit = SupplySequenceAuditResult::invalid(
            SupplyAuditStatus::SUPPLY_UNDERFLOW, m_report.m_rejectionReason, 0);
        return;
    }
    m_audit = SupplySequenceAuditResult::valid(startingSupply, 0);
    m_report.m_epoch = epoch;
    m_report.m_policyVersion = policy.policyVersion();
    m_report.m_startingSupply = startingSupply;
    m_report.m_endingSupply = startingSupply;
    m_report.m_valid = true;
    m_report.m_rejectionReason.clear();
}

EpochMonetaryReportBuilder::EpochMonetaryReportBuilder(
    const EpochMonetaryReport& prefix
) : m_audit(SupplySequenceAuditResult::valid(prefix.endingSupply(), prefix.deltaCount())),
    m_report(prefix) {
    if (!prefix.isValid() || !prefix.deltaCount() ||
        prefix.endBlock() < prefix.startBlock() ||
        prefix.endBlock() - prefix.startBlock() != prefix.deltaCount() - 1) {
        throw std::invalid_argument("Cannot resume an invalid monetary report.");
    }
}

void EpochMonetaryReportBuilder::append(const SupplyDelta& delta) {
    if (!m_audit.isValid()) {
        return;
    }
    m_audit.append(delta);
    if (!m_audit.isValid()) {
        m_report.m_valid = false;
        m_report.m_rejectionReason = "EpochMonetaryReport: " + m_audit.reason();
        return;
    }
    if (!m_report.m_valid) {
        return;
    }
    if (m_report.m_deltaCount == 0) {
        m_report.m_startBlock = delta.blockHeight();
    }
    m_report.m_endBlock = delta.blockHeight();
    m_report.m_deltaCount = m_audit.deltaCount();
    m_report.m_endingSupply = m_audit.finalSupply();
    const auto minted = delta.mintedAmount().rawUnits();
    const auto burned = delta.burnedAmount().rawUnits();
    const auto maxCount = std::numeric_limits<std::size_t>::max();
    if (minted > INT64_MAX - m_report.m_totalMinted.rawUnits()) {
        m_report.m_valid = false;
        m_report.m_rejectionReason = "EpochMonetaryReport: totalMinted overflow.";
    } else if (burned > INT64_MAX - m_report.m_totalBurned.rawUnits()) {
        m_report.m_valid = false;
        m_report.m_rejectionReason = "EpochMonetaryReport: totalBurned overflow.";
    } else if (delta.mintRecords().size() > maxCount - m_report.m_mintRecordCount ||
               delta.burnRecords().size() > maxCount - m_report.m_burnRecordCount) {
        m_report.m_valid = false;
        m_report.m_rejectionReason = "EpochMonetaryReport: record count overflow.";
    } else {
        m_report.m_totalMinted =
            utils::Amount::fromRawUnits(m_report.m_totalMinted.rawUnits() + minted);
        m_report.m_totalBurned =
            utils::Amount::fromRawUnits(m_report.m_totalBurned.rawUnits() + burned);
        m_report.m_mintRecordCount += delta.mintRecords().size();
        m_report.m_burnRecordCount += delta.burnRecords().size();
    }
}

EpochMonetaryReport EpochMonetaryReport::fromStoredFields(
    const MonetaryPolicy& policy,
    const std::string& storedPolicyVersion,
    std::uint64_t epoch,
    std::uint64_t startBlock,
    std::uint64_t endBlock,
    utils::Amount startingSupply,
    utils::Amount endingSupply,
    utils::Amount totalMinted,
    utils::Amount totalBurned,
    std::size_t deltaCount,
    std::size_t mintRecordCount,
    std::size_t burnRecordCount
) {
    EpochMonetaryReport report;

    if (!policy.isValid()) {
        report.m_rejectionReason = "EpochMonetaryReport::fromStoredFields: invalid policy: " +
                                    policy.rejectionReason();
        return report;
    }

    if (storedPolicyVersion != policy.policyVersion()) {
        report.m_rejectionReason =
            "EpochMonetaryReport::fromStoredFields: policyVersion mismatch: "
            "stored=" + storedPolicyVersion +
            " expected=" + policy.policyVersion();
        return report;
    }

    if (startBlock > endBlock) {
        report.m_rejectionReason =
            "EpochMonetaryReport::fromStoredFields: startBlock (" +
            std::to_string(startBlock) + ") > endBlock (" +
            std::to_string(endBlock) + ").";
        return report;
    }

    // startingSupply + totalMinted - totalBurned must equal endingSupply.
    if (totalMinted.rawUnits() >
        std::numeric_limits<std::int64_t>::max() - startingSupply.rawUnits()) {
        report.m_rejectionReason =
            "EpochMonetaryReport::fromStoredFields: arithmetic overflow.";
        return report;
    }

    const std::int64_t mintedSupply =
        startingSupply.rawUnits() + totalMinted.rawUnits();
    const std::int64_t computedEnding =
        mintedSupply - totalBurned.rawUnits();
    if (computedEnding != endingSupply.rawUnits()) {
        report.m_rejectionReason =
            "EpochMonetaryReport::fromStoredFields: arithmetic mismatch: "
            "starting(" + std::to_string(startingSupply.rawUnits()) +
            ") + minted(" + std::to_string(totalMinted.rawUnits()) +
            ") - burned(" + std::to_string(totalBurned.rawUnits()) +
            ") = " + std::to_string(computedEnding) +
            " != ending(" + std::to_string(endingSupply.rawUnits()) + ").";
        return report;
    }

    report.m_epoch           = epoch;
    report.m_startBlock      = startBlock;
    report.m_endBlock        = endBlock;
    report.m_startingSupply  = startingSupply;
    report.m_endingSupply    = endingSupply;
    report.m_totalMinted     = totalMinted;
    report.m_totalBurned     = totalBurned;
    report.m_deltaCount      = deltaCount;
    report.m_mintRecordCount = mintRecordCount;
    report.m_burnRecordCount = burnRecordCount;
    report.m_policyVersion   = policy.policyVersion();
    report.m_valid           = true;
    report.m_rejectionReason = "";
    return report;
}

std::uint64_t EpochMonetaryReport::epoch() const { return m_epoch; }
std::uint64_t EpochMonetaryReport::startBlock() const { return m_startBlock; }
std::uint64_t EpochMonetaryReport::endBlock() const { return m_endBlock; }
utils::Amount EpochMonetaryReport::startingSupply() const { return m_startingSupply; }
utils::Amount EpochMonetaryReport::endingSupply() const { return m_endingSupply; }
utils::Amount EpochMonetaryReport::totalMinted() const { return m_totalMinted; }
utils::Amount EpochMonetaryReport::totalBurned() const { return m_totalBurned; }
std::size_t EpochMonetaryReport::deltaCount() const { return m_deltaCount; }
std::size_t EpochMonetaryReport::mintRecordCount() const { return m_mintRecordCount; }
std::size_t EpochMonetaryReport::burnRecordCount() const { return m_burnRecordCount; }
const std::string& EpochMonetaryReport::policyVersion() const { return m_policyVersion; }

bool EpochMonetaryReport::isValid() const { return m_valid; }
std::string EpochMonetaryReport::rejectionReason() const { return m_rejectionReason; }

std::string EpochMonetaryReport::serialize() const {
    std::ostringstream oss;
    oss << "EpochMonetaryReport{"
        << "epoch=" << m_epoch
        << ";startBlock=" << m_startBlock
        << ";endBlock=" << m_endBlock
        << ";startingSupplyRaw=" << m_startingSupply.rawUnits()
        << ";endingSupplyRaw=" << m_endingSupply.rawUnits()
        << ";totalMintedRaw=" << m_totalMinted.rawUnits()
        << ";totalBurnedRaw=" << m_totalBurned.rawUnits()
        << ";deltaCount=" << m_deltaCount
        << ";mintRecordCount=" << m_mintRecordCount
        << ";burnRecordCount=" << m_burnRecordCount
        << ";policyVersion=" << m_policyVersion
        << ";valid=" << (m_valid ? "1" : "0")
        << "}";
    return oss.str();
}

} // namespace nodo::economics
