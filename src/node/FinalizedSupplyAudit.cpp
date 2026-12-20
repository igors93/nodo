#include "node/FinalizedSupplyAudit.hpp"

#include "economics/EpochMonetaryReport.hpp"
#include "node/RuntimeSupplyState.hpp"

#include <exception>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

// Raw sequences start at genesis. A runtime may instead carry a verified
// checkpoint and exactly the deltas following its committed supply.
template<class Scan>
FinalizedSupplyAuditResult auditSequence(
    const economics::MonetaryPolicy& policy,
    Scan scan,
    economics::EpochMonetaryReport* report = nullptr,
    const RuntimeSupplyState* runtime = nullptr
) {
    const auto baseHeight = runtime ? runtime->baseHeight() : 0;
    economics::EpochMonetaryReportBuilder builder(
        policy, 0, baseHeight == 0 ? policy.initialSupply() : runtime->initialSupply());
    const auto& audit = builder.supplyAudit();
    if (!audit.isValid()) {
        return FinalizedSupplyAuditResult::failed(
            "FinalizedSupplyAudit: " + audit.reason(), 0);
    }

    auto parent = baseHeight;
    utils::Amount expectedSupply;
    utils::Amount actualSupply;
    FinalizedSupplyAuditResult heightFailure;
    const auto consume = [&](const economics::SupplyDelta& delta) {
        if (parent == std::numeric_limits<std::uint64_t>::max() ||
            delta.blockHeight() != parent + 1) {
            heightFailure = FinalizedSupplyAuditResult::failed(
                "FinalizedSupplyAudit: out-of-order or non-contiguous "
                "SupplyDelta height: after " + std::to_string(parent) +
                " got " + std::to_string(delta.blockHeight()) + ".",
                delta.blockHeight());
            return false;
        }
        if (audit.isValid()) {
            expectedSupply = audit.finalSupply();
            actualSupply = delta.supplyBefore();
            builder.append(delta);
        }
        parent = delta.blockHeight();
        return true;
    };
    try {
        if (!scan(consume)) {
            return heightFailure;
        }
    } catch (const std::exception& error) {
        return FinalizedSupplyAuditResult::failed(
            std::string("FinalizedSupplyAudit: cannot read supply history: ") +
                error.what(), parent == std::numeric_limits<std::uint64_t>::max()
                                  ? parent : parent + 1);
    }
    if (!audit.isValid()) {
        return FinalizedSupplyAuditResult::failed(
            "FinalizedSupplyAudit: " + audit.reason(),
            audit.failedBlockHeight(), expectedSupply, actualSupply);
    }
    if (report) {
        *report = builder.report();
    }
    return FinalizedSupplyAuditResult::passed(audit.finalSupply(), audit.deltaCount());
}

} // namespace

FinalizedSupplyAuditResult::FinalizedSupplyAuditResult()
    : m_passed(false),
      m_reason("Uninitialized finalized supply audit result."),
      m_finalSupply(utils::Amount::fromRawUnits(0)),
      m_deltaCount(0),
      m_failedBlockHeight(0),
      m_expectedSupply(utils::Amount::fromRawUnits(0)),
      m_actualSupply(utils::Amount::fromRawUnits(0)) {}

FinalizedSupplyAuditResult FinalizedSupplyAuditResult::passed(
    utils::Amount finalSupply,
    std::size_t deltaCount
) {
    FinalizedSupplyAuditResult result;
    result.m_passed = true;
    result.m_reason = "";
    result.m_finalSupply = finalSupply;
    result.m_deltaCount = deltaCount;
    result.m_failedBlockHeight = 0;
    return result;
}

FinalizedSupplyAuditResult FinalizedSupplyAuditResult::failed(
    std::string reason,
    std::uint64_t failedBlockHeight,
    utils::Amount expectedSupply,
    utils::Amount actualSupply
) {
    FinalizedSupplyAuditResult result;
    result.m_passed = false;
    result.m_reason = std::move(reason);
    result.m_failedBlockHeight = failedBlockHeight;
    result.m_expectedSupply = expectedSupply;
    result.m_actualSupply = actualSupply;
    return result;
}

bool FinalizedSupplyAuditResult::passed() const {
    return m_passed;
}

const std::string& FinalizedSupplyAuditResult::reason() const {
    return m_reason;
}

utils::Amount FinalizedSupplyAuditResult::finalSupply() const {
    return m_finalSupply;
}

std::size_t FinalizedSupplyAuditResult::deltaCount() const {
    return m_deltaCount;
}

std::uint64_t FinalizedSupplyAuditResult::failedBlockHeight() const {
    return m_failedBlockHeight;
}

utils::Amount FinalizedSupplyAuditResult::expectedSupply() const {
    return m_expectedSupply;
}

utils::Amount FinalizedSupplyAuditResult::actualSupply() const {
    return m_actualSupply;
}

std::string FinalizedSupplyAuditResult::serialize() const {
    std::ostringstream oss;
    oss << "FinalizedSupplyAuditResult{"
        << "passed=" << (m_passed ? "1" : "0")
        << ";deltaCount=" << m_deltaCount
        << ";finalSupplyRaw=" << m_finalSupply.rawUnits()
        << ";failedBlockHeight=" << m_failedBlockHeight
        << ";expectedSupplyRaw=" << m_expectedSupply.rawUnits()
        << ";actualSupplyRaw=" << m_actualSupply.rawUnits()
        << ";reason=" << m_reason
        << "}";
    return oss.str();
}

FinalizedSupplyAuditResult FinalizedSupplyAudit::auditArtifacts(
    const economics::MonetaryPolicy& policy,
    const std::vector<FinalizedBlockArtifact>& artifacts
) {
    std::uint64_t expectedHeight = 1;

    for (const auto& artifact : artifacts) {
        const economics::SupplyDelta& delta = artifact.supplyDelta();

        if (!delta.isValid()) {
            return FinalizedSupplyAuditResult::failed(
                "FinalizedSupplyAudit: finalized artifact has invalid or "
                "missing SupplyDelta: " + delta.rejectionReason(),
                delta.blockHeight(),
                utils::Amount::fromRawUnits(0),
                utils::Amount::fromRawUnits(0)
            );
        }

        try {
            const core::Block& block = artifact.block();

            if (block.index() != expectedHeight) {
                return FinalizedSupplyAuditResult::failed(
                    "FinalizedSupplyAudit: out-of-order finalized artifact "
                    "height: expected " +
                    std::to_string(expectedHeight) + " got " +
                    std::to_string(block.index()) + ".",
                    block.index(),
                    utils::Amount::fromRawUnits(0),
                    utils::Amount::fromRawUnits(0)
                );
            }

            if (delta.blockHeight() != block.index() ||
                delta.blockHash() != block.hash()) {
                return FinalizedSupplyAuditResult::failed(
                    "FinalizedSupplyAudit: SupplyDelta block identity does "
                    "not match finalized artifact block.",
                    delta.blockHeight(),
                    utils::Amount::fromRawUnits(0),
                    utils::Amount::fromRawUnits(0)
                );
            }

            ++expectedHeight;
        } catch (const std::exception& error) {
            return FinalizedSupplyAuditResult::failed(
                std::string("FinalizedSupplyAudit: finalized artifact has no "
                            "auditable block: ") + error.what(),
                delta.blockHeight(),
                utils::Amount::fromRawUnits(0),
                utils::Amount::fromRawUnits(0)
            );
        }
    }

    return auditSequence(policy, [&](const auto& consume) {
        for (const auto& artifact : artifacts) {
            if (!consume(artifact.supplyDelta())) {
                return false;
            }
        }
        return true;
    });
}

FinalizedSupplyAuditResult FinalizedSupplyAudit::auditDeltas(
    const economics::MonetaryPolicy& policy,
    const std::vector<economics::SupplyDelta>& deltas
) {
    return auditSequence(policy, [&](const auto& consume) {
        for (const auto& delta : deltas) {
            if (!consume(delta)) {
                return false;
            }
        }
        return true;
    });
}

FinalizedSupplyAuditResult FinalizedSupplyAudit::auditAndRebuildReport(
    const economics::MonetaryPolicy& policy,
    const RuntimeSupplyState& supply,
    const economics::BurnHistory& burns,
    economics::EpochMonetaryReport& report
) {
    report = {};
    return auditSequence(policy, [&](const auto& consume) {
        return supply.forEachFinalizedDelta([&](const economics::SupplyDelta& delta) {
            if (!burns.matchesAt(delta.blockHeight(), delta.burnRecords()))
                throw std::runtime_error("SupplyDelta burns differ from the authenticated burn domain.");
            return consume(delta);
        });
    }, &report, &supply);
}

} // namespace nodo::node
