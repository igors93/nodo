#include "economics/EpochEmissionPolicy.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::economics {

EpochEmissionPolicy::EpochEmissionPolicy()
    : m_policyVersion(""),
      m_targetYearlyInflationBasisPoints(0),
      m_epochsPerYear(0),
      m_zeroSupplyBootstrapCap(utils::Amount::fromRawUnits(0)) {}

EpochEmissionPolicy::EpochEmissionPolicy(
    std::string policyVersion,
    std::uint32_t targetYearlyInflationBasisPoints,
    std::uint64_t epochsPerYear,
    utils::Amount zeroSupplyBootstrapCap
)
    : m_policyVersion(std::move(policyVersion)),
      m_targetYearlyInflationBasisPoints(targetYearlyInflationBasisPoints),
      m_epochsPerYear(epochsPerYear),
      m_zeroSupplyBootstrapCap(zeroSupplyBootstrapCap) {}

EpochEmissionPolicy EpochEmissionPolicy::developmentDefaultPolicy() {
    return EpochEmissionPolicy(
        "NODO_EPOCH_EMISSION_POLICY_V1",
        400,
        365,
        utils::Amount::fromNodo(100)
    );
}

const std::string& EpochEmissionPolicy::policyVersion() const {
    return m_policyVersion;
}

std::uint32_t EpochEmissionPolicy::targetYearlyInflationBasisPoints() const {
    return m_targetYearlyInflationBasisPoints;
}

std::uint64_t EpochEmissionPolicy::epochsPerYear() const {
    return m_epochsPerYear;
}

utils::Amount EpochEmissionPolicy::zeroSupplyBootstrapCap() const {
    return m_zeroSupplyBootstrapCap;
}

bool EpochEmissionPolicy::isValid() const {
    if (m_policyVersion.empty()) {
        return false;
    }

    if (m_epochsPerYear == 0) {
        return false;
    }

    if (m_targetYearlyInflationBasisPoints > BASIS_POINTS_DENOMINATOR) {
        return false;
    }

    return true;
}

utils::Amount EpochEmissionPolicy::calculateNewEmissionCap(
    utils::Amount currentCirculatingSupply
) const {
    if (!isValid()) {
        throw std::logic_error("Invalid epoch emission policy.");
    }

    if (currentCirculatingSupply.isZero()) {
        return m_zeroSupplyBootstrapCap;
    }

    // Two integer divisions preserve floor(a / (b * c)) and avoid
    // overflowing the denominator for large epoch counts.
    return currentCirculatingSupply
        .mulDiv(m_targetYearlyInflationBasisPoints, BASIS_POINTS_DENOMINATOR)
        .mulDiv(1, m_epochsPerYear);
}

std::string EpochEmissionPolicy::serialize() const {
    std::ostringstream oss;

    oss << "EpochEmissionPolicy{"
        << "policyVersion=" << m_policyVersion
        << ";targetYearlyInflationBasisPoints=" << m_targetYearlyInflationBasisPoints
        << ";epochsPerYear=" << m_epochsPerYear
        << ";zeroSupplyBootstrapCapRaw=" << m_zeroSupplyBootstrapCap.rawUnits()
        << "}";

    return oss.str();
}

} // namespace nodo::economics
