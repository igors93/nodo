#ifndef NODO_NODE_VALIDATOR_CONTAINMENT_DECISION_HPP
#define NODO_NODE_VALIDATOR_CONTAINMENT_DECISION_HPP

#include "crypto/Hash256.hpp"
#include "node/ValidatorRiskAssessment.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::node {

class ValidatorContainmentDecision {
public:
    ValidatorContainmentDecision();

    ValidatorContainmentDecision(
        std::string validatorAddress,
        std::uint64_t blockHeight,
        std::string riskLevel,
        std::string recommendedAction,
        std::string containmentMode,
        std::string peerTrustState,
        std::string networkAdmissionState,
        std::string reason,
        crypto::Hash256 sourceRiskDigest
    );

    const std::string& validatorAddress() const;
    std::uint64_t blockHeight() const;
    const std::string& riskLevel() const;
    const std::string& recommendedAction() const;
    const std::string& containmentMode() const;
    const std::string& peerTrustState() const;
    const std::string& networkAdmissionState() const;
    const std::string& reason() const;
    const crypto::Hash256& sourceRiskDigest() const;

    bool isValid() const;
    // Canonical bytes of every field, in declaration order.
    std::string encode() const;
    // H("AUDIT/ValidatorContainmentDecision", encode()).
    crypto::Hash256 digest() const;

private:
    std::string m_validatorAddress;
    std::uint64_t m_blockHeight;
    std::string m_riskLevel;
    std::string m_recommendedAction;
    std::string m_containmentMode;
    std::string m_peerTrustState;
    std::string m_networkAdmissionState;
    std::string m_reason;
    crypto::Hash256 m_sourceRiskDigest;
};

class ValidatorContainmentDecisionBuilder {
public:
    static constexpr const char* VALIDATOR_CONTAINMENT_DECISION_REASON =
        "VALIDATOR_CONTAINMENT_DECISION";

    static crypto::Hash256 sourceRiskDigest(
        const ValidatorRiskAssessment& assessment
    );

    static std::string containmentModeForRecommendedAction(
        const std::string& recommendedAction
    );

    static std::string peerTrustStateForContainmentMode(
        const std::string& containmentMode
    );

    static std::string networkAdmissionStateForContainmentMode(
        const std::string& containmentMode
    );

    static ValidatorContainmentDecision buildFromRiskAssessment(
        const ValidatorRiskAssessment& assessment
    );

    static std::vector<ValidatorContainmentDecision> buildFromRiskAssessments(
        const std::vector<ValidatorRiskAssessment>& assessments
    );

    static bool sameDecisions(
        const std::vector<ValidatorContainmentDecision>& left,
        const std::vector<ValidatorContainmentDecision>& right
    );
};

} // namespace nodo::node

#endif
