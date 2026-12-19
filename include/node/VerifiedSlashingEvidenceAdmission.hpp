#ifndef NODO_NODE_VERIFIED_SLASHING_EVIDENCE_ADMISSION_HPP
#define NODO_NODE_VERIFIED_SLASHING_EVIDENCE_ADMISSION_HPP

#include "consensus/EvidencePool.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <string>

namespace nodo::node {

class VerifiedSlashingEvidenceAdmission {
public:
    static consensus::SlashingEvidenceValidationResult admit(
        const consensus::DoubleVoteEvidence& evidence,
        std::uint64_t currentConsensusHeight,
        std::int64_t now,
        const core::ValidatorSetHistory& validatorSetHistory,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider,
        consensus::EvidencePool& evidencePool
    );

    static consensus::SlashingEvidenceValidationResult admit(
        const consensus::ProposerEquivocationEvidence& evidence,
        std::uint64_t currentConsensusHeight,
        std::int64_t now,
        const core::ValidatorSetHistory& validatorSetHistory,
        const std::string& chainId,
        const crypto::Hash256& genesisId,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider,
        consensus::EvidencePool& evidencePool
    );

    // The checks of admit() without storing anything. admit() records the
    // local detection time; a restored proof must keep the stored one.
    static consensus::SlashingEvidenceValidationResult verify(
        const consensus::ProposerEquivocationEvidence& evidence,
        std::uint64_t currentConsensusHeight,
        std::int64_t now,
        const core::ValidatorSetHistory& validatorSetHistory,
        const std::string& chainId,
        const crypto::Hash256& genesisId,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider
    );
};

} // namespace nodo::node

#endif
