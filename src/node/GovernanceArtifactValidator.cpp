#include "node/GovernanceArtifactValidator.hpp"

#include "node/FinalizedTreasurySection.hpp"
#include "node/Governance.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/TreasuryExecutionEvidenceBuilder.hpp"

#include <exception>
#include <vector>

namespace nodo::node {

ArtifactValidationResult GovernanceArtifactValidator::validate(
    FinalizedArtifactValidationContext& context,
    const FinalizedBlockArtifact& artifact
) {
    const std::string prefix =
        context.rejectionPrefix();

    try {
        const core::Block& block =
            artifact.block();

        const GovernancePolicySnapshot expectedGovernancePolicy =
            Governance::buildPolicySnapshot(block.index());

        if (!Governance::samePolicy(expectedGovernancePolicy, artifact.governancePolicySnapshot())) {
            return ArtifactValidationResult::rejected(
                prefix + "Persisted governance policy does not match protocol policy."
            );
        }

        const std::vector<GovernanceActionGuard> expectedGovernanceGuards =
            Governance::buildActionGuards(expectedGovernancePolicy);

        if (!Governance::sameActionGuards(expectedGovernanceGuards, artifact.governanceActionGuards())) {
            return ArtifactValidationResult::rejected(
                prefix + "Persisted governance guards do not match protocol policy."
            );
        }

        const ProtocolReplayState previous =
            ProtocolStateTransition::replayStateFromRuntime(
                context.runtime(), context.minimumFeeRawUnits()
            );
        const ProtocolReplayState replayed =
            ProtocolStateTransition::replayBlock(
                context.genesisConfig(), previous, block,
                context.minimumFeeRawUnits(), block.timestamp()
            );
        const GovernanceSummary expectedGovernanceSummary =
            Governance::buildSummary(
                block.index(),
                expectedGovernanceGuards,
                static_cast<std::uint64_t>(replayed.execution.governance.activeProposalCount()),
                static_cast<std::uint64_t>(replayed.execution.governance.approvedProposalCount()),
                static_cast<std::uint64_t>(replayed.execution.governance.executableProposalCount(block.index() + 1)),
                static_cast<std::uint64_t>(replayed.execution.governance.executedProposalCount()),
                replayed.execution.governance.digest()
            );

        if (!Governance::sameSummary(expectedGovernanceSummary, artifact.governanceSummary())) {
            return ArtifactValidationResult::rejected(
                prefix + "Persisted governance summary does not match governance guards."
            );
        }

        // Internal agreement between the proposal, spend and lifecycle fields
        // is insufficient. Rebuild exactly what this block executed, using the
        // proposal's original profile for historical replay.
        const FinalizedTreasurySection expectedTreasury(
            TreasuryExecutionEvidenceBuilder::buildForNewlyExecuted(
                TreasuryExecutionEvidenceBuilder::snapshotStatuses(previous.execution.governance),
                replayed.execution.governance, context.genesisConfig().networkParameters()
            )
        );
        if (!expectedTreasury.isValid() ||
            expectedTreasury.encode() != artifact.treasurySection().encode()) {
            return ArtifactValidationResult::rejected(
                prefix + "Persisted treasury execution evidence differs from governance replay."
            );
        }
    } catch (const std::exception& error) {
        return ArtifactValidationResult::rejected(
            prefix + error.what()
        );
    }

    return ArtifactValidationResult::acceptedResult();
}

} // namespace nodo::node
