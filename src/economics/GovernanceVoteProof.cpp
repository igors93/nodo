#include "economics/GovernanceVoteProof.hpp"
#include "serialization/CanonicalWriter.hpp"

namespace nodo::economics {

crypto::Hash256 GovernanceVoteProof::build(
    const crypto::Hash256& proposalId,
    const std::string& voterId,
    GovernanceVoteChoice choice,
    utils::Amount votingPower,
    std::uint64_t castAtBlock,
    const std::string& policyVersion
) {
    serialization::CanonicalWriter writer;
    writer.writeHash(proposalId);
    writer.writeString(voterId);
    writer.writeUInt8(static_cast<std::uint8_t>(choice));
    writer.writeInt64(votingPower.rawUnits());
    writer.writeUInt64(castAtBlock);
    writer.writeString(policyVersion);
    return crypto::taggedHash("GOVERNANCE/VOTE-PROOF", writer.bytes());
}

crypto::Hash256 GovernanceVoteProof::buildFromRecord(
    const GovernanceVoteRecord& record
) {
    return build(
        record.governanceProposalId(),
        record.voterId(),
        record.voteChoice(),
        record.votingPower(),
        record.castAtBlock(),
        record.policyVersion()
    );
}

crypto::Hash256 GovernanceVoteProof::build(const GovernanceVoteRecord& record) {
    return buildFromRecord(record);
}

bool GovernanceVoteProof::verify(const GovernanceVoteRecord& record) {
    return record.voteProof() == buildFromRecord(record);
}

} // namespace nodo::economics
