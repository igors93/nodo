#ifndef NODO_CONSENSUS_VOTE_POOL_HPP
#define NODO_CONSENSUS_VOTE_POOL_HPP

#include "consensus/QuorumCertificate.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace nodo::consensus {

enum class VotePoolStatus {
    ACCEPTED,
    DUPLICATE,
    CONFLICTING_VOTE,
    INVALID_VOTE
};

std::string votePoolStatusToString(VotePoolStatus status);

class VotePoolResult {
public:
    VotePoolResult();
    VotePoolResult(VotePoolStatus status, std::string reason);

    VotePoolStatus status() const;
    const std::string& reason() const;
    bool accepted() const;
    bool duplicate() const;
    bool conflicting() const;
    bool success() const;

private:
    VotePoolStatus m_status;
    std::string m_reason;
};

class VotePoolBlockKey {
public:
    VotePoolBlockKey();
    // blockHash is std::nullopt for nil votes, which are pooled per round
    // like votes for a block.
    VotePoolBlockKey(std::uint64_t blockIndex, VoteBlockHash blockHash, std::uint64_t round);

    std::uint64_t blockIndex() const;
    const VoteBlockHash& blockHash() const;
    std::uint64_t round() const;

    bool isValid() const;
    std::string serialize() const;
    bool operator<(const VotePoolBlockKey& other) const;

private:
    std::uint64_t m_blockIndex;
    VoteBlockHash m_blockHash;
    std::uint64_t m_round;
};

class VotePoolQuorumProgress {
public:
    VotePoolQuorumProgress();

    VotePoolQuorumProgress(
        std::uint64_t blockIndex,
        VoteBlockHash blockHash,
        std::uint64_t round,
        std::uint64_t acceptedVotingWeight,
        std::uint64_t requiredVotingWeight,
        std::uint64_t totalVotingWeight
    );

    std::uint64_t blockIndex() const;
    const VoteBlockHash& blockHash() const;
    std::uint64_t round() const;
    std::uint64_t acceptedVotingWeight() const;
    std::uint64_t requiredVotingWeight() const;
    std::uint64_t totalVotingWeight() const;
    std::uint64_t acceptedVoteCount() const;
    std::uint64_t requiredVoteCount() const;
    std::uint64_t activeValidatorCount() const;

    bool isValid() const;
    bool canCertify() const;
    std::string serialize() const;

private:
    std::uint64_t m_blockIndex;
    VoteBlockHash m_blockHash;
    std::uint64_t m_round;
    std::uint64_t m_acceptedVotingWeight;
    std::uint64_t m_requiredVotingWeight;
    std::uint64_t m_totalVotingWeight;
};

class VotePool {
public:
    VotePool();

    VotePoolResult submitVote(
        const ValidatorVoteRecord& vote,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider
    );

    std::vector<ValidatorVoteRecord> votesForBlock(
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        std::uint64_t round
    ) const;

    // Every pooled vote of one step in one round, whatever its target. The
    // pool keeps one vote per validator and step, so each signer appears
    // at most once. Signatures are not checked here.
    std::vector<ValidatorVoteRecord> votesForRound(
        std::uint64_t blockIndex,
        std::uint64_t round,
        ValidatorVoteDecision decision
    ) const;

    std::size_t voteCountForBlock(
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        std::uint64_t round
    ) const;

    VotePoolQuorumProgress quorumProgressForBlock(
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        std::uint64_t round,
        const core::ValidatorRegistry& validatorRegistry,
        std::uint64_t thresholdNumerator,
        std::uint64_t thresholdDenominator
    ) const;

    bool hasConflictingVote(
        const std::string& validatorAddress,
        std::uint64_t blockIndex,
        std::uint64_t round
    ) const;

    const std::vector<ValidatorVoteRecord>& conflictingVotes() const;

    const ValidatorVoteRecord* firstVoteForValidator(
        const std::string& validatorAddress,
        std::uint64_t blockIndex,
        std::uint64_t round,
        ValidatorVoteDecision decision
    ) const;

    const ValidatorVoteRecord* existingVoteConflictingWith(
        const ValidatorVoteRecord& vote
    ) const;

    std::size_t totalVoteCount() const;
    std::string serialize() const;
    void prune(std::uint64_t currentHeight);

private:
    std::map<VotePoolBlockKey, std::vector<ValidatorVoteRecord>> m_votesByBlock;
    using SigningSlot = std::tuple<std::string, std::uint64_t, std::uint64_t,
                                   ValidatorVoteDecision>;
    std::map<SigningSlot, ValidatorVoteRecord> m_voteByValidatorHeightRound;
    std::set<crypto::Hash256> m_voteIds;
    std::vector<ValidatorVoteRecord> m_conflictingVotes;
    std::map<SigningSlot, std::size_t> m_conflictingVoteCounts;

    static constexpr std::size_t kMaxConflictingVotesPerKey = 10;

    static SigningSlot validatorHeightRoundKey(const ValidatorVoteRecord& vote);
    static bool sameVoteDecision(const ValidatorVoteRecord& left, const ValidatorVoteRecord& right);
    static bool isMinimallyValidVote(
        const ValidatorVoteRecord& vote,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider
    );
};

class QuorumAssembly {
public:
    static QuorumCertificateBuildResult tryBuildCertificate(
        const VotePool& votePool,
        std::uint64_t blockIndex,
        const crypto::Hash256& blockHash,
        const crypto::Hash256& previousHash,
        std::uint64_t round,
        const core::ValidatorRegistry& validatorRegistry,
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider,
        std::uint64_t thresholdNumerator,
        std::uint64_t thresholdDenominator
    );
};

} // namespace nodo::consensus

#endif
