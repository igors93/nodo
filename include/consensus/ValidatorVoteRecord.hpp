#ifndef NODO_CONSENSUS_VALIDATOR_VOTE_RECORD_HPP
#define NODO_CONSENSUS_VALIDATOR_VOTE_RECORD_HPP

#include "crypto/CryptoPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/PrivateKey.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::consensus {

/*
 * ValidatorVoteDecision is the explicit consensus decision carried by a vote.
 *
 * UNKNOWN is intentionally invalid for accepted votes. It exists only so default
 * constructed objects cannot accidentally become valid.
 */
enum class ValidatorVoteDecision {
    UNKNOWN,
    REJECT,
    PREVOTE,
    PRECOMMIT
};

std::string validatorVoteDecisionToString(
    ValidatorVoteDecision decision
);

/*
 * The block a vote refers to: a 32-byte block ID, or std::nullopt for a nil
 * vote (protocol v1 `block_id:optional<hash>`). The development text formats
 * render the absent value as "nil"; that token is never a hash.
 */
using VoteBlockHash = std::optional<crypto::Hash256>;

std::string voteBlockHashToText(const VoteBlockHash& hash);

// "nil" -> std::nullopt; a canonical hash -> that hash; anything else throws
// std::invalid_argument naming fieldName.
VoteBlockHash voteBlockHashFromText(
    const std::string& text,
    const std::string& fieldName
);

/*
 * ValidatorVoteRecord is the first consensus vote primitive in Nodo.
 *
 * Security principle:
 * A vote must commit to the exact block height, block hash, previous hash,
 * consensus round, validator identity and timestamp. The signature is verified
 * over a deterministic payload built from those fields.
 */
class ValidatorVoteRecord {
public:
    ValidatorVoteRecord();

    ValidatorVoteRecord(
        std::string validatorAddress,
        crypto::PublicKey validatorPublicKey,
        std::uint64_t blockIndex,
        VoteBlockHash blockHash,
        VoteBlockHash previousHash,
        std::uint64_t round,
        ValidatorVoteDecision decision,
        std::string reasonHash,
        std::int64_t createdAt,
        crypto::SignatureBundle signatureBundle
    );

    const std::string& validatorAddress() const;
    const crypto::PublicKey& validatorPublicKey() const;
    std::uint64_t blockIndex() const;
    const VoteBlockHash& blockHash() const;
    const VoteBlockHash& previousHash() const;
    bool isNil() const;
    std::uint64_t round() const;
    ValidatorVoteDecision decision() const;
    const std::string& reasonHash() const;
    std::int64_t createdAt() const;
    const crypto::SignatureBundle& signatureBundle() const;

    // H("VOTE", encode()).
    crypto::Hash256 deterministicId() const;
    std::string signingPayload() const;

    bool matchesBlock(
        std::uint64_t blockIndex,
        const crypto::Hash256& blockHash,
        std::uint64_t round
    ) const;

    // Every check that needs no policy: field ranges, the address derived from
    // the key, and signatures made by that key under the vote domain.
    bool hasValidContent() const;

    bool isStructurallyValid(
        const crypto::CryptoPolicy& policy
    ) const;

    bool verify(
        const crypto::CryptoPolicy& policy,
        const crypto::SignatureProvider& provider
    ) const;

    // Canonical bytes of the vote, its signer and its signature.
    std::string encode() const;

    static std::string buildAggregateSigningPayload(
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        const VoteBlockHash& previousHash,
        std::uint64_t round,
        ValidatorVoteDecision decision,
        const std::string& reasonHash,
        std::int64_t createdAt
    );

    static std::string buildSigningPayload(
        const std::string& validatorAddress,
        const crypto::PublicKey& validatorPublicKey,
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        const VoteBlockHash& previousHash,
        std::uint64_t round,
        ValidatorVoteDecision decision,
        const std::string& reasonHash,
        std::int64_t createdAt
    );

    static ValidatorVoteRecord createVote(
        const std::string& validatorAddress,
        const crypto::PublicKey& validatorPublicKey,
        const crypto::PrivateKey& validatorPrivateKey,
        std::uint64_t blockIndex,
        const VoteBlockHash& blockHash,
        const VoteBlockHash& previousHash,
        std::uint64_t round,
        ValidatorVoteDecision decision,
        const std::string& reasonHash,
        std::int64_t createdAt,
        const crypto::SignatureProvider& provider
    );

    // Throws for anything but the canonical bytes of one vote whose address
    // derives from its key. Signatures are checked by verify().
    static ValidatorVoteRecord decode(std::string_view bytes);

private:
    std::string m_validatorAddress;
    crypto::PublicKey m_validatorPublicKey;
    std::uint64_t m_blockIndex;
    VoteBlockHash m_blockHash;
    VoteBlockHash m_previousHash;
    std::uint64_t m_round;
    ValidatorVoteDecision m_decision;
    std::string m_reasonHash;
    std::int64_t m_createdAt;
    crypto::SignatureBundle m_signatureBundle;
};

} // namespace nodo::consensus

#endif
