#ifndef NODO_CONSENSUS_QUORUM_CERTIFICATE_HPP
#define NODO_CONSENSUS_QUORUM_CERTIFICATE_HPP

#include "consensus/ValidatorVoteRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::consensus {

enum class QuorumCertificateBuildStatus {
  CERTIFIED,
  INVALID_INPUT,
  INVALID_VALIDATOR_REGISTRY,
  INVALID_VOTE,
  UNREGISTERED_OR_INACTIVE_VOTER,
  DUPLICATE_VOTER,
  CONFLICTING_VOTE,
  NOT_ENOUGH_VALID_VOTES
};

std::string
quorumCertificateBuildStatusToString(QuorumCertificateBuildStatus status);

/*
 * QuorumCertificate is a compact, deterministic proof that enough registered
 * validators with verified BLS12-381 proofs of possession voted for the same
 * block, round and step. PRECOMMIT is used for finality. A proposal may carry
 * a PREVOTE certificate as proof of lock.
 *
 * Instead of carrying O(n) individual ValidatorVoteRecord objects, it carries:
 * - a canonical LSB-first signer bitmap indexing
 *   ValidatorRegistry::eligibleValidatorAddresses();
 * - the ordered per-signer vote timestamps committed under the aggregate
 *   signature (preserving authenticated BFT-time calculation);
 * - a single 96-byte compressed BLS12-381 G2 aggregate signature.
 */
class QuorumCertificate {
public:
  static constexpr std::size_t kMaxSignerBitmapBytes = 16384;

  QuorumCertificate();

  QuorumCertificate(std::uint64_t blockIndex, crypto::Hash256 blockHash,
                    crypto::Hash256 previousHash, std::uint64_t round,
                    std::uint64_t requiredVotingWeight,
                    std::uint64_t totalVotingWeight,
                    std::uint64_t signedVotingWeight,
                    crypto::Hash256 validatorSetRoot,
                    std::vector<std::uint8_t> signerBitmap,
                    std::vector<std::int64_t> voteTimestamps,
                    VoteReason voteReason,
                    std::string aggregateSignature,
                    ValidatorVoteDecision decision = ValidatorVoteDecision::PRECOMMIT);

  std::uint64_t blockIndex() const;
  const crypto::Hash256 &blockHash() const;
  const crypto::Hash256 &previousHash() const;
  std::uint64_t round() const;
  ValidatorVoteDecision decision() const;
  std::uint64_t requiredVotingWeight() const;
  std::uint64_t totalVotingWeight() const;
  std::uint64_t signedVotingWeight() const;
  const crypto::Hash256 &validatorSetRoot() const;

  std::uint64_t requiredVoteCount() const;
  std::uint64_t activeValidatorCount() const;

  const std::vector<std::uint8_t> &signerBitmap() const;
  std::string signerBitmapHex() const;
  const std::vector<std::int64_t> &voteTimestamps() const;
  const VoteReason &voteReason() const;
  const std::string &aggregateSignature() const;

  std::size_t signerCount() const;
  std::size_t voteCount() const;
  bool hasSignerAt(std::size_t validatorIndex) const;
  std::vector<std::size_t> signerIndices() const;

  std::optional<std::vector<std::string>>
  resolveSigners(const core::ValidatorRegistry &validatorRegistry) const;

  bool allVotesAtOrAfter(std::int64_t timestamp) const;

  static std::size_t bitmapByteLength(std::size_t eligibleValidatorCount);
  static bool isBitmapCanonicalForCount(
      const std::vector<std::uint8_t> &bitmap,
      std::size_t eligibleValidatorCount);

  bool isStructurallyValid() const;

  bool verify(const core::ValidatorRegistry &validatorRegistry,
              const crypto::CryptoPolicy &policy,
              const crypto::SignatureProvider &provider,
              ValidatorVoteDecision expectedDecision = ValidatorVoteDecision::PRECOMMIT,
              VoteProfile profile = VoteProfile::CURRENT) const;

  // Canonical bytes: the signer bitmap and the 96-byte aggregate are raw bytes.
  std::string encode() const;

  // Throws for anything but the canonical bytes of one structurally valid
  // certificate for the expected step. Signatures are checked by verify().
  static QuorumCertificate decode(
      std::string_view bytes,
      ValidatorVoteDecision expectedDecision = ValidatorVoteDecision::PRECOMMIT);

  // H("QC", encode()).
  crypto::Hash256 certificateHash() const;

private:
  std::uint64_t m_blockIndex;
  crypto::Hash256 m_blockHash;
  crypto::Hash256 m_previousHash;
  std::uint64_t m_round;
  std::uint64_t m_requiredVotingWeight;
  std::uint64_t m_totalVotingWeight;
  std::uint64_t m_signedVotingWeight;
  crypto::Hash256 m_validatorSetRoot;
  std::vector<std::uint8_t> m_signerBitmap;
  std::vector<std::int64_t> m_voteTimestamps;
  VoteReason m_voteReason;
  std::string m_aggregateSignature;
  ValidatorVoteDecision m_decision = ValidatorVoteDecision::PRECOMMIT;
};

class QuorumCertificateBuildResult {
public:
  QuorumCertificateBuildResult();

  static QuorumCertificateBuildResult certified(QuorumCertificate certificate);

  static QuorumCertificateBuildResult
  rejected(QuorumCertificateBuildStatus status, std::string reason);

  QuorumCertificateBuildStatus status() const;
  const std::string &reason() const;
  const QuorumCertificate &certificate() const;

  bool certified() const;

  std::string serialize() const;

private:
  QuorumCertificateBuildStatus m_status;
  std::string m_reason;
  QuorumCertificate m_certificate;
};

class QuorumCertificateBuilder {
public:
  static std::uint64_t requiredVoteCount(std::uint64_t activeValidatorCount,
                                         std::uint64_t thresholdNumerator,
                                         std::uint64_t thresholdDenominator);

  static std::uint64_t requiredVotingWeight(std::uint64_t totalVotingWeight,
                                            std::uint64_t thresholdNumerator,
                                            std::uint64_t thresholdDenominator);

  static QuorumCertificateBuildResult
  buildFromVotes(std::uint64_t blockIndex, const crypto::Hash256 &blockHash,
                 const crypto::Hash256 &previousHash, std::uint64_t round,
                 const std::vector<ValidatorVoteRecord> &candidateVotes,
                 const core::ValidatorRegistry &validatorRegistry,
                 const crypto::CryptoPolicy &policy,
                 const crypto::SignatureProvider &provider,
                 std::uint64_t thresholdNumerator = 2,
                 std::uint64_t thresholdDenominator = 3,
                 ValidatorVoteDecision decision = ValidatorVoteDecision::PRECOMMIT);
};

} // namespace nodo::consensus

#endif
