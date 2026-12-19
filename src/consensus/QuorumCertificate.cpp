#include "consensus/QuorumCertificate.hpp"
#include "consensus/QuorumThreshold.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Hex.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/SafeScalar.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::consensus {

namespace {

bool isCertificateDecision(ValidatorVoteDecision decision) {
  return decision == ValidatorVoteDecision::PREVOTE ||
         decision == ValidatorVoteDecision::PRECOMMIT;
}

serialization::ObjectKind certificateKind(ValidatorVoteDecision decision) {
  return decision == ValidatorVoteDecision::PREVOTE
             ? serialization::ObjectKind::PREVOTE_QUORUM_CERTIFICATE
             : serialization::ObjectKind::QUORUM_CERTIFICATE;
}

std::size_t popcountByte(std::uint8_t byte) {
  std::size_t count = 0;
  for (std::uint8_t value = byte; value != 0U; value &= static_cast<std::uint8_t>(value - 1U)) {
    ++count;
  }
  return count;
}

} // namespace

std::string
quorumCertificateBuildStatusToString(QuorumCertificateBuildStatus status) {
  switch (status) {
  case QuorumCertificateBuildStatus::CERTIFIED:
    return "CERTIFIED";
  case QuorumCertificateBuildStatus::INVALID_INPUT:
    return "INVALID_INPUT";
  case QuorumCertificateBuildStatus::INVALID_VALIDATOR_REGISTRY:
    return "INVALID_VALIDATOR_REGISTRY";
  case QuorumCertificateBuildStatus::INVALID_VOTE:
    return "INVALID_VOTE";
  case QuorumCertificateBuildStatus::UNREGISTERED_OR_INACTIVE_VOTER:
    return "UNREGISTERED_OR_INACTIVE_VOTER";
  case QuorumCertificateBuildStatus::DUPLICATE_VOTER:
    return "DUPLICATE_VOTER";
  case QuorumCertificateBuildStatus::CONFLICTING_VOTE:
    return "CONFLICTING_VOTE";
  case QuorumCertificateBuildStatus::NOT_ENOUGH_VALID_VOTES:
    return "NOT_ENOUGH_VALID_VOTES";
  default:
    return "INVALID_INPUT";
  }
}

QuorumCertificate::QuorumCertificate()
    : m_blockIndex(0), m_blockHash(), m_previousHash(), m_round(0),
      m_requiredVotingWeight(0), m_totalVotingWeight(0),
      m_signedVotingWeight(0), m_validatorSetRoot(),
      m_signerBitmap(), m_voteTimestamps(), m_voteReason(),
      m_aggregateSignature("") {}

QuorumCertificate::QuorumCertificate(
    std::uint64_t blockIndex, crypto::Hash256 blockHash,
    crypto::Hash256 previousHash, std::uint64_t round,
    std::uint64_t requiredVotingWeight, std::uint64_t totalVotingWeight,
    std::uint64_t signedVotingWeight, crypto::Hash256 validatorSetRoot,
    std::vector<std::uint8_t> signerBitmap,
    std::vector<std::int64_t> voteTimestamps, VoteReason voteReason,
    std::string aggregateSignature, ValidatorVoteDecision decision)
    : m_blockIndex(blockIndex), m_blockHash(blockHash),
      m_previousHash(previousHash), m_round(round),
      m_requiredVotingWeight(requiredVotingWeight),
      m_totalVotingWeight(totalVotingWeight),
      m_signedVotingWeight(signedVotingWeight),
      m_validatorSetRoot(validatorSetRoot),
      m_signerBitmap(std::move(signerBitmap)),
      m_voteTimestamps(std::move(voteTimestamps)),
      m_voteReason(std::move(voteReason)),
      m_aggregateSignature(std::move(aggregateSignature)), m_decision(decision) {}

std::uint64_t QuorumCertificate::blockIndex() const { return m_blockIndex; }

const crypto::Hash256 &QuorumCertificate::blockHash() const {
  return m_blockHash;
}

const crypto::Hash256 &QuorumCertificate::previousHash() const {
  return m_previousHash;
}

std::uint64_t QuorumCertificate::round() const { return m_round; }

ValidatorVoteDecision QuorumCertificate::decision() const { return m_decision; }

std::uint64_t QuorumCertificate::requiredVotingWeight() const {
  return m_requiredVotingWeight;
}

std::uint64_t QuorumCertificate::totalVotingWeight() const {
  return m_totalVotingWeight;
}

std::uint64_t QuorumCertificate::signedVotingWeight() const {
  return m_signedVotingWeight;
}

const crypto::Hash256 &QuorumCertificate::validatorSetRoot() const {
  return m_validatorSetRoot;
}

std::uint64_t QuorumCertificate::requiredVoteCount() const {
  return m_requiredVotingWeight;
}

std::uint64_t QuorumCertificate::activeValidatorCount() const {
  return m_totalVotingWeight;
}

const std::vector<std::uint8_t> &QuorumCertificate::signerBitmap() const {
  return m_signerBitmap;
}

std::string QuorumCertificate::signerBitmapHex() const {
  if (m_signerBitmap.empty()) {
    return "";
  }
  return crypto::hexEncode(
      reinterpret_cast<const unsigned char *>(m_signerBitmap.data()),
      m_signerBitmap.size());
}

const std::vector<std::int64_t> &QuorumCertificate::voteTimestamps() const {
  return m_voteTimestamps;
}

const VoteReason &QuorumCertificate::voteReason() const {
  return m_voteReason;
}

const std::string &QuorumCertificate::aggregateSignature() const {
  return m_aggregateSignature;
}

std::size_t QuorumCertificate::signerCount() const {
  std::size_t total = 0;
  for (const std::uint8_t byte : m_signerBitmap) {
    total += popcountByte(byte);
  }
  return total;
}

std::size_t QuorumCertificate::voteCount() const { return signerCount(); }

bool QuorumCertificate::hasSignerAt(std::size_t validatorIndex) const {
  const std::size_t byteIndex = validatorIndex / 8U;
  if (byteIndex >= m_signerBitmap.size()) {
    return false;
  }
  const std::uint8_t bitMask =
      static_cast<std::uint8_t>(1U << (validatorIndex % 8U));
  return (m_signerBitmap[byteIndex] & bitMask) != 0U;
}

std::vector<std::size_t> QuorumCertificate::signerIndices() const {
  std::vector<std::size_t> indices;
  indices.reserve(signerCount());
  for (std::size_t byteIndex = 0; byteIndex < m_signerBitmap.size();
       ++byteIndex) {
    const std::uint8_t byte = m_signerBitmap[byteIndex];
    if (byte == 0U) {
      continue;
    }
    for (std::size_t bit = 0; bit < 8U; ++bit) {
      if ((byte & static_cast<std::uint8_t>(1U << bit)) != 0U) {
        indices.push_back(byteIndex * 8U + bit);
      }
    }
  }
  return indices;
}

std::size_t
QuorumCertificate::bitmapByteLength(std::size_t eligibleValidatorCount) {
  if (eligibleValidatorCount == 0U) {
    return 0U;
  }
  return (eligibleValidatorCount + 7U) / 8U;
}

bool QuorumCertificate::isBitmapCanonicalForCount(
    const std::vector<std::uint8_t> &bitmap,
    std::size_t eligibleValidatorCount) {
  if (eligibleValidatorCount == 0U) {
    return false;
  }
  const std::size_t expectedBytes = bitmapByteLength(eligibleValidatorCount);
  if (expectedBytes == 0U || expectedBytes > kMaxSignerBitmapBytes ||
      bitmap.size() != expectedBytes) {
    return false;
  }
  const std::size_t remainder = eligibleValidatorCount % 8U;
  if (remainder != 0U) {
    const std::uint8_t unusedHighBitsMask =
        static_cast<std::uint8_t>(0xFFU << remainder);
    if ((bitmap.back() & unusedHighBitsMask) != 0U) {
      return false;
    }
  }
  return true;
}

std::optional<std::vector<std::string>> QuorumCertificate::resolveSigners(
    const core::ValidatorRegistry &validatorRegistry) const {
  if (!isStructurallyValid() || !validatorRegistry.isValid() ||
      validatorRegistry.validatorSetRoot() != m_validatorSetRoot) {
    return std::nullopt;
  }

  const std::vector<std::string> eligible =
      validatorRegistry.eligibleValidatorAddresses();
  if (!isBitmapCanonicalForCount(m_signerBitmap, eligible.size())) {
    return std::nullopt;
  }

  const std::vector<std::size_t> indices = signerIndices();
  if (indices.empty() || indices.size() != m_voteTimestamps.size()) {
    return std::nullopt;
  }

  std::vector<std::string> signers;
  signers.reserve(indices.size());
  for (const std::size_t validatorIndex : indices) {
    if (validatorIndex >= eligible.size()) {
      return std::nullopt;
    }
    signers.push_back(eligible[validatorIndex]);
  }
  return signers;
}

bool QuorumCertificate::allVotesAtOrAfter(std::int64_t timestamp) const {
  if (m_voteTimestamps.empty()) {
    return false;
  }
  return std::all_of(
      m_voteTimestamps.begin(), m_voteTimestamps.end(),
      [timestamp](std::int64_t voteTime) { return voteTime >= timestamp; });
}

bool QuorumCertificate::isStructurallyValid() const {
  if (!isCertificateDecision(m_decision) || m_blockIndex == 0 || m_round == 0 || m_requiredVotingWeight == 0 ||
      m_totalVotingWeight == 0 || m_signedVotingWeight == 0) {
    return false;
  }

  if (m_blockHash.isZero() || m_previousHash.isZero() ||
      m_validatorSetRoot.isZero()) {
    return false;
  }

  if (m_requiredVotingWeight > m_totalVotingWeight ||
      m_signedVotingWeight > m_totalVotingWeight ||
      m_signedVotingWeight < m_requiredVotingWeight) {
    return false;
  }

  if (m_requiredVotingWeight !=
      QuorumThreshold::requiredWeight(m_totalVotingWeight)) {
    return false;
  }

  if (m_signerBitmap.empty() || m_signerBitmap.size() > kMaxSignerBitmapBytes) {
    return false;
  }

  const std::size_t count = signerCount();
  if (count == 0U || m_voteTimestamps.size() != count) {
    return false;
  }

  for (const std::int64_t voteTimestamp : m_voteTimestamps) {
    if (voteTimestamp <= 0) {
      return false;
    }
  }

  if (!utils::isSafeDelimitedText(m_voteReason.wire(), std::string::npos,
                                  ";{}[]\n\r\t")) {
    return false;
  }

  if (!crypto::Bls12381SignatureProvider::isValidSignatureMaterial(
          m_aggregateSignature)) {
    return false;
  }

  return true;
}

bool QuorumCertificate::verify(const core::ValidatorRegistry &validatorRegistry,
                               const crypto::CryptoPolicy &policy,
                               const crypto::SignatureProvider &provider,
                               ValidatorVoteDecision expectedDecision,
                               VoteProfile profile) const {
  if (m_decision != expectedDecision ||
      (profile != VoteProfile::HISTORICAL && !m_voteReason.matches(m_decision, false)) ||
      !isStructurallyValid()) {
    return false;
  }

  if (!validatorRegistry.isValid()) {
    return false;
  }

  if (!policy.isAlgorithmAllowed(crypto::CryptoAlgorithm::BLS12_381,
                                 crypto::SecurityContext::VALIDATOR_OPERATION)) {
    return false;
  }

  if (provider.algorithm() != crypto::CryptoAlgorithm::BLS12_381 ||
      !provider.supportsAggregateSignatures()) {
    return false;
  }

  if (validatorRegistry.totalConsensusWeight() != m_totalVotingWeight) {
    return false;
  }

  if (m_requiredVotingWeight !=
      QuorumThreshold::requiredWeight(m_totalVotingWeight)) {
    return false;
  }

  if (validatorRegistry.validatorSetRoot() != m_validatorSetRoot) {
    return false;
  }

  const std::vector<std::string> eligible =
      validatorRegistry.eligibleValidatorAddresses();
  if (!isBitmapCanonicalForCount(m_signerBitmap, eligible.size())) {
    return false;
  }

  const std::vector<std::size_t> indices = signerIndices();
  if (indices.empty() || indices.size() != m_voteTimestamps.size()) {
    return false;
  }

  std::uint64_t signedWeight = 0;
  std::vector<std::string> messages;
  std::vector<crypto::VerifiedBlsPublicKey> verifiedSigners;
  messages.reserve(indices.size());
  verifiedSigners.reserve(indices.size());

  try {
    for (std::size_t position = 0; position < indices.size(); ++position) {
      const std::size_t validatorIndex = indices[position];
      if (validatorIndex >= eligible.size()) {
        return false;
      }

      const std::string &validatorAddress = eligible[validatorIndex];
      const core::ValidatorRegistryEntry *entry =
          validatorRegistry.entryForAddress(validatorAddress);
      if (entry == nullptr || !entry->eligibleForConsensus() ||
          !entry->isValid()) {
        return false;
      }

      const auto &verifiedKey = entry->registrationRecord().verifiedBlsKey();
      if (!verifiedKey.has_value()) {
        return false;
      }

      if (!validatorRegistry.verifyValidatorIdentity(validatorAddress,
                                                     verifiedKey->publicKey())) {
        return false;
      }

      const std::uint64_t voterWeight = entry->consensusWeight();
      if (voterWeight == 0 ||
          std::numeric_limits<std::uint64_t>::max() - signedWeight <
              voterWeight) {
        return false;
      }
      signedWeight += voterWeight;

      messages.push_back(ValidatorVoteRecord::buildAggregateSigningPayload(
          m_blockIndex, m_blockHash, m_previousHash, m_round,
          m_decision, m_voteReason,
          m_voteTimestamps[position]));
      verifiedSigners.push_back(*verifiedKey);
    }
  } catch (const std::exception &) {
    return false;
  }

  if (signedWeight != m_signedVotingWeight ||
      signedWeight < m_requiredVotingWeight) {
    return false;
  }

  return provider
      .verifyAggregateVerified(messages, verifiedSigners, m_aggregateSignature,
                               crypto::SigningDomain::VALIDATOR_VOTE)
      .success();
}

std::string QuorumCertificate::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(certificateKind(m_decision));
  writer.writeUInt64(m_blockIndex);
  writer.writeHash(m_blockHash);
  writer.writeHash(m_previousHash);
  writer.writeUInt64(m_round);
  writer.writeUInt64(m_requiredVotingWeight);
  writer.writeUInt64(m_totalVotingWeight);
  writer.writeUInt64(m_signedVotingWeight);
  writer.writeHash(m_validatorSetRoot);
  writer.writeBytes(m_signerBitmap);
  writer.writeUInt32(static_cast<std::uint32_t>(m_voteTimestamps.size()));
  for (const std::int64_t timestamp : m_voteTimestamps) {
    writer.writeInt64(timestamp);
  }
  writer.writeString(m_voteReason.wire());
  serialization::writeHexBytes(writer, m_aggregateSignature);
  return writer.byteString();
}

QuorumCertificate QuorumCertificate::decode(std::string_view bytes,
                                             ValidatorVoteDecision expectedDecision) {
  // The largest bitmap addresses 131072 signers, each with one timestamp.
  serialization::CanonicalReader reader = serialization::openObject(
      certificateKind(expectedDecision), bytes, 2U * 1024U * 1024U);
  const std::uint64_t blockIndex = reader.readUInt64();
  const crypto::Hash256 blockHash = reader.readHash();
  const crypto::Hash256 previousHash = reader.readHash();
  const std::uint64_t round = reader.readUInt64();
  const std::uint64_t requiredVotingWeight = reader.readUInt64();
  const std::uint64_t totalVotingWeight = reader.readUInt64();
  const std::uint64_t signedVotingWeight = reader.readUInt64();
  const crypto::Hash256 validatorSetRoot = reader.readHash();
  std::vector<std::uint8_t> signerBitmap = reader.readBytes();
  const std::uint32_t timestampCount = reader.readCount(sizeof(std::int64_t));
  std::vector<std::int64_t> voteTimestamps;
  voteTimestamps.reserve(timestampCount);
  for (std::uint32_t index = 0; index < timestampCount; ++index) {
    voteTimestamps.push_back(reader.readInt64());
  }
  VoteReason voteReason = VoteReason::fromWire(reader.readString());
  std::string aggregateSignature = serialization::readHexBytes(
      reader, 96);
  reader.requireFullyConsumed();

  QuorumCertificate certificate(
      blockIndex, blockHash, previousHash, round, requiredVotingWeight,
      totalVotingWeight, signedVotingWeight, validatorSetRoot,
      std::move(signerBitmap), std::move(voteTimestamps),
      std::move(voteReason), std::move(aggregateSignature), expectedDecision);
  if (!certificate.isStructurallyValid()) {
    throw std::invalid_argument(
        "Encoded QuorumCertificate is structurally invalid.");
  }
  return certificate;
}

crypto::Hash256 QuorumCertificate::certificateHash() const {
  return crypto::taggedHash("QC", encode());
}

QuorumCertificateBuildResult::QuorumCertificateBuildResult()
    : m_status(QuorumCertificateBuildStatus::INVALID_INPUT),
      m_reason("Uninitialized quorum certificate build result."),
      m_certificate() {}

QuorumCertificateBuildResult
QuorumCertificateBuildResult::certified(QuorumCertificate certificate) {
  QuorumCertificateBuildResult result;
  result.m_status = QuorumCertificateBuildStatus::CERTIFIED;
  result.m_reason = "";
  result.m_certificate = std::move(certificate);
  return result;
}

QuorumCertificateBuildResult
QuorumCertificateBuildResult::rejected(QuorumCertificateBuildStatus status,
                                       std::string reason) {
  QuorumCertificateBuildResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

QuorumCertificateBuildStatus QuorumCertificateBuildResult::status() const {
  return m_status;
}

const std::string &QuorumCertificateBuildResult::reason() const {
  return m_reason;
}

const QuorumCertificate &QuorumCertificateBuildResult::certificate() const {
  return m_certificate;
}

bool QuorumCertificateBuildResult::certified() const {
  return m_status == QuorumCertificateBuildStatus::CERTIFIED;
}

std::string QuorumCertificateBuildResult::serialize() const {
  std::ostringstream oss;

  oss << "QuorumCertificateBuildResult{"
      << "status=" << quorumCertificateBuildStatusToString(m_status)
      << ";reason=" << m_reason << ";certificate="
      << (m_certificate.isStructurallyValid()
              ? m_certificate.certificateHash().toHex()
              : "NONE")
      << "}";

  return oss.str();
}

std::uint64_t QuorumCertificateBuilder::requiredVoteCount(
    std::uint64_t activeValidatorCount, std::uint64_t thresholdNumerator,
    std::uint64_t thresholdDenominator) {
  return requiredVotingWeight(activeValidatorCount, thresholdNumerator,
                              thresholdDenominator);
}

std::uint64_t QuorumCertificateBuilder::requiredVotingWeight(
    std::uint64_t totalVotingWeight, std::uint64_t thresholdNumerator,
    std::uint64_t thresholdDenominator) {
  if (!QuorumThreshold::isCanonicalFraction(thresholdNumerator,
                                            thresholdDenominator) ||
      totalVotingWeight == 0) {
    throw std::invalid_argument("Invalid quorum threshold parameters.");
  }
  return QuorumThreshold::requiredWeight(totalVotingWeight);
}

QuorumCertificateBuildResult QuorumCertificateBuilder::buildFromVotes(
    std::uint64_t blockIndex, const crypto::Hash256 &blockHash,
    const crypto::Hash256 &previousHash, std::uint64_t round,
    const std::vector<ValidatorVoteRecord> &candidateVotes,
    const core::ValidatorRegistry &validatorRegistry,
    const crypto::CryptoPolicy &policy,
    const crypto::SignatureProvider &provider, std::uint64_t thresholdNumerator,
    std::uint64_t thresholdDenominator, ValidatorVoteDecision decision) {
  if (!isCertificateDecision(decision) || blockIndex == 0 || round == 0 || blockHash.isZero() ||
      previousHash.isZero() || candidateVotes.empty()) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_INPUT,
        "Invalid quorum certificate input.");
  }

  if (!policy.isAlgorithmAllowed(crypto::CryptoAlgorithm::BLS12_381,
                                 crypto::SecurityContext::VALIDATOR_OPERATION) ||
      provider.algorithm() != crypto::CryptoAlgorithm::BLS12_381 ||
      !provider.supportsAggregateSignatures()) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_INPUT,
        "Quorum certificate aggregation requires a BLS12-381 aggregate provider.");
  }

  if (!validatorRegistry.isValid() ||
      validatorRegistry.totalConsensusWeight() == 0) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_VALIDATOR_REGISTRY,
        "Validator registry is invalid or has no weighted consensus validators.");
  }

  const std::vector<std::string> eligible =
      validatorRegistry.eligibleValidatorAddresses();
  if (eligible.empty() ||
      QuorumCertificate::bitmapByteLength(eligible.size()) >
          QuorumCertificate::kMaxSignerBitmapBytes) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_VALIDATOR_REGISTRY,
        "Validator registry has no representable eligible validator set.");
  }

  std::map<std::string, std::size_t> indexByAddress;
  for (std::size_t index = 0; index < eligible.size(); ++index) {
    indexByAddress.emplace(eligible[index], index);
  }

  const std::uint64_t totalVotingWeight =
      validatorRegistry.totalConsensusWeight();
  std::uint64_t requiredWeight = 0;

  try {
    requiredWeight = requiredVotingWeight(totalVotingWeight, thresholdNumerator,
                                          thresholdDenominator);
  } catch (const std::exception &error) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_INPUT, error.what());
  }

  struct AcceptedSigner {
    crypto::Signature signature;
    crypto::VerifiedBlsPublicKey verifiedKey;
    std::int64_t createdAt;
  };

  std::map<std::size_t, AcceptedSigner> acceptedByIndex;
  std::uint64_t signedWeight = 0;
  std::optional<VoteReason> commonReason;

  for (const auto &vote : candidateVotes) {
    if (!vote.verify(policy, provider)) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::INVALID_VOTE,
          "Invalid vote signature or structure.");
    }

    if (!vote.matchesBlock(blockIndex, blockHash, round) ||
        vote.previousHash() != previousHash) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::CONFLICTING_VOTE,
          "Vote targets a different block or round.");
    }

    if (vote.decision() != decision) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::CONFLICTING_VOTE,
          decision == ValidatorVoteDecision::PRECOMMIT
              ? "Only PRECOMMIT votes can build a finality quorum certificate."
              : "Only PREVOTE votes can build a proof-of-lock certificate.");
    }

    if (!commonReason.has_value()) {
      commonReason = vote.reason();
    } else if (*commonReason != vote.reason()) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::CONFLICTING_VOTE,
          "Vote reason conflicts with quorum certificate votes.");
    }

    if (!validatorRegistry.verifyValidatorIdentity(vote.validatorAddress(),
                                                   vote.validatorPublicKey())) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::UNREGISTERED_OR_INACTIVE_VOTER,
          "Vote signer is not an active registered validator.");
    }

    const auto indexIt = indexByAddress.find(vote.validatorAddress());
    if (indexIt == indexByAddress.end()) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::UNREGISTERED_OR_INACTIVE_VOTER,
          "Vote signer has no consensus voting weight.");
    }

    const core::ValidatorRegistryEntry *entry =
        validatorRegistry.entryForAddress(vote.validatorAddress());
    if (entry == nullptr || !entry->eligibleForConsensus() ||
        !entry->registrationRecord().verifiedBlsKey().has_value()) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::UNREGISTERED_OR_INACTIVE_VOTER,
          "Vote signer lacks a verified BLS proof of possession.");
    }

    const auto &bundleSigs = vote.signatureBundle().signatures();
    if (bundleSigs.size() != 1U ||
        bundleSigs.front().algorithm() != crypto::CryptoAlgorithm::BLS12_381 ||
        bundleSigs.front().domain() != crypto::SigningDomain::VALIDATOR_VOTE) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::INVALID_VOTE,
          "Vote signature bundle is not a single BLS12-381 validator vote signature.");
    }

    const std::size_t validatorIndex = indexIt->second;
    if (acceptedByIndex.find(validatorIndex) != acceptedByIndex.end()) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::DUPLICATE_VOTER,
          "Duplicate validator vote rejected.");
    }

    const std::uint64_t voterWeight = entry->consensusWeight();
    if (voterWeight == 0) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::UNREGISTERED_OR_INACTIVE_VOTER,
          "Vote signer has no consensus voting weight.");
    }

    if (std::numeric_limits<std::uint64_t>::max() - signedWeight < voterWeight) {
      return QuorumCertificateBuildResult::rejected(
          QuorumCertificateBuildStatus::INVALID_INPUT,
          "Signed voting weight overflow.");
    }

    signedWeight += voterWeight;
    acceptedByIndex.emplace(
        validatorIndex,
        AcceptedSigner{bundleSigs.front(),
                       *entry->registrationRecord().verifiedBlsKey(),
                       vote.createdAt()});
  }

  if (signedWeight < requiredWeight) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::NOT_ENOUGH_VALID_VOTES,
        "Not enough signed validator weight to certify block.");
  }

  std::vector<std::uint8_t> signerBitmap(
      QuorumCertificate::bitmapByteLength(eligible.size()), 0U);
  std::vector<std::int64_t> voteTimestamps;
  std::vector<crypto::Signature> orderedSignatures;
  std::vector<crypto::VerifiedBlsPublicKey> orderedVerifiedSigners;
  voteTimestamps.reserve(acceptedByIndex.size());
  orderedSignatures.reserve(acceptedByIndex.size());
  orderedVerifiedSigners.reserve(acceptedByIndex.size());

  // Verification pairs each timestamp with the next set bit. Iterate by
  // validator index here even when votes arrived in a different order.
  for (const auto &[validatorIndex, accepted] : acceptedByIndex) {
    signerBitmap[validatorIndex / 8U] |=
        static_cast<std::uint8_t>(1U << (validatorIndex % 8U));
    voteTimestamps.push_back(accepted.createdAt);
    orderedSignatures.push_back(accepted.signature);
    orderedVerifiedSigners.push_back(accepted.verifiedKey);
  }

  std::string aggregateSignature;
  try {
    aggregateSignature = provider.aggregateVoteSignaturesVerified(
        orderedSignatures, orderedVerifiedSigners);
  } catch (const std::exception &error) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_VOTE, error.what());
  }

  QuorumCertificate certificate(
      blockIndex, blockHash, previousHash, round, requiredWeight,
      totalVotingWeight, signedWeight, validatorRegistry.validatorSetRoot(),
      std::move(signerBitmap), std::move(voteTimestamps),
      commonReason.value(), std::move(aggregateSignature), decision);

  if (!certificate.verify(validatorRegistry, policy, provider, decision)) {
    return QuorumCertificateBuildResult::rejected(
        QuorumCertificateBuildStatus::INVALID_VOTE,
        "Built quorum certificate failed verification.");
  }

  return QuorumCertificateBuildResult::certified(std::move(certificate));
}

} // namespace nodo::consensus
