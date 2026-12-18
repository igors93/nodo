#include "utils/SafeScalar.hpp"
#include "consensus/SlashingEvidence.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::consensus {

namespace {

bool isSafeScalar(const std::string& value, std::size_t maxSize = 512) {
  return utils::isSafeDelimitedText(value, maxSize, "{}[]\n\r\t");
}

bool sameValidatorHeightRound(const ValidatorVoteRecord& left, const ValidatorVoteRecord& right) {
    return !left.validatorAddress().empty() &&
           left.validatorAddress() == right.validatorAddress() &&
           left.blockIndex() == right.blockIndex() &&
           left.round() == right.round();
}

bool sameVoteTarget(const ValidatorVoteRecord& left, const ValidatorVoteRecord& right) {
    return left.blockHash() == right.blockHash() &&
           left.previousHash() == right.previousHash() &&
           left.decision() == right.decision() &&
           left.reasonHash() == right.reasonHash();
}

bool isSafeProposalBlob(const std::string& value) {
    return !value.empty() &&
           value.size() <= core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES;
}

} // namespace

std::string slashingEvidenceTypeToString(SlashingEvidenceType type) {
    switch (type) {
        case SlashingEvidenceType::DOUBLE_VOTE:
            return "DOUBLE_VOTE";
        case SlashingEvidenceType::INVALID_SIGNATURE:
            return "INVALID_SIGNATURE";
        case SlashingEvidenceType::EQUIVOCATION:
            return "EQUIVOCATION";
        case SlashingEvidenceType::UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

SlashingEvidenceType slashingEvidenceTypeFromString(const std::string& value) {
    if (value == "DOUBLE_VOTE") {
        return SlashingEvidenceType::DOUBLE_VOTE;
    }

    if (value == "INVALID_SIGNATURE") {
        return SlashingEvidenceType::INVALID_SIGNATURE;
    }

    if (value == "EQUIVOCATION") {
        return SlashingEvidenceType::EQUIVOCATION;
    }

    return SlashingEvidenceType::UNKNOWN;
}

std::string slashingEvidenceSeverityToString(SlashingEvidenceSeverity severity) {
    switch (severity) {
        case SlashingEvidenceSeverity::WARNING:
            return "WARNING";
        case SlashingEvidenceSeverity::SLASHABLE:
            return "SLASHABLE";
        case SlashingEvidenceSeverity::UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

SlashingEvidenceSeverity slashingEvidenceSeverityFromString(const std::string& value) {
    if (value == "WARNING") {
        return SlashingEvidenceSeverity::WARNING;
    }

    if (value == "SLASHABLE") {
        return SlashingEvidenceSeverity::SLASHABLE;
    }

    return SlashingEvidenceSeverity::UNKNOWN;
}

std::string slashingEvidenceValidationStatusToString(
    SlashingEvidenceValidationStatus status
) {
    switch (status) {
        case SlashingEvidenceValidationStatus::ACCEPTED:
            return "ACCEPTED";
        case SlashingEvidenceValidationStatus::DUPLICATE:
            return "DUPLICATE";
        case SlashingEvidenceValidationStatus::REJECTED:
        default:
            return "REJECTED";
    }
}

SlashingEvidenceRecord::SlashingEvidenceRecord()
    : m_evidenceId(),
      m_type(SlashingEvidenceType::UNKNOWN),
      m_validatorAddress(),
      m_payloadHash(),
      m_severity(SlashingEvidenceSeverity::UNKNOWN),
      m_createdAt(0) {}

SlashingEvidenceRecord::SlashingEvidenceRecord(
    crypto::Hash256 evidenceId,
    SlashingEvidenceType type,
    std::string validatorAddress,
    crypto::Hash256 payloadHash,
    SlashingEvidenceSeverity severity,
    std::int64_t createdAt
) : m_evidenceId(evidenceId),
    m_type(type),
    m_validatorAddress(std::move(validatorAddress)),
    m_payloadHash(payloadHash),
    m_severity(severity),
    m_createdAt(createdAt) {}

const crypto::Hash256& SlashingEvidenceRecord::evidenceId() const {
    return m_evidenceId;
}

SlashingEvidenceType SlashingEvidenceRecord::type() const {
    return m_type;
}

const std::string& SlashingEvidenceRecord::validatorAddress() const {
    return m_validatorAddress;
}

const crypto::Hash256& SlashingEvidenceRecord::payloadHash() const {
    return m_payloadHash;
}

SlashingEvidenceSeverity SlashingEvidenceRecord::severity() const {
    return m_severity;
}

std::int64_t SlashingEvidenceRecord::createdAt() const {
    return m_createdAt;
}

bool SlashingEvidenceRecord::isValid() const {
    return !m_evidenceId.isZero() &&
           m_type != SlashingEvidenceType::UNKNOWN &&
           isSafeScalar(m_validatorAddress, 200) &&
           !m_payloadHash.isZero() &&
           m_severity != SlashingEvidenceSeverity::UNKNOWN &&
           m_createdAt > 0;
}

std::string SlashingEvidenceRecord::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::SLASHING_EVIDENCE_RECORD);
    writer.writeHash(m_evidenceId);
    writer.writeUInt8(static_cast<std::uint8_t>(m_type));
    serialization::writeAccount(writer, m_validatorAddress);
    writer.writeHash(m_payloadHash);
    writer.writeUInt8(static_cast<std::uint8_t>(m_severity));
    writer.writeInt64(m_createdAt);
    return writer.byteString();
}

SlashingEvidenceRecord SlashingEvidenceRecord::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::SLASHING_EVIDENCE_RECORD, bytes, 4096);
    const crypto::Hash256 evidenceId = reader.readHash();
    const SlashingEvidenceType type =
        serialization::readEnum(reader, SlashingEvidenceType::EQUIVOCATION);
    std::string validatorAddress = serialization::readAccount(reader);
    const crypto::Hash256 payloadHash = reader.readHash();
    const SlashingEvidenceSeverity severity =
        serialization::readEnum(reader, SlashingEvidenceSeverity::SLASHABLE);
    const std::int64_t createdAt = reader.readInt64();
    reader.requireFullyConsumed();
    SlashingEvidenceRecord record(
        evidenceId, type, std::move(validatorAddress), payloadHash, severity,
        createdAt
    );
    if (!record.isValid()) {
        throw std::invalid_argument("Encoded slashing evidence record is invalid.");
    }
    return record;
}

DoubleVoteEvidence::DoubleVoteEvidence()
    : m_firstVote(),
      m_secondVote(),
      m_detectedAt(0) {}

DoubleVoteEvidence::DoubleVoteEvidence(
    ValidatorVoteRecord firstVote,
    ValidatorVoteRecord secondVote,
    std::int64_t detectedAt
) : m_firstVote(std::move(firstVote)),
    m_secondVote(std::move(secondVote)),
    m_detectedAt(detectedAt) {
    if (m_secondVote.deterministicId() < m_firstVote.deterministicId()) {
        std::swap(m_firstVote, m_secondVote);
    }
}

const ValidatorVoteRecord& DoubleVoteEvidence::firstVote() const {
    return m_firstVote;
}

const ValidatorVoteRecord& DoubleVoteEvidence::secondVote() const {
    return m_secondVote;
}

std::int64_t DoubleVoteEvidence::detectedAt() const {
    return m_detectedAt;
}

bool DoubleVoteEvidence::isConflictPair() const {
    return m_detectedAt > 0 &&
           sameValidatorHeightRound(m_firstVote, m_secondVote) &&
           !sameVoteTarget(m_firstVote, m_secondVote);
}

std::string DoubleVoteEvidence::validatorAddress() const {
    return isConflictPair() ? m_firstVote.validatorAddress() : "";
}

std::string DoubleVoteEvidence::payload() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE);
    writer.writeString(m_firstVote.encode());
    writer.writeString(m_secondVote.encode());
    return writer.byteString();
}

crypto::Hash256 DoubleVoteEvidence::payloadHash() const {
    return crypto::taggedHash("EVIDENCE-PAYLOAD", payload());
}

crypto::Hash256 DoubleVoteEvidence::evidenceId() const {
    return crypto::taggedHash("EVIDENCE", payload());
}

SlashingEvidenceRecord DoubleVoteEvidence::toRecord() const {
    return SlashingEvidenceRecord(
        evidenceId(),
        SlashingEvidenceType::DOUBLE_VOTE,
        validatorAddress(),
        payloadHash(),
        SlashingEvidenceSeverity::SLASHABLE,
        m_detectedAt
    );
}

std::string DoubleVoteEvidence::encode() const {
    serialization::CanonicalWriter writer;
    writer.writeRaw(payload());
    writer.writeInt64(m_detectedAt);
    return writer.byteString();
}

DoubleVoteEvidence DoubleVoteEvidence::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE, bytes,
        core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES);
    ValidatorVoteRecord firstVote =
        ValidatorVoteRecord::decode(reader.readString());
    ValidatorVoteRecord secondVote =
        ValidatorVoteRecord::decode(reader.readString());
    const std::int64_t detectedAt = reader.readInt64();
    reader.requireFullyConsumed();
    DoubleVoteEvidence evidence(
        std::move(firstVote), std::move(secondVote), detectedAt
    );
    // The constructor sorts the pair, so a swapped one differs here.
    if (!evidence.isConflictPair() || evidence.encode() != bytes) {
        throw std::invalid_argument(
            "Encoded double-vote evidence is invalid or non-canonical.");
    }
    return evidence;
}

ProposerEquivocationEvidence::ProposerEquivocationEvidence()
    : m_firstProposal(),
      m_secondProposal(),
      m_proposerAddress(),
      m_blockIndex(0),
      m_round(0),
      m_firstBlockHash(),
      m_secondBlockHash(),
      m_detectedAt(0) {}

ProposerEquivocationEvidence::ProposerEquivocationEvidence(
    std::string firstProposal,
    std::string secondProposal,
    std::string proposerAddress,
    std::uint64_t blockIndex,
    std::uint64_t round,
    crypto::Hash256 firstBlockHash,
    crypto::Hash256 secondBlockHash,
    std::int64_t detectedAt
) : m_firstProposal(std::move(firstProposal)),
    m_secondProposal(std::move(secondProposal)),
    m_proposerAddress(std::move(proposerAddress)),
    m_blockIndex(blockIndex),
    m_round(round),
    m_firstBlockHash(firstBlockHash),
    m_secondBlockHash(secondBlockHash),
    m_detectedAt(detectedAt) {
    if (m_secondBlockHash < m_firstBlockHash) {
        std::swap(m_firstProposal, m_secondProposal);
        std::swap(m_firstBlockHash, m_secondBlockHash);
    }
}

const std::string& ProposerEquivocationEvidence::firstProposal() const {
    return m_firstProposal;
}

const std::string& ProposerEquivocationEvidence::secondProposal() const {
    return m_secondProposal;
}

const std::string& ProposerEquivocationEvidence::proposerAddress() const {
    return m_proposerAddress;
}

std::uint64_t ProposerEquivocationEvidence::blockIndex() const {
    return m_blockIndex;
}

std::uint64_t ProposerEquivocationEvidence::round() const {
    return m_round;
}

const crypto::Hash256& ProposerEquivocationEvidence::firstBlockHash() const {
    return m_firstBlockHash;
}

const crypto::Hash256& ProposerEquivocationEvidence::secondBlockHash() const {
    return m_secondBlockHash;
}

std::int64_t ProposerEquivocationEvidence::detectedAt() const {
    return m_detectedAt;
}

bool ProposerEquivocationEvidence::isConflictPair() const {
    return m_detectedAt > 0 &&
           m_blockIndex > 0 &&
           m_round > 0 &&
           isSafeScalar(m_proposerAddress, 200) &&
           !m_firstBlockHash.isZero() &&
           !m_secondBlockHash.isZero() &&
           m_firstBlockHash != m_secondBlockHash &&
           isSafeProposalBlob(m_firstProposal) &&
           isSafeProposalBlob(m_secondProposal);
}

std::string ProposerEquivocationEvidence::payload() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE);
    serialization::writeAccount(writer, m_proposerAddress);
    writer.writeUInt64(m_blockIndex);
    writer.writeUInt64(m_round);
    writer.writeHash(m_firstBlockHash);
    writer.writeHash(m_secondBlockHash);
    writer.writeString(m_firstProposal);
    writer.writeString(m_secondProposal);
    return writer.byteString();
}

crypto::Hash256 ProposerEquivocationEvidence::payloadHash() const {
    return crypto::taggedHash("EVIDENCE-PAYLOAD", payload());
}

crypto::Hash256 ProposerEquivocationEvidence::evidenceId() const {
    return crypto::taggedHash("EVIDENCE", payload());
}

SlashingEvidenceRecord ProposerEquivocationEvidence::toRecord() const {
    return SlashingEvidenceRecord(
        evidenceId(),
        SlashingEvidenceType::EQUIVOCATION,
        m_proposerAddress,
        payloadHash(),
        SlashingEvidenceSeverity::SLASHABLE,
        m_detectedAt
    );
}

std::string ProposerEquivocationEvidence::encode() const {
    serialization::CanonicalWriter writer;
    writer.writeRaw(payload());
    writer.writeInt64(m_detectedAt);
    return writer.byteString();
}

ProposerEquivocationEvidence ProposerEquivocationEvidence::decode(
    std::string_view bytes
) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE, bytes,
        core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES);
    std::string proposerAddress = serialization::readAccount(reader);
    const std::uint64_t blockIndex = reader.readUInt64();
    const std::uint64_t round = reader.readUInt64();
    const crypto::Hash256 firstBlockHash = reader.readHash();
    const crypto::Hash256 secondBlockHash = reader.readHash();
    std::string firstProposal = reader.readString();
    std::string secondProposal = reader.readString();
    const std::int64_t detectedAt = reader.readInt64();
    reader.requireFullyConsumed();
    ProposerEquivocationEvidence evidence(
        std::move(firstProposal), std::move(secondProposal),
        std::move(proposerAddress), blockIndex, round, firstBlockHash,
        secondBlockHash, detectedAt
    );
    if (!evidence.isConflictPair() || evidence.encode() != bytes) {
        throw std::invalid_argument(
            "Encoded proposer-equivocation evidence is invalid or "
            "non-canonical.");
    }
    return evidence;
}

SlashingEvidenceValidationResult::SlashingEvidenceValidationResult()
    : m_status(SlashingEvidenceValidationStatus::REJECTED),
      m_reason("Uninitialized slashing evidence validation result."),
      m_record() {}

SlashingEvidenceValidationResult::SlashingEvidenceValidationResult(
    SlashingEvidenceValidationStatus status,
    std::string reason,
    SlashingEvidenceRecord record
) : m_status(status),
    m_reason(std::move(reason)),
    m_record(std::move(record)) {}

SlashingEvidenceValidationStatus SlashingEvidenceValidationResult::status() const {
    return m_status;
}

const std::string& SlashingEvidenceValidationResult::reason() const {
    return m_reason;
}

const SlashingEvidenceRecord& SlashingEvidenceValidationResult::record() const {
    return m_record;
}

bool SlashingEvidenceValidationResult::accepted() const {
    return m_status == SlashingEvidenceValidationStatus::ACCEPTED;
}

bool SlashingEvidenceValidationResult::duplicate() const {
    return m_status == SlashingEvidenceValidationStatus::DUPLICATE;
}

bool SlashingEvidenceValidationResult::rejected() const {
    return m_status == SlashingEvidenceValidationStatus::REJECTED;
}

std::string SlashingEvidenceValidationResult::serialize() const {
    std::ostringstream output;
    output << "SlashingEvidenceValidationResult{"
           << "status=" << slashingEvidenceValidationStatusToString(m_status)
           << ";reason=" << m_reason
           << ";evidenceId=" << m_record.evidenceId().toHex()
           << "}";
    return output.str();
}

SlashingEvidenceValidationResult SlashingEvidenceVerifier::validateDoubleVoteStructure(
    const DoubleVoteEvidence& evidence
) {
    if (!evidence.isConflictPair()) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Votes do not form a same-validator same-height same-round conflict.",
            SlashingEvidenceRecord()
        );
    }

    const SlashingEvidenceRecord record = evidence.toRecord();
    if (!record.isValid()) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Double-vote evidence record is invalid.",
            record
        );
    }

    return SlashingEvidenceValidationResult(
        SlashingEvidenceValidationStatus::ACCEPTED,
        "Double-vote evidence structure is valid.",
        record
    );
}

SlashingEvidenceValidationResult
SlashingEvidenceVerifier::validateProposerEquivocationStructure(
    const ProposerEquivocationEvidence& evidence
) {
    if (!evidence.isConflictPair()) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Proposals do not form a same-proposer same-height same-round equivocation.",
            SlashingEvidenceRecord()
        );
    }

    const SlashingEvidenceRecord record = evidence.toRecord();
    if (!record.isValid()) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Proposer-equivocation evidence record is invalid.",
            record
        );
    }

    return SlashingEvidenceValidationResult(
        SlashingEvidenceValidationStatus::ACCEPTED,
        "Proposer-equivocation evidence structure is valid.",
        record
    );
}

SlashingEvidenceValidationResult SlashingEvidenceVerifier::verifyDoubleVoteEvidence(
    const DoubleVoteEvidence& evidence,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) {
    const SlashingEvidenceValidationResult structural =
        validateDoubleVoteStructure(evidence);

    if (!structural.accepted()) {
        return structural;
    }

    if (!bothVotesVerify(evidence, policy, provider)) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Double-vote evidence contains at least one vote with an invalid signature.",
            structural.record()
        );
    }

    return SlashingEvidenceValidationResult(
        SlashingEvidenceValidationStatus::ACCEPTED,
        "Double-vote evidence is structurally valid and both signatures verify.",
        structural.record()
    );
}

SlashingEvidenceValidationResult
SlashingEvidenceVerifier::verifyDoubleVoteEvidenceForHistory(
    const DoubleVoteEvidence& evidence,
    std::uint64_t maximumOffenseHeight,
    const core::ValidatorSetHistory& validatorSetHistory,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) {
    const SlashingEvidenceValidationResult structural =
        validateDoubleVoteStructure(evidence);
    if (!structural.accepted()) {
        return structural;
    }

    const std::uint64_t offenseHeight =
        evidence.firstVote().blockIndex();
    if (offenseHeight == 0 || offenseHeight > maximumOffenseHeight) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Double-vote evidence refers to an unavailable consensus height.",
            structural.record()
        );
    }
    if (!validatorSetHistory.hasSet(offenseHeight)) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Historical validator set is unavailable for the evidence.",
            structural.record()
        );
    }

    const core::ValidatorRegistry& historicalValidators =
        validatorSetHistory.setAt(offenseHeight);
    if (!historicalValidators.verifyValidatorIdentity(
            evidence.validatorAddress(),
            evidence.firstVote().validatorPublicKey()) ||
        !historicalValidators.verifyValidatorIdentity(
            evidence.validatorAddress(),
            evidence.secondVote().validatorPublicKey())) {
        return SlashingEvidenceValidationResult(
            SlashingEvidenceValidationStatus::REJECTED,
            "Evidence signer was not active at the offense height.",
            structural.record()
        );
    }

    return verifyDoubleVoteEvidence(evidence, policy, provider);
}

bool SlashingEvidenceVerifier::bothVotesVerify(
    const DoubleVoteEvidence& evidence,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) {
    return evidence.firstVote().verify(policy, provider) &&
           evidence.secondVote().verify(policy, provider);
}

} // namespace nodo::consensus
