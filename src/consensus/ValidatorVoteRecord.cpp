#include "utils/SafeScalar.hpp"
#include "consensus/ValidatorVoteRecord.hpp"

#include "crypto/Address.hpp"
#include "crypto/AddressDerivation.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::consensus {

namespace {

bool isSafeScalar(
    const std::string& value
) {
  return utils::isSafeDelimitedText(value, std::string::npos, ";{}[]\n\r\t");
}

bool isValidatorAddressBoundToPublicKey(
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey
) {
    const crypto::Address address =
        crypto::Address::fromString(validatorAddress);

    if (!address.isValid()) {
        return false;
    }

    return crypto::AddressDerivation::verifyAddressForPublicKey(
        address,
        validatorPublicKey
    );
}

} // namespace

VoteReason VoteReason::prevote() { return VoteReason("runtime-block-pipeline-prevote"); }
VoteReason VoteReason::precommit() { return VoteReason("runtime-block-pipeline-precommit"); }
VoteReason VoteReason::nil() { return VoteReason("nil"); }

VoteReason VoteReason::forDecision(ValidatorVoteDecision decision, bool nilTarget) {
    if (decision != ValidatorVoteDecision::PREVOTE &&
        decision != ValidatorVoteDecision::PRECOMMIT) {
        throw std::invalid_argument("Signing requires a vote phase.");
    }
    if (nilTarget) {
        return nil();
    }
    return decision == ValidatorVoteDecision::PREVOTE ? prevote() : precommit();
}

VoteReason VoteReason::fromWire(std::string token) {
    if (!isSafeScalar(token)) {
        throw std::invalid_argument("Invalid vote reason identifier.");
    }
    return VoteReason(std::move(token));
}

bool VoteReason::matches(ValidatorVoteDecision decision, bool nilTarget) const {
    return (decision == ValidatorVoteDecision::PREVOTE ||
            decision == ValidatorVoteDecision::PRECOMMIT) &&
           *this == forDecision(decision, nilTarget);
}

std::string voteBlockHashToText(const VoteBlockHash& hash) {
    return hash.has_value() ? hash->toHex() : std::string("nil");
}

VoteBlockHash voteBlockHashFromText(
    const std::string& text,
    const std::string& fieldName
) {
    if (text == "nil") {
        return std::nullopt;
    }

    return crypto::Hash256::parseHex(text, fieldName);
}

std::string validatorVoteDecisionToString(
    ValidatorVoteDecision decision
) {
    switch (decision) {
        case ValidatorVoteDecision::REJECT:
            return "REJECT";
        case ValidatorVoteDecision::PREVOTE:
            return "PREVOTE";
        case ValidatorVoteDecision::PRECOMMIT:
            return "PRECOMMIT";
        case ValidatorVoteDecision::UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

ValidatorVoteRecord::ValidatorVoteRecord()
    : m_validatorAddress(""),
      m_validatorPublicKey(),
      m_blockIndex(0),
      m_blockHash(std::nullopt),
      m_previousHash(std::nullopt),
      m_round(0),
      m_decision(ValidatorVoteDecision::UNKNOWN),
      m_reason(),
      m_createdAt(0),
      m_signatureBundle() {}

ValidatorVoteRecord::ValidatorVoteRecord(
    std::string validatorAddress,
    crypto::PublicKey validatorPublicKey,
    std::uint64_t blockIndex,
    VoteBlockHash blockHash,
    VoteBlockHash previousHash,
    std::uint64_t round,
    ValidatorVoteDecision decision,
    VoteReason reason,
    std::int64_t createdAt,
    crypto::SignatureBundle signatureBundle
)
    : m_validatorAddress(std::move(validatorAddress)),
      m_validatorPublicKey(std::move(validatorPublicKey)),
      m_blockIndex(blockIndex),
      m_blockHash(blockHash),
      m_previousHash(previousHash),
      m_round(round),
      m_decision(decision),
      m_reason(std::move(reason)),
      m_createdAt(createdAt),
      m_signatureBundle(std::move(signatureBundle)) {}

const std::string& ValidatorVoteRecord::validatorAddress() const {
    return m_validatorAddress;
}

const crypto::PublicKey& ValidatorVoteRecord::validatorPublicKey() const {
    return m_validatorPublicKey;
}

std::uint64_t ValidatorVoteRecord::blockIndex() const {
    return m_blockIndex;
}

const VoteBlockHash& ValidatorVoteRecord::blockHash() const {
    return m_blockHash;
}

const VoteBlockHash& ValidatorVoteRecord::previousHash() const {
    return m_previousHash;
}

bool ValidatorVoteRecord::isNil() const {
    return !m_blockHash.has_value();
}

std::uint64_t ValidatorVoteRecord::round() const {
    return m_round;
}

ValidatorVoteDecision ValidatorVoteRecord::decision() const {
    return m_decision;
}

const VoteReason& ValidatorVoteRecord::reason() const {
    return m_reason;
}

std::int64_t ValidatorVoteRecord::createdAt() const {
    return m_createdAt;
}

const crypto::SignatureBundle& ValidatorVoteRecord::signatureBundle() const {
    return m_signatureBundle;
}

crypto::Hash256 ValidatorVoteRecord::deterministicId() const {
    return crypto::taggedHash("VOTE", encode());
}

std::string ValidatorVoteRecord::signingPayload() const {
    return buildSigningPayload(
        m_validatorAddress,
        m_validatorPublicKey,
        m_blockIndex,
        m_blockHash,
        m_previousHash,
        m_round,
        m_decision,
        m_reason,
        m_createdAt
    );
}

bool ValidatorVoteRecord::matchesBlock(
    std::uint64_t blockIndex,
    const crypto::Hash256& blockHash,
    std::uint64_t round
) const {
    return m_blockIndex == blockIndex &&
           m_blockHash == blockHash &&
           m_round == round;
}

bool ValidatorVoteRecord::hasValidContent() const {
    if (!isSafeScalar(m_validatorAddress) ||
        !isSafeScalar(m_reason.wire())) {
        return false;
    }

    if (!m_validatorPublicKey.isValid()) {
        return false;
    }

    if (!isValidatorAddressBoundToPublicKey(
            m_validatorAddress,
            m_validatorPublicKey
        )) {
        return false;
    }

    if (m_blockIndex == 0 ||
        m_round == 0 ||
        m_createdAt <= 0) {
        return false;
    }

    if (m_decision == ValidatorVoteDecision::UNKNOWN) {
        return false;
    }

    if (m_signatureBundle.empty()) {
        return false;
    }

    for (const auto& signature : m_signatureBundle.signatures()) {
        if (signature.domain() != crypto::SigningDomain::VALIDATOR_VOTE ||
            signature.publicKey().algorithm() != m_validatorPublicKey.algorithm() ||
            signature.publicKey().keyMaterial() != m_validatorPublicKey.keyMaterial()) {
            return false;
        }
    }

    return true;
}

bool ValidatorVoteRecord::isStructurallyValid(
    const crypto::CryptoPolicy& policy, VoteProfile profile
) const {
    return (profile == VoteProfile::HISTORICAL || m_reason.matches(m_decision, isNil())) &&
           hasValidContent() &&
           m_signatureBundle.isValidForPolicy(
               policy,
               crypto::SecurityContext::VALIDATOR_OPERATION
           );
}

bool ValidatorVoteRecord::verify(
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider, VoteProfile profile
) const {
    if (!isStructurallyValid(policy, profile)) {
        return false;
    }

    return m_signatureBundle.verifyForPolicy(
        signingPayload(),
        policy,
        crypto::SecurityContext::VALIDATOR_OPERATION,
        provider
    );
}

std::string ValidatorVoteRecord::encode() const {
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::VOTE);
    writer.writeUInt64(m_blockIndex);
    serialization::writeOptionalHash(writer, m_blockHash);
    serialization::writeOptionalHash(writer, m_previousHash);
    writer.writeUInt64(m_round);
    writer.writeUInt8(static_cast<std::uint8_t>(m_decision));
    writer.writeString(m_reason.wire());
    writer.writeInt64(m_createdAt);
    serialization::writeAccount(writer, m_validatorAddress);
    serialization::writePublicKey(writer, m_validatorPublicKey);
    writer.writeString(m_signatureBundle.encode());
    return writer.byteString();
}

std::string ValidatorVoteRecord::buildAggregateSigningPayload(
    std::uint64_t blockIndex,
    const VoteBlockHash& blockHash,
    const VoteBlockHash& previousHash,
    std::uint64_t round,
    ValidatorVoteDecision decision,
    const VoteReason& reason,
    std::int64_t createdAt
) {
    if (!isSafeScalar(reason.wire())) {
        throw std::invalid_argument("Unsafe reason rejected by ValidatorVoteRecord.");
    }

    if (blockIndex == 0 ||
        round == 0 ||
        createdAt <= 0) {
        throw std::invalid_argument("Validator vote numeric fields are invalid.");
    }

    if (decision == ValidatorVoteDecision::UNKNOWN) {
        throw std::invalid_argument("Validator vote decision is UNKNOWN.");
    }

    /*
     * Aggregatable vote payload. Signer identity is bound through BLS12-381
     * keys with a verified proof of possession (roadmap 2.7), so votes with
     * equal content share one pairing. Every other vote field, including the
     * reason and timestamp, is signed; no field of a vote is malleable.
     */
    serialization::CanonicalWriter writer =
        serialization::beginObject(serialization::ObjectKind::VOTE);
    writer.writeUInt64(blockIndex);
    serialization::writeOptionalHash(writer, blockHash);
    serialization::writeOptionalHash(writer, previousHash);
    writer.writeUInt64(round);
    writer.writeUInt8(static_cast<std::uint8_t>(decision));
    writer.writeString(reason.wire());
    writer.writeInt64(createdAt);
    return writer.byteString();
}

std::string ValidatorVoteRecord::buildSigningPayload(
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey,
    std::uint64_t blockIndex,
    const VoteBlockHash& blockHash,
    const VoteBlockHash& previousHash,
    std::uint64_t round,
    ValidatorVoteDecision decision,
    const VoteReason& reason,
    std::int64_t createdAt
) {
    if (!isSafeScalar(validatorAddress) ||
        !isSafeScalar(reason.wire())) {
        throw std::invalid_argument("Unsafe scalar rejected by ValidatorVoteRecord.");
    }

    if (!validatorPublicKey.isValid()) {
        throw std::invalid_argument("Validator vote public key is invalid.");
    }

    if (!isValidatorAddressBoundToPublicKey(
            validatorAddress,
            validatorPublicKey
        )) {
        throw std::invalid_argument("Validator vote address is not bound to public key.");
    }

    return buildAggregateSigningPayload(
        blockIndex,
        blockHash,
        previousHash,
        round,
        decision,
        reason,
        createdAt
    );
}

ValidatorVoteRecord ValidatorVoteRecord::createVote(
    const std::string& validatorAddress,
    const crypto::PublicKey& validatorPublicKey,
    const crypto::PrivateKey& validatorPrivateKey,
    std::uint64_t blockIndex,
    const VoteBlockHash& blockHash,
    const VoteBlockHash& previousHash,
    std::uint64_t round,
    ValidatorVoteDecision decision,
    std::int64_t createdAt,
    const crypto::SignatureProvider& provider
) {
    const VoteReason reason = VoteReason::forDecision(decision, !blockHash);
    const std::string payload =
        buildSigningPayload(
            validatorAddress,
            validatorPublicKey,
            blockIndex,
            blockHash,
            previousHash,
            round,
            decision,
            reason,
            createdAt
        );

    crypto::SignatureBundle signatureBundle =
        crypto::SignatureBundle::createSignature(
            payload,
            validatorPublicKey,
            validatorPrivateKey,
            provider,
            crypto::SigningDomain::VALIDATOR_VOTE
        );

    return ValidatorVoteRecord(
        validatorAddress,
        validatorPublicKey,
        blockIndex,
        blockHash,
        previousHash,
        round,
        decision,
        reason,
        createdAt,
        signatureBundle
    );
}

ValidatorVoteRecord ValidatorVoteRecord::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::VOTE, bytes, 65536);
    const std::uint64_t blockIndex = reader.readUInt64();
    const VoteBlockHash blockHash = serialization::readOptionalHash(reader);
    const VoteBlockHash previousHash = serialization::readOptionalHash(reader);
    const std::uint64_t round = reader.readUInt64();
    const ValidatorVoteDecision decision =
        serialization::readEnum(reader, ValidatorVoteDecision::PRECOMMIT);
    VoteReason reason = VoteReason::fromWire(reader.readString());
    const std::int64_t createdAt = reader.readInt64();
    std::string validatorAddress = serialization::readAccount(reader);
    crypto::PublicKey validatorPublicKey = serialization::readPublicKey(reader);
    crypto::SignatureBundle signatureBundle =
        crypto::SignatureBundle::decode(reader.readString());
    reader.requireFullyConsumed();

    ValidatorVoteRecord vote(
        std::move(validatorAddress),
        std::move(validatorPublicKey),
        blockIndex,
        blockHash,
        previousHash,
        round,
        decision,
        std::move(reason),
        createdAt,
        std::move(signatureBundle)
    );
    if (!vote.hasValidContent()) {
        throw std::invalid_argument("Encoded vote is invalid.");
    }
    return vote;
}

} // namespace nodo::consensus
