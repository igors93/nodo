#include "consensus/ConsensusRoundManager.hpp"

#include "crypto/Hex.hpp"

#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::consensus {

ConsensusRoundState::ConsensusRoundState()
    : m_height(0),
      m_round(0),
      m_proposerAddress(""),
      m_roundStartedAt(0),
      m_lockedBlockHash(std::nullopt),
      m_lockedRound(0),
      m_votedPrevote(false),
      m_votedPrecommit(false),
      m_persistedPrevote(std::nullopt),
      m_persistedPrecommit(std::nullopt),
      m_validValue(std::nullopt) {}

ConsensusRoundState::ConsensusRoundState(
    std::uint64_t height,
    std::uint64_t round,
    std::string proposerAddress,
    std::int64_t roundStartedAt,
    std::optional<crypto::Hash256> lockedBlockHash,
    std::uint64_t lockedRound,
    bool votedPrevote,
    bool votedPrecommit,
    std::optional<ValidatorVoteRecord> persistedPrevote,
    std::optional<ValidatorVoteRecord> persistedPrecommit,
    std::optional<ValidValueReference> validValue
)
    : m_height(height),
      m_round(round),
      m_proposerAddress(std::move(proposerAddress)),
      m_roundStartedAt(roundStartedAt),
      m_lockedBlockHash(lockedBlockHash),
      m_lockedRound(lockedRound),
      m_votedPrevote(votedPrevote),
      m_votedPrecommit(votedPrecommit),
      m_persistedPrevote(std::move(persistedPrevote)),
      m_persistedPrecommit(std::move(persistedPrecommit)),
      m_validValue(validValue) {}

std::uint64_t ConsensusRoundState::height() const { return m_height; }
std::uint64_t ConsensusRoundState::round() const { return m_round; }
const std::string& ConsensusRoundState::proposerAddress() const { return m_proposerAddress; }
std::int64_t ConsensusRoundState::roundStartedAt() const { return m_roundStartedAt; }
const std::optional<crypto::Hash256>& ConsensusRoundState::lockedBlockHash() const { return m_lockedBlockHash; }
std::uint64_t ConsensusRoundState::lockedRound() const { return m_lockedRound; }
bool ConsensusRoundState::votedPrevote() const { return m_votedPrevote; }
bool ConsensusRoundState::votedPrecommit() const { return m_votedPrecommit; }
const std::optional<ValidatorVoteRecord>& ConsensusRoundState::persistedPrevote() const { return m_persistedPrevote; }
const std::optional<ValidatorVoteRecord>& ConsensusRoundState::persistedPrecommit() const { return m_persistedPrecommit; }
const std::optional<ValidValueReference>& ConsensusRoundState::validValue() const { return m_validValue; }

ConsensusRoundState ConsensusRoundState::withValidValue(
    std::optional<ValidValueReference> validValue
) const {
    ConsensusRoundState copy = *this;
    copy.m_validValue = validValue;
    return copy;
}

namespace {

bool isPersistedRoundVote(
    const ValidatorVoteRecord& vote,
    std::uint64_t height,
    std::uint64_t round,
    ValidatorVoteDecision decision
) {
    return vote.blockIndex() == height &&
           vote.round() == round &&
           vote.decision() == decision &&
           vote.reason().matches(decision, vote.isNil()) &&
           vote.blockHash().has_value() == vote.previousHash().has_value() &&
           !vote.validatorAddress().empty();
}

std::string encodeOptionalVoteForRoundState(
    const std::optional<ValidatorVoteRecord>& vote
) {
    if (!vote.has_value()) return "-";
    const std::string encoded = vote->encode();
    return crypto::hexEncode(
        reinterpret_cast<const unsigned char*>(encoded.data()),
        encoded.size()
    );
}

std::optional<ValidatorVoteRecord> decodeOptionalVoteForRoundState(
    const std::string& value
) {
    if (value == "-") return std::nullopt;
    if (!crypto::isHexString(value)) {
        throw std::invalid_argument("Persisted round vote is not canonical hex.");
    }
    const std::vector<unsigned char> decoded = crypto::hexDecode(value);
    return ValidatorVoteRecord::decode(
        std::string(decoded.begin(), decoded.end())
    );
}

} // namespace

bool ConsensusRoundState::isValid() const {
    if (m_height == 0 || m_round == 0 || m_proposerAddress.empty() ||
        m_roundStartedAt <= 0) {
        return false;
    }

    const bool hasLock = m_lockedBlockHash.has_value();
    if (hasLock != (m_lockedRound > 0) || m_lockedRound > m_round) {
        return false;
    }

    if (m_votedPrevote != m_persistedPrevote.has_value()) {
        return false;
    }

    if (m_votedPrecommit != m_persistedPrecommit.has_value()) {
        return false;
    }

    if (m_votedPrecommit && !m_votedPrevote) {
        return false;
    }

    if (m_persistedPrevote.has_value() &&
        !isPersistedRoundVote(*m_persistedPrevote, m_height, m_round, ValidatorVoteDecision::PREVOTE)) {
        return false;
    }

    if (m_persistedPrecommit.has_value()) {
        if (!isPersistedRoundVote(*m_persistedPrecommit, m_height, m_round, ValidatorVoteDecision::PRECOMMIT)) {
            return false;
        }
        // A nil PRECOMMIT creates no lock and preserves any previous lock.
        if (!m_persistedPrecommit->isNil() &&
            m_persistedPrecommit->blockHash() != m_lockedBlockHash) {
            return false;
        }
    }

    if (m_persistedPrevote.has_value() && m_persistedPrecommit.has_value()) {
        if (m_persistedPrevote->validatorAddress() != m_persistedPrecommit->validatorAddress() ||
            (!m_persistedPrecommit->isNil() &&
             (m_persistedPrevote->blockHash() != m_persistedPrecommit->blockHash() ||
              m_persistedPrevote->previousHash() != m_persistedPrecommit->previousHash()))) {
            return false;
        }
    }

    if (m_validValue.has_value()) {
        // A certificate is learned in its own round or later. The valid
        // round never falls below the lock, and two values cannot both be
        // certified by honest quorums in the lock's round.
        if (m_validValue->round == 0 || m_validValue->round > m_round ||
            m_validValue->blockHash.isZero() || m_validValue->proofDigest.isZero()) {
            return false;
        }
        if (hasLock && (m_validValue->round < m_lockedRound ||
                        (m_validValue->round == m_lockedRound &&
                         m_validValue->blockHash != *m_lockedBlockHash))) {
            return false;
        }
    }

    return true;
}

std::string ConsensusRoundState::serialize() const {
    std::ostringstream oss;
    oss << "ConsensusRoundState{"
        << "height=" << m_height
        << ";round=" << m_round
        << ";proposer=" << m_proposerAddress
        << ";startedAt=" << m_roundStartedAt
        << ";lockedBlockHash="
        << (m_lockedBlockHash.has_value() ? m_lockedBlockHash->toHex() : std::string())
        << ";lockedRound=" << m_lockedRound
        << ";votedPrevote=" << (m_votedPrevote ? 1 : 0)
        << ";votedPrecommit=" << (m_votedPrecommit ? 1 : 0)
        << ";persistedPrevoteHex=" << encodeOptionalVoteForRoundState(m_persistedPrevote)
        << ";persistedPrecommitHex=" << encodeOptionalVoteForRoundState(m_persistedPrecommit);
    // Absent valid values keep the earlier text, which runtime summaries hash.
    if (m_validValue.has_value()) {
        oss << ";validRound=" << m_validValue->round
            << ";validBlockHash=" << m_validValue->blockHash.toHex()
            << ";validProofDigest=" << m_validValue->proofDigest.toHex();
    }
    oss << "}";
    return oss.str();
}

ConsensusRoundState ConsensusRoundState::deserialize(const std::string& text) {
    const std::string prefix = "ConsensusRoundState{";
    const std::string suffix = "}";

    if (text.size() < prefix.size() + suffix.size()) {
        throw std::invalid_argument("ConsensusRoundState::deserialize: input too short");
    }
    if (text.substr(0, prefix.size()) != prefix) {
        throw std::invalid_argument("ConsensusRoundState::deserialize: missing prefix");
    }
    if (text.substr(text.size() - suffix.size()) != suffix) {
        throw std::invalid_argument("ConsensusRoundState::deserialize: missing suffix");
    }

    const std::string body = text.substr(prefix.size(), text.size() - prefix.size() - suffix.size());

    auto extractField = [&](const std::string& key) -> std::string {
        const std::string search = key + "=";
        const std::size_t pos = body.find(search);
        if (pos == std::string::npos) {
            throw std::invalid_argument("ConsensusRoundState::deserialize: missing field " + key);
        }
        const std::size_t start = pos + search.size();
        const std::size_t end = body.find(';', start);
        return body.substr(start, end == std::string::npos ? std::string::npos : end - start);
    };

    const std::uint64_t height = std::stoull(extractField("height"));
    const std::uint64_t round = std::stoull(extractField("round"));
    const std::string proposer = extractField("proposer");
    const std::int64_t startedAt = std::stoll(extractField("startedAt"));
    const std::string lockedBlockHashText = extractField("lockedBlockHash");
    const std::optional<crypto::Hash256> lockedBlockHash =
        lockedBlockHashText.empty()
            ? std::nullopt
            : std::optional<crypto::Hash256>(crypto::Hash256::parseHex(
                  lockedBlockHashText, "ConsensusRoundState.lockedBlockHash"));
    const std::uint64_t lockedRound = std::stoull(extractField("lockedRound"));
    const bool votedPrevote = (std::stoi(extractField("votedPrevote")) != 0);
    const bool votedPrecommit = (std::stoi(extractField("votedPrecommit")) != 0);
    const std::optional<ValidatorVoteRecord> persistedPrevote =
        decodeOptionalVoteForRoundState(extractField("persistedPrevoteHex"));
    const std::optional<ValidatorVoteRecord> persistedPrecommit =
        decodeOptionalVoteForRoundState(extractField("persistedPrecommitHex"));
    std::optional<ValidValueReference> validValue;
    if (body.find(";validRound=") != std::string::npos) {
        validValue = ValidValueReference{
            std::stoull(extractField("validRound")),
            crypto::Hash256::parseHex(extractField("validBlockHash"),
                                      "ConsensusRoundState.validBlockHash"),
            crypto::Hash256::parseHex(extractField("validProofDigest"),
                                      "ConsensusRoundState.validProofDigest")};
    }

    const ConsensusRoundState state(
        height, round, proposer, startedAt,
        lockedBlockHash, lockedRound, votedPrevote, votedPrecommit,
        persistedPrevote, persistedPrecommit, validValue
    );
    if (!state.isValid() || state.serialize() != text) {
        throw std::invalid_argument(
            "ConsensusRoundState::deserialize: non-canonical state"
        );
    }
    return state;
}

ConsensusRoundManager::ConsensusRoundManager()
    : m_state(),
      m_voteCollector(),
      m_timeout() {}

void ConsensusRoundManager::advanceToHeight(
    std::uint64_t height,
    std::uint64_t round,
    const std::string& proposerAddress,
    std::int64_t now,
    std::uint64_t timeoutSeconds
) {
    m_state = ConsensusRoundState(height, round, proposerAddress, now);
    const bool consecutiveRoundAtSameHeight =
        m_voteCollector.currentHeight() == height &&
        m_voteCollector.currentRound() !=
            std::numeric_limits<std::uint64_t>::max() &&
        round == m_voteCollector.currentRound() + 1;
    if (consecutiveRoundAtSameHeight) {
        // Preserve authenticated votes already received for this height,
        // including votes buffered one round ahead. Votes are keyed by round,
        // so retaining them cannot contribute to a different round's quorum.
        m_voteCollector.setCurrentRound(height, round);
    } else {
        m_voteCollector = NetworkVoteCollector(height, round);
    }
    m_timeout = RoundTimeout(height, round, now, timeoutSeconds);
}

void ConsensusRoundManager::advanceRound(
    std::uint64_t newRound,
    const std::string& newProposerAddress,
    std::int64_t now,
    std::uint64_t timeoutSeconds
) {
    advanceToHeight(m_state.height(), newRound, newProposerAddress, now, timeoutSeconds);
}

bool ConsensusRoundManager::isCurrentRound(
    std::uint64_t height,
    std::uint64_t round
) const {
    return m_state.height() == height && m_state.round() == round;
}

VoteCollectResult ConsensusRoundManager::submitVote(
    const ValidatorVoteRecord& vote,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider
) {
    return m_voteCollector.submitNetworkVote(vote, policy, provider);
}

bool ConsensusRoundManager::isTimeoutExpired(std::int64_t now) const {
    return m_timeout.isValid() && m_timeout.hasExpired(now);
}

const ConsensusRoundState& ConsensusRoundManager::currentState() const { return m_state; }
const NetworkVoteCollector& ConsensusRoundManager::voteCollector() const { return m_voteCollector; }
const RoundTimeout& ConsensusRoundManager::roundTimeout() const { return m_timeout; }

} // namespace nodo::consensus
