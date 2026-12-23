#include "consensus/ConsensusRecoveryStore.hpp"

#include "crypto/Hex.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <filesystem>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace nodo::consensus {

namespace {

// V3 adds a valid-value reference. A state without one keeps the V2 bytes.
const std::string kRecoverySchemaId = "NODO_CONSENSUS_RECOVERY_STATE_V2";
const std::string kValidRecoverySchemaId = "NODO_CONSENSUS_RECOVERY_STATE_V3";
const std::string kIntentSchemaId = "NODO_CONSENSUS_VOTE_INTENT_V1";
const std::string kValidValueSchemaId = "NODO_CONSENSUS_VALID_VALUE_V1";
const std::string kValidValueInfix = ".valid-";
constexpr std::size_t kFileLimit = 1024 * 1024;
// A 4 MiB proposal and a certificate of the largest set, both in hex.
constexpr std::size_t kValidValueFileLimit = 12 * 1024 * 1024;

bool parseUint64Strict(
    const std::string& value,
    std::uint64_t& out
) {
    if (value.empty()) {
        return false;
    }

    for (const char c : value) {
        if (c < '0' || c > '9') {
            return false;
        }
    }

    try {
        std::size_t parsedCharacters = 0;
        const unsigned long long parsed =
            std::stoull(value, &parsedCharacters);
        if (parsedCharacters != value.size() ||
            parsed > static_cast<unsigned long long>(
                std::numeric_limits<std::uint64_t>::max()
            )) {
            return false;
        }
        out = static_cast<std::uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

bool parseInt64Strict(
    const std::string& value,
    std::int64_t& out
) {
    if (value.empty()) {
        return false;
    }

    for (std::size_t index = 0; index < value.size(); ++index) {
        const char c = value[index];
        if (c == '-' && index == 0 && value.size() > 1) {
            continue;
        }
        if (c < '0' || c > '9') {
            return false;
        }
    }

    try {
        std::size_t parsedCharacters = 0;
        const long long parsed =
            std::stoll(value, &parsedCharacters);
        if (parsedCharacters != value.size()) {
            return false;
        }
        out = static_cast<std::int64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}


std::string encodeOptionalVote(
    const std::optional<ValidatorVoteRecord>& vote
) {
    if (!vote.has_value()) {
        return "-";
    }
    const std::string encoded = vote->encode();
    return crypto::hexEncode(
        reinterpret_cast<const unsigned char*>(encoded.data()),
        encoded.size()
    );
}

std::optional<ValidatorVoteRecord> decodeOptionalVote(
    const std::string& value
) {
    if (value == "-") {
        return std::nullopt;
    }
    if (!crypto::isHexString(value)) {
        throw std::invalid_argument("Persisted consensus vote is not canonical hex.");
    }
    const std::vector<unsigned char> bytes = crypto::hexDecode(value);
    const std::string serialized(bytes.begin(), bytes.end());
    return ValidatorVoteRecord::decode(serialized);
}

bool isPersistableRoundState(
    const ConsensusRoundState& state
) {
    return state.isValid() &&
           state.height() > 0 &&
           state.round() > 0 &&
           !state.proposerAddress().empty();
}

} // namespace

std::string ConsensusRecoveryStore::encode(
    const ConsensusRoundState& state
) {
    if (!isPersistableRoundState(state)) {
        throw std::invalid_argument("Invalid consensus round state cannot be persisted.");
    }

    std::vector<std::pair<std::string, std::string>> fields{
        {"height", std::to_string(state.height())},
        {"round", std::to_string(state.round())},
        {"proposerAddress", state.proposerAddress()},
        {"roundStartedAt", std::to_string(state.roundStartedAt())},
        {"lockedBlockHash", state.lockedBlockHash().has_value()
                                ? state.lockedBlockHash()->toHex()
                                : std::string("-")},
        {"lockedRound", std::to_string(state.lockedRound())},
        {"votedPrevote", state.votedPrevote() ? "1" : "0"},
        {"votedPrecommit", state.votedPrecommit() ? "1" : "0"},
        {"persistedPrevoteHex", encodeOptionalVote(state.persistedPrevote())},
        {"persistedPrecommitHex", encodeOptionalVote(state.persistedPrecommit())}
    };
    if (const auto &valid = state.validValue()) {
        fields.emplace_back("validRound", std::to_string(valid->round));
        fields.emplace_back("validBlockHash", valid->blockHash.toHex());
        fields.emplace_back("validProofDigest", valid->proofDigest.toHex());
    }
    auto content = serialization::KeyValueFileCodec::serialize(
        state.validValue() ? kValidRecoverySchemaId : kRecoverySchemaId, fields);
    if (content.size() > kFileLimit) {
        throw std::length_error("Consensus round exceeds recovery file limit.");
    }
    return content;
}

namespace {

std::optional<ConsensusRoundState> parseState(
    const std::string& content
) {
    try {
        const bool hasValidValue = content.starts_with(kValidRecoverySchemaId);
        const serialization::KeyValueFileDocument doc =
            serialization::KeyValueFileCodec::parse(
                content,
                hasValidValue ? kValidRecoverySchemaId : kRecoverySchemaId
            );

        std::set<std::string> allowed{
            "height",
            "round",
            "proposerAddress",
            "roundStartedAt",
            "lockedBlockHash",
            "lockedRound",
            "votedPrevote",
            "votedPrecommit",
            "persistedPrevoteHex",
            "persistedPrecommitHex"
        };
        if (hasValidValue) {
            allowed.insert({"validRound", "validBlockHash", "validProofDigest"});
        }
        doc.requireOnlyFields(allowed);

        std::uint64_t height = 0;
        std::uint64_t round = 0;
        std::int64_t roundStartedAt = 0;
        std::uint64_t lockedRound = 0;

        if (!parseUint64Strict(doc.requireField("height"), height) ||
            !parseUint64Strict(doc.requireField("round"), round) ||
            !parseInt64Strict(doc.requireField("roundStartedAt"), roundStartedAt) ||
            !parseUint64Strict(doc.requireField("lockedRound"), lockedRound)) {
            return std::nullopt;
        }

        const std::string votedPrevoteStr = doc.requireField("votedPrevote");
        const std::string votedPrecommitStr = doc.requireField("votedPrecommit");
        if ((votedPrevoteStr != "0" && votedPrevoteStr != "1") ||
            (votedPrecommitStr != "0" && votedPrecommitStr != "1")) {
            return std::nullopt;
        }

        const std::string rawLockedBlockHash = doc.requireField("lockedBlockHash");
        std::optional<crypto::Hash256> lockedBlockHash;
        if (rawLockedBlockHash != "-") {
            lockedBlockHash = crypto::Hash256::fromHex(rawLockedBlockHash);
            if (!lockedBlockHash.has_value()) {
                return std::nullopt;
            }
        }

        const std::optional<ValidatorVoteRecord> persistedPrevote =
            decodeOptionalVote(doc.requireField("persistedPrevoteHex"));
        const std::optional<ValidatorVoteRecord> persistedPrecommit =
            decodeOptionalVote(doc.requireField("persistedPrecommitHex"));

        std::optional<ValidValueReference> validValue;
        if (hasValidValue) {
            ValidValueReference reference;
            if (!parseUint64Strict(doc.requireField("validRound"), reference.round)) {
                return std::nullopt;
            }
            reference.blockHash = doc.requireHash("validBlockHash");
            reference.proofDigest = doc.requireHash("validProofDigest");
            validValue = reference;
        }

        const ConsensusRoundState state(
            height,
            round,
            doc.requireField("proposerAddress"),
            roundStartedAt,
            lockedBlockHash,
            lockedRound,
            votedPrevoteStr == "1",
            votedPrecommitStr == "1",
            persistedPrevote,
            persistedPrecommit,
            validValue
        );

        if (!isPersistableRoundState(state)) {
            return std::nullopt;
        }

        if (ConsensusRecoveryStore::encode(state) != content) {
            return std::nullopt;
        }

        return state;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace

bool ConsensusRecoveryStore::save(
    const std::filesystem::path& path,
    const ConsensusRoundState& state
) {
    try {
        // A failed durability barrier may leave the replacement visible.
        // Callers must stop signing until the record is reconciled.
        storage::AtomicFile::writeTextFile(path, encode(state));
        return true;
    } catch (...) {
        return false;
    }
}

namespace {

// A reservation replaces the round atomically. Its embedded state retains
// the previous vote and any new lock even if signing never returns.
std::string encodeReservation(const ConsensusRoundState& state,
                              const ConsensusRecoveryStore::VoteIntent& intent) {
    if (state.votedPrecommit() || intent.createdAt <= 0 || intent.digest.isZero()) {
        throw std::invalid_argument("Invalid consensus vote reservation.");
    }
    const auto previous = ConsensusRecoveryStore::encode(state);
    auto content = serialization::KeyValueFileCodec::serialize(
        kIntentSchemaId,
        {{"roundState", crypto::hexEncode(
            reinterpret_cast<const unsigned char*>(previous.data()), previous.size())},
         {"digest", intent.digest.toHex()},
         {"createdAt", std::to_string(intent.createdAt)}});
    if (content.size() > kFileLimit) {
        throw std::length_error("Consensus vote intent exceeds recovery file limit.");
    }
    return content;
}

} // namespace

bool ConsensusRecoveryStore::reserve(
    const std::filesystem::path& path, const ConsensusRoundState& state,
    const VoteIntent& intent
) {
    try {
        storage::AtomicFile::writeTextFile(path, encodeReservation(state, intent));
        return true;
    } catch (...) {
        return false;
    }
}

std::optional<ConsensusRoundState> ConsensusRecoveryStore::load(
    const std::filesystem::path& path, std::optional<VoteIntent>* intent
) {
    if (intent) {
        intent->reset();
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path, error)) ||
        error || std::filesystem::file_size(path, error) > kFileLimit || error) {
        return std::nullopt;
    }

    try {
        const auto bytes = storage::AtomicFile::readTextFile(path);
        if (bytes.empty() || bytes.size() > kFileLimit) return std::nullopt;
        if (!bytes.starts_with(kIntentSchemaId)) {
            return parseState(bytes);
        }
        const auto doc = serialization::KeyValueFileCodec::parse(bytes, kIntentSchemaId);
        const auto state = parseState(doc.requireBytes("roundState"));
        VoteIntent pending{doc.requireHash("digest"), 0};
        if (!state || !parseInt64Strict(doc.requireField("createdAt"), pending.createdAt) ||
            encodeReservation(*state, pending) != bytes) {
            return std::nullopt;
        }
        if (intent) {
            *intent = pending;
        }
        return state;
    } catch (...) {
        return std::nullopt;
    }
}

bool ConsensusRecoveryStore::remove(
    const std::filesystem::path& path
) {
    try {
        storage::AtomicFile::removeDurable(path);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

namespace {

std::string encodeValidValue(std::uint64_t height, const ValidValue& value) {
    if (height == 0 || value.block.index() != height || !value.isConsistent()) {
        throw std::invalid_argument("Inconsistent consensus valid value.");
    }
    auto content = serialization::KeyValueFileCodec::serialize(
        kValidValueSchemaId,
        {{"height", std::to_string(height)},
         {"round", std::to_string(value.round)},
         {"blockHash", value.block.hash().toHex()},
         {"block", serialization::KeyValueFileCodec::bytesText(value.block.encode())},
         {"certificate",
          serialization::KeyValueFileCodec::bytesText(value.certificate.encode())}});
    if (content.size() > kValidValueFileLimit) {
        throw std::length_error("Consensus valid value exceeds its file limit.");
    }
    return content;
}

std::string validValuePrefix(const std::filesystem::path& path) {
    return path.filename().string() + kValidValueInfix;
}

} // namespace

std::filesystem::path ConsensusRecoveryStore::validValuePath(
    const std::filesystem::path& path, const crypto::Hash256& digest
) {
    return path.parent_path() / (validValuePrefix(path) + digest.toHex());
}

crypto::Hash256 ConsensusRecoveryStore::validValueDigest(
    std::uint64_t height, const ValidValue& value
) {
    return crypto::sha256(encodeValidValue(height, value));
}

ValidValueReference ConsensusRecoveryStore::saveValidValue(
    const std::filesystem::path& path, std::uint64_t height, const ValidValue& value
) {
    const auto content = encodeValidValue(height, value);
    const ValidValueReference reference{value.round, value.block.hash(),
                                        crypto::sha256(content)};
    // The name commits to the content, so an existing file is never replaced
    // by different bytes and a rewrite of the same value changes nothing.
    storage::AtomicFile::writeTextFile(validValuePath(path, reference.proofDigest), content);
    return reference;
}

std::optional<ValidValue> ConsensusRecoveryStore::loadValidValue(
    const std::filesystem::path& path, std::uint64_t height,
    const ValidValueReference& reference
) {
    const auto file = validValuePath(path, reference.proofDigest);
    std::error_code error;
    if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(file, error)) ||
        error || std::filesystem::file_size(file, error) > kValidValueFileLimit || error) {
        return std::nullopt;
    }
    try {
        const auto content = storage::AtomicFile::readTextFile(file);
        if (content.size() > kValidValueFileLimit ||
            crypto::sha256(content) != reference.proofDigest) {
            return std::nullopt;
        }
        const auto doc = serialization::KeyValueFileCodec::parse(content, kValidValueSchemaId);
        doc.requireOnlyFields({"height", "round", "blockHash", "block", "certificate"});
        std::uint64_t storedHeight = 0;
        std::uint64_t storedRound = 0;
        if (!parseUint64Strict(doc.requireField("height"), storedHeight) ||
            !parseUint64Strict(doc.requireField("round"), storedRound) ||
            storedHeight != height || storedRound != reference.round ||
            doc.requireHash("blockHash") != reference.blockHash) {
            return std::nullopt;
        }
        ValidValue value{storedRound, core::Block::decode(doc.requireBytes("block")),
                         QuorumCertificate::decode(doc.requireBytes("certificate"),
                                                   ValidatorVoteDecision::PREVOTE)};
        if (value.block.hash() != reference.blockHash ||
            encodeValidValue(height, value) != content) {
            return std::nullopt;
        }
        return value;
    } catch (...) {
        return std::nullopt;
    }
}

void ConsensusRecoveryStore::pruneValidValues(
    const std::filesystem::path& path, const std::optional<crypto::Hash256>& keep
) {
    const auto directory = path.parent_path();
    std::error_code error;
    if (directory.empty() || !std::filesystem::is_directory(directory, error)) {
        return;
    }
    const auto prefix = validValuePrefix(path);
    std::vector<std::filesystem::path> stale;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        const auto name = entry.path().filename().string();
        if (!name.starts_with(prefix) || name.size() != prefix.size() + 64) {
            continue;
        }
        const auto digest = crypto::Hash256::fromHex(name.substr(prefix.size()));
        if (digest && digest != keep &&
            std::filesystem::is_regular_file(entry.symlink_status())) {
            stale.push_back(entry.path());
        }
    }
    for (const auto& file : stale) {
        storage::AtomicFile::removeDurable(file);
    }
}

} // namespace nodo::consensus
