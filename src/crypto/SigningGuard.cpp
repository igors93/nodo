#include "crypto/SigningGuard.hpp"

#include "consensus/ValidatorVoteRecord.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "serialization/ObjectCodec.hpp"
#include "storage/AtomicFile.hpp"
#include "storage/ExclusiveFileLock.hpp"

#include <charconv>
#include <chrono>
#include <limits>
#include <system_error>
#include <thread>
#include <utility>

namespace nodo::crypto {

namespace {

constexpr auto kLegacyState = "NODO_OUT_OF_PROCESS_SIGNER_STATE_V1";
constexpr std::string_view kState = "NODO_OUT_OF_PROCESS_SIGNER_STATE_V2\n";
constexpr std::string_view kNetworkState = "NODO_SIGNING_GUARD_V3\n";
constexpr std::size_t kMaxStateBytes = 1024;
constexpr std::size_t kMaxChainIdBytes = 128;
// Another signer holds the lock only while it checks, signs and writes.
constexpr auto kLockWait = std::chrono::seconds(2);

auto coordinate(const SigningWatermark& mark) {
    return std::pair{mark.height, mark.round};
}

void validateSlot(const SigningWatermark& slot, bool proposal, bool keyBound) {
    if (slot.height == 0 && slot == SigningWatermark{}) {
        return;
    }
    if (!slot.height || !slot.round || (proposal && !slot.target) ||
        (slot.target && slot.target->isZero()) ||
        (slot.digest && (!keyBound || slot.digest->isZero()))) {
        throw std::invalid_argument("Invalid signer watermark.");
    }
}

void validateNetwork(const SigningNetwork& network) {
    if (network.chainId.empty() || network.chainId.size() > kMaxChainIdBytes ||
        network.genesisId.isZero()) {
        throw std::invalid_argument("Invalid signing network.");
    }
}

void writeSlot(serialization::CanonicalWriter& writer, const SigningWatermark& slot) {
    writer.writeUInt64(slot.height);
    writer.writeUInt64(slot.round);
    serialization::writeOptionalHash(writer, slot.target);
    serialization::writeOptionalHash(writer, slot.digest);
}

SigningWatermark readSlot(serialization::CanonicalReader& reader) {
    return {reader.readUInt64(), reader.readUInt64(),
            serialization::readOptionalHash(reader),
            serialization::readOptionalHash(reader)};
}

std::uint64_t legacyNumber(const std::string& text) {
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end ||
        (text.size() > 1 && text.front() == '0')) {
        throw std::invalid_argument("Invalid legacy signer coordinate.");
    }
    return value;
}

SigningWatermark readLegacySlot(const serialization::KeyValueFileDocument& document,
                                const std::string& prefix) {
    const auto height = legacyNumber(document.requireField(prefix + "Height"));
    const auto round = legacyNumber(document.requireField(prefix + "Round"));
    const auto hash = document.requireField(prefix + "Hash");
    if (height == 0 && round == 0 && hash == "NONE") {
        return {};
    }
    if (round > std::numeric_limits<std::uint32_t>::max() ||
        !height || !round || hash == "NONE") {
        throw std::invalid_argument("Invalid legacy signer watermark.");
    }
    const auto target = consensus::voteBlockHashFromText(hash, prefix + "Hash");
    SigningWatermark slot{height, round, target, std::nullopt};
    validateSlot(slot, prefix == "proposal", false);
    return slot;
}

// The whole rule set. Returns the watermarks after the request.
SignerWatermarks allowed(SignerWatermarks state, const SigningRequest& request,
                         const std::optional<SigningNetwork>& network) {
    if (!request.height || !request.round || request.digest.isZero() ||
        (request.target && request.target->isZero())) {
        throw SigningGuardRefusal("Signing request has no valid coordinate or digest.");
    }
    if (request.genesisId && network && *request.genesisId != network->genesisId) {
        throw SigningGuardRefusal("Signing request names another network.");
    }
    const SigningWatermark next{request.height, request.round, request.target, request.digest};
    if (request.step == SigningStep::PROPOSAL) {
        if (!request.target || coordinate(next) < coordinate(state.proposal) ||
            (coordinate(next) == coordinate(state.proposal) && next != state.proposal)) {
            throw SigningGuardRefusal(
                "Proposal conflicts with a proposal already signed at this or a later round.");
        }
        state.proposal = next;
        return state;
    }
    const bool prevote = request.step == SigningStep::PREVOTE;
    auto& slot = prevote ? state.prevote : state.precommit;
    // Keep the cross-step high-water mark. A retry must match its own
    // step's full signed digest.
    if (coordinate(next) < coordinate(state.prevote) ||
        coordinate(next) < coordinate(state.precommit) ||
        (prevote && coordinate(next) == coordinate(state.precommit) &&
         coordinate(next) != coordinate(state.prevote)) ||
        (coordinate(next) == coordinate(slot) && next != slot)) {
        throw SigningGuardRefusal(
            "Vote conflicts with a vote already signed at this or a later round.");
    }
    slot = next;
    return state;
}

std::unique_ptr<storage::ExclusiveFileLock> acquire(const std::filesystem::path& file) {
    const auto lockFile = std::filesystem::path(file.string() + ".lock");
    const auto deadline = std::chrono::steady_clock::now() + kLockWait;
    for (;;) {
        try {
            return std::make_unique<storage::ExclusiveFileLock>(
                lockFile, "signing guard", "Another signer holds the signing guard.");
        } catch (const std::system_error& error) {
            if (error.code() != std::errc::resource_unavailable_try_again ||
                std::chrono::steady_clock::now() >= deadline) {
                throw SigningGuardRefusal(std::string("Signing guard unavailable: ") +
                                          error.what());
            }
        } catch (const std::exception& error) {
            throw SigningGuardRefusal(std::string("Signing guard unavailable: ") + error.what());
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

} // namespace

SignerWatermarks SignerWatermarks::fromFileContents(const std::string& contents) {
    if (contents.size() > kMaxStateBytes) {
        throw std::invalid_argument("Oversized signer state.");
    }
    const bool networkBound = contents.starts_with(kNetworkState);
    if (!networkBound && !contents.starts_with(kState)) {
        const auto document =
            serialization::KeyValueFileCodec::parse(contents, kLegacyState);
        document.requireOnlyFields({
            "proposalHeight", "proposalRound", "proposalHash",
            "voteHeight", "voteRound", "voteHash"
        });
        const auto proposal = readLegacySlot(document, "proposal");
        const auto vote = readLegacySlot(document, "vote");
        // V1 does not identify the step. Fence both and never guess that
        // a new payload at the old coordinate was previously authorized.
        return {std::nullopt, proposal, vote, vote, std::nullopt};
    }

    const auto prefix = networkBound ? kNetworkState : kState;
    serialization::CanonicalReader reader(contents.substr(prefix.size()));
    SignerWatermarks result;
    if (networkBound) {
        SigningNetwork network;
        network.chainId = reader.readString();
        network.genesisId = reader.readHash();
        result.network = network;
    }
    result.validatorKeyId = serialization::readOptionalHash(reader);
    result.proposal = readSlot(reader);
    result.prevote = readSlot(reader);
    result.precommit = readSlot(reader);
    if (reader.readHash() != sha256(std::string_view(contents).substr(
            0, contents.size() - Hash256::SIZE))) {
        throw std::invalid_argument("Signer metadata checksum mismatch.");
    }
    reader.requireFullyConsumed();
    if (result.toFileContents() != contents) {
        throw std::invalid_argument("Noncanonical signer metadata.");
    }
    return result;
}

std::string SignerWatermarks::toFileContents() const {
    if (validatorKeyId && validatorKeyId->isZero()) {
        throw std::invalid_argument("Invalid signer key ID.");
    }
    if (network && !validatorKeyId) {
        throw std::invalid_argument("A network-bound signer state needs its key.");
    }
    validateSlot(proposal, true, validatorKeyId.has_value());
    validateSlot(prevote, false, validatorKeyId.has_value());
    validateSlot(precommit, false, validatorKeyId.has_value());
    serialization::CanonicalWriter writer;
    if (network) {
        validateNetwork(*network);
        writer.writeRaw(kNetworkState);
        writer.writeString(network->chainId);
        writer.writeHash(network->genesisId);
    } else {
        writer.writeRaw(kState);
    }
    serialization::writeOptionalHash(writer, validatorKeyId);
    writeSlot(writer, proposal);
    writeSlot(writer, prevote);
    writeSlot(writer, precommit);
    writer.writeHash(sha256(writer.byteString()));
    if (writer.byteString().size() > kMaxStateBytes) {
        throw std::length_error("Oversized signer state.");
    }
    return writer.byteString();
}

SigningGuard::SigningGuard(std::filesystem::path path, PublicKey key,
                           std::optional<SigningNetwork> network)
    : m_path(std::move(path)), m_key(std::move(key)), m_keyId(m_key.fingerprint()),
      m_network(std::move(network)) {
    if (m_network) {
        validateNetwork(*m_network);
    }
    if (m_path.empty()) {
        m_memory.validatorKeyId = m_keyId;
        m_memory.network = m_network;
        return;
    }
    // Check ownership now so a wrong file never reaches the signing path.
    // Each request reads the file again under the lock.
    std::error_code error;
    const auto status = std::filesystem::symlink_status(m_path, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        throw std::runtime_error("Cannot inspect the signing guard: " + error.message());
    }
    if (std::filesystem::exists(status)) {
        if (!std::filesystem::is_regular_file(status) ||
            std::filesystem::file_size(m_path) > kMaxStateBytes) {
            throw std::runtime_error("Signing guard is not a regular state file.");
        }
        const auto state =
            SignerWatermarks::fromFileContents(storage::AtomicFile::readTextFile(m_path));
        if (state.validatorKeyId && *state.validatorKeyId != m_keyId) {
            throw std::runtime_error("Signer metadata belongs to another validator key.");
        }
        if (state.network && m_network && *state.network != *m_network) {
            throw std::runtime_error("Signer metadata belongs to another network.");
        }
        if (state.network && !m_network) {
            m_network = state.network;
        }
        m_seen = true;
    }
}

SignerWatermarks SigningGuard::readLocked() {
    if (m_path.empty()) {
        return m_memory;
    }
    std::error_code error;
    const auto status = std::filesystem::symlink_status(m_path, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        throw SigningGuardRefusal("Cannot inspect the signing guard: " + error.message());
    }
    SignerWatermarks state;
    if (!std::filesystem::exists(status)) {
        // A guard that existed must never be recreated from nothing.
        if (m_seen) {
            throw SigningGuardRefusal("Signing guard disappeared after it was used.");
        }
    } else {
        try {
            if (!std::filesystem::is_regular_file(status) ||
                std::filesystem::file_size(m_path) > kMaxStateBytes) {
                throw std::invalid_argument("Not a regular signer state file.");
            }
            state = SignerWatermarks::fromFileContents(storage::AtomicFile::readTextFile(m_path));
        } catch (const std::exception& failure) {
            throw SigningGuardRefusal(std::string("Signing guard is unreadable: ") +
                                      failure.what());
        }
        if (state.validatorKeyId && *state.validatorKeyId != m_keyId) {
            throw SigningGuardRefusal("Signing guard belongs to another validator key.");
        }
        if (state.network && m_network && *state.network != *m_network) {
            throw SigningGuardRefusal("Signing guard belongs to another network.");
        }
        m_seen = true;
    }
    // Bind the key, and the network when this signer knows it, at the next
    // write. Legacy fences carry over unchanged.
    state.validatorKeyId = m_keyId;
    if (!state.network) {
        state.network = m_network;
    }
    return state;
}

SignatureBundle SigningGuard::authorize(const SigningRequest& request,
                                        const std::function<SignatureBundle()>& sign) {
    const std::lock_guard<std::mutex> lock(m_mutex);
    if (m_fenced) {
        throw SigningGuardRefusal(
            "Signing guard is fenced after an uncertain state. Reopen it before signing.");
    }
    std::unique_ptr<storage::ExclusiveFileLock> held;
    SignerWatermarks current;
    try {
        if (!m_path.empty()) {
            held = acquire(m_path);
        }
        current = readLocked();
    } catch (const SigningGuardRefusal&) {
        // A busy lock is not a doubt about the state. Anything else is.
        if (held) m_fenced = true;
        throw;
    }
    const auto next = allowed(current, request, current.network);
    SignatureBundle bundle = sign();
    // An exact retry changes nothing durable. Do not write it again.
    if (!m_path.empty() && next == current && m_seen) {
        return bundle;
    }
    try {
        if (m_path.empty()) {
            m_memory = next;
        } else {
            // A sync error can happen after rename. Never release the
            // signature, and do not sign again until the file is reopened.
            m_fenced = true;
            storage::AtomicFile::writeTextFile(m_path, next.toFileContents());
            m_fenced = false;
            m_seen = true;
        }
    } catch (const std::exception& failure) {
        throw SigningGuardRefusal(std::string("Signing guard write failed: ") + failure.what());
    }
    return bundle;
}

const std::filesystem::path& SigningGuard::path() const { return m_path; }
const PublicKey& SigningGuard::key() const { return m_key; }

std::optional<SigningNetwork> SigningGuard::network() const {
    const std::lock_guard<std::mutex> lock(m_mutex);
    return m_network;
}

bool SigningGuard::fenced() const {
    const std::lock_guard<std::mutex> lock(m_mutex);
    return m_fenced;
}

SignerWatermarks SigningGuard::watermarks() {
    const std::lock_guard<std::mutex> lock(m_mutex);
    std::unique_ptr<storage::ExclusiveFileLock> held;
    if (!m_path.empty()) held = acquire(m_path);
    return readLocked();
}

} // namespace nodo::crypto
