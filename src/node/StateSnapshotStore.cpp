#include "node/StateSnapshotStore.hpp"

#include "core/StateRootCalculator.hpp"
#include "crypto/Hash256.hpp"
#include "storage/AtomicFile.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>

namespace nodo::node {

namespace {

// Digest of the complete serialized state, every byte included.
crypto::Hash256 hashStatePayload(const std::string& serialized) {
    return crypto::sha256(serialized);
}

bool parseUint64Strict(const std::string& value, std::uint64_t& out) {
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
        const unsigned long long parsed = std::stoull(value, &parsedCharacters);
        if (parsedCharacters != value.size()) {
            return false;
        }
        out = static_cast<std::uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

StateSnapshotStore::StateSnapshotStore(std::filesystem::path snapshotPath)
    : m_path(std::move(snapshotPath))
{}

bool StateSnapshotStore::save(
    const core::State& state,
    std::uint64_t blockHeight
) {
    if (state.currentBlockIndex() != blockHeight) {
        return false;
    }

    try {
        const std::string serializedState = state.serialize();
        const std::optional<crypto::Hash256> stateRoot =
            core::StateRootCalculator::calculateAccountStateRoot(
                state.accountStateView()
            );

        if (!stateRoot.has_value()) {
            return false;
        }

        // Full-state hash guards against tampering of any field not covered by
        // the account root (e.g. validator registry jailed/tombstoned flags,
        // slashed amounts, or applied transaction ids).
        const crypto::Hash256 fullStateHash = hashStatePayload(serializedState);

        std::ostringstream contents;
        contents << HEADER << "\n"
                 << blockHeight << "\n"
                 << stateRoot->toHex() << "\n"
                 << fullStateHash.toHex() << "\n"
                 << serializedState;

        storage::AtomicFile::writeTextFile(m_path, contents.str());

        return true;
    } catch (...) {
        return false;
    }
}

std::optional<core::State> StateSnapshotStore::load(
    std::uint64_t expectedHeight
) const {
    if (!std::filesystem::exists(m_path)) {
        return std::nullopt;
    }

    try {
        std::ifstream in(m_path, std::ios::binary);
        if (!in) {
            return std::nullopt;
        }

        std::string headerLine;
        std::string heightLine;
        std::string storedStateRootLine;
        std::string storedFullStateHashLine;
        if (!std::getline(in, headerLine)) return std::nullopt;
        if (headerLine != std::string(HEADER)) return std::nullopt;
        if (!std::getline(in, heightLine)) return std::nullopt;
        if (!std::getline(in, storedStateRootLine)) return std::nullopt;
        if (!std::getline(in, storedFullStateHashLine)) return std::nullopt;
        const std::optional<crypto::Hash256> storedStateRoot =
            crypto::Hash256::fromHex(storedStateRootLine);
        const std::optional<crypto::Hash256> storedFullStateHash =
            crypto::Hash256::fromHex(storedFullStateHashLine);
        if (!storedStateRoot.has_value() || !storedFullStateHash.has_value()) {
            return std::nullopt;
        }

        std::uint64_t parsedHeight = 0;
        if (!parseUint64Strict(heightLine, parsedHeight)) {
            return std::nullopt;
        }
        if (parsedHeight != expectedHeight) {
            return std::nullopt;
        }

        std::ostringstream serializedState;
        serializedState << in.rdbuf();
        if (!serializedState || serializedState.str().empty()) {
            return std::nullopt;
        }

        core::State state =
            core::State::deserialize(serializedState.str());

        if (state.currentBlockIndex() != parsedHeight) {
            return std::nullopt;
        }

        const std::optional<crypto::Hash256> calculatedRoot =
            core::StateRootCalculator::calculateAccountStateRoot(
                state.accountStateView()
            );
        if (!calculatedRoot.has_value() || calculatedRoot != storedStateRoot) {
            return std::nullopt;
        }

        // Verify the full-state hash to detect tampering in fields not covered
        // by the account root (validator registry, economic state, etc.).
        if (hashStatePayload(serializedState.str()) != *storedFullStateHash) {
            return std::nullopt;
        }

        return state;
    } catch (...) {
        return std::nullopt;
    }
}

bool StateSnapshotStore::exists() const {
    return std::filesystem::exists(m_path);
}

void StateSnapshotStore::remove() {
    if (std::filesystem::exists(m_path)) {
        std::filesystem::remove(m_path);
    }
}

std::uint64_t StateSnapshotStore::snapshotHeight() const {
    if (!std::filesystem::exists(m_path)) {
        return 0;
    }

    std::ifstream in(m_path, std::ios::binary);
    if (!in) return 0;

    std::string headerLine, heightLine;
    if (!std::getline(in, headerLine)) return 0;
    if (headerLine != std::string(HEADER)) return 0;

    if (!std::getline(in, heightLine)) return 0;

    std::uint64_t parsedHeight = 0;
    if (!parseUint64Strict(heightLine, parsedHeight)) {
        return 0;
    }

    return parsedHeight;
}

std::filesystem::path StateSnapshotStore::path() const {
    return m_path;
}

} // namespace nodo::node
