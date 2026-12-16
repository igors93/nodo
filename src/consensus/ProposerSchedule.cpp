#include "consensus/ProposerSchedule.hpp"

#include "crypto/Hash256.hpp"

#include <limits>
#include <sstream>
#include <stdexcept>

namespace nodo::consensus {

namespace {

// Big-endian value of the digest's first eight bytes. This equals the value
// of the first sixteen hex digits of its canonical spelling.
std::uint64_t digestPrefixToUint64(
    const crypto::Hash256& digest
) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(digest.bytes()[i]);
    }
    return value;
}

} // namespace

std::string ProposerSchedule::buildSelectionKey(
    const std::string& chainId,
    std::uint64_t height,
    std::uint64_t round
) {
    std::ostringstream oss;
    oss << "NODO_PROPOSER_SELECTION_V1:"
        << chainId << ":"
        << height << ":"
        << round;
    return oss.str();
}

std::string ProposerSchedule::selectProposer(
    const core::ValidatorRegistry& registry,
    const std::string& chainId,
    std::uint64_t height,
    std::uint64_t round
) {
    const auto addresses = registry.eligibleValidatorAddresses();
    if (addresses.empty()) {
        return "";
    }

    const std::uint64_t totalWeight =
        registry.totalConsensusWeight();
    if (totalWeight == 0) {
        return "";
    }

    const std::string key = buildSelectionKey(chainId, height, round);

    const crypto::Hash256 digest =
        crypto::sha256(std::string_view(key.c_str()));

    const std::uint64_t ticket =
        digestPrefixToUint64(digest) % totalWeight;

    std::uint64_t cursor = 0;
    for (const std::string& address : addresses) {
        const std::uint64_t weight =
            registry.consensusWeightFor(address);
        if (weight == 0) {
            continue;
        }
        if (std::numeric_limits<std::uint64_t>::max() - cursor < weight) {
            throw std::overflow_error("Proposer schedule weight overflow.");
        }
        cursor += weight;
        if (ticket < cursor) {
            return address;
        }
    }

    return addresses.back();
}

} // namespace nodo::consensus
