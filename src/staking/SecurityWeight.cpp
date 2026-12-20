#include "staking/SecurityWeight.hpp"

namespace nodo::staking {

std::uint64_t SecurityWeight::calculateForCoinLot(
    const core::CoinLot& coinLot,
    std::uint64_t currentBlock
) {
    if (!coinLot.isLockedForSecurity()) {
        return 0;
    }

    const std::uint64_t multiplier =
        lockDurationMultiplier(currentBlock, coinLot.lockedUntilBlock());

    // Preserve fractional NODO through the multiplication before rounding.
    return coinLot.amount().mulDiv(multiplier, utils::Amount::UNITS_PER_NODO).rawUnits();
}

std::uint64_t SecurityWeight::lockDurationMultiplier(
    std::uint64_t currentBlock,
    std::uint64_t lockedUntilBlock
) {
    if (lockedUntilBlock <= currentBlock) {
        return 1;
    }

    const std::uint64_t remainingBlocks = lockedUntilBlock - currentBlock;

    /* Remaining lock duration maps to multipliers 1 (<100 blocks), 2 (<500), or 3 (500+). */
    if (remainingBlocks >= 500) {
        return 3;
    }

    if (remainingBlocks >= 100) {
        return 2;
    }

    return 1;
}

} // namespace nodo::staking