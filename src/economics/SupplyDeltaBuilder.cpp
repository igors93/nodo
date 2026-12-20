#include "economics/SupplyDeltaBuilder.hpp"

#include <stdexcept>

namespace nodo::economics {

SupplyDelta
SupplyDeltaBuilder::build(std::uint64_t blockHeight,
                          const crypto::Hash256 &blockHash, std::uint64_t epoch,
                          utils::Amount supplyBefore,
                          const std::vector<MintRecord> &mintRecords,
                          const std::vector<BurnRecord> &burnRecords) {
  utils::Amount minted;
  for (const auto &mint : mintRecords) {
    minted = minted + mint.amount();
  }
  utils::Amount burned;
  for (const auto &burn : burnRecords) {
    burned = burned + burn.amount();
  }
  // Preserve the historical per-block order. A subsequent burn cannot
  // authorize an overflowing issuance.
  const auto supplyAfter = (supplyBefore + minted).trySubtract(burned);
  if (!supplyAfter) {
    throw std::underflow_error(
        "SupplyDeltaBuilder: burnedAmount exceeds available supply.");
  }
  return SupplyDelta(blockHeight, blockHash, epoch, supplyBefore, minted,
                     burned, *supplyAfter, mintRecords, burnRecords);
}

} // namespace nodo::economics
