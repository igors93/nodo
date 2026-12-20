#ifndef NODO_NODE_FEE_BURN_VALIDATION_HPP
#define NODO_NODE_FEE_BURN_VALIDATION_HPP

#include "economics/SupplyDelta.hpp"
#include "node/FeeEconomics.hpp"

namespace nodo::node {

// A voluntary burn cannot substitute for a missing fee charge. A zero
// charge has no corresponding entry in the burn domain.
inline bool matchesFeeBurn(const economics::SupplyDelta &delta,
                           const FeeBurnRecord &burn) {
  if (!burn.active() || !burn.isValid() || burn.blockHeight() != delta.blockHeight() ||
      burn.supplyBefore() != delta.supplyBefore() || burn.burnAmount() > delta.burnedAmount())
    return false;
  bool seen = false;
  for (const auto &record : delta.burnRecords()) {
    if (record.burnType() != economics::BurnType::FEE_BURN) continue;
    if (seen || record.blockHeight() != delta.blockHeight() || record.epoch() != delta.epoch() ||
        record.burnId() != economics::BurnRecord::feeBurnId(delta.blockHeight()) ||
        record.sourceAddress() != "nodo_fee_pool" || record.amount() != burn.burnAmount())
      return false;
    seen = true;
  }
  return seen == burn.burnAmount().isPositive();
}

} // namespace nodo::node

#endif
