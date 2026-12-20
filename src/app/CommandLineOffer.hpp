#ifndef NODO_APP_COMMAND_LINE_OFFER_HPP
#define NODO_APP_COMMAND_LINE_OFFER_HPP

#include "app/CommandLineInterface.hpp"
#include "core/BlockCapacity.hpp"
#include "node/NodeRuntime.hpp"

#include <stdexcept>

namespace nodo::app {

// An explicit offer is binding, including zero. For automatic pricing use
// the exact signed encoding, which has fixed-width fee and signature fields.
// The local sizing transaction never enters admission, storage or gossip.
template <class Build>
core::Transaction pricedTransaction(const CommandLineOptions &options,
                                    const node::NodeRuntime &runtime,
                                    Build build) {
  if (options.feeProvided) return build(utils::Amount(options.feeRaw));
  const auto units = core::BlockCapacity::estimate(build(utils::Amount{}));
  if (!units) throw std::invalid_argument("Transaction exceeds the resource limit.");
  auto parameters = core::BlockCapacity::limits;
  parameters.feeBase = runtime.effectiveMinimumFeeRawUnits();
  const auto required = core::BlockCapacity::Meter::minimumFee(
      parameters, runtime.nextBaseFeePerUnit(), *units);
  if (!required || *required > utils::Amount::MAX_RAW_UNITS)
    throw std::invalid_argument("Required fee exceeds the monetary limit.");
  return build(utils::Amount(*required));
}

} // namespace nodo::app

#endif
