#include "node/consensus/BlockSigningValidation.hpp"

#include "core/BlockStateTransitionValidator.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/consensus/ConsensusHeight.hpp"

#include <limits>
#include <stdexcept>

namespace nodo::consensus {

void requireSignableBlock(const node::NodeRuntime &runtime, const core::Block &block) {
  const auto fee = runtime.effectiveMinimumFeeRawUnits();
  if (!runtime.isRunning() || !isActiveConsensusHeight(runtime, block.index()) ||
      runtime.config().genesisConfig().networkParameters().isHistoricalReplay() ||
      fee > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::invalid_argument("Invalid signing context.");
  }
  const auto context = node::RuntimeAccountStateBuilder::previewContextAtTip(
      runtime, static_cast<std::int64_t>(fee));
  const auto result = core::BlockStateTransitionValidator::validateCandidateBlock(
      runtime.blockchain(), block, context);
  if (!result.accepted()) throw std::invalid_argument(result.reason());
  std::string reason;
  if (!node::EpochRewardSettlementService::candidateRecordsMatch(runtime, block, reason)) {
    throw std::invalid_argument(reason);
  }
}

} // namespace nodo::consensus
