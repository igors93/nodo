#include "economics/ProtectionEconomicsRebuilder.hpp"

#include "economics/GenesisRewardRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"

#include <stdexcept>

namespace nodo::economics {

ProtectionEconomicsState ProtectionEconomicsRebuilder::rebuildFromBlockchain(
    const core::Blockchain &blockchain) {
  if (blockchain.hasSnapshotBase()) {
    throw std::logic_error(
        "Rebuilding the protection economy requires history from genesis.");
  }
  if (!blockchain.isValid(false)) {
    throw std::invalid_argument(
        "Cannot rebuild protection economy from invalid blockchain.");
  }

  ProtectionEconomicsState state;
  blockchain.forEachBlock([&](const core::Block &block) {
    if (!block.isValid(false)) {
      throw std::invalid_argument(
          "Cannot rebuild protection economy from invalid block.");
    }
    for (const auto &record : block.records()) {
      applyLedgerRecord(state, record, block.index());
    }
    return true;
  });

  if (!state.isValid()) {
    throw std::logic_error(
        "Protection economy rebuild produced invalid state.");
  }

  return state;
}

ProtectionEconomicsState ProtectionEconomicsRebuilder::rebuildFromBlocks(
    const std::vector<core::Block> &blocks) {
  ProtectionEconomicsState state;

  for (const auto &block : blocks) {
    if (block.isSnapshotBase() || !block.isValid(false)) {
      throw std::invalid_argument(
          "Cannot rebuild protection economy from invalid block.");
    }

    for (const auto &record : block.records()) {
      applyLedgerRecord(state, record, block.index());
    }
  }

  if (!state.isValid()) {
    throw std::logic_error(
        "Protection economy rebuild produced invalid state.");
  }

  return state;
}

void ProtectionEconomicsRebuilder::applyLedgerRecord(
    ProtectionEconomicsState &state, const core::LedgerRecord &record,
    std::uint64_t blockIndex) {
  if (!isProtectionRecord(record.type())) {
    return;
  }

  switch (record.type()) {
  case core::LedgerRecordType::VALIDATION_WORK:
    applyValidationWorkRecord(state, record);
    return;

  case core::LedgerRecordType::VALIDATOR_SCORE:
    applyValidatorScoreRecord(state, record);
    return;

  case core::LedgerRecordType::PROTECTION_EPOCH:
    applyProtectionEpochRecord(state, record);
    return;

  case core::LedgerRecordType::GENESIS_REWARD:
    applyGenesisRewardRecord(state, record, blockIndex);
    return;

  default:
    return;
  }
}

bool ProtectionEconomicsRebuilder::isProtectionRecord(
    core::LedgerRecordType type) {
  return type == core::LedgerRecordType::VALIDATION_WORK ||
         type == core::LedgerRecordType::VALIDATOR_SCORE ||
         type == core::LedgerRecordType::PROTECTION_EPOCH ||
         type == core::LedgerRecordType::GENESIS_REWARD;
}

void ProtectionEconomicsRebuilder::applyValidationWorkRecord(
    ProtectionEconomicsState &state, const core::LedgerRecord &record) {
  const ValidationWorkRecord work =
      ValidationWorkRecord::decode(record.payload());
  if (work.result() == ValidationWorkResult::ACCEPTED) {
    state.applyAcceptedWork(work.validatorAddress(), work.workWeight());
  }
}

void ProtectionEconomicsRebuilder::applyValidatorScoreRecord(
    ProtectionEconomicsState &state, const core::LedgerRecord &record) {
  const ValidatorScoreRecord score =
      ValidatorScoreRecord::decode(record.payload());
  state.applyValidatorScore(score.validatorAddress(), score.newScore());
}

void ProtectionEconomicsRebuilder::applyProtectionEpochRecord(
    ProtectionEconomicsState &state, const core::LedgerRecord &record) {
  const ProtectionEpoch epoch = ProtectionEpoch::decode(record.payload());
  state.applyProtectionEpochTotals(epoch.securityEmission(),
                                   epoch.rewardPool());
}

void ProtectionEconomicsRebuilder::applyGenesisRewardRecord(
    ProtectionEconomicsState &state, const core::LedgerRecord &record,
    std::uint64_t blockIndex) {
  const GenesisRewardRecord reward =
      GenesisRewardRecord::decode(record.payload());
  state.applyGenesisReward(record.sourceId(), reward.validatorAddress(),
                           reward.amount(), blockIndex, reward.timestamp());
}

} // namespace nodo::economics
