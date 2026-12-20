#ifndef NODO_CORE_BLOCK_CAPACITY_HPP
#define NODO_CORE_BLOCK_CAPACITY_HPP

#include "core/Block.hpp"
#include "core/TransactionExecutionResult.hpp"
#include "economics/V1ResourceFee.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::core {

// Capacity accounting for the development binary format. The fee split and
// receipt schema remain those of this network. V1 has its own typed codec.
class BlockCapacity {
public:
  using Meter = economics::V1ResourceFee;
  static constexpr Meter::Parameters limits{
      Meter::kMaxTxBytes, Meter::kMaxBodyBytes,
      Meter::kMaxTxBytes + Meter::kTxUnitOverhead, Meter::kMinBlockUnits, 0, 1};

  static std::size_t transactionLimit(std::uint64_t networkLimit);
  static bool supportsEpoch(std::size_t validators);
  static std::size_t committedFramingBytes();
  static std::size_t nestedBytes(const LedgerRecord &record);
  static std::string checkBody(const Block &block, std::uint64_t networkLimit);

  static std::optional<std::uint64_t> transactionUnits(
      TransactionType type, std::size_t txBytes, std::size_t receiptBytes,
      ExecutedLots lots, std::size_t effects);

  // Consume the result of local execution in ledger order. Nothing in the
  // received header or an artifact's advisory sections supplies these counts.
  bool charge(const Transaction &tx, const TransactionExecutionResult &result);
  bool chargeCached(const Transaction &tx);
  std::optional<std::uint64_t> finish(const Block &committed,
                                      std::size_t validators) const;

private:
  bool add(const Transaction &tx, std::size_t encoded, ExecutedLots lots,
           std::size_t effects);
  std::vector<std::uint64_t> m_transactions;
  std::uint64_t m_receiptBytes = 0;
  std::size_t m_actions = 0;
};

} // namespace nodo::core

#endif
