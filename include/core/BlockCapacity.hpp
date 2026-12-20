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

// The development binary format charges its own exact bytes and uses the
// same price adjustment and coefficients as the V1 reference transition.
class BlockCapacity {
public:
  using Meter = economics::V1ResourceFee;
  static constexpr Meter::Parameters limits{
      Meter::kMaxTxBytes, Meter::kMaxBodyBytes,
      Meter::kMaxTxBytes + Meter::kTxUnitOverhead, Meter::kMinBlockUnits, 0, 1};

  static std::size_t transactionLimit(std::uint64_t networkLimit);
  static bool supportsEpoch(std::size_t validators);
  static std::size_t committedFramingBytes(bool metered = true);
  static std::uint64_t nextPrice(const BlockHeader &parent);
  static std::optional<std::uint64_t> estimate(const Transaction &tx);
  static bool feeCovered(const Transaction &tx, std::uint64_t units,
                         std::uint64_t price, std::uint64_t feeBase);
  std::uint64_t lastUnits() const { return m_transactions.at(m_transactions.size() - 1); }
  static std::size_t nestedBytes(const LedgerRecord &record);
  static std::string checkBody(const Block &block, std::uint64_t networkLimit);

  static std::optional<std::uint64_t> transactionUnits(
      TransactionType type, std::size_t txBytes, std::size_t receiptBytes,
      ExecutedLots lots, std::size_t effects);

  // Consume the result of local execution in ledger order. Nothing in the
  // received header or an artifact's advisory sections supplies these counts.
  bool charge(const Transaction &tx, const TransactionExecutionResult &result,
              bool metered = true);
  bool chargeCached(const Transaction &tx, bool metered = true);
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
