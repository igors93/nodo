#ifndef NODO_CORE_TRANSACTION_EXECUTION_CONTEXT_HPP
#define NODO_CORE_TRANSACTION_EXECUTION_CONTEXT_HPP

#include "core/AccountStateView.hpp"
#include "core/LedgerRecord.hpp"
#include "core/StateDomains.hpp"
#include "core/Transaction.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace nodo::core {

class Block;

class TransactionDomainExecutionResult {
public:
  static TransactionDomainExecutionResult
  accepted(AccountStateView accounts,
           StateDomains domains);
  static TransactionDomainExecutionResult rejected(std::string code,
                                                   std::string reason);

  bool applied() const;
  const std::string &code() const;
  const std::string &reason() const;
  const AccountStateView &accounts() const;
  const StateDomains &domains() const;

private:
  bool m_applied = false;
  std::string m_code;
  std::string m_reason;
  AccountStateView m_accounts;
  StateDomains m_domains;
};

class TransactionDomainExecutor {
public:
  virtual ~TransactionDomainExecutor() = default;

  // Capacity depends on the authenticated network and the frozen set at the
  // block's height. Only the executor can also project the post-state set.
  virtual std::uint64_t maxTransactionsPerBlock() const = 0;
  virtual std::size_t accountedValidators(const Block &committed) const = 0;

  virtual TransactionDomainExecutionResult applyBurn(const Transaction &,
                                                     const AccountStateView &,
                                                     std::uint64_t,
                                                     std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyStakeDeposit(const Transaction &, const AccountStateView &,
                    std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyStakeUnlock(const Transaction &, const AccountStateView &, std::uint64_t,
                   std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyStakeWithdraw(const Transaction &, const AccountStateView &,
                     std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyStakeTopUp(const Transaction &, const AccountStateView &, std::uint64_t,
                  std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyValidatorRegister(const Transaction &, const AccountStateView &,
                         std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyValidatorExitRequest(const Transaction &, const AccountStateView &,
                            std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyValidatorUnjailRequest(const Transaction &, const AccountStateView &,
                              std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyValidatorKeyRotate(const Transaction &, const AccountStateView &,
                          std::uint64_t, std::int64_t);
  virtual TransactionDomainExecutionResult
  applyGovernanceProposal(const Transaction &, const AccountStateView &,
                          std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyGovernanceVote(const Transaction &, const AccountStateView &,
                      std::uint64_t, std::int64_t) = 0;
  virtual TransactionDomainExecutionResult
  applyGovernanceExecute(const Transaction &, const AccountStateView &,
                         std::uint64_t, std::int64_t) = 0;

  virtual TransactionDomainExecutionResult
  finalizeBlock(const AccountStateView &accounts, utils::Amount totalFee,
                const std::vector<LedgerRecord> &protocolRecords,
                std::uint64_t blockHeight, std::int64_t blockTimestamp) = 0;

  // Only a funded runtime executor can commit the canonical lot domain.
  // Structural tools and historical replay cannot supply this authority.
  virtual bool isHistoricalReplay() const { return false; }
  virtual bool hasMonetaryLedger() const { return false; }
  virtual TransactionDomainExecutionResult applyTransfer(
      const Transaction &, const AccountStateView &accounts, std::uint64_t) {
    return TransactionDomainExecutionResult::accepted(accounts, domains());
  }
  virtual StateDomains domains() const = 0;

  // A preview keeps all domain mutations private until the caller accepts
  // the complete block, including its commitments and resource budget.
  virtual void publish() {}
};

class TransactionExecutionContext {
public:
  TransactionExecutionContext(
      AccountStateView accounts, std::uint64_t blockHeight,
      std::int64_t blockTimestamp, bool enforceAccountState,
      bool allowMissingAccounts, bool requireDomainExecutor,
      std::string feeRecipientAddress,
      TransactionDomainExecutor *domainExecutor);

  const AccountStateView &accounts() const;
  std::uint64_t blockHeight() const;
  std::int64_t blockTimestamp() const;
  bool enforceAccountState() const;
  bool allowMissingAccounts() const;
  bool requireDomainExecutor() const;
  const std::string &feeRecipientAddress() const;
  TransactionDomainExecutor *domainExecutor() const;

private:
  AccountStateView m_accounts;
  std::uint64_t m_blockHeight;
  std::int64_t m_blockTimestamp;
  bool m_enforceAccountState;
  bool m_allowMissingAccounts;
  bool m_requireDomainExecutor;
  std::string m_feeRecipientAddress;
  TransactionDomainExecutor *m_domainExecutor;
};

using TransactionDomainExecutorFactory =
    std::function<std::unique_ptr<TransactionDomainExecutor>()>;

} // namespace nodo::core

#endif
