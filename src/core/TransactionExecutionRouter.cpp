#include "core/TransactionExecutionRouter.hpp"

#include "core/CoinLotTransactionValidator.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionTypePolicy.hpp"
#include "crypto/Hash256.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <set>

namespace nodo::core {

namespace {
TransactionDomainExecutionResult
dispatchDomain(const Transaction &tx, const AccountStateView &accounts,
               const TransactionExecutionContext &context,
               TransactionHandler handler) {
  TransactionDomainExecutor *domain = context.domainExecutor();
  if (handler == TransactionHandler::TRANSFER) {
    return TransactionDomainExecutionResult::accepted(
        accounts, domain == nullptr ? StateDomains{} : domain->domains());
  }
  if (domain == nullptr) {
    return context.requireDomainExecutor()
               ? TransactionDomainExecutionResult::rejected(
                     "DOMAIN_EXECUTOR_REQUIRED",
                     "Canonical execution context has no domain executor.")
               : TransactionDomainExecutionResult::accepted(accounts, {});
  }
  switch (handler) {
  case TransactionHandler::BURN:
    return domain->applyBurn(tx, accounts, context.blockHeight(),
                             context.blockTimestamp());
  case TransactionHandler::STAKE_DEPOSIT:
    return domain->applyStakeDeposit(tx, accounts, context.blockHeight(),
                                     context.blockTimestamp());
  case TransactionHandler::STAKE_UNLOCK:
    return domain->applyStakeUnlock(tx, accounts, context.blockHeight(),
                                    context.blockTimestamp());
  case TransactionHandler::STAKE_WITHDRAW:
    return domain->applyStakeWithdraw(tx, accounts, context.blockHeight(),
                                      context.blockTimestamp());
  case TransactionHandler::STAKE_TOP_UP:
    return domain->applyStakeTopUp(tx, accounts, context.blockHeight(),
                                   context.blockTimestamp());
  case TransactionHandler::VALIDATOR_REGISTER:
    return domain->applyValidatorRegister(tx, accounts, context.blockHeight(),
                                          context.blockTimestamp());
  case TransactionHandler::VALIDATOR_EXIT_REQUEST:
    return domain->applyValidatorExitRequest(
        tx, accounts, context.blockHeight(), context.blockTimestamp());
  case TransactionHandler::VALIDATOR_UNJAIL_REQUEST:
    return domain->applyValidatorUnjailRequest(
        tx, accounts, context.blockHeight(), context.blockTimestamp());
  case TransactionHandler::VALIDATOR_KEY_ROTATE:
    return domain->applyValidatorKeyRotate(tx, accounts, context.blockHeight(),
                                           context.blockTimestamp());
  case TransactionHandler::GOVERNANCE_PROPOSE:
    return domain->applyGovernanceProposal(tx, accounts, context.blockHeight(),
                                           context.blockTimestamp());
  case TransactionHandler::GOVERNANCE_VOTE:
    return domain->applyGovernanceVote(tx, accounts, context.blockHeight(),
                                       context.blockTimestamp());
  case TransactionHandler::GOVERNANCE_EXECUTE:
    return domain->applyGovernanceExecute(tx, accounts, context.blockHeight(),
                                          context.blockTimestamp());
  case TransactionHandler::TRANSFER:
    break;
  }
  return TransactionDomainExecutionResult::rejected(
      "UNREGISTERED_HANDLER", "Transaction handler is not registered.");
}
} // namespace

TransactionExecutionResult TransactionExecutionRouter::execute(
    const Transaction &transaction,
    const TransactionExecutionContext &context) {
  try {
    std::string shapeReason;
    if (!TransactionTypePolicyRegistry::validateShape(transaction,
                                                      shapeReason)) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::INVALID_TRANSACTION, "INVALID_SHAPE",
          shapeReason);
    }
    const auto &policy =
        TransactionTypePolicyRegistry::policyFor(transaction.type());
    if (!context.enforceAccountState()) {
      const auto domain = dispatchDomain(transaction, context.accounts(),
                                         context, policy.handler);
      if (!domain.applied()) {
        return TransactionExecutionResult::rejected(
            TransactionExecutionStatus::DOMAIN_REJECTED, domain.code(),
            domain.reason());
      }
      std::vector<std::string> domains = policy.touchedDomains;
      std::sort(domains.begin(), domains.end());
      std::vector<std::string> touched = {transaction.fromAddress()};
      if (policy.creditRule == TransactionCreditRule::TARGET_AMOUNT) {
        touched.push_back(transaction.toAddress());
      }
      return TransactionExecutionResult::applied(
          domain.accounts(), TransactionReceipt(), std::move(touched),
          std::move(domains));
    }

    AccountStateView accounts = context.accounts();
    if (!accounts.hasAccount(transaction.fromAddress()) &&
        !context.allowMissingAccounts()) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::INVALID_TRANSACTION, "UNKNOWN_SENDER",
          "Sender account does not exist.");
    }
    const AccountState sender =
        accounts.accountOrDefault(transaction.fromAddress());
    if (!sender.isValid() ||
        sender.nonce() == std::numeric_limits<std::uint64_t>::max() ||
        transaction.nonce() != sender.nonce() + 1) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::INVALID_NONCE, "INVALID_NONCE",
          "Transaction nonce does not match sender state.");
    }
    const utils::Amount debit =
        TransactionTypePolicyRegistry::maximumDebit(transaction);
    if (sender.balance() < debit) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::INSUFFICIENT_BALANCE,
          "INSUFFICIENT_BALANCE",
          "Sender balance is insufficient for this transaction.");
    }

    utils::Amount senderBalance = sender.balance() - debit;
    if (policy.creditRule == TransactionCreditRule::SENDER_AMOUNT) {
      senderBalance = senderBalance + transaction.amount();
    }
    if (!accounts.putAccount(AccountState(sender.address(), senderBalance,
                                          transaction.nonce()))) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::STATE_ERROR, "ACCOUNT_UPDATE_FAILED",
          "Sender account update failed.");
    }

    std::set<std::string> touched = {transaction.fromAddress()};
    if (policy.creditRule == TransactionCreditRule::TARGET_AMOUNT) {
      const AccountState recipient =
          accounts.accountOrDefault(transaction.toAddress());
      if (!accounts.putAccount(AccountState(
              transaction.toAddress(),
              recipient.balance() + transaction.amount(), recipient.nonce()))) {
        return TransactionExecutionResult::rejected(
            TransactionExecutionStatus::STATE_ERROR, "RECIPIENT_UPDATE_FAILED",
            "Recipient account update failed.");
      }
      touched.insert(transaction.toAddress());
    }

    if (!context.feeRecipientAddress().empty()) {
      const AccountState feeRecipient =
          accounts.accountOrDefault(context.feeRecipientAddress());
      if (!accounts.putAccount(
              AccountState(context.feeRecipientAddress(),
                           feeRecipient.balance() + transaction.fee(),
                           feeRecipient.nonce()))) {
        return TransactionExecutionResult::rejected(
            TransactionExecutionStatus::STATE_ERROR, "FEE_UPDATE_FAILED",
            "Fee recipient update failed.");
      }
      touched.insert(context.feeRecipientAddress());
    }

    std::optional<CoinLotRegistry> candidate;
    ExecutedLots lots{transaction.inputCoinLotIds().size(), 0};
    if (policy.handler == TransactionHandler::TRANSFER &&
        context.coinLots() != nullptr) {
      candidate.emplace(*context.coinLots());
      const auto plan = CoinLotTransactionValidator::applyTransfer(
          *candidate, transaction, context.blockHeight());
      lots = {plan.inputLotIds().size(), plan.outputLots().size()};
    }

    const auto domain =
        dispatchDomain(transaction, accounts, context, policy.handler);
    if (!domain.applied()) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::DOMAIN_REJECTED, domain.code(),
          domain.reason());
    }
    accounts = domain.accounts();
    std::vector<std::string> domains = policy.touchedDomains;
    StateDomains commitmentDomains = domain.domains();
    if (context.coinLots() != nullptr) {
      const auto& registry = candidate ? *candidate : *context.coinLots();
      commitmentDomains.set("coin_lots", registry.digest().toBytes());
      if (policy.handler == TransactionHandler::TRANSFER) {
        domains.push_back("coin_lots");
      }
    }
    std::sort(domains.begin(), domains.end());
    domains.erase(std::unique(domains.begin(), domains.end()), domains.end());

    const std::optional<crypto::Hash256> root =
        StateRootCalculator::calculateProtocolStateRoot(accounts,
                                                        commitmentDomains);
    if (!root.has_value()) {
      return TransactionExecutionResult::rejected(
          TransactionExecutionStatus::STATE_ERROR, "STATE_ROOT_UNAVAILABLE",
          "Protocol state root could not be computed after execution.");
    }
    const TransactionReceipt receipt = TransactionReceipt::applied(
        transaction.id(), transaction.type(), transaction.fromAddress(),
        transaction.toAddress(), transaction.amount(), transaction.fee(),
        sender.nonce(), transaction.nonce(), *root, domains);
    auto result = TransactionExecutionResult::applied(
        std::move(accounts), receipt,
        std::vector<std::string>(touched.begin(), touched.end()),
        std::move(domains), lots);
    if (candidate) *context.coinLots() = std::move(*candidate);
    return result;
  } catch (const std::exception &error) {
    return TransactionExecutionResult::rejected(
        TransactionExecutionStatus::STATE_ERROR, "EXECUTION_EXCEPTION",
        error.what());
  }
}

} // namespace nodo::core
