#ifndef NODO_CORE_STATE_TRANSITION_PREVIEW_CONTEXT_HPP
#define NODO_CORE_STATE_TRANSITION_PREVIEW_CONTEXT_HPP

#include "core/AccountStateView.hpp"
#include "core/CoinLotRegistry.hpp"
#include "core/LedgerRecord.hpp"
#include "core/StateDomains.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionExecutionContext.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <optional>
#include <functional>
#include <string>

namespace nodo::core {

class DeterministicStateTransitionResult {
public:
    static DeterministicStateTransitionResult accepted(
        AccountStateView accounts,
        StateDomains domains
    );

    static DeterministicStateTransitionResult rejected(std::string reason);

    bool valid() const;
    const std::string& reason() const;
    const AccountStateView& accounts() const;
    const StateDomains& domains() const;

private:
    bool m_valid = false;
    std::string m_reason;
    AccountStateView m_accounts;
    StateDomains m_domains;
};

using DeterministicStateDomainTransition = std::function<
    DeterministicStateTransitionResult(
        const AccountStateView&,
        utils::Amount,
        const std::vector<Transaction>&,
        const std::vector<LedgerRecord>&,
        std::int64_t
    )
>;

class StateTransitionPreviewContext {
public:
    StateTransitionPreviewContext();

    StateTransitionPreviewContext(
        std::int64_t minimumFeeRawUnits,
        AccountStateView accountStateView,
        bool allowMissingAccounts,
        bool enforceAccountState,
        std::string feeRecipientAddress = "",
        std::int64_t wallClockNow = 0,
        std::string expectedChainId = "",
        std::string networkName = "",
        StateDomains deterministicStateDomains = {},
        DeterministicStateDomainTransition stateDomainTransition = {},
        TransactionDomainExecutorFactory domainExecutorFactory = {},
        bool requireDomainExecutor = false,
        std::uint64_t baseFeePerUnit = 0
    );

    static StateTransitionPreviewContext structuralOnly(
        std::int64_t minimumFeeRawUnits
    );

    std::uint64_t baseFeePerUnit() const { return m_baseFeePerUnit; }
    std::int64_t minimumFeeRawUnits() const;
    const AccountStateView& accountStateView() const;
    bool allowMissingAccounts() const;
    bool enforceAccountState() const;
    const std::string& feeRecipientAddress() const;
    std::int64_t wallClockNow() const;
    const std::string& expectedChainId() const;
    bool protocolAuthorizationEnabled() const;
    const crypto::ProtocolCryptoContext& cryptoContext() const;
    const StateDomains& deterministicStateDomains() const;
    DeterministicStateTransitionResult transitionProtocolState(
        const AccountStateView& accounts,
        utils::Amount totalFee,
        const std::vector<Transaction>& transactions,
        const std::vector<LedgerRecord>& protocolRecords,
        std::int64_t blockTimestamp
    ) const;

    bool coinLotPreviewEnabled() const;
    const CoinLotRegistry& coinLotRegistry() const;
    void enableCoinLotPreview(CoinLotRegistry registry);

    std::unique_ptr<TransactionDomainExecutor> createDomainExecutor() const;
    bool requireDomainExecutor() const;
    bool hasDomainExecutorFactory() const;
    bool hasStateDomainTransition() const;

    bool isValid() const;
    bool isAuthoritativeProtocolContext() const;
    std::string protocolAuthorityRejectionReason() const;
    std::string serialize() const;

private:
    std::uint64_t m_baseFeePerUnit = 0;
    std::int64_t m_minimumFeeRawUnits;
    AccountStateView m_accountStateView;
    bool m_allowMissingAccounts;
    bool m_enforceAccountState;
    std::string m_feeRecipientAddress;
    std::int64_t m_wallClockNow;
    std::string m_expectedChainId;
    std::optional<crypto::ProtocolCryptoContext> m_cryptoContext;
    StateDomains m_deterministicStateDomains;
    DeterministicStateDomainTransition m_stateDomainTransition;
    TransactionDomainExecutorFactory m_domainExecutorFactory;
    bool m_requireDomainExecutor;
    std::optional<CoinLotRegistry> m_coinLotRegistry;
};

} // namespace nodo::core

#endif
