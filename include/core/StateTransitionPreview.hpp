#ifndef NODO_CORE_STATE_TRANSITION_PREVIEW_HPP
#define NODO_CORE_STATE_TRANSITION_PREVIEW_HPP

#include "core/AccountState.hpp"
#include "core/Block.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include "core/TransactionReceipt.hpp"
#include "utils/Amount.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::core {

enum class StateTransitionPreviewStatus {
    VALID,
    INVALID_BLOCK,
    CAPACITY_EXCEEDED,
    INVALID_CONTEXT,
    INVALID_LEDGER_RECORD,
    INVALID_TRANSACTION,
    UNSUPPORTED_TRANSITION,
    DUPLICATE_TRANSACTION,
    INSUFFICIENT_BALANCE,
    INVALID_NONCE
};

std::string stateTransitionPreviewStatusToString(
    StateTransitionPreviewStatus status
);

class StateTransitionPreviewResult {
public:
    StateTransitionPreviewResult();

    static StateTransitionPreviewResult valid(
        std::size_t processedTransactionCount,
        utils::Amount totalFee,
        std::vector<std::string> touchedAccounts,
        std::vector<std::string> touchedDomains,
        std::vector<crypto::Hash256> transactionIds,
        AccountStateView accountState,
        crypto::Hash256 stateRoot,
        std::vector<TransactionReceipt> receipts,
        crypto::Hash256 receiptsRoot,
        BlockResources resources = {}
    );

    static StateTransitionPreviewResult rejected(
        StateTransitionPreviewStatus status,
        std::string reason,
        std::size_t processedTransactionCount
    );

    const BlockResources& resources() const { return m_resources; }
    StateTransitionPreviewStatus status() const;
    const std::string& reason() const;
    bool accepted() const;
    std::size_t processedTransactionCount() const;
    utils::Amount totalFee() const;
    const std::vector<std::string>& touchedAccounts() const;
    const std::vector<std::string>& touchedDomains() const;
    const std::vector<crypto::Hash256>& transactionIds() const;
    // The complete post-state. It shares every account the block left alone.
    const AccountStateView& accountState() const;
    std::vector<AccountState> resultingAccounts() const;
    const crypto::Hash256& stateRoot() const;
    const std::vector<TransactionReceipt>& receipts() const;
    const crypto::Hash256& receiptsRoot() const;

    std::string serialize() const;

private:
    friend class StateTransitionPreview;
    BlockResources m_resources{};
    StateTransitionPreviewStatus m_status;
    std::string m_reason;
    std::size_t m_processedTransactionCount;
    utils::Amount m_totalFee;
    std::vector<std::string> m_touchedAccounts;
    std::vector<std::string> m_touchedDomains;
    std::vector<crypto::Hash256> m_transactionIds;
    AccountStateView m_accountState;
    crypto::Hash256 m_stateRoot;
    std::vector<TransactionReceipt> m_receipts;
    crypto::Hash256 m_receiptsRoot;
};

class StateTransitionPreview {
public:
    static StateTransitionPreviewResult previewBlock(
        const Block& block,
        std::int64_t minimumFeeRawUnits
    );

    static StateTransitionPreviewResult previewBlock(
        const Block& block,
        const StateTransitionPreviewContext& context
    );
};

} // namespace nodo::core

#endif
