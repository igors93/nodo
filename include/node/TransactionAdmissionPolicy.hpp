#ifndef NODO_NODE_TRANSACTION_ADMISSION_POLICY_HPP
#define NODO_NODE_TRANSACTION_ADMISSION_POLICY_HPP

#include "core/AccountStateView.hpp"
#include "core/Transaction.hpp"
#include "core/ValidatorRegistry.hpp"
#include "mempool/Mempool.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/StakingRegistry.hpp"

#include <cstdint>
#include <string>

namespace nodo::node {

class NodeRuntime;

class TransactionAdmissionContext {
public:
    // Runtime admission obtains every domain and the expected price from
    // the same parent. The simple constructor remains useful for unit checks.
    TransactionAdmissionContext(const core::AccountStateView& accounts,
                                const NodeRuntime& runtime);
    const NodeRuntime* runtime() const { return m_runtime; }
    TransactionAdmissionContext withMempool(const mempool::Mempool& pool) const;
    TransactionAdmissionContext(
        const core::AccountStateView& accounts,
        const mempool::Mempool& mempool,
        const StakingRegistry& staking,
        const core::ValidatorRegistry& validators,
        const GovernanceExecutor& governance,
        std::uint64_t nextBlockHeight,
        std::int64_t finalizedBlockTimestamp
    );

    const core::AccountStateView& accounts() const;
    const mempool::Mempool& mempool() const;
    const StakingRegistry& staking() const;
    const core::ValidatorRegistry& validators() const;
    const GovernanceExecutor& governance() const;
    std::uint64_t nextBlockHeight() const;
    std::int64_t finalizedBlockTimestamp() const;

private:
    const NodeRuntime* m_runtime = nullptr;
    const core::AccountStateView* m_accounts;
    const mempool::Mempool* m_mempool;
    const StakingRegistry* m_staking;
    const core::ValidatorRegistry* m_validators;
    const GovernanceExecutor* m_governance;
    std::uint64_t m_nextBlockHeight;
    std::int64_t m_finalizedBlockTimestamp;
};

class TransactionAdmissionPolicy {
public:
    static bool validateTypeAndPayload(
        const core::Transaction& transaction,
        std::string& reason
    );
    // Isolated domain rules have no authority to accept a transaction.
    static bool checkDomainRules(
        const core::Transaction& transaction,
        const TransactionAdmissionContext& context,
        std::string& reason
    );
    static bool validateDomain(
        const core::Transaction& transaction,
        const TransactionAdmissionContext& context,
        std::string& reason
    );
};

} // namespace nodo::node

#endif
