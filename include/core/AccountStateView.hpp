#ifndef NODO_CORE_ACCOUNT_STATE_VIEW_HPP
#define NODO_CORE_ACCOUNT_STATE_VIEW_HPP

#include "core/AccountState.hpp"
#include "core/DomainTree.hpp"
#include "core/SparseMerkleTree.hpp"
#include "utils/PersistentMap.hpp"

#include <string>
#include <vector>

namespace nodo::core {

// Accounts and their commitment. Copies share unchanged accounts, so a block
// overlay costs only the accounts that it touches.
class AccountStateView {
public:
    AccountStateView();

    bool hasAccount(
        const std::string& address
    ) const;

    AccountState accountOrDefault(
        const std::string& address
    ) const;

    bool putAccount(
        AccountState account
    );
    bool eraseAccount(const std::string& address);
    std::size_t accountCount() const;
    // Liquid balances only. Stake principal is counted separately.
    utils::Amount totalBalance() const { return m_totalBalance; }
    crypto::Hash256 stateRoot() const;
    MerkleProof inclusionProof(const std::string& address) const;

    // Physical rows are separate from the unchanged account SMT commitment.
    const DomainTree &storageTree() const { return m_storage; }
    static AccountStateView fromTree(const DomainTree &tree);

    std::vector<std::string> knownAddresses() const;
    std::vector<AccountState> accounts() const;

    // Audits every account again, for loading and chain audits.
    bool isValid() const;
    // putAccount() is the only writer and checks each account, so an overlay
    // only has to confirm that the commitment covers the same accounts.
    bool isConsistent() const;
    std::string serialize() const;

private:
    utils::PersistentMap<std::string, AccountState> m_accountsByAddress;
    SparseMerkleTree m_stateTree;
    DomainTree m_storage;
    // Derived alongside the tree. Reject overflow before publishing an overlay.
    utils::Amount m_totalBalance;
};

} // namespace nodo::core

#endif
