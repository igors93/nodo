#include "core/AccountStateView.hpp"
#include "core/StateRootCalculator.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {

AccountStateView::AccountStateView()
    : m_accountsByAddress() {}

bool AccountStateView::hasAccount(
    const std::string& address
) const {
    if (address.empty()) {
        return false;
    }

    return m_accountsByAddress.find(address) != m_accountsByAddress.end();
}

AccountState AccountStateView::accountOrDefault(
    const std::string& address
) const {
    const auto found =
        m_accountsByAddress.find(address);

    if (found == m_accountsByAddress.end()) {
        return AccountState(
            address,
            utils::Amount(),
            0
        );
    }

    return found->second;
}

bool AccountStateView::putAccount(
    AccountState account
) {
    if (!account.isValid() ||
        account.address().find('\0') != std::string::npos) {
        return false;
    }

    const std::string address = account.address();
    const auto existing = m_accountsByAddress.find(address);
    const auto otherBalances = existing == m_accountsByAddress.end()
        ? m_totalBalance : m_totalBalance - existing->second.balance();
    const auto total = otherBalances.tryAdd(account.balance());
    if (!total) return false;

    SparseMerkleTree updated = m_stateTree;
    updated.update(StateRootCalculator::addressKey(address),
                   StateRootCalculator::accountLeafHash(account));
    serialization::CanonicalWriter value;
    value.writeAmount(account.balance());
    value.writeUInt64(account.nonce());
    auto storage = m_storage;
    storage.set(address, value.byteString());
    m_accountsByAddress.insert_or_assign(address, std::move(account));
    m_storage = std::move(storage);
    m_stateTree = std::move(updated);
    m_totalBalance = *total;
    return true;
}

bool AccountStateView::eraseAccount(const std::string& address) {
    const auto found = m_accountsByAddress.find(address);
    if (found == m_accountsByAddress.end()) return false;
    SparseMerkleTree updated = m_stateTree;
    if (!updated.erase(StateRootCalculator::addressKey(address)))
        throw std::logic_error("Account state commitment is inconsistent.");
    const auto total = m_totalBalance - found->second.balance();
    auto storage = m_storage;
    storage.erase(address);
    m_accountsByAddress.erase(address);
    m_storage = std::move(storage);
    m_stateTree = std::move(updated);
    m_totalBalance = total;
    return true;
}

AccountStateView AccountStateView::fromTree(const DomainTree &tree) {
    AccountStateView view;
    tree.forEach([&](const std::string &address, const std::string &bytes) {
        serialization::CanonicalReader reader(bytes);
        const auto balance = reader.readAmount();
        const auto nonce = reader.readUInt64();
        reader.requireFullyConsumed();
        if (!view.putAccount({address, balance, nonce}))
            throw std::invalid_argument("Invalid persisted account row.");
    });
    if (view.m_storage.root() != tree.root())
        throw std::invalid_argument("Noncanonical account tree.");
    view.m_storage = tree;
    return view;
}

std::size_t AccountStateView::accountCount() const {
    return m_accountsByAddress.size();
}

crypto::Hash256 AccountStateView::stateRoot() const {
    if (m_stateTree.size() != m_accountsByAddress.size())
        throw std::logic_error("Account state commitment is inconsistent.");
    return m_stateTree.root();
}

MerkleProof AccountStateView::inclusionProof(const std::string& address) const {
    (void)stateRoot();
    if (!hasAccount(address)) return {};
    return m_stateTree.generateProof(StateRootCalculator::addressKey(address));
}

std::vector<std::string> AccountStateView::knownAddresses() const {
    std::vector<std::string> addresses;

    for (const auto& [address, _] : m_accountsByAddress) {
        addresses.push_back(address);
    }

    return addresses;
}

std::vector<AccountState> AccountStateView::accounts() const {
    std::vector<AccountState> result;

    for (const auto& [_, account] : m_accountsByAddress) {
        result.push_back(account);
    }

    return result;
}

bool AccountStateView::isConsistent() const {
    return m_stateTree.size() == m_accountsByAddress.size();
}

bool AccountStateView::isValid() const {
    if (!isConsistent()) return false;
    utils::Amount total;
    for (const auto& [address, account] : m_accountsByAddress) {
        if (address.empty() ||
            address != account.address() ||
            !account.isValid()) {
            return false;
        }
        const auto next = total.tryAdd(account.balance());
        if (!next) return false;
        total = *next;
    }

    return total == m_totalBalance;
}

std::string AccountStateView::serialize() const {
    std::ostringstream oss;

    oss << "AccountStateView{"
        << "accountCount=" << m_accountsByAddress.size()
        << ";accounts=[";

    bool first = true;

    for (const auto& [_, account] : m_accountsByAddress) {
        if (!first) {
            oss << ",";
        }

        oss << account.serialize();
        first = false;
    }

    oss << "]}";

    return oss.str();
}

} // namespace nodo::core
