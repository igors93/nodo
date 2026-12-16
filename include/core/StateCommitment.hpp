#ifndef NODO_CORE_STATE_COMMITMENT_HPP
#define NODO_CORE_STATE_COMMITMENT_HPP

#include "core/AccountStateView.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/Hash256.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::core {

/*
 * StateCommitment is the first explicit state-root primitive for Nodo. It does
 * not mutate state. It deterministically commits to account state, ledger
 * records and validator registry data at one finalized block boundary.
 */
class StateCommitment {
public:
    StateCommitment();

    StateCommitment(
        std::string schemaVersion,
        std::uint64_t blockHeight,
        crypto::Hash256 blockHash,
        crypto::Hash256 accountRoot,
        crypto::Hash256 ledgerRoot,
        crypto::Hash256 validatorRoot,
        crypto::Hash256 finalizedStateRoot,
        std::int64_t createdAt
    );

    const std::string& schemaVersion() const;
    std::uint64_t blockHeight() const;
    const crypto::Hash256& blockHash() const;
    const crypto::Hash256& accountRoot() const;
    const crypto::Hash256& ledgerRoot() const;
    const crypto::Hash256& validatorRoot() const;
    const crypto::Hash256& finalizedStateRoot() const;
    std::int64_t createdAt() const;

    bool isValid() const;
    std::string serialize() const;

    static crypto::Hash256 hashAccounts(
        const std::vector<AccountState>& accounts
    );

    static crypto::Hash256 hashLedgerRecords(
        const std::vector<LedgerRecord>& records
    );

    static crypto::Hash256 hashValidatorRegistry(
        const ValidatorRegistry& validatorRegistry
    );

    static crypto::Hash256 combineRoots(
        const crypto::Hash256& accountRoot,
        const crypto::Hash256& ledgerRoot,
        const crypto::Hash256& validatorRoot,
        std::uint64_t blockHeight,
        const crypto::Hash256& blockHash
    );

    static StateCommitment calculate(
        std::uint64_t blockHeight,
        const crypto::Hash256& blockHash,
        const AccountStateView& accountStateView,
        const std::vector<LedgerRecord>& ledgerRecords,
        const ValidatorRegistry& validatorRegistry,
        std::int64_t createdAt
    );

private:
    std::string m_schemaVersion;
    std::uint64_t m_blockHeight;
    crypto::Hash256 m_blockHash;
    crypto::Hash256 m_accountRoot;
    crypto::Hash256 m_ledgerRoot;
    crypto::Hash256 m_validatorRoot;
    crypto::Hash256 m_finalizedStateRoot;
    std::int64_t m_createdAt;
};

} // namespace nodo::core

#endif
