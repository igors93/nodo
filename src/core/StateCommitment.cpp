#include "core/StateCommitment.hpp"

#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <sstream>
#include <utility>

namespace nodo::core {

namespace {

// V3: accounts, records and validators enter as canonical bytes (ADR 0016).
constexpr const char* STATE_COMMITMENT_SCHEMA_VERSION =
    "NODO_STATE_COMMITMENT_V3";

} // namespace

StateCommitment::StateCommitment()
    : m_schemaVersion(""),
      m_blockHeight(0),
      m_blockHash(),
      m_accountRoot(),
      m_ledgerRoot(),
      m_validatorRoot(),
      m_finalizedStateRoot(),
      m_createdAt(0) {}

StateCommitment::StateCommitment(
    std::string schemaVersion,
    std::uint64_t blockHeight,
    crypto::Hash256 blockHash,
    crypto::Hash256 accountRoot,
    crypto::Hash256 ledgerRoot,
    crypto::Hash256 validatorRoot,
    crypto::Hash256 finalizedStateRoot,
    std::int64_t createdAt
) : m_schemaVersion(std::move(schemaVersion)),
    m_blockHeight(blockHeight),
    m_blockHash(blockHash),
    m_accountRoot(accountRoot),
    m_ledgerRoot(ledgerRoot),
    m_validatorRoot(validatorRoot),
    m_finalizedStateRoot(finalizedStateRoot),
    m_createdAt(createdAt) {}

const std::string& StateCommitment::schemaVersion() const { return m_schemaVersion; }
std::uint64_t StateCommitment::blockHeight() const { return m_blockHeight; }
const crypto::Hash256& StateCommitment::blockHash() const { return m_blockHash; }
const crypto::Hash256& StateCommitment::accountRoot() const { return m_accountRoot; }
const crypto::Hash256& StateCommitment::ledgerRoot() const { return m_ledgerRoot; }
const crypto::Hash256& StateCommitment::validatorRoot() const { return m_validatorRoot; }
const crypto::Hash256& StateCommitment::finalizedStateRoot() const { return m_finalizedStateRoot; }
std::int64_t StateCommitment::createdAt() const { return m_createdAt; }

bool StateCommitment::isValid() const {
    return m_schemaVersion == STATE_COMMITMENT_SCHEMA_VERSION &&
           m_blockHeight > 0 &&
           m_finalizedStateRoot == combineRoots(
               m_accountRoot,
               m_ledgerRoot,
               m_validatorRoot,
               m_blockHeight,
               m_blockHash
           ) &&
           m_createdAt > 0;
}

std::string StateCommitment::serialize() const {
    std::ostringstream output;
    output << "StateCommitment{"
           << "schemaVersion=" << m_schemaVersion
           << ";blockHeight=" << m_blockHeight
           << ";blockHash=" << m_blockHash.toHex()
           << ";accountRoot=" << m_accountRoot.toHex()
           << ";ledgerRoot=" << m_ledgerRoot.toHex()
           << ";validatorRoot=" << m_validatorRoot.toHex()
           << ";finalizedStateRoot=" << m_finalizedStateRoot.toHex()
           << ";createdAt=" << m_createdAt
           << "}";
    return output.str();
}

crypto::Hash256 StateCommitment::hashAccounts(
    const std::vector<AccountState>& accounts
) {
    std::vector<AccountState> sortedAccounts = accounts;

    std::sort(
        sortedAccounts.begin(),
        sortedAccounts.end(),
        [](const AccountState& left, const AccountState& right) {
            return left.address() < right.address();
        }
    );

    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(sortedAccounts.size()));
    for (const auto& account : sortedAccounts) {
        serialization::writeAccount(writer, account.address());
        writer.writeInt64(account.balance().rawUnits());
        writer.writeUInt64(account.nonce());
    }
    return crypto::taggedHash("COMMITMENT/accounts", writer.bytes());
}

crypto::Hash256 StateCommitment::hashLedgerRecords(
    const std::vector<LedgerRecord>& records
) {
    serialization::CanonicalWriter writer;
    writer.writeUInt32(static_cast<std::uint32_t>(records.size()));
    for (const auto& record : records) {
        writer.writeString(record.encode());
    }
    return crypto::taggedHash("COMMITMENT/records", writer.bytes());
}

crypto::Hash256 StateCommitment::hashValidatorRegistry(
    const ValidatorRegistry& validatorRegistry
) {
    return crypto::taggedHash("COMMITMENT/validators",
                              validatorRegistry.encode());
}

crypto::Hash256 StateCommitment::combineRoots(
    const crypto::Hash256& accountRoot,
    const crypto::Hash256& ledgerRoot,
    const crypto::Hash256& validatorRoot,
    std::uint64_t blockHeight,
    const crypto::Hash256& blockHash
) {
    serialization::CanonicalWriter writer;
    writer.writeUInt64(blockHeight);
    writer.writeHash(blockHash);
    writer.writeHash(accountRoot);
    writer.writeHash(ledgerRoot);
    writer.writeHash(validatorRoot);

    return crypto::taggedHash("COMMITMENT/state", writer.bytes());
}

StateCommitment StateCommitment::calculate(
    std::uint64_t blockHeight,
    const crypto::Hash256& blockHash,
    const AccountStateView& accountStateView,
    const std::vector<LedgerRecord>& ledgerRecords,
    const ValidatorRegistry& validatorRegistry,
    std::int64_t createdAt
) {
    const crypto::Hash256 accountRoot =
        hashAccounts(accountStateView.accounts());

    const crypto::Hash256 ledgerRoot =
        hashLedgerRecords(ledgerRecords);

    const crypto::Hash256 validatorRoot =
        hashValidatorRegistry(validatorRegistry);

    return StateCommitment(
        STATE_COMMITMENT_SCHEMA_VERSION,
        blockHeight,
        blockHash,
        accountRoot,
        ledgerRoot,
        validatorRoot,
        combineRoots(
            accountRoot,
            ledgerRoot,
            validatorRoot,
            blockHeight,
            blockHash
        ),
        createdAt
    );
}

} // namespace nodo::core
