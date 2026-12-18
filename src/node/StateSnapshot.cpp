#include "node/StateSnapshot.hpp"

#include "serialization/ObjectCodec.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <algorithm>
#include <sstream>
#include <utility>

namespace nodo::node {

namespace {

// V2: the canonical digest carries raw 32-byte hashes (roadmap 2.2).
constexpr const char* STATE_SNAPSHOT_SCHEMA_VERSION =
    "NODO_STATE_SNAPSHOT_V2";

std::vector<core::AccountState> sortedAccounts(
    std::vector<core::AccountState> accounts
) {
    std::sort(
        accounts.begin(),
        accounts.end(),
        [](const core::AccountState& left, const core::AccountState& right) {
            return left.address() < right.address();
        }
    );

    return accounts;
}

} // namespace

StateSnapshot::StateSnapshot()
    : m_schemaVersion(""),
      m_blockHeight(0),
      m_blockHash(),
      m_commitment(),
      m_accounts(),
      m_validatorRegistryDigest(),
      m_createdAt(0) {}

StateSnapshot::StateSnapshot(
    std::string schemaVersion,
    std::uint64_t blockHeight,
    crypto::Hash256 blockHash,
    core::StateCommitment commitment,
    std::vector<core::AccountState> accounts,
    crypto::Hash256 validatorRegistryDigest,
    std::int64_t createdAt
) : m_schemaVersion(std::move(schemaVersion)),
    m_blockHeight(blockHeight),
    m_blockHash(blockHash),
    m_commitment(std::move(commitment)),
    m_accounts(sortedAccounts(std::move(accounts))),
    m_validatorRegistryDigest(validatorRegistryDigest),
    m_createdAt(createdAt) {}

const std::string& StateSnapshot::schemaVersion() const { return m_schemaVersion; }
std::uint64_t StateSnapshot::blockHeight() const { return m_blockHeight; }
const crypto::Hash256& StateSnapshot::blockHash() const { return m_blockHash; }
const core::StateCommitment& StateSnapshot::commitment() const { return m_commitment; }
const std::vector<core::AccountState>& StateSnapshot::accounts() const { return m_accounts; }
const crypto::Hash256& StateSnapshot::validatorRegistryDigest() const { return m_validatorRegistryDigest; }
std::int64_t StateSnapshot::createdAt() const { return m_createdAt; }

bool StateSnapshot::isValid() const {
    if (m_schemaVersion != STATE_SNAPSHOT_SCHEMA_VERSION ||
        m_blockHeight == 0 ||
        m_blockHash.isZero() ||
        m_createdAt <= 0 ||
        !m_commitment.isValid() ||
        m_commitment.blockHeight() != m_blockHeight ||
        m_commitment.blockHash() != m_blockHash ||
        m_validatorRegistryDigest.isZero()) {
        return false;
    }

    std::string previousAddress;

    for (std::size_t index = 0; index < m_accounts.size(); ++index) {
        const auto& account = m_accounts[index];

        if (!account.isValid()) {
            return false;
        }

        if (index != 0 && account.address() <= previousAddress) {
            return false;
        }

        previousAddress = account.address();
    }

    return core::StateCommitment::hashAccounts(m_accounts) ==
           m_commitment.accountRoot();
}

crypto::Hash256 StateSnapshot::canonicalDigest() const {
    nodo::serialization::CanonicalWriter writer;
    writer.writeUInt64(m_blockHeight);
    writer.writeHash(m_blockHash);
    writer.writeHash(m_commitment.finalizedStateRoot());
    writer.writeHash(m_validatorRegistryDigest);
    writer.writeUInt32(static_cast<std::uint32_t>(m_accounts.size()));

    for (const auto& account : m_accounts) {
        serialization::writeAccount(writer, account.address());
        writer.writeInt64(account.balance().rawUnits());
        writer.writeUInt64(account.nonce());
    }

    return crypto::taggedHash("STATE-SNAPSHOT", writer.bytes());
}

std::string StateSnapshot::serialize() const {
    std::ostringstream output;
    output << "StateSnapshot{"
           << "schemaVersion=" << m_schemaVersion
           << ";blockHeight=" << m_blockHeight
           << ";blockHash=" << m_blockHash.toHex()
           << ";stateRoot=" << m_commitment.finalizedStateRoot().toHex()
           << ";validatorRegistryDigest=" << m_validatorRegistryDigest.toHex()
           << ";accountCount=" << m_accounts.size()
           << ";createdAt=" << m_createdAt
           << ";snapshotDigest=" << canonicalDigest().toHex()
           << "}";
    return output.str();
}

StateSnapshot StateSnapshot::create(
    std::uint64_t blockHeight,
    const crypto::Hash256& blockHash,
    const core::AccountStateView& accountStateView,
    const core::ValidatorRegistry& validatorRegistry,
    const std::vector<core::LedgerRecord>& ledgerRecords,
    std::int64_t createdAt
) {
    const core::StateCommitment commitment =
        core::StateCommitment::calculate(
            blockHeight,
            blockHash,
            accountStateView,
            ledgerRecords,
            validatorRegistry,
            createdAt
        );

    return StateSnapshot(
        STATE_SNAPSHOT_SCHEMA_VERSION,
        blockHeight,
        blockHash,
        commitment,
        accountStateView.accounts(),
        core::StateCommitment::hashValidatorRegistry(validatorRegistry),
        createdAt
    );
}

} // namespace nodo::node
