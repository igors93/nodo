#include "utils/SafeScalar.hpp"
#include "node/FastSyncSnapshot.hpp"

#include "core/StateRootCalculator.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/StakeBacking.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

// Smallest encodings: a one-character label account, and an empty domain.
constexpr std::size_t kMinAccountBytes = 1 + 4 + 8 + 8;
constexpr std::size_t kMinDomainBytes = 4 + 4;

bool isSafeScalar(const std::string &value) {
  return utils::isSafeIdentifier(value, std::string::npos, "_-.:#");
}

std::vector<core::AccountState>
sortedAccounts(std::vector<core::AccountState> accounts) {
  std::sort(
      accounts.begin(), accounts.end(),
      [](const core::AccountState &left, const core::AccountState &right) {
        return left.address() < right.address();
      });
  return accounts;
}

// H("SNAPSHOT/DOMAINS", u32(count) || (str(name) || bytes(payload))...).
crypto::Hash256
digestProtocolDomains(const std::map<std::string, std::string> &domains) {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(domains.size()));
  for (const auto &[name, payload] : domains) {
    writer.writeString(name);
    writer.writeString(payload);
  }
  return crypto::taggedHash("SNAPSHOT/DOMAINS", writer.byteString());
}

std::int64_t checkedMinimumFee(const config::GenesisConfig &genesisConfig) {
  const std::uint64_t raw =
      genesisConfig.networkParameters().minimumFeeRawUnits();
  if (raw >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::overflow_error("minimum fee exceeds supported Amount range");
  }
  return static_cast<std::int64_t>(raw);
}

} // namespace

FastSyncSnapshot::FastSyncSnapshot()
    : m_genesisConfigId(), m_chainId(""), m_networkName(""), m_blockHeight(0),
      m_blockHash(), m_stateRoot(), m_accountRoot(),
      m_protocolDomainDigest(), m_accounts(), m_createdAt(0) {}

FastSyncSnapshot::FastSyncSnapshot(
    crypto::Hash256 genesisConfigId, std::string chainId, std::string networkName,
    std::uint64_t blockHeight, crypto::Hash256 blockHash, crypto::Hash256 stateRoot,
    crypto::Hash256 accountRoot, crypto::Hash256 protocolDomainDigest,
    std::vector<core::AccountState> accounts, std::int64_t createdAt,
    std::map<std::string, std::string> protocolDomains)
    : m_genesisConfigId(std::move(genesisConfigId)),
      m_chainId(std::move(chainId)), m_networkName(std::move(networkName)),
      m_blockHeight(blockHeight), m_blockHash(blockHash),
      m_stateRoot(stateRoot), m_accountRoot(accountRoot),
      m_protocolDomainDigest(protocolDomainDigest),
      m_accounts(sortedAccounts(std::move(accounts))), m_createdAt(createdAt),
      m_protocolDomains(std::move(protocolDomains)) {}

const crypto::Hash256&FastSyncSnapshot::genesisConfigId() const {
  return m_genesisConfigId;
}
const std::string &FastSyncSnapshot::chainId() const { return m_chainId; }
const std::string &FastSyncSnapshot::networkName() const {
  return m_networkName;
}
std::uint64_t FastSyncSnapshot::blockHeight() const { return m_blockHeight; }
const crypto::Hash256 &FastSyncSnapshot::blockHash() const { return m_blockHash; }
const crypto::Hash256 &FastSyncSnapshot::stateRoot() const { return m_stateRoot; }
const crypto::Hash256 &FastSyncSnapshot::accountRoot() const {
  return m_accountRoot;
}
const crypto::Hash256 &FastSyncSnapshot::protocolDomainDigest() const {
  return m_protocolDomainDigest;
}
const std::vector<core::AccountState> &FastSyncSnapshot::accounts() const {
  return m_accounts;
}
std::int64_t FastSyncSnapshot::createdAt() const { return m_createdAt; }
const std::map<std::string, std::string> &
FastSyncSnapshot::protocolDomains() const {
  return m_protocolDomains;
}

core::AccountStateView FastSyncSnapshot::accountStateView() const {
  core::AccountStateView view;
  for (const core::AccountState &account : m_accounts) {
    if (!view.putAccount(account)) {
      throw std::logic_error(
          "Fast-sync snapshot contains invalid account state.");
    }
  }
  return view;
}

bool FastSyncSnapshot::isValid() const {
  if (m_genesisConfigId.isZero() || !isSafeScalar(m_chainId) ||
      !isSafeScalar(m_networkName) || m_blockHeight == 0 ||
      m_blockHash.isZero() || m_stateRoot.isZero() ||
      m_accountRoot.isZero() || m_protocolDomainDigest.isZero() ||
      m_createdAt <= 0) {
    return false;
  }

  std::set<std::string> seenAccounts;
  for (const core::AccountState &account : m_accounts) {
    if (!account.isValid()) {
      return false;
    }
    if (!seenAccounts.insert(account.address()).second) {
      return false;
    }
  }

  try {
    return core::StateRootCalculator::calculateAccountStateRoot(
               accountStateView()) == m_accountRoot;
  } catch (...) {
    return false;
  }
}

bool FastSyncSnapshot::verifiesProtocolStateRoot(const config::GenesisConfig *genesis) const {
  return verifiedExecutionState(genesis).has_value();
}

std::optional<ProtocolExecutionState>
FastSyncSnapshot::verifiedExecutionState(const config::GenesisConfig *genesis) const {
  try {
    if (!isValid() || m_protocolDomains.empty() ||
        digestProtocolDomains(m_protocolDomains) != m_protocolDomainDigest ||
        (genesis && genesis->deterministicId() != m_genesisConfigId))
      return std::nullopt;
    const auto accounts = accountStateView();
    if (core::StateRootCalculator::calculateProtocolStateRoot(accounts, m_protocolDomains) !=
        m_stateRoot)
      return std::nullopt;
    auto execution = ProtocolDomainCodec::decodeState(m_protocolDomains);
    StakeBacking::verify(accounts, execution, m_blockHeight, genesis);
    return execution;
  } catch (...) {
    return std::nullopt;
  }
}

crypto::Hash256 FastSyncSnapshot::digest() const {
  return crypto::taggedHash("SNAPSHOT", encode());
}

std::string FastSyncSnapshot::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::STATE_SNAPSHOT);
  writer.writeHash(m_genesisConfigId);
  writer.writeString(m_chainId);
  writer.writeString(m_networkName);
  writer.writeUInt64(m_blockHeight);
  writer.writeHash(m_blockHash);
  writer.writeHash(m_stateRoot);
  writer.writeHash(m_accountRoot);
  writer.writeHash(m_protocolDomainDigest);
  writer.writeInt64(m_createdAt);
  writer.writeUInt32(static_cast<std::uint32_t>(m_accounts.size()));
  for (const core::AccountState &account : m_accounts) {
    serialization::writeAccount(writer, account.address());
    writer.writeAmount(account.balance());
    writer.writeUInt64(account.nonce());
  }
  writer.writeUInt32(static_cast<std::uint32_t>(m_protocolDomains.size()));
  for (const auto &[name, payload] : m_protocolDomains) {
    writer.writeString(name);
    writer.writeString(payload);
  }
  return writer.byteString();
}

FastSyncSnapshot FastSyncSnapshot::decode(std::string_view bytes) {
  serialization::CanonicalReader reader =
      serialization::openObject(serialization::ObjectKind::STATE_SNAPSHOT,
                                bytes, MAX_ENCODED_BYTES);
  const crypto::Hash256 genesisConfigId = reader.readHash();
  std::string chainId = reader.readString();
  std::string networkName = reader.readString();
  const std::uint64_t blockHeight = reader.readUInt64();
  const crypto::Hash256 blockHash = reader.readHash();
  const crypto::Hash256 stateRoot = reader.readHash();
  const crypto::Hash256 accountRoot = reader.readHash();
  const crypto::Hash256 protocolDomainDigest = reader.readHash();
  const std::int64_t createdAt = reader.readInt64();

  // A count is untrusted: readCount() refuses one the input cannot hold.
  const std::uint32_t accountCount = reader.readCount(kMinAccountBytes);
  std::vector<core::AccountState> accounts;
  accounts.reserve(accountCount);
  for (std::uint32_t index = 0; index < accountCount; ++index) {
    std::string address = serialization::readAccount(reader);
    const auto balance = reader.readAmount();
    const std::uint64_t nonce = reader.readUInt64();
    if (index > 0 && !(accounts.back().address() < address)) {
      throw std::invalid_argument("Snapshot accounts are not ordered.");
    }
    accounts.emplace_back(std::move(address),
                          balance, nonce);
  }

  const std::uint32_t domainCount = reader.readCount(kMinDomainBytes);
  std::map<std::string, std::string> protocolDomains;
  for (std::uint32_t index = 0; index < domainCount; ++index) {
    std::string name = reader.readString();
    if (!protocolDomains.empty() &&
        !(protocolDomains.rbegin()->first < name)) {
      throw std::invalid_argument("Snapshot domains are not ordered.");
    }
    std::string payload = reader.readString();
    protocolDomains.emplace(std::move(name), std::move(payload));
  }
  reader.requireFullyConsumed();

  FastSyncSnapshot snapshot(genesisConfigId, std::move(chainId),
                            std::move(networkName), blockHeight, blockHash,
                            stateRoot, accountRoot, protocolDomainDigest,
                            std::move(accounts), createdAt,
                            std::move(protocolDomains));
  if (!snapshot.isValid()) {
    throw std::invalid_argument(
        "Fast-sync snapshot failed structural validation.");
  }
  return snapshot;
}

FastSyncSnapshot FastSyncSnapshot::fromReplayState(
    const config::GenesisConfig &genesisConfig, std::uint64_t blockHeight,
    const crypto::Hash256 &blockHash, const ProtocolReplayState &replayState,
    std::int64_t createdAt) {
  if (!genesisConfig.isValid() || blockHeight == 0 || blockHash.isZero() ||
      createdAt <= 0) {
    throw std::invalid_argument(
        "Cannot build fast-sync snapshot from invalid metadata.");
  }
  const std::optional<crypto::Hash256> accountRoot =
      core::StateRootCalculator::calculateAccountStateRoot(
          replayState.accounts);
  if (!accountRoot.has_value() || !replayState.stateRoot.has_value()) {
    throw std::invalid_argument(
        "Cannot build fast-sync snapshot from invalid replay state.");
  }

  StakeBacking::verify(replayState.accounts, replayState.execution, blockHeight, &genesisConfig);
  auto domains = protocolExecutionDomains(replayState.execution);
  if (core::StateRootCalculator::calculateProtocolStateRoot(replayState.accounts, domains) !=
      replayState.stateRoot)
    throw std::invalid_argument("Snapshot domains differ from the finalized protocol state.");
  const crypto::Hash256 protocolDigest = digestProtocolDomains(domains);

  return FastSyncSnapshot(
      genesisConfig.deterministicId(),
      genesisConfig.networkParameters().chainId(),
      genesisConfig.networkParameters().networkName(), blockHeight, blockHash,
      *replayState.stateRoot, *accountRoot, protocolDigest,
      replayState.accounts.accounts(), createdAt, std::move(domains));
}

FastSyncSnapshot FastSyncSnapshot::fromRuntime(const NodeRuntime &runtime,
                                               std::int64_t createdAt) {
  if (!runtime.isValid()) {
    throw std::invalid_argument(
        "Cannot build fast-sync snapshot from invalid runtime.");
  }
  const ProtocolReplayState replay = ProtocolStateTransition::replayStateFromRuntime(
      runtime,
      checkedMinimumFee(runtime.config().genesisConfig()));
  return fromReplayState(runtime.config().genesisConfig(),
                         runtime.blockchain().tipHeight(),
                         runtime.blockchain().tipHash(), replay,
                         createdAt);
}

} // namespace nodo::node
