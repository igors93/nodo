#include "utils/SafeScalar.hpp"
#include "node/FastSyncSnapshot.hpp"

#include "core/StateRootCalculator.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "serialization/CanonicalHash.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

bool isSafeScalar(const std::string &value) {
  return utils::isSafeIdentifier(value, std::string::npos, "_-.:#");
}

std::uint64_t parseU64(const std::string &value, const std::string &field) {
  if (value.empty()) {
    throw std::invalid_argument("empty uint64 field: " + field);
  }
  for (const char c : value) {
    if (c < '0' || c > '9') {
      throw std::invalid_argument("malformed uint64 field: " + field);
    }
  }
  std::size_t used = 0;
  const unsigned long long parsed = std::stoull(value, &used);
  if (used != value.size()) {
    throw std::invalid_argument("malformed uint64 field: " + field);
  }
  return static_cast<std::uint64_t>(parsed);
}

std::int64_t parseI64(const std::string &value, const std::string &field) {
  if (value.empty()) {
    throw std::invalid_argument("empty int64 field: " + field);
  }
  for (std::size_t i = 0; i < value.size(); ++i) {
    const char c = value[i];
    if (c == '-' && i == 0 && value.size() > 1) {
      continue;
    }
    if (c < '0' || c > '9') {
      throw std::invalid_argument("malformed int64 field: " + field);
    }
  }
  std::size_t used = 0;
  const long long parsed = std::stoll(value, &used);
  if (used != value.size()) {
    throw std::invalid_argument("malformed int64 field: " + field);
  }
  return static_cast<std::int64_t>(parsed);
}

// A count is untrusted until the document is known to hold that many entries:
// every account or domain needs its own fields, so a larger count is refused
// before any loop or allocation uses it.
std::uint64_t parseCount(const serialization::KeyValueFileDocument &document,
                         const std::string &field,
                         std::uint64_t fieldsPerEntry) {
  const std::uint64_t count = parseU64(document.requireField(field), field);
  if (count > document.fields().size() / fieldsPerEntry) {
    throw std::invalid_argument("count exceeds the snapshot fields: " + field);
  }
  return count;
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

crypto::Hash256
digestProtocolDomains(const std::map<std::string, std::string> &domains) {
  nodo::serialization::CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(domains.size()));
  for (const auto &[name, digest] : domains) {
    writer.writeString(name);
    writer.writeString(digest);
  }
  return nodo::serialization::CanonicalHash::hashBytes(
      writer.bytes(), "NODO_FAST_SYNC_PROTOCOL_DOMAIN_DIGEST_V1");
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
    : m_genesisConfigId(""), m_chainId(""), m_networkName(""), m_blockHeight(0),
      m_blockHash(), m_stateRoot(), m_accountRoot(),
      m_protocolDomainDigest(), m_accounts(), m_createdAt(0) {}

FastSyncSnapshot::FastSyncSnapshot(
    std::string genesisConfigId, std::string chainId, std::string networkName,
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

const std::string &FastSyncSnapshot::genesisConfigId() const {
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
  if (!isSafeScalar(m_genesisConfigId) || !isSafeScalar(m_chainId) ||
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

bool FastSyncSnapshot::verifiesProtocolStateRoot() const {
  if (!isValid() || m_protocolDomains.empty()) {
    return false;
  }
  try {
    if (digestProtocolDomains(m_protocolDomains) != m_protocolDomainDigest) {
      return false;
    }
    // Strict decode rejects malformed, non-round-tripping or inconsistent
    // domains (for example validator_weights not matching validators).
    (void)ProtocolDomainCodec::decodeState(m_protocolDomains);
    return core::StateRootCalculator::calculateProtocolStateRoot(
               accountStateView(), m_protocolDomains) == m_stateRoot;
  } catch (...) {
    return false;
  }
}

crypto::Hash256 FastSyncSnapshot::digest() const {
  nodo::serialization::CanonicalWriter writer;
  writer.writeString(SCHEMA_VERSION);
  writer.writeString(m_genesisConfigId);
  writer.writeString(m_chainId);
  writer.writeString(m_networkName);
  writer.writeUInt64(m_blockHeight);
  writer.writeHash(m_blockHash);
  writer.writeHash(m_stateRoot);
  writer.writeHash(m_accountRoot);
  writer.writeHash(m_protocolDomainDigest);

  writer.writeUInt32(static_cast<std::uint32_t>(m_protocolDomains.size()));
  for (const auto &[name, data] : m_protocolDomains) {
    writer.writeString(name);
    writer.writeString(data);
  }

  writer.writeUInt32(static_cast<std::uint32_t>(m_accounts.size()));
  for (const core::AccountState &account : m_accounts) {
    writer.writeString(account.address());
    writer.writeString(std::to_string(account.balance().rawUnits()));
    writer.writeUInt64(account.nonce());
  }
  return nodo::serialization::CanonicalHash::hashBytes(
      writer.bytes(), "NODO_FAST_SYNC_SNAPSHOT_DIGEST_V2");
}

std::string FastSyncSnapshot::serialize() const {
  std::vector<std::pair<std::string, std::string>> fields;
  fields.emplace_back("genesisConfigId", m_genesisConfigId);
  fields.emplace_back("chainId", m_chainId);
  fields.emplace_back("networkName", m_networkName);
  fields.emplace_back("blockHeight", std::to_string(m_blockHeight));
  fields.emplace_back("blockHash", m_blockHash.toHex());
  fields.emplace_back("stateRoot", m_stateRoot.toHex());
  fields.emplace_back("accountRoot", m_accountRoot.toHex());
  fields.emplace_back("protocolDomainDigest", m_protocolDomainDigest.toHex());
  fields.emplace_back("createdAt", std::to_string(m_createdAt));
  fields.emplace_back("accountCount", std::to_string(m_accounts.size()));

  for (std::size_t i = 0; i < m_accounts.size(); ++i) {
    const std::string prefix = "account." + std::to_string(i) + ".";
    fields.emplace_back(prefix + "address", m_accounts[i].address());
    fields.emplace_back(prefix + "balanceRaw",
                        std::to_string(m_accounts[i].balance().rawUnits()));
    fields.emplace_back(prefix + "nonce",
                        std::to_string(m_accounts[i].nonce()));
  }

  fields.emplace_back("domainCount", std::to_string(m_protocolDomains.size()));
  std::size_t domainIdx = 0;
  for (const auto &[name, data] : m_protocolDomains) {
    const std::string prefix = "domain." + std::to_string(domainIdx) + ".";
    fields.emplace_back(prefix + "name", name);
    fields.emplace_back(prefix + "data", data);
    domainIdx++;
  }

  fields.emplace_back("snapshotDigest", digest().toHex());
  return serialization::KeyValueFileCodec::serialize(SCHEMA_VERSION, fields);
}

FastSyncSnapshot FastSyncSnapshot::deserialize(const std::string &serialized) {
  const serialization::KeyValueFileDocument doc =
      serialization::KeyValueFileCodec::parse(serialized, SCHEMA_VERSION);

  const std::uint64_t accountCount = parseCount(doc, "accountCount", 3);

  std::set<std::string> allowed = {"genesisConfigId", "chainId",
                                   "networkName",     "blockHeight",
                                   "blockHash",       "stateRoot",
                                   "accountRoot",     "protocolDomainDigest",
                                   "createdAt",       "accountCount",
                                   "snapshotDigest"};
  for (std::uint64_t i = 0; i < accountCount; ++i) {
    const std::string prefix = "account." + std::to_string(i) + ".";
    allowed.insert(prefix + "address");
    allowed.insert(prefix + "balanceRaw");
    allowed.insert(prefix + "nonce");
  }

  std::uint64_t domainCount = 0;
  allowed.insert("domainCount");
  if (doc.hasField("domainCount")) {
    domainCount = parseCount(doc, "domainCount", 2);
    for (std::uint64_t i = 0; i < domainCount; ++i) {
      const std::string prefix = "domain." + std::to_string(i) + ".";
      allowed.insert(prefix + "name");
      allowed.insert(prefix + "data");
    }
  }

  doc.requireOnlyFields(allowed);

  std::vector<core::AccountState> accounts;
  accounts.reserve(static_cast<std::size_t>(accountCount));
  for (std::uint64_t i = 0; i < accountCount; ++i) {
    const std::string prefix = "account." + std::to_string(i) + ".";
    accounts.emplace_back(
        doc.requireField(prefix + "address"),
        utils::Amount::fromRawUnits(parseI64(
            doc.requireField(prefix + "balanceRaw"), prefix + "balanceRaw")),
        parseU64(doc.requireField(prefix + "nonce"), prefix + "nonce"));
  }

  std::map<std::string, std::string> protocolDomains;
  for (std::uint64_t i = 0; i < domainCount; ++i) {
    const std::string prefix = "domain." + std::to_string(i) + ".";
    protocolDomains.emplace(doc.requireField(prefix + "name"),
                            doc.requireField(prefix + "data"));
  }

  FastSyncSnapshot snapshot(
      doc.requireField("genesisConfigId"), doc.requireField("chainId"),
      doc.requireField("networkName"),
      parseU64(doc.requireField("blockHeight"), "blockHeight"),
      crypto::Hash256::parseHex(doc.requireField("blockHash"), "blockHash"),
      crypto::Hash256::parseHex(doc.requireField("stateRoot"), "stateRoot"),
      crypto::Hash256::parseHex(doc.requireField("accountRoot"), "accountRoot"),
      crypto::Hash256::parseHex(doc.requireField("protocolDomainDigest"),
                                "protocolDomainDigest"),
      std::move(accounts), parseI64(doc.requireField("createdAt"), "createdAt"),
      std::move(protocolDomains));

  if (!snapshot.isValid()) {
    throw std::invalid_argument(
        "Fast-sync snapshot failed structural validation.");
  }
  if (crypto::Hash256::fromHex(doc.requireField("snapshotDigest")) !=
      snapshot.digest()) {
    throw std::invalid_argument("Fast-sync snapshot digest mismatch.");
  }
  if (snapshot.serialize() != serialized) {
    throw std::invalid_argument(
        "Fast-sync snapshot serialization is not canonical.");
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

  auto domains = protocolExecutionDomains(replayState.execution);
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
                         runtime.blockchain().latestBlock().index(),
                         runtime.blockchain().latestBlock().hash(), replay,
                         createdAt);
}

} // namespace nodo::node
