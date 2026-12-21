#include "storage/PersistedTipState.hpp"

#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::storage {

namespace {

constexpr std::size_t kMinAccountBytes = 1 + 4 + 8 + 8;
constexpr std::size_t kMinDomainBytes = 4 + 4;
constexpr std::uint32_t kTreeMarker = 0x54524531; // TRE1
constexpr std::uint32_t kEpochMarker = 0x45504331; // EPC1, optional on pre-3.20.2 slots
using Tree = core::DomainTree;
constexpr auto kMaxRows = PersistedTipState::kMaxEncodedBytes / 8;

void requireRoom(std::size_t used, std::size_t needed) {
  if (used > PersistedTipState::kMaxEncodedBytes ||
      needed > PersistedTipState::kMaxEncodedBytes - used)
    throw std::length_error("PersistedTipState encoding exceeds maximum size.");
}

void checkName(const std::string &name) {
  if (name.empty() || name.size() > Tree::kMaxKeyBytes)
    throw std::invalid_argument("Invalid tip state domain name.");
}

} // namespace

void PersistedTipState::validateTrees() const {
  if (trees.empty()) return;
  if (!accounts.empty() || trees.size() > Tree::kMaxKeyBytes)
    throw std::invalid_argument("Conflicting account images or too many tip trees.");
  for (const auto &[name, tree] : trees) {
    checkName(name);
    // Accounts use their existing SMT root. Auxiliary indexes have their
    // own parent commitment. Both are checked by the protocol decoder.
    if (name == "accounts" || name.front() == '@') continue;
    auto it = protocolDomains.find(name);
    if (it == protocolDomains.end() || it->second != tree.summary(name))
      throw std::invalid_argument("Persisted tree and protocol summary disagree.");
  }
}

bool PersistedTipState::sameCommitments(const PersistedTipState &other) const {
  if (trees.size() != other.trees.size()) return false;
  if (trees.empty()) return encode() == other.encode();
  if (height != other.height || genesisConfigId != other.genesisConfigId ||
      blockHash != other.blockHash || stateRoot != other.stateRoot ||
      accountRoot != other.accountRoot || tipArtifactFileHash != other.tipArtifactFileHash ||
      protocolDomains != other.protocolDomains || epochCursor != other.epochCursor ||
      !accounts.empty() || !other.accounts.empty())
    return false;
  auto right = other.trees.begin();
  for (const auto &[name, tree] : trees) {
    if (name != right->first || tree.root() != right->second.root()) return false;
    ++right;
  }
  return true;
}

std::string PersistedTipState::encode() const {
  validateTrees();
  if (genesisConfigId.isZero() || blockHash.isZero() || stateRoot.isZero() ||
      accountRoot.isZero()) {
    throw std::invalid_argument(
        "PersistedTipState requires non-zero genesis, block, state, and "
        "account commitments.");
  }
  if (accounts.size() > kMaxEncodedBytes / kMinAccountBytes ||
      protocolDomains.size() > Tree::kMaxKeyBytes) {
    throw std::length_error("PersistedTipState entry count exceeds limits.");
  }

  std::vector<core::AccountState> orderedAccounts = accounts;
  std::sort(
      orderedAccounts.begin(), orderedAccounts.end(),
      [](const core::AccountState &left, const core::AccountState &right) {
        return left.address() < right.address();
      });
  utils::Amount total;
  for (std::size_t i = 0; i < orderedAccounts.size(); ++i) {
    if (!orderedAccounts[i].isValid()) {
      throw std::invalid_argument(
          "PersistedTipState contains an invalid account.");
    }
    total = total + orderedAccounts[i].balance();
    if (i > 0 && orderedAccounts[i - 1].address() ==
                     orderedAccounts[i].address()) {
      throw std::invalid_argument(
          "PersistedTipState contains duplicate account addresses.");
    }
  }

  serialization::CanonicalWriter writer;
  writer.writeHash(genesisConfigId);
  writer.writeUInt64(height);
  writer.writeHash(blockHash);
  writer.writeHash(stateRoot);
  writer.writeHash(accountRoot);
  writer.writeHash(tipArtifactFileHash);

  writer.writeUInt32(static_cast<std::uint32_t>(orderedAccounts.size()));
  for (const core::AccountState &account : orderedAccounts) {
    if (account.address().size() > Tree::kMaxValueBytes)
      throw std::length_error("Persisted account exceeds the field limit.");
    serialization::writeAccount(writer, account.address());
    writer.writeAmount(account.balance());
    writer.writeUInt64(account.nonce());
    requireRoom(writer.size(), 0);
  }

  writer.writeUInt32(static_cast<std::uint32_t>(protocolDomains.size()));
  for (const auto &[name, payload] : protocolDomains) {
    checkName(name);
    if (payload.size() > Tree::kMaxValueBytes)
      throw std::length_error("Persisted domain exceeds its object decoder limit.");
    requireRoom(writer.size(), 8 + name.size() + payload.size());
    writer.writeString(name);
    writer.writeString(payload);
  }

  if (epochCursor) {
    if (!height || epochCursor->parent.isZero() || epochCursor->digest.isZero())
      throw std::invalid_argument("Invalid finalized epoch cursor.");
    requireRoom(writer.size(), 68);
    writer.writeUInt32(kEpochMarker);
    writer.writeHash(epochCursor->parent);
    writer.writeHash(epochCursor->digest);
  }

  // Portable images are self-contained and capped independently of the
  // physical page store. Routing order is deterministic across machines.
  if (!trees.empty()) {
    writer.writeUInt32(kTreeMarker);
    writer.writeUInt32(static_cast<std::uint32_t>(trees.size()));
    for (const auto &[name, tree] : trees) {
      if (tree.size() > kMaxRows || tree.payloadBytes() > kMaxEncodedBytes)
        throw std::length_error("Tree exceeds the portable tip budget.");
      requireRoom(writer.size(), 8 + name.size() + tree.payloadBytes() + 8 * tree.size());
      writer.writeString(name);
      writer.writeUInt32(static_cast<std::uint32_t>(tree.size()));
      tree.forEach([&](const std::string &key, const std::string &value) {
        requireRoom(writer.size(), 8 + key.size() + value.size());
        writer.writeString(key);
        writer.writeString(value);
      });
    }
  }
  requireRoom(writer.size(), 0);
  return writer.byteString();
}

PersistedTipState PersistedTipState::decode(std::string_view bytes) {
  if (bytes.empty() || bytes.size() > kMaxEncodedBytes) {
    throw std::invalid_argument("PersistedTipState size is out of range.");
  }
  serialization::CanonicalReader reader(std::string(bytes), Tree::kMaxValueBytes);

  PersistedTipState state;
  state.genesisConfigId = reader.readHash();
  state.height = reader.readUInt64();
  state.blockHash = reader.readHash();
  state.stateRoot = reader.readHash();
  state.accountRoot = reader.readHash();
  state.tipArtifactFileHash = reader.readHash();

  if (state.genesisConfigId.isZero() || state.blockHash.isZero() ||
      state.stateRoot.isZero() || state.accountRoot.isZero()) {
    throw std::invalid_argument(
        "PersistedTipState commitments must be non-zero.");
  }

  const std::uint32_t accountCount = reader.readCount(kMinAccountBytes);
  state.accounts.reserve(accountCount);
  utils::Amount total;
  for (std::uint32_t i = 0; i < accountCount; ++i) {
    std::string address = serialization::readAccount(reader);
    const auto balance = reader.readAmount();
    const auto next = total.tryAdd(balance);
    if (!next) throw std::invalid_argument("Persisted account balances exceed the ledger limit.");
    total = *next;
    const std::uint64_t nonce = reader.readUInt64();
    if (i > 0 && !(state.accounts.back().address() < address)) {
      throw std::invalid_argument(
          "PersistedTipState accounts are not strictly ordered.");
    }
    core::AccountState account(std::move(address),
                               balance, nonce);
    if (!account.isValid()) {
      throw std::invalid_argument(
          "PersistedTipState contains an invalid account.");
    }
    state.accounts.push_back(std::move(account));
  }

  const std::uint32_t domainCount = reader.readCount(kMinDomainBytes);
  if (domainCount > Tree::kMaxKeyBytes)
    throw std::length_error("Too many persisted domains.");
  for (std::uint32_t i = 0; i < domainCount; ++i) {
    std::string name = reader.readString();
    checkName(name);
    if (!state.protocolDomains.empty() &&
        !(state.protocolDomains.rbegin()->first < name)) {
      throw std::invalid_argument(
          "PersistedTipState domains are not strictly ordered.");
    }
    std::string payload = reader.readString();
    state.protocolDomains.emplace(std::move(name), std::move(payload));
  }

  if (!reader.remaining()) return state;
  auto marker = reader.readUInt32();
  if (marker == kEpochMarker) {
    state.epochCursor = EpochCursor{reader.readHash(), reader.readHash()};
    if (!state.height || state.epochCursor->parent.isZero() || state.epochCursor->digest.isZero())
      throw std::invalid_argument("Invalid finalized epoch cursor.");
    if (!reader.remaining()) return state;
    marker = reader.readUInt32();
  }
  {
    if (marker != kTreeMarker || !state.accounts.empty())
      throw std::invalid_argument("Unexpected portable tip extension.");
    const auto count = reader.readCount(9);
    if (!count || count > Tree::kMaxKeyBytes)
      throw std::invalid_argument("Invalid portable tree count.");
    for (std::uint32_t i = 0; i < count; ++i) {
      const auto name = reader.readString();
      checkName(name);
      if (!state.trees.empty() && name <= state.trees.rbegin()->first)
        throw std::invalid_argument("Unordered portable tip trees.");
      auto &tree = state.trees[name];
      const auto rows = reader.readCount(8);
      crypto::Hash256 previous;
      for (std::uint32_t j = 0; j < rows; ++j) {
        auto key = reader.readString();
        const auto route = crypto::taggedHash("DOMAIN/KEY/018", key);
        if (j && !(previous < route))
          throw std::invalid_argument("Unordered portable tip rows.");
        previous = route;
        tree.set(std::move(key), reader.readString());
      }
    }
    state.validateTrees();
  }
  reader.requireFullyConsumed();
  return state;
}

} // namespace nodo::storage
