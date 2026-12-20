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

} // namespace

std::string PersistedTipState::encode() const {
  if (genesisConfigId.isZero() || blockHash.isZero() || stateRoot.isZero() ||
      accountRoot.isZero()) {
    throw std::invalid_argument(
        "PersistedTipState requires non-zero genesis, block, state, and "
        "account commitments.");
  }
  if (accounts.size() > std::numeric_limits<std::uint32_t>::max() ||
      protocolDomains.size() > std::numeric_limits<std::uint32_t>::max()) {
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
    serialization::writeAccount(writer, account.address());
    writer.writeAmount(account.balance());
    writer.writeUInt64(account.nonce());
  }

  writer.writeUInt32(static_cast<std::uint32_t>(protocolDomains.size()));
  for (const auto &[name, payload] : protocolDomains) {
    if (name.empty()) {
      throw std::invalid_argument(
          "PersistedTipState domain name cannot be empty.");
    }
    writer.writeString(name);
    writer.writeString(payload);
  }

  std::string result = writer.byteString();
  if (result.size() > kMaxEncodedBytes) {
    throw std::length_error("PersistedTipState encoding exceeds maximum size.");
  }
  return result;
}

PersistedTipState PersistedTipState::decode(std::string_view bytes) {
  if (bytes.empty() || bytes.size() > kMaxEncodedBytes) {
    throw std::invalid_argument("PersistedTipState size is out of range.");
  }
  serialization::CanonicalReader reader(std::string(bytes), kMaxEncodedBytes);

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
  for (std::uint32_t i = 0; i < domainCount; ++i) {
    std::string name = reader.readString();
    if (name.empty()) {
      throw std::invalid_argument(
          "PersistedTipState domain name cannot be empty.");
    }
    if (!state.protocolDomains.empty() &&
        !(state.protocolDomains.rbegin()->first < name)) {
      throw std::invalid_argument(
          "PersistedTipState domains are not strictly ordered.");
    }
    std::string payload = reader.readString();
    state.protocolDomains.emplace(std::move(name), std::move(payload));
  }

  reader.requireFullyConsumed();
  return state;
}

} // namespace nodo::storage
