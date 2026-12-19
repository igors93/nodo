#include "core/StateRootCalculator.hpp"

#include "core/MerkleTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>
#include <string_view>
#include <vector>

namespace nodo::core {

namespace {

std::string domainLeaf(std::string_view domain, std::string_view value) {
  serialization::CanonicalWriter writer;
  writer.writeString(domain);
  writer.writeString(value);
  return writer.byteString();
}

} // namespace

crypto::Hash256 StateRootCalculator::addressKey(const std::string &address) {
  if (address.find('\0') != std::string::npos)
    throw std::invalid_argument("State address contains NUL.");
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, address);
  return crypto::taggedHash("SMT-KEY", writer.bytes());
}

crypto::Hash256 StateRootCalculator::accountLeafHash(const AccountState &account) {
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer, account.address());
  writer.writeInt64(account.balance().rawUnits());
  writer.writeUInt64(account.nonce());
  return crypto::taggedHash("SMT-LEAF/account", writer.bytes());
}

crypto::Hash256 StateRootCalculator::validatorLeafHash(
    const ValidatorRegistryEntry &entry) {
  // This tree tracks stake-derived weight even for inactive entries.
  // The frozen voting set has its own commitment in validatorSetRoot().
  serialization::CanonicalWriter writer;
  serialization::writeAccount(writer,
                              entry.registrationRecord().validatorAddress());
  writer.writeUInt64(entry.consensusWeight());
  return crypto::taggedHash("SMT-LEAF/validator", writer.bytes());
}

std::optional<crypto::Hash256>
StateRootCalculator::calculateAccountStateRoot(const AccountStateView &view) {
  return view.stateRoot();
}

std::optional<crypto::Hash256> StateRootCalculator::calculateValidatorStateRoot(
    const ValidatorRegistry &registry) {
  return registry.stateRoot();
}

std::optional<crypto::Hash256> StateRootCalculator::calculateProtocolStateRoot(
    const AccountStateView &view,
    const std::map<std::string, std::string> &deterministicDomains) {
  const std::optional<crypto::Hash256> accountRoot =
      calculateAccountStateRoot(view);
  if (!accountRoot.has_value()) {
    return std::nullopt;
  }

  if (deterministicDomains.empty()) {
    return accountRoot;
  }

  std::vector<std::string> leaves;
  leaves.push_back(domainLeaf("accounts", accountRoot->toBytes()));

  for (const auto &[domain, value] : deterministicDomains) {
    if (domain.empty() || domain == "accounts" || value.empty()) {
      return std::nullopt;
    }
    leaves.push_back(domainLeaf(domain, value));
  }

  return MerkleTree::buildRoot(MerkleKind::STATE_DOMAIN, leaves);
}

MerkleProof
StateRootCalculator::accountInclusionProof(const AccountStateView &view,
                                           const std::string &address) {
  return view.inclusionProof(address);
}

MerkleProof StateRootCalculator::validatorInclusionProof(
    const ValidatorRegistry &registry, const std::string &address) {
  return registry.inclusionProof(address);
}

} // namespace nodo::core
