#include "core/StateRootCalculator.hpp"

#include "core/MerkleTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace nodo::core {

namespace {

std::string accountLeafPayload(const AccountState &account) {
  std::ostringstream oss;
  oss << "NODO_ACCOUNT_LEAF_V2{"
      << "address=" << account.address()
      << ";balance=" << account.balance().rawUnits()
      << ";nonce=" << account.nonce() << "}";
  return oss.str();
}

std::string validatorLeafPayload(const ValidatorRegistryEntry &entry) {
  std::ostringstream oss;
  oss << "NODO_VALIDATOR_STAKE_LEAF_V1{"
      << "address=" << entry.registrationRecord().validatorAddress()
      << ";weight=" << entry.consensusWeight() << "}";
  return oss.str();
}

} // namespace

crypto::Hash256 StateRootCalculator::addressKey(const std::string &address) {
  // Addresses are text identifiers. Embedded NUL would alias two distinct
  // map keys under the historical address-key encoding, so reject it.
  if (address.find('\0') != std::string::npos)
    throw std::invalid_argument("State address contains NUL.");
  return crypto::sha256(std::string_view(address));
}

crypto::Hash256 StateRootCalculator::accountLeafHash(const AccountState &account) {
  return MerkleTree::hashLeaf(accountLeafPayload(account));
}

crypto::Hash256 StateRootCalculator::validatorLeafHash(
    const ValidatorRegistryEntry &entry) {
  return MerkleTree::hashLeaf(validatorLeafPayload(entry));
}

std::optional<crypto::Hash256>
StateRootCalculator::calculateAccountStateRoot(const AccountStateView &view) {
  return view.stateRoot();
}

std::string StateRootCalculator::canonicalAccountStatePayload(
    const AccountStateView &view) {
  const std::optional<crypto::Hash256> root = calculateAccountStateRoot(view);
  if (!root.has_value()) {
    return "";
  }

  std::ostringstream oss;
  oss << "NODO_ACCOUNT_STATE_ROOT_V2{";
  oss << "accountCount=" << view.accountCount()
      << ";merkleRoot=" << root->toHex() << "}";
  return oss.str();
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
  serialization::CanonicalWriter accountLeaf;
  accountLeaf.writeString("NODO_STATE_DOMAIN_V3");
  accountLeaf.writeString("accounts");
  accountLeaf.writeHash(*accountRoot);
  leaves.push_back(accountLeaf.byteString());

  for (const auto &[domain, payload] : deterministicDomains) {
    if (domain.empty() || domain == "accounts" || payload.empty()) {
      return std::nullopt;
    }

    serialization::CanonicalWriter domainLeaf;
    domainLeaf.writeString("NODO_STATE_DOMAIN_V3");
    domainLeaf.writeString(domain);
    domainLeaf.writeString(payload);
    leaves.push_back(domainLeaf.byteString());
  }

  return MerkleTree::buildRoot(leaves);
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
