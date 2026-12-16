#include "core/StateRootCalculator.hpp"

#include "core/MerkleTree.hpp"
#include "core/SparseMerkleTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <sstream>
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

SparseMerkleTree buildAccountStateTree(const AccountStateView &view) {
  SparseMerkleTree smt;
  for (const auto &account : view.accounts()) {
    smt.update(StateRootCalculator::addressKey(account.address()),
               MerkleTree::hashLeaf(accountLeafPayload(account)));
  }
  return smt;
}

std::string validatorLeafPayload(const ValidatorRegistryEntry &entry) {
  std::ostringstream oss;
  oss << "NODO_VALIDATOR_STAKE_LEAF_V1{"
      << "address=" << entry.registrationRecord().validatorAddress()
      << ";weight=" << entry.consensusWeight() << "}";
  return oss.str();
}

SparseMerkleTree buildValidatorStateTree(const ValidatorRegistry &registry) {
  SparseMerkleTree smt;
  for (const auto &address : registry.validatorAddresses()) {
    const auto *entry = registry.entryForAddress(address);
    smt.update(StateRootCalculator::addressKey(address),
               MerkleTree::hashLeaf(validatorLeafPayload(*entry)));
  }
  return smt;
}

} // namespace

crypto::Hash256 StateRootCalculator::addressKey(const std::string &address) {
  // Addresses are text identifiers; the key preimage ends at the first NUL
  // byte as it always has.
  return crypto::sha256(std::string_view(address.c_str()));
}

std::optional<crypto::Hash256>
StateRootCalculator::calculateAccountStateRoot(const AccountStateView &view) {
  if (!view.isValid()) {
    return std::nullopt;
  }

  return buildAccountStateTree(view).root();
}

std::string StateRootCalculator::canonicalAccountStatePayload(
    const AccountStateView &view) {
  const std::optional<crypto::Hash256> root = calculateAccountStateRoot(view);
  if (!root.has_value()) {
    return "";
  }

  std::ostringstream oss;
  oss << "NODO_ACCOUNT_STATE_ROOT_V2{";
  const std::vector<AccountState> accounts = view.accounts();
  oss << "accountCount=" << accounts.size()
      << ";merkleRoot=" << root->toHex() << "}";
  return oss.str();
}

std::optional<crypto::Hash256> StateRootCalculator::calculateValidatorStateRoot(
    const ValidatorRegistry &registry) {
  if (!registry.isValid()) {
    return std::nullopt;
  }

  return buildValidatorStateTree(registry).root();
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
  if (!view.isValid() || !view.hasAccount(address)) {
    return MerkleProof();
  }

  return buildAccountStateTree(view).generateProof(addressKey(address));
}

} // namespace nodo::core
