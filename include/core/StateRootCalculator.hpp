#ifndef NODO_CORE_STATE_ROOT_CALCULATOR_HPP
#define NODO_CORE_STATE_ROOT_CALCULATOR_HPP

#include "core/AccountStateView.hpp"
#include "core/MerkleTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/Hash256.hpp"

#include <map>
#include <optional>
#include <string>

namespace nodo::core {

/*
 * Every calculator returns std::nullopt when its input is invalid; a root is
 * never represented by an empty or placeholder value.
 */
class StateRootCalculator {
public:
  static std::optional<crypto::Hash256>
  calculateAccountStateRoot(const AccountStateView &view);

  // Text payload (external textual form) embedding the account root in its
  // canonical hex spelling. Empty when the view is invalid.
  static std::string canonicalAccountStatePayload(const AccountStateView &view);

  static std::optional<crypto::Hash256>
  calculateValidatorStateRoot(const ValidatorRegistry &registry);

  static std::optional<crypto::Hash256> calculateProtocolStateRoot(
      const AccountStateView &view,
      const std::map<std::string, std::string> &deterministicDomains);

  // Sparse-Merkle key of an account or validator address.
  static crypto::Hash256 addressKey(const std::string &address);
  static crypto::Hash256 accountLeafHash(const AccountState &account);
  static crypto::Hash256 validatorLeafHash(const ValidatorRegistryEntry &entry);

  /*
   * Builds a Merkle inclusion proof for a single address against the
   * account-state root returned by calculateAccountStateRoot (the
   * "accounts" domain root, not the full protocol state root). Returns an
   * invalid (empty) MerkleProof if the view is invalid or the
   * address is not present in it.
   */
  static MerkleProof accountInclusionProof(const AccountStateView &view,
                                           const std::string &address);
  static MerkleProof validatorInclusionProof(const ValidatorRegistry &registry,
                                             const std::string &address);
};

} // namespace nodo::core

#endif
