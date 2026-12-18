#ifndef NODO_CONFIG_GENESIS_REGISTRY_HPP
#define NODO_CONFIG_GENESIS_REGISTRY_HPP

#include "crypto/Hash256.hpp"
#include "config/NetworkParameters.hpp"

#include <optional>
#include <cstddef>
#include <string>

namespace nodo::config {

/*
 * GenesisLookupResult carries the outcome of a GenesisRegistry lookup.
 *
 * Security principle:
 * A missing or unknown genesis is not a fallback — it is a hard rejection.
 * Any network that can reach runtime startup, reload, audit, or readiness
 * must have an explicit registered genesis. Placeholder behavior is forbidden.
 */
class GenesisLookupResult {
public:
  GenesisLookupResult();

  static GenesisLookupResult found(GenesisConfig genesis);
  static GenesisLookupResult missing(std::string reason);

  bool found() const;
  const GenesisConfig &genesis() const;
  const std::string &reason() const;

private:
  bool m_found;
  GenesisConfig m_genesis;
  std::string m_reason;
};

/*
 * GenesisRegistry is the single authority for registered genesis
 * configurations.
 *
 * Every network that can start a runtime must have a registered genesis here.
 * Unknown networks and networks without a registered genesis fail immediately.
 * This registry must never silently substitute a placeholder genesis.
 *
 * Development keys embedded in localnet and localnet-soak genesis are
 * deterministic and clearly labeled. They must not be used in production
 * networks.
 *
 * testnet-candidate deliberately has no built-in genesis: a genesis derived
 * from seeds in the source code would publish every validator's private key.
 * Its genesis is an operator document built from externally generated
 * public keys (see GenesisDocumentCodec and requiresOperatorGenesis).
 */
class GenesisRegistry {
public:
  // Returns the registered genesis for the given network name.
  // Returns missing() if the network is unknown, has no registered genesis,
  // or requires an operator genesis document.
  static GenesisLookupResult get(const std::string &networkName);

  // Returns true for networks whose genesis must come from an operator
  // genesis document instead of this registry.
  static bool requiresOperatorGenesis(const std::string &networkName);

  // Returns true if a registered genesis exists for the given network.
  static bool hasRegisteredGenesis(const std::string &networkName);

  // Returns the deterministic genesis ID for a network without constructing
  // the full genesis. Returns empty string if not registered.
  // nullopt when the network has no built-in genesis.
  static std::optional<crypto::Hash256>
  registeredGenesisId(const std::string &networkName);

  // Deterministic seed used to derive the localnet user account keypair.
  // Exposed so callers can locate or create the matching key without
  // duplicating the literal string.
  static std::string localnetUserKeySeed();
  static std::string soakUserKeySeed();
  static std::string soakValidatorKeySeed(std::size_t index);

  // Deterministic seeds for each bootstrap validator's owner keypair (an
  // Ed25519 identity, separate from the validator's BLS consensus key,
  // authorized to sign governance votes and exit/unjail requests on the
  // validator's behalf).
  static std::string localnetValidatorOwnerKeySeed();
  static std::string soakValidatorOwnerKeySeed(std::size_t index);
};

} // namespace nodo::config

#endif
