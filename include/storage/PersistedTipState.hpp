#ifndef NODO_STORAGE_PERSISTED_TIP_STATE_HPP
#define NODO_STORAGE_PERSISTED_TIP_STATE_HPP

#include "core/AccountState.hpp"
#include "core/DomainTree.hpp"
#include "crypto/Hash256.hpp"
#include "storage/EpochCursor.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::storage {

/*
 * PersistedTipState stores the canonical, authenticated protocol state at a
 * finalized block height so hot paths (reload, account state lookup, manifest
 * verification, and artifact validation) resume from the last finalized tip
 * without replaying from genesis.
 *
 * Security principle:
 * Stored bytes are never trusted blindly. Consumers must verify the store
 * checksum, reconstruct the account sparse Merkle root, strictly decode every
 * protocol domain, and confirm that the recomputed protocol state root matches
 * the certified block header and manifest.
 */
struct PersistedTipState {
  static constexpr std::size_t kMaxEncodedBytes = 64U * 1024U * 1024U;

  crypto::Hash256 genesisConfigId;
  std::uint64_t height = 0;
  crypto::Hash256 blockHash;
  crypto::Hash256 stateRoot;
  crypto::Hash256 accountRoot;
  // SHA-256 of the persisted finalized block artifact file at `height`
  // (all-zero for genesis height 0 or snapshot-base installations).
  crypto::Hash256 tipArtifactFileHash;
  // Canonical address-ordered account states.
  std::vector<core::AccountState> accounts;
  // The current profile stores bounded root summaries here. Portable
  // exports carry the actual rows separately. The live A/B slots point to
  // immutable pages instead, so publication does not serialize every row.
  std::map<std::string, std::string> protocolDomains;

  std::map<std::string, core::DomainTree> trees{};
  std::optional<EpochCursor> epochCursor{};

  void validateTrees() const;
  // Compare a read-back directory before authenticating it against the
  // checkpoint. This must work even for trees larger than a portable image.
  bool sameCommitments(const PersistedTipState &other) const;
  std::string encode() const;
  static PersistedTipState decode(std::string_view bytes);
};

} // namespace nodo::storage

#endif
