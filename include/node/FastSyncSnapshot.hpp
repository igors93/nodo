#ifndef NODO_NODE_FAST_SYNC_SNAPSHOT_HPP
#define NODO_NODE_FAST_SYNC_SNAPSHOT_HPP

#include "crypto/Hash256.hpp"
#include "config/NetworkParameters.hpp"
#include "core/AccountState.hpp"
#include "core/AccountStateView.hpp"
#include "core/Block.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::node {

/*
 * FastSyncSnapshot is the portable, canonical snapshot payload used by Nodo's
 * fast-sync pipeline.
 *
 * The snapshot carries the complete canonical domain payloads, including
 * the monetary lot registry. The domain digest binds those payloads to the
 * snapshot. The finalized state root also commits the account projection.
 */
class FastSyncSnapshot {
public:
  static constexpr std::size_t MAX_ENCODED_BYTES = 256U * 1024U * 1024U;

  FastSyncSnapshot();

  FastSyncSnapshot(crypto::Hash256 genesisConfigId, std::string chainId,
                   std::string networkName, std::uint64_t blockHeight,
                   crypto::Hash256 blockHash, crypto::Hash256 stateRoot,
                   crypto::Hash256 accountRoot, crypto::Hash256 protocolDomainDigest,
                   std::vector<core::AccountState> accounts,
                   std::int64_t createdAt,
                   std::map<std::string, std::string> protocolDomains = {});

  const crypto::Hash256&genesisConfigId() const;
  const std::string &chainId() const;
  const std::string &networkName() const;
  std::uint64_t blockHeight() const;
  const crypto::Hash256 &blockHash() const;
  const crypto::Hash256 &stateRoot() const;
  const crypto::Hash256 &accountRoot() const;
  const crypto::Hash256 &protocolDomainDigest() const;
  const std::vector<core::AccountState> &accounts() const;
  std::int64_t createdAt() const;
  const std::map<std::string, std::string> &protocolDomains() const;

  core::AccountStateView accountStateView() const;

  // Structural checks only: identity fields, unique accounts and the
  // account root. It does NOT prove the snapshot matches stateRoot().
  bool isValid() const;

  // Recomputes the canonical protocol state root from the carried accounts
  // and domain payloads, strictly decodes every domain and checks the domain
  // digest. A snapshot that pairs a genuine (blockHash, stateRoot) with
  // fabricated balances or domains fails here. Never throws.
  bool verifiesProtocolStateRoot(const config::GenesisConfig *genesis = nullptr) const;
  // Reuse the verified ledger on restore instead of decoding a second copy.
  std::optional<ProtocolExecutionState>
  verifiedExecutionState(const config::GenesisConfig *genesis = nullptr) const;
  // Per-thread count of actual domain restores for checkpoint regression tests.
  static std::uint64_t stateRestorationsForTesting() noexcept;

  // H("SNAPSHOT", encode()).
  crypto::Hash256 digest() const;
  // Canonical bytes of the runtime binary profile (ADR 0016).
  std::string encode() const;
  // Throws for anything but the canonical bytes of one valid snapshot.
  static FastSyncSnapshot decode(std::string_view bytes);

  static FastSyncSnapshot
  fromReplayState(const config::GenesisConfig &genesisConfig,
                  std::uint64_t blockHeight, const crypto::Hash256 &blockHash,
                  const ProtocolReplayState &replayState,
                  std::int64_t createdAt);

  static FastSyncSnapshot fromRuntime(const NodeRuntime &runtime,
                                      std::int64_t createdAt);

private:
  crypto::Hash256 m_genesisConfigId;
  std::string m_chainId;
  std::string m_networkName;
  std::uint64_t m_blockHeight;
  crypto::Hash256 m_blockHash;
  crypto::Hash256 m_stateRoot;
  crypto::Hash256 m_accountRoot;
  crypto::Hash256 m_protocolDomainDigest;
  std::vector<core::AccountState> m_accounts;
  std::int64_t m_createdAt;
  std::map<std::string, std::string> m_protocolDomains;
};

} // namespace nodo::node

#endif
