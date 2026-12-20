#ifndef NODO_NODE_CHAIN_AUDIT_RESULT_HPP
#define NODO_NODE_CHAIN_AUDIT_RESULT_HPP

#include "node/AuditAssignment.hpp"

#include "crypto/Hash256.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace nodo::node {

enum class ChainAuditStatus { PASSED, FAILED };

std::string chainAuditStatusToString(ChainAuditStatus status);

class ChainAuditResult {
public:
  ChainAuditResult();

  static ChainAuditResult
  passed(std::string networkName, std::string cryptoProfile,
         std::uint64_t latestHeight, crypto::Hash256 latestHash,
         crypto::Hash256 latestStateRoot, std::size_t loadedBlockCount,
         std::size_t loadedMempoolTransactionCount, std::size_t validatorCount,
         std::optional<std::uint64_t> checkpointHeight = std::nullopt);

  static ChainAuditResult failed(std::string reason);

  ChainAuditStatus status() const;
  const std::string &reason() const;
  bool passed() const;

  const std::string &networkName() const;
  const std::string &cryptoProfile() const;
  // Present when the audit covers only the suffix above this checkpoint.
  std::optional<std::uint64_t> checkpointHeight() const;
  std::uint64_t latestHeight() const;
  const crypto::Hash256 &latestHash() const;
  const crypto::Hash256 &latestStateRoot() const;
  std::size_t loadedBlockCount() const;
  std::size_t loadedMempoolTransactionCount() const;
  std::size_t validatorCount() const;

  // The latest deterministic audit assignment computed from the last finalized
  // artifact. Populated by auditLoadedRuntime when finalized blocks exist.
  const std::optional<AuditAssignment> &latestAuditAssignment() const;
  void setAuditAssignment(AuditAssignment assignment);

  std::string serialize() const;
  std::string toHumanReadableString() const;

private:
  ChainAuditStatus m_status;
  std::string m_reason;
  std::string m_networkName;
  std::string m_cryptoProfile;
  std::optional<std::uint64_t> m_checkpointHeight;
  std::uint64_t m_latestHeight;
  crypto::Hash256 m_latestHash;
  crypto::Hash256 m_latestStateRoot;
  std::size_t m_loadedBlockCount;
  std::size_t m_loadedMempoolTransactionCount;
  std::size_t m_validatorCount;
  std::optional<AuditAssignment> m_latestAuditAssignment;
};

} // namespace nodo::node

#endif
