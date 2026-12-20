#ifndef NODO_NODE_FINALIZED_SUPPLY_AUDIT_HPP
#define NODO_NODE_FINALIZED_SUPPLY_AUDIT_HPP

#include "economics/BurnHistory.hpp"
#include "economics/MonetaryPolicy.hpp"
#include "economics/SupplyDelta.hpp"
#include "node/FinalizedBlockArtifact.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace nodo::economics { class EpochMonetaryReport; }

namespace nodo::node {
class RuntimeSupplyState;

class FinalizedSupplyAuditResult {
public:
  FinalizedSupplyAuditResult();

  static FinalizedSupplyAuditResult passed(utils::Amount finalSupply,
                                           std::size_t deltaCount);

  static FinalizedSupplyAuditResult
  failed(std::string reason, std::uint64_t failedBlockHeight,
         utils::Amount expectedSupply = utils::Amount::fromRawUnits(0),
         utils::Amount actualSupply = utils::Amount::fromRawUnits(0));

  bool passed() const;
  const std::string &reason() const;
  utils::Amount finalSupply() const;
  std::size_t deltaCount() const;
  std::uint64_t failedBlockHeight() const;
  utils::Amount expectedSupply() const;
  utils::Amount actualSupply() const;

  std::string serialize() const;

private:
  bool m_passed;
  std::string m_reason;
  utils::Amount m_finalSupply;
  std::size_t m_deltaCount;
  std::uint64_t m_failedBlockHeight;
  utils::Amount m_expectedSupply;
  utils::Amount m_actualSupply;
};

class FinalizedSupplyAudit {
public:
  // Rebuild the chain-wide report (epoch zero) during the uncached audit.
  static FinalizedSupplyAuditResult
  auditAndRebuildReport(const economics::MonetaryPolicy &policy,
                        const RuntimeSupplyState &supply,
                        const economics::BurnHistory &burns,
                        economics::EpochMonetaryReport &report);

  static FinalizedSupplyAuditResult
  auditArtifacts(const economics::MonetaryPolicy &policy,
                 const std::vector<FinalizedBlockArtifact> &artifacts);

  static FinalizedSupplyAuditResult
  auditDeltas(const economics::MonetaryPolicy &policy,
              const std::vector<economics::SupplyDelta> &deltas);
};

} // namespace nodo::node

#endif
