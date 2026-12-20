#pragma once

#include "crypto/Hash256.hpp"
#include "utils/Amount.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nodo {
namespace config { class GenesisConfig; }
namespace core { class Transaction; class AccountStateView; class LedgerRecord; class DomainTree; }
namespace economics { class BurnRecord; class BurnHistory; }
namespace node {

class GovernanceExecutor;
struct ProtocolExecutionState;

// Canonical funding history plus immutable, rebuildable lot and owner indexes.
// Copies share the verified prefix. A rejected operation never replaces it.
class MonetaryLots {
public:
  static MonetaryLots genesis(const config::GenesisConfig &genesis);
  static MonetaryLots decode(std::string_view bytes);
  std::string encode() const;
  // Independently replay a portable archive, including its spent outputs.
  void verifyArchive() const;
  // The in-memory tail is a cache. Rebind it only to the identical roots
  // read back from the staged storage generation.
  bool needsPageRefresh() const;
  void useStoredPages(const core::DomainTree &history, const core::DomainTree &live,
                      const economics::BurnHistory &burns);
  crypto::Hash256 genesisId() const;
  const std::string &chainId() const;
  const core::DomainTree &tree() const;
  const core::DomainTree &liveTree() const;
  static MonetaryLots fromTrees(const core::DomainTree &history, const core::DomainTree &live,
                                const core::AccountStateView &accounts,
                                const economics::BurnHistory &burns);
  bool initialized() const { return static_cast<bool>(m_data); }
  bool sharesWith(const MonetaryLots &other) const { return m_data == other.m_data; }

  std::vector<crypto::Hash256> availableIds(const std::string &owner) const;
  utils::Amount availableBalance(const std::string &owner) const;
  utils::Amount deposits() const;
  void apply(const core::Transaction &tx, std::uint64_t height,
             const GovernanceExecutor &governance);
  void settle(ProtocolExecutionState &state, core::AccountStateView &accounts,
              std::uint64_t height, utils::Amount fees,
              const std::vector<core::LedgerRecord> &records,
              const std::vector<economics::BurnRecord> &slashes);
  void verify(const core::AccountStateView &accounts, const ProtocolExecutionState &state,
              std::uint64_t height, const config::GenesisConfig *genesis = nullptr,
              utils::Amount pendingFees = {}) const;
private:
  struct Data;
  std::shared_ptr<const Data> m_data;
  const Data &data() const;
};
} // namespace node
} // namespace nodo
