#ifndef NODO_NODE_PROTOCOL_DOMAIN_CODEC_HPP
#define NODO_NODE_PROTOCOL_DOMAIN_CODEC_HPP

#include "consensus/ValidatorPenaltyApplication.hpp"
#include "core/ValidatorRegistry.hpp"
#include "economics/BurnRecord.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "node/StakingRegistry.hpp"
#include "utils/Amount.hpp"

#include "crypto/Hash256.hpp"

#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace nodo::node {

/*
 * Canonical per-domain codecs for the protocol execution state carried by
 * ProtocolExecutionState (supply, burns, coin_lots, staking, governance, validators,
 * slashing, validator_weights).
 *
 * Every domain (except validator_weights, which is root-only) gets:
 *   - encode(value)          canonical bytes: the value the protocol state
 *                             root commits. Text documents that carry a
 *                             domain hex-encode these bytes at their own
 *                             boundary.
 *   - decode(bytes)          strict decode; throws for anything but the
 *                             canonical bytes of one valid state.
 *   - calculateRoot(value)   H("STATE-DOMAIN/<name>", encode(value)).
 *   - validateRoot(value, r) recomputes calculateRoot(value) and compares.
 */
class SupplyDomainCodec {
public:
  static std::string encode(const utils::Amount &supply);
  static utils::Amount decode(std::string_view bytes);
  static crypto::Hash256 calculateRoot(const utils::Amount &supply);
  static bool validateRoot(const utils::Amount &supply,
                           const crypto::Hash256 &expectedRoot);
};

class BurnsDomainCodec {
public:
  static std::string encode(const std::vector<economics::BurnRecord> &burns);
  static std::vector<economics::BurnRecord>
  decode(std::string_view bytes);
  static crypto::Hash256
  calculateRoot(const std::vector<economics::BurnRecord> &burns);
  static bool validateRoot(const std::vector<economics::BurnRecord> &burns,
                           const crypto::Hash256 &expectedRoot);
};

class StakingDomainCodec {
public:
  static std::string encode(const StakingRegistry &staking);
  static StakingRegistry decode(std::string_view bytes);
  static crypto::Hash256 calculateRoot(const StakingRegistry &staking);
  static bool validateRoot(const StakingRegistry &staking,
                           const crypto::Hash256 &expectedRoot);
};

class CoinLotsDomainCodec {
public:
  static std::string encode(const MonetaryLots &lots);
  static MonetaryLots decode(std::string_view bytes);
  static crypto::Hash256 calculateRoot(const MonetaryLots &lots);
  static bool validateRoot(const MonetaryLots &lots, const crypto::Hash256 &expectedRoot);
};

class GovernanceDomainCodec {
public:
  static std::string encode(const GovernanceExecutor &governance);
  static GovernanceExecutor decode(std::string_view bytes);
  static crypto::Hash256 calculateRoot(const GovernanceExecutor &governance);
  static bool validateRoot(const GovernanceExecutor &governance,
                           const crypto::Hash256 &expectedRoot);
};

class ValidatorsDomainCodec {
public:
  static std::string encode(const core::ValidatorRegistry &validators);
  static core::ValidatorRegistry decode(std::string_view bytes);
  static crypto::Hash256 calculateRoot(const core::ValidatorRegistry &validators);
  static bool validateRoot(const core::ValidatorRegistry &validators,
                           const crypto::Hash256 &expectedRoot);
};

class SlashingDomainCodec {
public:
  static std::string encode(const consensus::ValidatorPenaltyLedger &ledger);
  static consensus::ValidatorPenaltyLedger
  decode(std::string_view bytes);
  static crypto::Hash256
  calculateRoot(const consensus::ValidatorPenaltyLedger &ledger);
  static bool validateRoot(const consensus::ValidatorPenaltyLedger &ledger,
                           const crypto::Hash256 &expectedRoot);
};

/*
 * validator_weights has no independent payload: it is the existing
 * SMT-based commitment over validator consensus weights
 * (StateRootCalculator::calculateValidatorStateRoot), fully derived from the
 * `validators` domain. Root-only, so decodeState can cross-validate it
 * against the just-decoded validators registry. Its value in
 * the domain map is the 32 raw bytes of the root.
 */
class ValidatorWeightsDomainCodec {
public:
  static crypto::Hash256 calculateRoot(const core::ValidatorRegistry &validators);
  static bool validateRoot(const core::ValidatorRegistry &validators,
                           const crypto::Hash256 &expectedRoot);
};

// Select the profile before parsing. In particular, a live decoder must
// never retry a failed current ledger as a pre-lot historical state.
class ProtocolDomainCodec {
public:
  static std::map<std::string, std::string>
  encodeState(const ProtocolExecutionState &state);

  // Throws std::runtime_error if any domain fails to decode, or if the
  // decoded `validators` payload does not match the shipped
  // `validator_weights` root.
  static ProtocolExecutionState
  decodeState(const std::map<std::string, std::string> &domains);
  static ProtocolExecutionState
  decodeHistorical(const std::map<std::string, std::string> &domains);

  // Offline schema-4 projection has typed governance but predates stake
  // backing and liquid lot identities. These bytes cannot start a runtime.
  static std::map<std::string, std::string>
  encodeHistoricalProjection(const ProtocolExecutionState &state);
  static ProtocolExecutionState
  decodeHistoricalProjection(const std::map<std::string, std::string> &domains);

private:
  enum class Profile { Current, Historical, Projection };
  static std::map<std::string, std::string>
  write(const ProtocolExecutionState &state, Profile profile);
  static ProtocolExecutionState read(const std::map<std::string, std::string> &domains,
                                     Profile profile);
};

} // namespace nodo::node

#endif
