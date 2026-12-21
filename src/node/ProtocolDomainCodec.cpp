#include "node/ProtocolDomainCodec.hpp"
#include "node/StakeBacking.hpp"

#include "core/StateRootCalculator.hpp"
#include "serialization/ObjectCodec.hpp"

#include "utils/AtomicSharedPtr.hpp"

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <utility>

namespace nodo::node {

std::string SupplyDomainCodec::encode(const utils::Amount &value) {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::SUPPLY_STATE);
  writer.writeAmount(value);
  return writer.byteString();
}

utils::Amount SupplyDomainCodec::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::SUPPLY_STATE, bytes, 64);
  const utils::Amount supply = reader.readAmount();
  reader.requireFullyConsumed();
  return supply;
}

crypto::Hash256 SupplyDomainCodec::calculateRoot(const utils::Amount &value) {
  return crypto::taggedHash("STATE-DOMAIN/supply", encode(value));
}

bool SupplyDomainCodec::validateRoot(const utils::Amount &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

std::string BurnsDomainCodec::encode(const std::vector<economics::BurnRecord> &value) {
  // Burn ID order, so the encoding does not depend on insertion order.
  return economics::BurnHistory(value).encode();
}

std::vector<economics::BurnRecord> BurnsDomainCodec::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::BURN_STATE, bytes);
  const std::uint32_t count = reader.readCount(4);
  std::vector<economics::BurnRecord> burns;
  burns.reserve(count);
  for (std::uint32_t index = 0; index < count; ++index) {
    burns.push_back(economics::BurnRecord::decode(reader.readString()));
  }
  reader.requireFullyConsumed();
  if (encode(burns) != bytes) {
    throw std::invalid_argument("Encoded burn state is not canonical.");
  }
  return burns;
}

crypto::Hash256 BurnsDomainCodec::calculateRoot(const std::vector<economics::BurnRecord> &value) {
  return crypto::taggedHash("STATE-DOMAIN/burns", encode(value));
}

bool BurnsDomainCodec::validateRoot(const std::vector<economics::BurnRecord> &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

std::string StakingDomainCodec::encode(const StakingRegistry &value) {
  return value.encode();
}

StakingRegistry StakingDomainCodec::decode(std::string_view bytes) {
  return StakingRegistry::decode(bytes);
}

crypto::Hash256 StakingDomainCodec::calculateRoot(const StakingRegistry &value) {
  return crypto::taggedHash("STATE-DOMAIN/staking", encode(value));
}

bool StakingDomainCodec::validateRoot(const StakingRegistry &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

std::string CoinLotsDomainCodec::encode(const MonetaryLots &lots) {
  if (!lots.initialized()) throw std::invalid_argument("Missing monetary lot ledger.");
  return lots.encode();
}

MonetaryLots CoinLotsDomainCodec::decode(std::string_view bytes) {
  // Repeated archive reads can share immutable verified events. This caches
  // only decoding. Each caller still authenticates identity, owner balances,
  // other domains, height and the committed state root independently.
  struct Decoded {
    std::string bytes;
    MonetaryLots lots;
  };
  static utils::AtomicSharedPtr<const Decoded> last;
  if (const auto hit = last.load(std::memory_order_acquire); hit && hit->bytes == bytes)
    return hit->lots;
  auto lots = MonetaryLots::decode(bytes);
  auto canonical = lots.encode();
  if (!lots.initialized() || canonical != bytes)
    throw std::invalid_argument("Noncanonical monetary lot ledger.");
  last.store(std::make_shared<const Decoded>(Decoded{std::move(canonical), lots}),
             std::memory_order_release);
  return lots;
}

crypto::Hash256 CoinLotsDomainCodec::calculateRoot(const MonetaryLots &lots) {
  return crypto::taggedHash("STATE-DOMAIN/coin_lots", encode(lots));
}

bool CoinLotsDomainCodec::validateRoot(const MonetaryLots &lots,
                                       const crypto::Hash256 &expectedRoot) {
  return calculateRoot(lots) == expectedRoot;
}

std::string GovernanceDomainCodec::encode(const GovernanceExecutor &value) {
  return value.encode();
}

GovernanceExecutor GovernanceDomainCodec::decode(std::string_view bytes) {
  return GovernanceExecutor::decode(bytes);
}

crypto::Hash256 GovernanceDomainCodec::calculateRoot(const GovernanceExecutor &value) {
  return crypto::taggedHash("STATE-DOMAIN/governance", encode(value));
}

bool GovernanceDomainCodec::validateRoot(const GovernanceExecutor &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

std::string ValidatorsDomainCodec::encode(const core::ValidatorRegistry &value) {
  return value.encode();
}

core::ValidatorRegistry ValidatorsDomainCodec::decode(std::string_view bytes) {
  return core::ValidatorRegistry::decode(bytes);
}

crypto::Hash256 ValidatorsDomainCodec::calculateRoot(const core::ValidatorRegistry &value) {
  return crypto::taggedHash("STATE-DOMAIN/validators", encode(value));
}

bool ValidatorsDomainCodec::validateRoot(const core::ValidatorRegistry &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

std::string SlashingDomainCodec::encode(const consensus::ValidatorPenaltyLedger &value) {
  return value.encode();
}

consensus::ValidatorPenaltyLedger SlashingDomainCodec::decode(std::string_view bytes) {
  return consensus::ValidatorPenaltyLedger::decode(bytes);
}

crypto::Hash256 SlashingDomainCodec::calculateRoot(const consensus::ValidatorPenaltyLedger &value) {
  return crypto::taggedHash("STATE-DOMAIN/slashing", encode(value));
}

bool SlashingDomainCodec::validateRoot(const consensus::ValidatorPenaltyLedger &value,
                         const crypto::Hash256 &expectedRoot) {
  return calculateRoot(value) == expectedRoot;
}

// ---------------------------------------------------------------------------
// ValidatorWeightsDomainCodec
// ---------------------------------------------------------------------------

crypto::Hash256 ValidatorWeightsDomainCodec::calculateRoot(
    const core::ValidatorRegistry &validators) {
  const std::optional<crypto::Hash256> root =
      core::StateRootCalculator::calculateValidatorStateRoot(validators);
  if (!root.has_value()) {
    throw std::invalid_argument(
        "validator_weights root requires a valid validator registry.");
  }
  return *root;
}

bool ValidatorWeightsDomainCodec::validateRoot(
    const core::ValidatorRegistry &validators,
    const crypto::Hash256 &expectedRoot) {
  return calculateRoot(validators) == expectedRoot;
}

// ---------------------------------------------------------------------------
// ProtocolDomainCodec
// ---------------------------------------------------------------------------

std::map<std::string, std::string>
ProtocolDomainCodec::encodeState(const ProtocolExecutionState &state) {
  return write(state, state.staking.isHistorical() ? Profile::Historical : Profile::Current);
}

std::map<std::string, std::string>
ProtocolDomainCodec::encodeHistoricalProjection(const ProtocolExecutionState &state) {
  return write(state, Profile::Projection);
}

std::map<std::string, std::string>
ProtocolDomainCodec::write(const ProtocolExecutionState &state, Profile profile) {
  const bool current = profile == Profile::Current;
  const bool historical = profile == Profile::Historical;
  if (state.governance.isHistorical() != historical || state.staking.isHistorical() != historical ||
      state.staking.isBacked() != current || state.lots.initialized() != current) {
    throw std::invalid_argument("Inconsistent state domain profiles.");
  }
  std::map<std::string, std::string> domains{
          {"burns", state.burns.encode()},
          {"governance", GovernanceDomainCodec::encode(state.governance)},
          {"slashing", SlashingDomainCodec::encode(state.penaltyLedger)},
          {"staking", StakingDomainCodec::encode(state.staking)},
          {"supply", SupplyDomainCodec::encode(state.supply)},
          {"validators", ValidatorsDomainCodec::encode(state.validators)},
          {"validator_weights",
           ValidatorWeightsDomainCodec::calculateRoot(state.validators).toBytes()}};
  if (current) domains.emplace("coin_lots", CoinLotsDomainCodec::encode(state.lots));
  for (const auto &entry : domains)
    if (entry.second.size() > serialization::kMaxObjectBytes)
      throw std::length_error("Domain exceeds the single-object archive limit.");
  return domains;
}

ProtocolExecutionState ProtocolDomainCodec::decodeState(
    const std::map<std::string, std::string> &domains) {
  return read(domains, Profile::Current);
}

ProtocolExecutionState ProtocolDomainCodec::decodeHistorical(
    const std::map<std::string, std::string> &domains) {
  return read(domains, Profile::Historical);
}

ProtocolExecutionState ProtocolDomainCodec::decodeHistoricalProjection(
    const std::map<std::string, std::string> &domains) {
  return read(domains, Profile::Projection);
}

ProtocolExecutionState ProtocolDomainCodec::read(
    const std::map<std::string, std::string> &domains, Profile profile) {
  const bool current = profile == Profile::Current;
  const bool historical = profile == Profile::Historical;
  if (domains.size() != (current ? 8U : 7U))
    throw std::invalid_argument("Unexpected set of persisted protocol domains.");
  auto requireDomain = [&domains](const char *name) -> const std::string & {
    const auto found = domains.find(name);
    if (found == domains.end()) {
      throw std::runtime_error(std::string("Missing protocol domain: ") +
                               name);
    }
    return found->second;
  };

  ProtocolExecutionState state;
  state.validators = ValidatorsDomainCodec::decode(requireDomain("validators"));

  if (ValidatorWeightsDomainCodec::calculateRoot(state.validators)
          .toBytes() != requireDomain("validator_weights")) {
    throw std::runtime_error(
        "validator_weights root does not match the validators domain "
        "payload.");
  }

  state.governance = historical ? GovernanceExecutor::decodeHistorical(requireDomain("governance"))
                                : GovernanceDomainCodec::decode(requireDomain("governance"));
  state.penaltyLedger = SlashingDomainCodec::decode(requireDomain("slashing"));
  state.staking = historical ? StakingRegistry::decodeHistorical(requireDomain("staking"))
                             : StakingDomainCodec::decode(requireDomain("staking"));
  if (state.staking.isBacked() != current)
    throw std::invalid_argument("Staking codec differs from the expected monetary profile.");
  if (current) state.lots = CoinLotsDomainCodec::decode(requireDomain("coin_lots"));
  state.supply = SupplyDomainCodec::decode(requireDomain("supply"));
  state.burns = economics::BurnHistory(BurnsDomainCodec::decode(requireDomain("burns")));
  StakeBacking::verifyGovernance(state);
  return state;
}

} // namespace nodo::node
