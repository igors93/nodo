#include "node/ProtocolDomainCodec.hpp"

#include "core/StateRootCalculator.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace nodo::node {

std::string SupplyDomainCodec::encode(const utils::Amount &value) {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::SUPPLY_STATE);
  writer.writeInt64(value.rawUnits());
  return writer.byteString();
}

utils::Amount SupplyDomainCodec::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::SUPPLY_STATE, bytes, 64);
  const utils::Amount supply = utils::Amount::fromRawUnits(reader.readInt64());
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
  std::vector<economics::BurnRecord> sorted = value;
  std::sort(sorted.begin(), sorted.end(),
            [](const economics::BurnRecord &left,
               const economics::BurnRecord &right) {
              return left.burnId() < right.burnId();
            });
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::BURN_STATE);
  writer.writeUInt32(static_cast<std::uint32_t>(sorted.size()));
  for (const economics::BurnRecord &burn : sorted) {
    writer.writeString(burn.encode());
  }
  return writer.byteString();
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
  if (state.governance.isHistorical() != state.staking.isHistorical()) {
    throw std::invalid_argument("Inconsistent state domain profiles.");
  }
  return {{"burns", BurnsDomainCodec::encode(state.burns)},
          {"governance", GovernanceDomainCodec::encode(state.governance)},
          {"slashing", SlashingDomainCodec::encode(state.penaltyLedger)},
          {"staking", StakingDomainCodec::encode(state.staking)},
          {"supply", SupplyDomainCodec::encode(state.supply)},
          {"validators", ValidatorsDomainCodec::encode(state.validators)},
          {"validator_weights",
           ValidatorWeightsDomainCodec::calculateRoot(state.validators).toBytes()}};
}

ProtocolExecutionState ProtocolDomainCodec::decodeState(
    const std::map<std::string, std::string> &domains) {
  return read(domains, false);
}

ProtocolExecutionState ProtocolDomainCodec::decodeHistorical(
    const std::map<std::string, std::string> &domains) {
  return read(domains, true);
}

ProtocolExecutionState ProtocolDomainCodec::read(
    const std::map<std::string, std::string> &domains, bool historical) {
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
  state.supply = SupplyDomainCodec::decode(requireDomain("supply"));
  state.burns = BurnsDomainCodec::decode(requireDomain("burns"));
  return state;
}

} // namespace nodo::node
